//! Connections made by the `webrtc` crate.

use crate::{
    ice::IceServer,
    peer::{Peer, LABEL, PACKET},
    runtime::Roomy,
    signal::Ice,
    Config, GATHER,
};
use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use fileshare_core::{Error, Result};
use std::{ops::Deref, sync::Arc, time::Duration};
use tokio::{
    runtime::Handle,
    sync::{mpsc, watch, Mutex},
    time::{sleep, timeout},
};
use webrtc::{
    data_channel::{DataChannel, DataChannelEvent, RTCDataChannelInit},
    peer_connection::{
        PeerConnection, PeerConnectionBuilder, PeerConnectionEventHandler, RTCConfigurationBuilder,
        RTCIceCandidateInit, RTCIceCandidateType, RTCIceGatheringState, RTCIceServer,
        RTCPeerConnectionIceEvent, RTCPeerConnectionState, RTCSessionDescription,
        SettingEngineBuilder,
    },
};

/// How much may be on its way that hasn't been acknowledged: at 50 ms there
/// and back, 80 MB/s.
const WINDOW: u32 = 4 << 20;

/// Closed once nobody needs it, also if it's given up on before it's connected:
/// otherwise it goes on by itself, and keeps its place at the TURN server.
struct Open(Arc<dyn PeerConnection>);

impl Deref for Open {
    type Target = dyn PeerConnection;

    fn deref(&self) -> &Self::Target {
        &*self.0
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        let pc = self.0.clone();
        if let Ok(runtime) = Handle::try_current() {
            runtime.spawn(async move { pc.close().await });
        }
    }
}

struct Native {
    pc: Open,
    channel: Arc<dyn DataChannel>,
    gathered: watch::Receiver<bool>,
    found: Mutex<mpsc::UnboundedReceiver<Ice>>,
    stop: watch::Receiver<bool>,
}

pub(crate) async fn make(config: &Config, servers: Vec<IceServer>) -> Result<Arc<dyn Peer>> {
    let servers = servers.into_iter().map(|s| RTCIceServer {
        urls: s.urls,
        username: s.username,
        credential: s.credential,
    });
    let (gather_tx, gathered) = watch::channel(false);
    let (found_tx, found) = mpsc::unbounded_channel();
    let (stop_tx, stop) = watch::channel(false);
    let events = Events {
        gather_tx,
        found_tx,
        stop_tx,
    };
    let pc = PeerConnectionBuilder::new()
        .with_configuration(
            RTCConfigurationBuilder::new()
                .with_ice_servers(servers.filter(|s| s.urls().is_ok()).collect())
                .build(),
        )
        .with_handler(Arc::new(events))
        .with_runtime(Arc::new(Roomy(WINDOW as usize)))
        .with_udp_addrs(config.bind.clone())
        .with_setting_engine(
            SettingEngineBuilder::new()
                .with_sctp_max_receive_buffer_size(WINDOW)
                .build(),
        )
        .with_data_channel_send_buffer_limit(WINDOW as usize)
        .build()
        .await
        .map_err(rtc_error)?;
    let pc = Open(Arc::new(pc));
    let agreed = RTCDataChannelInit {
        negotiated: Some(0),
        ..Default::default()
    };
    let channel = pc.create_data_channel(LABEL, Some(agreed)).await;
    Ok(Arc::new(Native {
        channel: channel.map_err(rtc_error)?,
        pc,
        gathered,
        found: Mutex::new(found),
        stop,
    }))
}

impl Native {
    async fn stopped(&self) {
        let _ = self.stop.clone().wait_for(|stop| *stop).await;
    }
}

#[async_trait]
impl Peer for Native {
    async fn describe(&self, offer: Option<String>) -> Result<String> {
        let pc = &self.pc;
        let local = if let Some(offer) = offer {
            let offer = RTCSessionDescription::offer(offer).map_err(rtc_error)?;
            pc.set_remote_description(offer).await.map_err(rtc_error)?;
            pc.create_answer(None).await.map_err(rtc_error)?
        } else {
            pc.create_offer(None).await.map_err(rtc_error)?
        };
        pc.set_local_description(local).await.map_err(rtc_error)?;
        let mut gathered = self.gathered.clone();
        let _ = timeout(GATHER, gathered.wait_for(|done| *done)).await;
        // It has all that was found so far.
        let mut found = self.found.lock().await;
        while found.try_recv().is_ok() {}
        let local = pc.local_description().await;
        Ok(local
            .ok_or_else(|| Error::protocol("missing local SDP"))?
            .sdp)
    }

    async fn found(&self) -> Ice {
        match self.found.lock().await.recv().await {
            Some(ice) => ice,
            None => std::future::pending().await,
        }
    }

    async fn answered(&self, answer: String) -> Result<()> {
        let answer = RTCSessionDescription::answer(answer).map_err(rtc_error)?;
        self.pc
            .set_remote_description(answer)
            .await
            .map_err(rtc_error)
    }

    async fn candidate(&self, ice: Ice) -> Result<()> {
        let ice = RTCIceCandidateInit {
            candidate: ice.candidate,
            sdp_mid: ice.sdp_mid,
            sdp_mline_index: ice.sdp_mline_index,
            username_fragment: ice.username_fragment,
            url: None,
        };
        self.pc.add_ice_candidate(ice).await.map_err(rtc_error)
    }

    async fn opened(&self) -> Result<bool> {
        loop {
            let event = tokio::select! {
                event = self.channel.poll() => event,
                _ = self.stopped() => None,
            };
            match event {
                Some(DataChannelEvent::OnOpen) => break,
                Some(
                    DataChannelEvent::OnClosing
                    | DataChannelEvent::OnClose
                    | DataChannelEvent::OnError,
                )
                | None => return Err(Error::Closed),
                Some(DataChannelEvent::OnMessage(_)) => {
                    return Err(Error::protocol("data-channel message before open"));
                }
                Some(_) => {}
            }
        }
        let sctp = self.pc.sctp().await;
        let pair = sctp
            .ok_or_else(|| Error::protocol("missing SCTP transport"))?
            .transport()
            .ice_transport()
            .get_selected_candidate_pair()
            .await
            .map_err(rtc_error)?
            .ok_or_else(|| Error::protocol("WebRTC opened without a selected ICE pair"))?;
        Ok([pair.local(), pair.remote()]
            .iter()
            .any(|candidate| candidate.typ == RTCIceCandidateType::Relay))
    }

    async fn send(&self, packet: Bytes) -> Result<()> {
        let packet = BytesMut::from(packet);
        self.channel.send(packet).await.map_err(rtc_error)
    }

    async fn flushed(&self) -> Result<()> {
        while self.channel.outstanding_bytes().await.map_err(rtc_error)? != 0 {
            sleep(Duration::from_millis(20)).await;
        }
        Ok(())
    }

    async fn receive(&self) -> Result<Option<Bytes>> {
        loop {
            let event = tokio::select! {
                event = self.channel.poll() => event,
                _ = self.stopped() => None,
            };
            match event {
                Some(DataChannelEvent::OnMessage(msg)) => {
                    if msg.is_string || msg.data.len() > PACKET || msg.data.is_empty() {
                        return Err(Error::malformed("invalid WebRTC stream packet"));
                    }
                    return Ok(Some(msg.data.freeze()));
                }
                Some(
                    DataChannelEvent::OnClosing
                    | DataChannelEvent::OnClose
                    | DataChannelEvent::OnError,
                )
                | None => return Ok(None),
                Some(_) => {}
            }
        }
    }

    async fn close(&self) {
        let _ = self.pc.close().await;
    }
}

struct Events {
    gather_tx: watch::Sender<bool>,
    found_tx: mpsc::UnboundedSender<Ice>,
    stop_tx: watch::Sender<bool>,
}

#[async_trait]
impl PeerConnectionEventHandler for Events {
    async fn on_ice_gathering_state_change(&self, state: RTCIceGatheringState) {
        if state == RTCIceGatheringState::Complete {
            self.gather_tx.send_replace(true);
        }
    }

    async fn on_ice_candidate(&self, event: RTCPeerConnectionIceEvent) {
        if let Ok(ice) = event.candidate.to_json() {
            let _ = self.found_tx.send(Ice {
                candidate: ice.candidate,
                sdp_mid: ice.sdp_mid,
                sdp_mline_index: ice.sdp_mline_index,
                username_fragment: ice.username_fragment,
            });
        }
    }

    async fn on_connection_state_change(&self, state: RTCPeerConnectionState) {
        if matches!(
            state,
            RTCPeerConnectionState::Failed | RTCPeerConnectionState::Closed
        ) {
            self.stop_tx.send_replace(true);
        }
    }

    async fn on_data_channel(&self, _: Arc<dyn DataChannel>) {
        // The only channel is negotiated out of band. An in-band channel
        // would create another queue outside the link's receive flow control.
        self.stop_tx.send_replace(true);
    }
}

fn rtc_error(err: webrtc::error::Error) -> Error {
    Error::protocol(format!("WebRTC: {err}"))
}
