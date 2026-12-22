use crate::{rtc_error, stopped};
use bytes::BytesMut;
use fileshare_core::{Error, Result};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{self, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream},
    sync::{watch, OwnedSemaphorePermit},
    time::{sleep, timeout},
};
use webrtc::{
    data_channel::{DataChannel, DataChannelEvent},
    peer_connection::PeerConnection,
};

pub(crate) const BUFFER: usize = 256 * 1024;
const PACKET: usize = 16 * 1024;
const STALL: Duration = Duration::from_secs(20);

pub(crate) fn attach(
    pc: Arc<dyn PeerConnection>,
    channel: Arc<dyn DataChannel>,
    stop: watch::Receiver<bool>,
    permit: OwnedSemaphorePermit,
) -> DuplexStream {
    let (link, bridge) = io::duplex(BUFFER);
    let (read, write) = io::split(bridge);
    tokio::spawn(async move {
        let _permit = permit;
        let result = tokio::select! {
            result = send(read, &*channel) => result,
            result = receive(write, &*channel) => result,
            _ = stopped(stop) => Ok(()),
        };
        if let Err(err) = result {
            tracing::debug!(%err, "WebRTC byte stream closed");
        }
        let _ = timeout(Duration::from_secs(2), pc.close()).await;
    });
    link
}

async fn send(mut read: impl AsyncRead + Unpin, channel: &dyn DataChannel) -> Result<()> {
    let mut buf = vec![0; PACKET];
    loop {
        let n = read.read(&mut buf).await?;
        if n == 0 {
            // The local stream writes have drained into SCTP. Allow the peer
            // to acknowledge queued bytes before tearing down the connection.
            timeout(Duration::from_secs(2), async {
                while channel.outstanding_bytes().await.map_err(rtc_error)? != 0 {
                    sleep(Duration::from_millis(20)).await;
                }
                Ok::<_, Error>(())
            })
            .await
            .map_err(|_| Error::Timeout)??;
            return Ok(());
        }
        timeout(STALL, channel.send(BytesMut::from(&buf[..n])))
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(rtc_error)?;
    }
}

async fn receive(mut write: impl AsyncWrite + Unpin, channel: &dyn DataChannel) -> Result<()> {
    while let Some(event) = channel.poll().await {
        match event {
            DataChannelEvent::OnMessage(msg) => {
                if msg.is_string || msg.data.len() > PACKET || msg.data.is_empty() {
                    return Err(Error::malformed("invalid WebRTC stream packet"));
                }
                timeout(STALL, write.write_all(&msg.data))
                    .await
                    .map_err(|_| Error::Timeout)??;
            }
            DataChannelEvent::OnClosing | DataChannelEvent::OnClose | DataChannelEvent::OnError => {
                break
            }
            _ => {}
        }
    }
    Ok(())
}
