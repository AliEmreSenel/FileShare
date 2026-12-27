//! Connections to other devices: the browser's WebRTC, which only the page
//! has. It does what [`Peer`] says, step by step.

use crate::host::{Ear, Heard, Mouth, Out, Wire};
use async_trait::async_trait;
use bytes::Bytes;
use fileshare_core::{Error, Result};
use fileshare_webrtc::{
    peer::{Peer, LABEL, PACKET},
    Ice, IceServer, BUFFER, GATHER,
};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::{mpsc, watch, Mutex};

struct Page {
    mouth: Mouth,
    /// Whether it's open, and then whether it goes through a relay.
    open: watch::Receiver<Option<bool>>,
    packets: Mutex<mpsc::Receiver<Bytes>>,
    found: Mutex<mpsc::UnboundedReceiver<Ice>>,
    /// One question at a time, answered in turn.
    answers: Mutex<mpsc::UnboundedReceiver<Bytes>>,
}

pub fn make(servers: Vec<IceServer>) -> Result<Arc<dyn Peer>> {
    let about = json!({
        "servers": servers,
        "label": LABEL,
        "gather": GATHER.as_millis() as u64,
    });
    let wire = Wire::open(Out::MakePeer, about.to_string().as_bytes(), BUFFER);
    let (opened, open) = watch::channel(None);
    // What nobody reads stays with the [`Ear`], which cuts it off at some point.
    let (packet, packets) = mpsc::channel(BUFFER / PACKET);
    let (find, found) = mpsc::unbounded_channel();
    let (answer, answers) = mpsc::unbounded_channel();
    tokio::spawn(sort(wire.ear, opened, packet, find, answer));
    Ok(Arc::new(Page {
        mouth: wire.mouth,
        open,
        packets: Mutex::new(packets),
        found: Mutex::new(found),
        answers: Mutex::new(answers),
    }))
}

/// Once it ends, so does everything that waits for these.
async fn sort(
    mut ear: Ear,
    opened: watch::Sender<Option<bool>>,
    packet: mpsc::Sender<Bytes>,
    find: mpsc::UnboundedSender<Ice>,
    answer: mpsc::UnboundedSender<Bytes>,
) {
    while let Some(heard) = ear.hear().await {
        let there = match heard {
            Heard::Opened(relayed) => opened.send(Some(relayed)).is_ok(),
            Heard::Binary(data) => packet.send(data).await.is_ok(),
            Heard::Answer(data) => answer.send(data).is_ok(),
            Heard::Text(ice) => serde_json::from_str(&ice).map_or(true, |i| find.send(i).is_ok()),
        };
        if !there {
            return;
        }
    }
}

impl Page {
    /// The page answers `{ "ok": … }` or `{ "error": "…" }`.
    async fn ask(&self, what: Value) -> Result<Value> {
        let mut answers = self.answers.lock().await;
        self.mouth.ask(what.to_string().as_bytes());
        let answer = answers.recv().await.ok_or(Error::Closed)?;
        let mut answer: Value =
            serde_json::from_slice(&answer).map_err(|e| Error::protocol(e.to_string()))?;
        match answer.get("error").and_then(Value::as_str) {
            Some(why) => Err(Error::protocol(format!("WebRTC: {why}"))),
            None => Ok(answer["ok"].take()),
        }
    }
}

#[async_trait]
impl Peer for Page {
    async fn describe(&self, offer: Option<String>) -> Result<String> {
        match self.ask(json!({ "describe": offer })).await? {
            Value::String(sdp) => Ok(sdp),
            _ => Err(Error::protocol("missing local SDP")),
        }
    }

    async fn found(&self) -> Ice {
        match self.found.lock().await.recv().await {
            Some(ice) => ice,
            None => std::future::pending().await,
        }
    }

    async fn answered(&self, answer: String) -> Result<()> {
        self.ask(json!({ "answered": answer })).await.map(drop)
    }

    async fn candidate(&self, ice: Ice) -> Result<()> {
        self.ask(json!({ "candidate": ice })).await.map(drop)
    }

    async fn opened(&self) -> Result<bool> {
        let mut open = self.open.clone();
        let relayed = *open
            .wait_for(Option::is_some)
            .await
            .map_err(|_| Error::Closed)?;
        relayed.ok_or(Error::Closed)
    }

    async fn send(&self, packet: Bytes) -> Result<()> {
        let there = self.mouth.say(Out::Binary, &packet).await;
        there.then_some(()).ok_or(Error::Closed)
    }

    async fn flushed(&self) -> Result<()> {
        self.mouth.flushed().await;
        Ok(())
    }

    async fn receive(&self) -> Result<Option<Bytes>> {
        let packet = self.packets.lock().await.recv().await;
        match packet {
            Some(p) if p.is_empty() || p.len() > PACKET => {
                Err(Error::malformed("invalid WebRTC stream packet"))
            }
            packet => Ok(packet),
        }
    }

    async fn close(&self) {
        self.mouth.close();
    }
}
