use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use fileshare_core::{id::PeerId, Error, Result};
use fileshare_nat::ice::{Signaling, Signals};
use futures::stream;
use serde_json::Value;
use tokio::sync::mpsc;

type SignalSenders = Arc<Mutex<HashMap<PeerId, mpsc::Sender<(PeerId, Value)>>>>;

#[derive(Default)]
pub struct MemorySignaling(SignalSenders);

struct Endpoint {
    peer: PeerId,
    network: SignalSenders,
    incoming: Mutex<Option<mpsc::Receiver<(PeerId, Value)>>>,
}

impl MemorySignaling {
    pub fn endpoint(&self, peer: PeerId) -> Arc<dyn Signaling> {
        let (tx, rx) = mpsc::channel(32);
        self.0.lock().unwrap().insert(peer, tx);
        Arc::new(Endpoint {
            peer,
            network: self.0.clone(),
            incoming: Mutex::new(Some(rx)),
        })
    }
}

#[async_trait]
impl Signaling for Endpoint {
    async fn send(&self, to: PeerId, msg: Value) -> Result<()> {
        let tx = self
            .network
            .lock()
            .unwrap()
            .get(&to)
            .cloned()
            .ok_or(Error::Closed)?;
        tx.send((self.peer, msg)).await.map_err(|_| Error::Closed)
    }

    fn incoming(&self) -> Signals {
        let rx = self
            .incoming
            .lock()
            .unwrap()
            .take()
            .expect("registered signaling endpoint");
        Box::pin(stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|frame| (frame, rx))
        }))
    }
}
