use crate::peer::{Peer, PACKET};
use bytes::Bytes;
use fileshare_core::{Error, Result};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{self, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream},
    sync::OwnedSemaphorePermit,
    time::timeout,
};

/// How much is on its way at once.
pub const BUFFER: usize = 256 * 1024;
const STALL: Duration = Duration::from_secs(20);

pub(crate) fn attach(peer: Arc<dyn Peer>, permit: OwnedSemaphorePermit) -> DuplexStream {
    let (link, bridge) = io::duplex(BUFFER);
    let (read, write) = io::split(bridge);
    tokio::spawn(async move {
        let _permit = permit;
        let result = tokio::select! {
            result = send(read, &*peer) => result,
            result = receive(write, &*peer) => result,
        };
        if let Err(err) = result {
            tracing::debug!(%err, "WebRTC byte stream closed");
        }
        let _ = timeout(Duration::from_secs(2), peer.close()).await;
    });
    link
}

async fn send(mut read: impl AsyncRead + Unpin, peer: &dyn Peer) -> Result<()> {
    let mut buf = vec![0; PACKET];
    loop {
        let n = read.read(&mut buf).await?;
        if n == 0 {
            // The local stream writes have drained into SCTP. Allow the peer
            // to acknowledge queued bytes before tearing down the connection.
            return timeout(Duration::from_secs(2), peer.flushed())
                .await
                .map_err(|_| Error::Timeout)?;
        }
        timeout(STALL, peer.send(Bytes::copy_from_slice(&buf[..n])))
            .await
            .map_err(|_| Error::Timeout)??;
    }
}

async fn receive(mut write: impl AsyncWrite + Unpin, peer: &dyn Peer) -> Result<()> {
    while let Some(packet) = peer.receive().await? {
        timeout(STALL, write.write_all(&packet))
            .await
            .map_err(|_| Error::Timeout)??;
    }
    Ok(())
}
