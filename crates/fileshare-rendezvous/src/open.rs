//! Opening a connection to a server. What's said over it is up to
//! [`crate::client`], and the same on every system.

use crate::proto::{HubFrame, HubTransportError};
use fileshare_core::{id::PeerId, interface::Interface, Result};
use futures::{Sink, Stream};
use std::{pin::Pin, time::Duration};
use url::Url;

pub trait HubBiStream:
    Stream<Item = std::result::Result<HubFrame, HubTransportError>>
    + Sink<HubFrame, Error = HubTransportError>
    + Send
{
}

impl<T> HubBiStream for T where
    T: Stream<Item = std::result::Result<HubFrame, HubTransportError>>
        + Sink<HubFrame, Error = HubTransportError>
        + Send
{
}

pub type BoxHubStream = Pin<Box<dyn HubBiStream>>;

/// Where to connect to, and how. A browser decides most of it itself.
#[cfg_attr(target_os = "wasi", allow(dead_code))]
pub(crate) struct To<'a> {
    pub url: &'a Url,
    /// Its host, with the port if that isn't the usual one.
    pub authority: &'a str,
    /// The server's key, if it's known.
    pub expected: Option<PeerId>,
    /// Take any server that has a key, to ask which one it has.
    pub any_key: bool,
    pub timeout: Duration,
    /// Stay on this interface.
    pub from: Option<&'a Interface>,
}

pub(crate) struct Opened {
    pub stream: BoxHubStream,
    /// The key that the server's certificate is made with, if it has made
    /// that itself.
    pub key: Option<[u8; 32]>,
    /// The interface it runs over.
    pub via: Option<String>,
}

#[cfg(not(target_os = "wasi"))]
pub(crate) use native::open;
#[cfg(target_os = "wasi")]
pub(crate) use outside::open;
#[cfg(target_os = "wasi")]
pub use outside::{open_with, Opener};

#[cfg(not(target_os = "wasi"))]
mod native {
    use super::*;
    use crate::{
        proto::{MAX_TEXT_FRAME_BYTES, READ_BUFFER},
        quic::{client_tls_config, connect_quic, TungsteniteHubAdapter},
    };
    use fileshare_core::{
        interface::{self, first_of, name_of},
        Error,
    };
    use std::{
        io,
        net::SocketAddr,
        sync::{Arc, Mutex},
    };
    use tokio::{net::lookup_host, sync::Notify};
    use tokio_tungstenite::{
        client_async_tls_with_config, tungstenite::protocol::WebSocketConfig, Connector,
    };

    pub(crate) async fn open(to: To<'_>) -> Result<Opened> {
        if to.url.scheme() == "quic" {
            return connect_quic(to).await;
        }
        let mut limits = WebSocketConfig::default();
        limits.max_message_size = Some(MAX_TEXT_FRAME_BYTES);
        limits.max_frame_size = Some(MAX_TEXT_FRAME_BYTES);
        limits.read_buffer_size = READ_BUFFER;
        let own_check = to.expected.is_some() || to.any_key;
        let own_check = to.url.scheme() == "wss" && own_check;
        let address = format!(
            "{}:{}",
            to.url.host_str().unwrap_or_default(),
            to.url.port_or_known_default().unwrap_or(443)
        );
        let one = |at: SocketAddr, answered: Arc<Notify>| async move {
            let key = Arc::new(Mutex::new(None));
            let tls = own_check.then(|| client_tls_config(to.expected, Some(key.clone()), None));
            let tls = tls.transpose()?.map(Connector::Rustls);
            let tcp = interface::connect(at, to.from).await?;
            answered.notify_one();
            let ip = tcp.local_addr()?.ip();
            let ws = client_async_tls_with_config(to.url.as_str(), tcp, Some(limits), tls).await;
            let refused = |e| io::Error::new(io::ErrorKind::ConnectionRefused, e);
            let (ws, key) = (ws.map_err(refused)?.0, *key.lock().unwrap());
            Ok::<_, Error>((ws, key, name_of(ip)))
        };
        // All of it, not only the first packets: large ones may get lost on a
        // way that small ones get through.
        let first = async { first_of(lookup_host(address).await?, one).await };
        let first = tokio::time::timeout(to.timeout, first).await;
        let (ws, key, via) = first.map_err(|_| Error::Timeout)??;
        Ok(Opened {
            stream: Box::pin(TungsteniteHubAdapter::new(ws)),
            key,
            via: to.from.map(|from| from.name.clone()).or(via),
        })
    }
}

/// In a browser, which opens connections itself.
#[cfg(target_os = "wasi")]
mod outside {
    use super::*;
    use fileshare_core::Error;
    use futures::future::BoxFuture;
    use std::sync::OnceLock;

    pub type Opener = fn(url: String) -> BoxFuture<'static, Result<BoxHubStream>>;

    static OPENER: OnceLock<Opener> = OnceLock::new();

    /// What to open connections with, once and for all.
    pub fn open_with(opener: Opener) {
        let _ = OPENER.set(opener);
    }

    pub(crate) async fn open(to: To<'_>) -> Result<Opened> {
        if to.url.scheme() == "quic" {
            return Err(Error::Unsupported("a browser has no QUIC".into()));
        }
        let opener = OPENER.get().expect("set at the start");
        let stream = tokio::time::timeout(to.timeout, opener(to.url.to_string())).await;
        Ok(Opened {
            stream: stream.map_err(|_| Error::Timeout)??,
            key: None,
            via: None,
        })
    }
}
