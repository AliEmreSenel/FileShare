//! Links between FileShare devices over Bluetooth LE itself (L2CAP
//! channels), as a transport like any other: slow, but they work without a
//! network, and carry on when one drops.
//!
//! A device says where it takes them in the record it serves
//! (`ble://<peer>/<psm>`); which Bluetooth address it has now is known from
//! where the record was read. The engine's handshake runs on top, so links
//! need no pairing and trust nothing about Bluetooth.

use crate::{
    ble::{Running, Shared},
    BoxLink,
};
use async_trait::async_trait;
use fileshare_core::{
    transport::{Address, Link, LinkInfo, Listener, Transport, BLE, LAST_RESORT},
    Error, PeerId, Result,
};
use std::{
    any::Any,
    collections::HashMap,
    io,
    pin::Pin,
    sync::{Arc, Mutex, Weak},
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::mpsc,
};

/// A link the platform opened, and what must stay alive with it.
pub struct Opened {
    pub io: BoxLink,
    pub keep: Option<Box<dyn Any + Send>>,
}

impl Opened {
    /// Through a stream socket whose other end the system, or the app's
    /// Kotlin, pumps. Needs the async runtime.
    #[cfg(any(target_vendor = "apple", target_os = "android"))]
    pub fn piped(fd: std::os::fd::OwnedFd, keep: Option<Box<dyn Any + Send>>) -> io::Result<Self> {
        let stream = std::os::unix::net::UnixStream::from(fd);
        stream.set_nonblocking(true)?;
        let io = Box::new(tokio::net::UnixStream::from_std(stream)?);
        Ok(Self { io, keep })
    }
}

/// Finishes an incoming link inside the async runtime.
type Accepted = Box<dyn FnOnce() -> io::Result<Opened> + Send>;

/// The links' side of [`Shared`].
#[derive(Default)]
pub struct Links {
    /// Where the platform takes links now.
    psm: Mutex<Option<u16>>,
    opener: Mutex<Option<Weak<dyn Running>>>,
    incoming: Mutex<Option<mpsc::UnboundedSender<(String, Accepted)>>>,
    /// How many links each Bluetooth address has open.
    open: Mutex<HashMap<String, usize>>,
}

impl Links {
    pub fn psm(&self) -> Option<u16> {
        *self.psm.lock().unwrap()
    }

    pub fn set_psm(&self, psm: Option<u16>) {
        *self.psm.lock().unwrap() = psm;
    }

    pub fn set_opener(&self, running: Option<&Arc<dyn Running>>) {
        *self.opener.lock().unwrap() = running.map(Arc::downgrade);
        if running.is_none() {
            self.set_psm(None);
        }
    }

    /// The device at `address` opened a link to us.
    pub fn accepted(
        &self,
        address: String,
        link: impl FnOnce() -> io::Result<Opened> + Send + 'static,
    ) {
        if let Some(tx) = &*self.incoming.lock().unwrap() {
            let _ = tx.send((address, Box::new(link)));
        }
    }

    /// Whether a link to or from `address` is open: its connection must stay.
    pub fn is_open(&self, address: &str) -> bool {
        self.open.lock().unwrap().contains_key(address)
    }

    /// Whether any link is open: looking for devices would slow it down.
    pub fn any_open(&self) -> bool {
        !self.open.lock().unwrap().is_empty()
    }
}

/// The address links to `peer` go to, while it takes them at `psm`.
pub fn address(peer: &PeerId, psm: u16) -> Result<Address> {
    Address::new(format!("{BLE}://{peer}/{psm}"))
}

fn parse(address: &Address) -> Option<(PeerId, u16)> {
    let (peer, psm) = address.rest().split_once('/')?;
    Some((peer.parse().ok()?, psm.parse().ok()?))
}

/// An open link, counted in [`Links::open`].
struct Counted {
    link: Opened,
    address: String,
    shared: Arc<Shared>,
}

impl Counted {
    fn link(link: Opened, address: String, shared: Arc<Shared>, remote: String) -> Link {
        let mut open = shared.links.open.lock().unwrap();
        *open.entry(address.clone()).or_default() += 1;
        drop(open);
        tracing::info!(%address, "Bluetooth link open");
        Link {
            io: Box::new(Self {
                link,
                address,
                shared,
            }),
            info: LinkInfo {
                transport: BLE.into(),
                remote,
                relayed: false,
                via: None,
            },
        }
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        let mut open = self.shared.links.open.lock().unwrap();
        if let Some(n) = open.get_mut(&self.address) {
            *n -= 1;
            if *n == 0 {
                open.remove(&self.address);
            }
        }
        tracing::info!(address = %self.address, "Bluetooth link closed");
    }
}

impl AsyncRead for Counted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.link.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Counted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.link.io).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.link.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.link.io).poll_shutdown(cx)
    }
}

pub struct BleTransport(Arc<Shared>);

impl BleTransport {
    pub(crate) fn new(shared: Arc<Shared>) -> Self {
        Self(shared)
    }
}

#[async_trait]
impl Transport for BleTransport {
    fn name(&self) -> &'static str {
        BLE
    }

    fn schemes(&self) -> Vec<&'static str> {
        vec![BLE]
    }

    async fn dial(&self, to: &Address) -> Result<Link> {
        let (peer, psm) = parse(to).ok_or_else(|| Error::malformed(format!("bad address {to}")))?;
        let address = (self.0.address_of(&peer))
            .ok_or_else(|| Error::NotFound("the device isn't nearby".into()))?;
        let opener = self.0.links.opener.lock().unwrap().clone();
        let opener = opener
            .and_then(|o| o.upgrade())
            .ok_or_else(|| Error::Unsupported("Bluetooth is off".into()))?;
        let opened = opener.open(&address, psm).await;
        let link = opened
            .inspect_err(|e| tracing::debug!(%address, error = %e, "couldn't open a link"))?;
        Ok(Counted::link(link, address, self.0.clone(), to.to_string()))
    }

    async fn listen(&self) -> Result<Box<dyn Listener>> {
        let (tx, rx) = mpsc::unbounded_channel();
        *self.0.links.incoming.lock().unwrap() = Some(tx);
        Ok(Box::new(BleListener(rx, self.0.clone())))
    }

    /// Only when no network gets there. Next to one, the engine adds this
    /// path by itself.
    fn address_priority(&self, _: &Address) -> i32 {
        LAST_RESORT
    }
}

struct BleListener(mpsc::UnboundedReceiver<(String, Accepted)>, Arc<Shared>);

#[async_trait]
impl Listener for BleListener {
    async fn accept(&mut self) -> Result<Link> {
        loop {
            let (address, link) = self.0.recv().await.ok_or(Error::Closed)?;
            match link() {
                Ok(link) => {
                    let remote = format!("{BLE}://{address}");
                    return Ok(Counted::link(link, address, self.1.clone(), remote));
                }
                Err(e) => tracing::debug!(%address, error = %e, "couldn't take a Bluetooth link"),
            }
        }
    }

    /// Only of use to who is near enough to read our record over Bluetooth,
    /// which says so.
    fn addresses(&self) -> Vec<Address> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ble::{trimmed, Health};
    use fileshare_core::{discovery::PeerRecord, hidden::Circle, store::now_secs, Identity};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Opens links straight to the device whose `Shared` it holds.
    struct Air(Arc<Shared>);

    #[async_trait]
    impl Running for Air {
        fn health(&self) -> Health {
            Health::Working
        }
        async fn open(&self, address: &str, psm: u16) -> io::Result<Opened> {
            assert_eq!((address, psm), ("AA", 0x80));
            let link = |io| Opened {
                io: Box::new(io),
                keep: None,
            };
            let (a, b) = tokio::io::duplex(1024);
            self.0.links.accepted("BB".into(), move || Ok(link(b)));
            Ok(link(a))
        }
    }

    #[tokio::test]
    async fn links_go_to_where_the_record_was_read() {
        let (alice, bob) = (Arc::new(Shared::default()), Arc::new(Shared::default()));
        let id = Identity::generate();
        let record = PeerRecord {
            peer: id.peer_id(),
            seq: 1,
            expires_at: now_secs() + 600,
            name: None,
            handle: None,
            addresses: vec![],
        };
        let mut incoming = BleTransport::new(bob.clone()).listen().await.unwrap();
        let to = address(&id.peer_id(), 0x80).unwrap();
        let transport = BleTransport::new(alice.clone());
        assert!(transport.dial(&to).await.is_err(), "not nearby");

        let everyone = Circle::default();
        everyone.set_open(true);
        let said = trimmed(&record, &id, Some(0x80), &everyone).unwrap();
        alice.found("AA", &said);
        assert!(transport.dial(&to).await.is_err(), "Bluetooth is off");

        let air: Arc<dyn Running> = Arc::new(Air(bob.clone()));
        alice.links.set_opener(Some(&air));
        let mut out = transport.dial(&to).await.unwrap();
        let mut inc = incoming.accept().await.unwrap();
        assert_eq!(out.info.remote, to.to_string());
        assert_eq!(inc.info.remote, "ble://BB");
        out.io.write_all(b"hello").await.unwrap();
        let mut got = [0; 5];
        inc.io.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello");
        assert!(alice.links.is_open("AA") && bob.links.is_open("BB"));
        assert!(alice.links.any_open());
        drop((out, inc));
        assert!(!alice.links.is_open("AA") && !bob.links.is_open("BB"));
        assert!(!alice.links.any_open());
    }
}
