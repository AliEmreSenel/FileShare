//! Direct QUIC transport. Peer authentication is performed by FileShare Noise.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex, Weak},
    task::{Context, Poll},
    time::Duration,
};

use async_trait::async_trait;
use fileshare_core::{
    interface::{name_of, route_to, Interface},
    transport::{Address, AddressSource, Begun, Link, LinkInfo, Listener, Transport},
    Error, Result,
};
use quinn::{
    crypto::rustls::{HandshakeData, QuicClientConfig, QuicServerConfig},
    Connection, Endpoint, Incoming, RecvStream, SendStream, TokioRuntime,
};
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider},
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
    DigitallySignedStruct, SignatureScheme,
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::mpsc,
    task::JoinHandle,
    time::timeout,
};

use crate::{
    candidate::host_candidates,
    datagram::{canonical, DatagramSocket, Hub, NativeSocket, QuinnSocket, SourceHint},
    ice::RelayState,
    stun::StunClient,
};

pub const ALPN: &[u8] = b"fileshare/2";
const DIRECT_NAME: &str = "direct.fileshare.invalid";
const ICE_NAME: &str = "ice.fileshare.invalid";
const WINDOW: u32 = 16 << 20;
const LINK_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_PENDING: usize = 64;

#[derive(Clone)]
pub struct QuicTransport {
    pub(crate) path: Arc<QuicPath>,
    /// What all ICE transports on this socket have: a TURN server gives it one
    /// address.
    pub(crate) relays: Arc<Mutex<Weak<tokio::sync::Mutex<RelayState>>>>,
}

impl QuicTransport {
    /// Bind one unconnected UDP socket. To all addresses there are if it's
    /// `0.0.0.0`, also those of IPv6.
    pub fn bind(bind: SocketAddr) -> Result<Self> {
        let all = SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), bind.port());
        let any = bind.ip().is_unspecified();
        let both = any.then(|| NativeSocket::bind(all).ok()).flatten();
        let socket = both.map_or_else(|| NativeSocket::bind(bind), Ok)?;
        Self::from_socket(Arc::new(socket))
    }

    /// Construct inside a Tokio runtime, using a real or simulated socket.
    pub fn from_socket(socket: Arc<dyn DatagramSocket>) -> Result<Self> {
        Ok(Self {
            path: QuicPath::new(socket, false)?,
            relays: Arc::default(),
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.path.hub.local_addr()?)
    }

    pub fn stun(&self) -> StunClient {
        StunClient::new(self.path.hub.clone())
    }
}

#[async_trait]
impl Transport for QuicTransport {
    fn name(&self) -> &'static str {
        "quic"
    }

    fn schemes(&self) -> Vec<&'static str> {
        vec!["quic"]
    }

    async fn dial(&self, addr: &Address) -> Result<Link> {
        self.path.dial(target(addr)?).await
    }

    async fn dial_from(&self, addr: &Address, from: &Interface) -> Result<Link> {
        let target = target(addr)?;
        let socket = from.socket(target, socket2::Type::DGRAM)?;
        let socket = NativeSocket::new(socket, false)?;
        let path = QuicPath::new(Arc::new(socket), false)?;
        path.dial(target).await
    }

    async fn listen(&self) -> Result<Box<dyn Listener>> {
        let (tx, rx) = mpsc::channel(MAX_PENDING);
        let mut current = self
            .path
            .dispatch
            .direct
            .lock()
            .expect("QUIC listener lock");
        if current.as_ref().is_some_and(|active| !active.is_closed()) {
            return Err(Error::protocol("QUIC listener already active"));
        }
        let (local, both) = (self.local_addr()?, self.path.hub.dual_stack());
        *current = Some(tx);
        Ok(Box::new(QuicListener {
            rx,
            addresses: Arc::new(move || addresses(local, both)),
            _path: self.path.clone(),
        }))
    }
}

/// Where one that listens there can be reached now.
fn addresses(local: SocketAddr, both: bool) -> Vec<Address> {
    let hosts = host_candidates(local, both).unwrap_or_default();
    let hosts = hosts.iter().take(32).map(|host| host.address);
    hosts
        .filter_map(|at| Address::new(format!("quic://{at}")).ok())
        .collect()
}

fn target(addr: &Address) -> Result<SocketAddr> {
    addr.as_str()
        .strip_prefix("quic://")
        .and_then(|value| value.parse::<SocketAddr>().ok())
        .filter(|target| target.port() != 0 && !target.ip().is_unspecified())
        .ok_or_else(|| Error::malformed("expected quic://ip:port"))
}

struct QuicListener {
    rx: mpsc::Receiver<Link>,
    addresses: AddressSource,
    _path: Arc<QuicPath>,
}

#[async_trait]
impl Listener for QuicListener {
    async fn accept(&mut self) -> Result<Link> {
        self.rx.recv().await.ok_or(Error::Closed)
    }

    fn addresses(&self) -> Vec<Address> {
        (self.addresses)()
    }

    fn address_source(&self) -> Option<AddressSource> {
        Some(self.addresses.clone())
    }
}

pub(crate) struct QuicPath {
    endpoint: Endpoint,
    socket: Arc<QuinnSocket>,
    pub hub: Arc<Hub>,
    dispatch: Arc<Dispatch>,
    task: JoinHandle<()>,
    relayed: bool,
}

impl Drop for QuicPath {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Default)]
struct Dispatch {
    direct: Mutex<Option<mpsc::Sender<Link>>>,
    ice: Mutex<HashMap<[u8; 16], IceTarget>>,
}

struct IceTarget {
    proof: [u8; 16],
    sender: mpsc::Sender<Accepted>,
}

pub(crate) struct IceRegistration {
    dispatch: Arc<Dispatch>,
    id: [u8; 16],
}

impl Drop for IceRegistration {
    fn drop(&mut self) {
        self.dispatch
            .ice
            .lock()
            .expect("QUIC ICE lock")
            .remove(&self.id);
    }
}

impl QuicPath {
    pub fn new(socket: Arc<dyn DatagramSocket>, relayed: bool) -> Result<Arc<Self>> {
        // Keep the link TLS provider consistent with Quinn's rustls-ring feature.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let client_tls = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(link_error)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(EphemeralCertificate(provider.clone())))
            .with_no_client_auth();
        let mut client_tls = client_tls;
        client_tls.alpn_protocols = vec![ALPN.to_vec()];

        let certificate =
            rcgen::generate_simple_self_signed(vec![DIRECT_NAME.into(), ICE_NAME.into()])
                .map_err(link_error)?;
        let key = PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der());
        let mut server_tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(link_error)?
            .with_no_client_auth()
            .with_single_cert(vec![certificate.cert.der().clone()], key.into())
            .map_err(link_error)?;
        server_tls.alpn_protocols = vec![ALPN.to_vec()];

        let mut settings = quinn::TransportConfig::default();
        settings
            .max_concurrent_bidi_streams(1u8.into())
            .max_concurrent_uni_streams(0u8.into())
            // What's on its way is at most this: by default just enough for
            // 100 Mbit/s when an answer takes 100 ms.
            .stream_receive_window(WINDOW.into())
            .send_window(WINDOW.into())
            .congestion_controller_factory(fileshare_core::quic::pace())
            .keep_alive_interval(Some(Duration::from_secs(10)))
            .max_idle_timeout(Some(
                Duration::from_secs(30).try_into().map_err(link_error)?,
            ));
        if relayed {
            settings.mtu_discovery_config(None);
        }
        let settings = Arc::new(settings);
        let mut client = quinn::ClientConfig::new(Arc::new(
            QuicClientConfig::try_from(client_tls).map_err(link_error)?,
        ));
        client.transport_config(settings.clone());
        let mut server = quinn::ServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(server_tls).map_err(link_error)?,
        ));
        server.transport_config(settings).migration(true);

        let (hub, rx) = Hub::new(socket);
        let socket = QuinnSocket::new(hub.clone(), rx);
        let mut config = quinn::EndpointConfig::default();
        // Others use the same socket: what's QUIC has to look like it (see `datagram::kind`).
        config.grease_quic_bit(false);
        let mut endpoint = Endpoint::new_with_abstract_socket(
            config,
            Some(server),
            socket.clone(),
            Arc::new(TokioRuntime),
        )?;
        endpoint.set_default_client_config(client);

        let dispatch = Arc::<Dispatch>::default();
        let task = tokio::spawn(accept_loop(endpoint.clone(), dispatch.clone(), relayed));
        Ok(Arc::new(Self {
            endpoint,
            socket,
            hub,
            dispatch,
            task,
            relayed,
        }))
    }

    pub fn prefer_source(&self, target: SocketAddr, ip: Option<IpAddr>) -> Option<SourceHint> {
        self.socket.prefer_source(target, ip)
    }

    async fn dial(self: &Arc<Self>, target: SocketAddr) -> Result<Link> {
        let connection = self.connect(target, false).await?;
        let (send, receive) = timeout(LINK_TIMEOUT, connection.open_bi())
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(link_error)?;
        let keep = Keep::Path(self.clone());
        Ok(make_link(
            connection,
            send,
            receive,
            "quic",
            false,
            Some(keep),
        ))
    }

    pub async fn connect(&self, target: SocketAddr, ice: bool) -> Result<Connection> {
        let target = canonical(target);
        let local = self.hub.local_addr()?;
        if local.is_ipv4() != target.is_ipv4() && !self.hub.dual_stack() {
            return Err(Error::Unsupported("QUIC address family".into()));
        }
        let handshake = self
            .endpoint
            .connect(target, if ice { ICE_NAME } else { DIRECT_NAME })
            .map_err(link_error)?;
        timeout(LINK_TIMEOUT, handshake)
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(link_error)
    }

    pub fn register_ice(
        &self,
        id: [u8; 16],
        proof: [u8; 16],
        sender: mpsc::Sender<Accepted>,
    ) -> Result<IceRegistration> {
        let mut ice = self.dispatch.ice.lock().expect("QUIC ICE lock");
        if ice.len() >= MAX_PENDING || ice.contains_key(&id) {
            return Err(Error::protocol("ICE accept limit or duplicate"));
        }
        ice.insert(id, IceTarget { proof, sender });
        Ok(IceRegistration {
            id,
            dispatch: self.dispatch.clone(),
        })
    }

    pub async fn nominate(
        &self,
        connection: Connection,
        id: [u8; 16],
        proof: [u8; 16],
        remote_relayed: bool,
        source_hint: Option<SourceHint>,
    ) -> Result<Link> {
        let (send, receive) = timeout(Duration::from_secs(2), async {
            let (mut send, mut receive) = connection.open_bi().await.map_err(link_error)?;
            let mut hello = [0; 33];
            hello[..16].copy_from_slice(&id);
            hello[16..32].copy_from_slice(&proof);
            hello[32] = u8::from(remote_relayed || self.relayed);
            send.write_all(&hello).await.map_err(link_error)?;
            let mut ack = [0];
            receive.read_exact(&mut ack).await.map_err(link_error)?;
            if ack != [1] {
                return Err(Error::protocol("invalid ICE nomination acknowledgement"));
            }
            Ok((send, receive))
        })
        .await
        .map_err(|_| Error::Timeout)??;
        Ok(make_link(
            connection,
            send,
            receive,
            "ice",
            remote_relayed || self.relayed,
            source_hint.map(Keep::Source),
        ))
    }
}

pub(crate) struct Accepted {
    connection: Connection,
    send: SendStream,
    receive: RecvStream,
    relayed: bool,
}

impl Accepted {
    pub async fn acknowledge(mut self) -> Result<Link> {
        timeout(Duration::from_secs(1), self.send.write_all(&[1]))
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(link_error)?;
        Ok(make_link(
            self.connection,
            self.send,
            self.receive,
            "ice",
            self.relayed,
            None,
        ))
    }
}

async fn accept_loop(endpoint: Endpoint, dispatch: Arc<Dispatch>, relayed: bool) {
    let mut begun = Begun::default();
    while let Some(incoming) = endpoint.accept().await {
        // Anyone can write any address on a datagram.
        if begun.is_busy() && !incoming.remote_address_validated() {
            let _ = incoming.retry();
            continue;
        }
        let from = incoming.remote_address().ip();
        let dispatch = dispatch.clone();
        let task = tokio::spawn(async move {
            if let Ok(Err(err)) =
                timeout(LINK_TIMEOUT, accept_connection(incoming, dispatch, relayed)).await
            {
                tracing::trace!(%err, "QUIC incoming link ended");
            }
        });
        begun.add(Some(from), task.abort_handle());
    }
}

async fn accept_connection(
    incoming: Incoming,
    dispatch: Arc<Dispatch>,
    relayed: bool,
) -> Result<()> {
    let connection = incoming.await.map_err(link_error)?;
    let hs = connection
        .handshake_data()
        .and_then(|data| data.downcast::<HandshakeData>().ok());
    let ice = hs.as_ref().and_then(|data| data.server_name.as_deref()) == Some(ICE_NAME);
    if !ice {
        if relayed {
            return Err(Error::protocol("direct link on TURN endpoint"));
        }
        let tx = dispatch
            .direct
            .lock()
            .expect("QUIC listener lock")
            .clone()
            .ok_or(Error::Closed)?;
        let (send, receive) = connection.accept_bi().await.map_err(link_error)?;
        return tx
            .try_send(make_link(connection, send, receive, "quic", false, None))
            .map_err(|_| Error::Closed);
    }

    let (send, mut receive) = connection.accept_bi().await.map_err(link_error)?;
    let mut hello = [0; 33];
    receive.read_exact(&mut hello).await.map_err(link_error)?;
    let mut id = [0; 16];
    id.copy_from_slice(&hello[..16]);
    let target = {
        let ice = dispatch.ice.lock().expect("QUIC ICE lock");
        ice.get(&id)
            .filter(|target| bool::from(target.proof.ct_eq(&hello[16..32])))
            .map(|target| target.sender.clone())
    }
    .ok_or_else(|| Error::Auth("invalid ICE nomination".into()))?;
    if hello[32] > 1 {
        return Err(Error::malformed("invalid ICE link flags"));
    }
    target
        .try_send(Accepted {
            connection,
            send,
            receive,
            relayed: relayed || hello[32] == 1,
        })
        .map_err(|_| Error::Closed)
}

fn make_link(
    connection: Connection,
    send: SendStream,
    receive: RecvStream,
    transport: &str,
    relayed: bool,
    keep: Option<Keep>,
) -> Link {
    let remote = canonical(connection.remote_address());
    // Only known for connections taken.
    let local = connection.local_ip().or_else(|| route_to(remote));
    let via = local.and_then(name_of);
    Link {
        io: Box::new(Bidi {
            send,
            receive,
            connection,
            _keep: keep,
        }),
        info: LinkInfo {
            transport: transport.into(),
            remote: format!("quic://{remote}"),
            relayed,
            via,
        },
    }
}

struct Bidi {
    send: SendStream,
    receive: RecvStream,
    connection: Connection,
    _keep: Option<Keep>,
}

/// What a link needs for as long as it is open.
enum Keep {
    Source(#[allow(dead_code)] SourceHint),
    Path(#[allow(dead_code)] Arc<QuicPath>),
}

impl AsyncRead for Bidi {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.receive).poll_read(cx, buf)
    }
}

impl AsyncWrite for Bidi {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let path = self.connection.stats().path;
        let room = fileshare_core::quic::room(path.cwnd, path.rtt, WINDOW.into());
        self.connection.set_send_window(room);
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

#[derive(Debug)]
struct EphemeralCertificate(Arc<CryptoProvider>);

impl ServerCertVerifier for EphemeralCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn link_error(error: impl std::fmt::Display) -> Error {
    Error::Other(format!("QUIC: {error}"))
}
