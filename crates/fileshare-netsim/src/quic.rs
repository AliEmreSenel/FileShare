//! Simulated QUIC transport running real `quinn` (0.11) over [`SimUdpSocket`].
//!
//! Uses throwaway self-signed certificates, ALPN `"fileshare/2"`, and an
//! accept-any TLS certificate verifier: `fileshare-core`'s Noise XX suite
//! authenticates peer identities end-to-end above QUIC.

use crate::{
    net::{HostId, SimNet, SocketId},
    socket::{SimQuicRuntime, SimUdpSocket},
};
use async_trait::async_trait;
use fileshare_core::{
    transport::{Address, Link, LinkInfo, Listener, Transport},
    Error, Result,
};
use quinn::{
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
    AsyncUdpSocket, ClientConfig, Endpoint, EndpointConfig, RecvStream, SendStream, ServerConfig,
    TransportConfig,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::mpsc,
};

pub const ALPN_FILESHARE_V2: &[u8] = b"fileshare/2";

/// Configuration for [`SimQuicTransport`].
#[derive(Clone, Debug)]
pub struct SimQuicConfig {
    pub max_idle_timeout: Option<Duration>,
    pub keep_alive_interval: Option<Duration>,
    pub initial_rtt: Duration,
    pub initial_mtu: u16,
    pub min_mtu: u16,
    pub enable_mtu_discovery: bool,
    pub datagram_receive_buffer_size: Option<usize>,
    pub stream_receive_window: Option<u32>,
}

impl Default for SimQuicConfig {
    fn default() -> Self {
        Self {
            max_idle_timeout: Some(Duration::from_secs(15)),
            keep_alive_interval: Some(Duration::from_secs(4)),
            initial_rtt: Duration::from_millis(25),
            initial_mtu: 1200,
            min_mtu: 1200,
            enable_mtu_discovery: true,
            datagram_receive_buffer_size: None,
            stream_receive_window: None,
        }
    }
}

/// Real `quinn` QUIC [`Transport`] running over [`SimNet`] via [`SimUdpSocket`].
pub struct SimQuicTransport {
    net: SimNet,
    host: HostId,
    endpoint: Endpoint,
    client_config: ClientConfig,
    cfg: SimQuicConfig,
    accept_started: Mutex<bool>,
    sock_id: Mutex<SocketId>,
}

impl std::fmt::Debug for SimQuicTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SimQuicTransport")
            .field("host", &self.host)
            .field("local_addr", &self.local_addr())
            .finish()
    }
}

impl SimQuicTransport {
    /// Create and bind a QUIC endpoint on `host` at `bind_addr`.
    pub fn bind(
        net: SimNet,
        host: HostId,
        bind_addr: SocketAddr,
        cfg: SimQuicConfig,
    ) -> io::Result<Arc<Self>> {
        let sock = SimUdpSocket::bind(net.clone(), host, bind_addr)?;
        let sock_id = sock.socket_id();
        let transport_cfg = build_transport_config(&cfg);
        let server_cfg = make_server_config(transport_cfg.clone())?;
        let client_cfg = make_client_config(transport_cfg)?;

        let runtime: Arc<dyn quinn::Runtime> = Arc::new(SimQuicRuntime);
        let mut endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(server_cfg),
            sock,
            runtime,
        )?;
        endpoint.set_default_client_config(client_cfg.clone());

        Ok(Arc::new(Self {
            net,
            host,
            endpoint,
            client_config: client_cfg,
            cfg,
            accept_started: Mutex::new(false),
            sock_id: Mutex::new(sock_id),
        }))
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    pub fn host(&self) -> HostId {
        self.host
    }

    pub fn net(&self) -> &SimNet {
        &self.net
    }

    /// Rebind the QUIC endpoint to a new simulated UDP socket (e.g., after an IP
    /// handover from Wi-Fi to cellular). Active QUIC connections migrate if
    /// reachable, or time out and reconnect cleanly.
    pub fn rebind(&self, new_bind_addr: SocketAddr) -> io::Result<SocketAddr> {
        let new_sock = SimUdpSocket::bind(self.net.clone(), self.host, new_bind_addr)?;
        let new_id = new_sock.socket_id();
        let addr = new_sock.local_addr()?;
        self.endpoint.rebind_abstract(new_sock)?;
        *self.sock_id.lock().unwrap() = new_id;
        Ok(addr)
    }

    /// Close this QUIC endpoint and release its simulated UDP socket immediately.
    pub fn close(&self) {
        self.endpoint.close(0u32.into(), b"shutdown");
        let id = *self.sock_id.lock().unwrap();
        self.net.close_socket(id);
    }

    /// Dial address formatted as `quic://<ip>:<port>` and open a bidirectional stream.
    pub async fn dial_addr(&self, addr: &Address) -> Result<Link> {
        let sock_addr: SocketAddr = addr
            .rest()
            .parse()
            .map_err(|e| Error::malformed(format!("invalid quic address {addr}: {e}")))?;
        let connecting = self
            .endpoint
            .connect_with(self.client_config.clone(), sock_addr, "fileshare")
            .map_err(|e| Error::Other(format!("quic connect: {e}")))?;
        let conn = connecting
            .await
            .map_err(|e| Error::Io(io::Error::new(io::ErrorKind::ConnectionRefused, e)))?;
        let (send, recv) = conn
            .open_bi()
            .await
            .map_err(|e| Error::Io(io::Error::new(io::ErrorKind::BrokenPipe, e)))?;
        Ok(Link {
            io: Box::new(QuicStream {
                recv,
                send,
                _conn: conn,
            }),
            info: LinkInfo {
                transport: "quic".into(),
                remote: addr.to_string(),
                relayed: false,
                via: None,
            },
        })
    }

    /// Advertisable `quic://...` addresses for this endpoint.
    pub fn advertised_addresses(&self) -> Vec<Address> {
        let Ok(local) = self.endpoint.local_addr() else {
            return Vec::new();
        };
        if !local.ip().is_unspecified() {
            return Address::new(format!("quic://{local}"))
                .into_iter()
                .collect();
        }
        let want_v4 = local.is_ipv4();
        let mut out = Vec::new();
        for ip in self.net.host_ips(self.host) {
            if ip.is_ipv4() == want_v4 || local.is_ipv6() {
                if let Ok(a) = Address::new(format!("quic://{}", SocketAddr::new(ip, local.port())))
                {
                    out.push(a);
                }
            }
        }
        out
    }

    pub fn config(&self) -> &SimQuicConfig {
        &self.cfg
    }
}

#[async_trait]
impl Transport for SimQuicTransport {
    fn name(&self) -> &'static str {
        "quic"
    }

    fn schemes(&self) -> Vec<&'static str> {
        vec!["quic"]
    }

    async fn dial(&self, addr: &Address) -> Result<Link> {
        self.dial_addr(addr).await
    }

    async fn listen(&self) -> Result<Box<dyn Listener>> {
        let mut started = self.accept_started.lock().unwrap();
        if *started {
            return Err(Error::Other("SimQuicTransport already listening".into()));
        }
        *started = true;
        drop(started);

        let (tx, rx) = mpsc::unbounded_channel();
        let endpoint = self.endpoint.clone();
        let addrs = self.advertised_addresses();

        tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let tx = tx.clone();
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else {
                        return;
                    };
                    let remote = conn.remote_address();
                    let Ok((send, recv)) = conn.accept_bi().await else {
                        return;
                    };
                    let _ = tx.send(Link {
                        io: Box::new(QuicStream {
                            recv,
                            send,
                            _conn: conn,
                        }),
                        info: LinkInfo {
                            transport: "quic".into(),
                            remote: format!("quic://{remote}"),
                            relayed: false,
                            via: None,
                        },
                    });
                });
            }
        });

        Ok(Box::new(SimQuicListener { rx, addrs }))
    }
}

struct SimQuicListener {
    rx: mpsc::UnboundedReceiver<Link>,
    addrs: Vec<Address>,
}

#[async_trait]
impl Listener for SimQuicListener {
    async fn accept(&mut self) -> Result<Link> {
        self.rx.recv().await.ok_or(Error::Closed)
    }

    fn addresses(&self) -> Vec<Address> {
        self.addrs.clone()
    }
}

struct QuicStream {
    recv: RecvStream,
    send: SendStream,
    _conn: quinn::Connection,
}

impl AsyncRead for QuicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let path = self._conn.stats().path;
        self._conn
            .set_send_window(fileshare_core::quic::room(path.cwnd, path.rtt, 16 << 20));
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

fn build_transport_config(cfg: &SimQuicConfig) -> Arc<TransportConfig> {
    let mut t = TransportConfig::default();
    if let Some(idle) = cfg.max_idle_timeout {
        if let Ok(v) = idle.try_into() {
            t.max_idle_timeout(Some(v));
        }
    } else {
        t.max_idle_timeout(None);
    }
    t.keep_alive_interval(cfg.keep_alive_interval);
    t.congestion_controller_factory(fileshare_core::quic::pace());
    t.initial_rtt(cfg.initial_rtt);
    t.initial_mtu(cfg.initial_mtu);
    t.min_mtu(cfg.min_mtu);
    if !cfg.enable_mtu_discovery {
        t.mtu_discovery_config(None);
    }
    if let Some(sz) = cfg.datagram_receive_buffer_size {
        t.datagram_receive_buffer_size(Some(sz));
    }
    if let Some(rw) = cfg.stream_receive_window {
        t.stream_receive_window(rw.into());
    }
    Arc::new(t)
}

#[allow(deprecated)]
fn default_ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn make_server_config(transport: Arc<TransportConfig>) -> io::Result<ServerConfig> {
    let cert = rcgen::generate_simple_self_signed(vec!["fileshare".into()])
        .map_err(|e| io::Error::other(format!("rcgen: {e}")))?;
    let cert_der = CertificateDer::from(cert.cert);
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));

    let mut tls = rustls::ServerConfig::builder_with_provider(default_ring_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::other(format!("rustls versions: {e}")))?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|e| io::Error::other(format!("rustls cert: {e}")))?;
    tls.alpn_protocols = vec![ALPN_FILESHARE_V2.to_vec()];

    let quic_tls = QuicServerConfig::try_from(tls)
        .map_err(|e| io::Error::other(format!("quic server config: {e}")))?;
    let mut server_cfg = ServerConfig::with_crypto(Arc::new(quic_tls));
    server_cfg.transport_config(transport);
    Ok(server_cfg)
}

fn make_client_config(transport: Arc<TransportConfig>) -> io::Result<ClientConfig> {
    let mut tls = rustls::ClientConfig::builder_with_provider(default_ring_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::other(format!("rustls versions: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(SkipServerVerification::new())
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN_FILESHARE_V2.to_vec()];

    let quic_tls = QuicClientConfig::try_from(tls)
        .map_err(|e| io::Error::other(format!("quic client config: {e}")))?;
    let mut client_cfg = ClientConfig::new(Arc::new(quic_tls));
    client_cfg.transport_config(transport);
    Ok(client_cfg)
}

/// Accept-any server certificate verifier; FileShare authenticates PeerId via Noise XX.
#[derive(Debug)]
struct SkipServerVerification(Arc<rustls::crypto::CryptoProvider>);

impl SkipServerVerification {
    fn new() -> Arc<Self> {
        Arc::new(Self(default_ring_provider()))
    }
}

impl rustls::client::danger::ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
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
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}
