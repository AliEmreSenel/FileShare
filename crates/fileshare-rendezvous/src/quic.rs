//! QUIC and TLS-pinned transports for the rendezvous hub (`fileshare-relay/2`).

use crate::open::{Opened, To};
use crate::proto::{
    HubFrame, HubTransportError, Pulse, MAX_RELAY_FRAME_BYTES, MAX_TEXT_FRAME_BYTES, READ_BUFFER,
};
use crate::server::Hub;
use fileshare_core::{
    id::PeerId,
    interface::{first_of, name_of, route_to},
    Error, Identity, Result,
};
use futures::{channel::mpsc as fmpsc, Sink, Stream, StreamExt};
use quinn::{
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
    Connection, Endpoint, RecvStream, SendStream,
};
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    client::WebPkiServerVerifier,
    crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider},
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
    CertificateError, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use std::{
    future::Future,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{ready, Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    sync::{mpsc, watch},
    task::JoinHandle,
};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::{
    accept_hdr_async_with_config,
    tungstenite::{
        handshake::server::{ErrorResponse, Request as WsRequest, Response as WsResponse},
        http::{header::HOST, StatusCode},
        protocol::WebSocketConfig,
        Message as WsMessage,
    },
    WebSocketStream,
};

pub const QUIC_ALPN: &[u8] = b"fileshare-relay/2";
const FRAME_TEXT: u8 = 0x01;
const FRAME_BINARY: u8 = 0x02;
const MAX_QUIC_HOST_BYTES: usize = 256;

/// RFC 8410 PKCS#8 v1 PrivateKeyInfo prefix for a 32-byte Ed25519 seed.
const ED25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

/// RFC 8410 SubjectPublicKeyInfo prefix for a 32-byte Ed25519 public key.
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

fn ring_provider() -> Arc<CryptoProvider> {
    #[allow(deprecated)]
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Generate a self-signed X.509 certificate directly from an Ed25519 [`Identity`].
pub fn identity_certificate(
    identity: &Identity,
    sans: &[String],
) -> Result<(CertificateDer<'static>, PrivatePkcs8KeyDer<'static>)> {
    let mut pkcs8 = Vec::with_capacity(48);
    pkcs8.extend_from_slice(&ED25519_PKCS8_PREFIX);
    pkcs8.extend_from_slice(&identity.seed());
    let key_der = PrivatePkcs8KeyDer::from(pkcs8);
    let key_pair = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&key_der, &rcgen::PKCS_ED25519)
        .map_err(|e| Error::Other(format!("ed25519 cert keypair: {e}")))?;

    let mut names = vec![
        identity.peer_id().to_string(),
        "fileshare.invalid".to_string(),
        "localhost".to_string(),
    ];
    for s in sans {
        if !s.is_empty() && !names.contains(s) {
            names.push(s.clone());
        }
    }
    let mut params = rcgen::CertificateParams::new(names)
        .map_err(|e| Error::Other(format!("cert params: {e}")))?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, identity.peer_id().to_string());
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| Error::Other(format!("self-signed cert: {e}")))?;
    Ok((
        cert.der().clone(),
        PrivatePkcs8KeyDer::from(key_pair.serialize_der()),
    ))
}

/// Server TLS config signed by the relay/hub's Ed25519 [`Identity`].
pub fn server_tls_config(
    identity: &Identity,
    sans: &[String],
    alpn: Option<&[u8]>,
) -> Result<Arc<rustls::ServerConfig>> {
    let (cert, key) = identity_certificate(identity, sans)?;
    let mut cfg = rustls::ServerConfig::builder_with_provider(ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| Error::Other(format!("tls server config: {e}")))?
        .with_no_client_auth()
        .with_single_cert(vec![cert], PrivateKeyDer::Pkcs8(key))
        .map_err(|e| Error::Other(format!("tls cert install: {e}")))?;
    if let Some(proto) = alpn {
        cfg.alpn_protocols = vec![proto.to_vec()];
    }
    Ok(Arc::new(cfg))
}

/// Extract a raw 32-byte Ed25519 public key from a DER-encoded X.509 certificate's
/// `subjectPublicKeyInfo`, if the certificate uses Ed25519.
pub fn extract_ed25519_spki(cert_der: &[u8]) -> Option<[u8; 32]> {
    let (tag, cert_body, rest) = read_der_tlv(cert_der)?;
    if tag != 0x30 || !rest.is_empty() {
        return None;
    }
    let (tag, mut tbs, _) = read_der_tlv(cert_body)?;
    if tag != 0x30 {
        return None;
    }
    // Optional [0] EXPLICIT version
    if tbs.first().copied() == Some(0xa0) {
        let (_, _, next) = read_der_tlv(tbs)?;
        tbs = next;
    }
    // Skip serialNumber (INTEGER), signature (SEQUENCE), issuer (SEQUENCE),
    // validity (SEQUENCE), subject (SEQUENCE).
    for expected_tag in [0x02u8, 0x30, 0x30, 0x30, 0x30] {
        let (t, _, next) = read_der_tlv(tbs)?;
        if t != expected_tag {
            return None;
        }
        tbs = next;
    }
    let (spki_tag, spki_val, _) = read_der_tlv(tbs)?;
    if spki_tag != 0x30 {
        return None;
    }
    let inner_prefix = &ED25519_SPKI_PREFIX[2..];
    if spki_val.len() != inner_prefix.len() + 32 || !spki_val.starts_with(inner_prefix) {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&spki_val[inner_prefix.len()..]);
    Some(out)
}

fn read_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first_len, rest) = rest.split_first()?;
    let (len, rest) = if first_len < 0x80 {
        (first_len as usize, rest)
    } else {
        let num_bytes = (first_len & 0x7f) as usize;
        if num_bytes == 0 || num_bytes > 4 || rest.len() < num_bytes {
            return None;
        }
        let mut len = 0usize;
        for &b in &rest[..num_bytes] {
            len = (len << 8) | (b as usize);
        }
        (len, &rest[num_bytes..])
    };
    if rest.len() < len {
        return None;
    }
    let (val, tail) = rest.split_at(len);
    Some((tag, val, tail))
}

#[derive(Debug)]
enum PeerTlsMode {
    Pinned(PeerId),
    Capture(Arc<Mutex<Option<[u8; 32]>>>),
}

#[derive(Debug)]
struct PeerCertVerifier {
    provider: Arc<CryptoProvider>,
    webpki: Arc<WebPkiServerVerifier>,
    mode: PeerTlsMode,
}

impl ServerCertVerifier for PeerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        match &self.mode {
            PeerTlsMode::Pinned(expected) => {
                if extract_ed25519_spki(end_entity.as_ref()) == Some(expected.0) {
                    return Ok(ServerCertVerified::assertion());
                }
                self.webpki
                    .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
            }
            PeerTlsMode::Capture(slot) => {
                if let Ok(v) = self.webpki.verify_server_cert(
                    end_entity,
                    intermediates,
                    server_name,
                    ocsp,
                    now,
                ) {
                    *slot.lock().unwrap() = None;
                    return Ok(v);
                }
                if let Some(pk) = extract_ed25519_spki(end_entity.as_ref()) {
                    *slot.lock().unwrap() = Some(pk);
                    return Ok(ServerCertVerified::assertion());
                }
                Err(rustls::Error::InvalidCertificate(
                    CertificateError::UnknownIssuer,
                ))
            }
        }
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
            &self.provider.signature_verification_algorithms,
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
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Client TLS configuration supporting Ed25519 peer-key pinning or WebPKI roots.
pub fn client_tls_config(
    expected_peer: Option<PeerId>,
    capture_spki: Option<Arc<Mutex<Option<[u8; 32]>>>>,
    alpn: Option<&[u8]>,
) -> Result<Arc<rustls::ClientConfig>> {
    let provider = ring_provider();
    let roots = Arc::new(RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    });
    let webpki = WebPkiServerVerifier::builder_with_provider(roots, provider.clone())
        .build()
        .map_err(|e| Error::Other(format!("webpki verifier: {e}")))?;

    let versions: &[&rustls::SupportedProtocolVersion] = if alpn.is_some() {
        &[&rustls::version::TLS13]
    } else {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    };

    let mut cfg = if let Some(expected) = expected_peer {
        let verifier = Arc::new(PeerCertVerifier {
            provider,
            webpki,
            mode: PeerTlsMode::Pinned(expected),
        });
        rustls::ClientConfig::builder_with_provider(ring_provider())
            .with_protocol_versions(versions)
            .map_err(|e| Error::Other(format!("tls client config: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    } else if let Some(slot) = capture_spki {
        let verifier = Arc::new(PeerCertVerifier {
            provider,
            webpki,
            mode: PeerTlsMode::Capture(slot),
        });
        rustls::ClientConfig::builder_with_provider(ring_provider())
            .with_protocol_versions(versions)
            .map_err(|e| Error::Other(format!("tls client config: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    } else {
        rustls::ClientConfig::builder_with_provider(ring_provider())
            .with_protocol_versions(versions)
            .map_err(|e| Error::Other(format!("tls client config: {e}")))?
            .with_webpki_verifier(webpki)
            .with_no_client_auth()
    };

    if let Some(proto) = alpn {
        cfg.alpn_protocols = vec![proto.to_vec()];
    }
    Ok(Arc::new(cfg))
}

/// Transport-agnostic WebSocket adapter implementing `Stream + Sink<HubFrame>`.
pub struct TungsteniteHubAdapter<S> {
    ws: WebSocketStream<S>,
    pulse: Pulse,
}

impl<S> TungsteniteHubAdapter<S> {
    pub fn new(ws: WebSocketStream<S>) -> Self {
        Self {
            ws,
            pulse: Pulse::default(),
        }
    }
}

impl<S> Stream for TungsteniteHubAdapter<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    type Item = std::result::Result<HubFrame, HubTransportError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            let next = Pin::new(&mut self.ws).poll_next(cx);
            if next.is_ready() {
                self.pulse.heard();
            }
            match next {
                Poll::Pending => return self.pulse.poll(cx),
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Some(Err(HubTransportError(e.to_string()))))
                }
                Poll::Ready(Some(Ok(msg))) => match msg {
                    WsMessage::Text(t) => {
                        if t.len() > MAX_TEXT_FRAME_BYTES {
                            return Poll::Ready(Some(Err(HubTransportError(
                                "text frame exceeds limit".into(),
                            ))));
                        }
                        return Poll::Ready(Some(Ok(HubFrame::Text(t.to_string()))));
                    }
                    WsMessage::Binary(b) => {
                        if b.len() > MAX_RELAY_FRAME_BYTES {
                            return Poll::Ready(Some(Err(HubTransportError(
                                "binary frame exceeds limit".into(),
                            ))));
                        }
                        return Poll::Ready(Some(Ok(HubFrame::Binary(b.to_vec()))));
                    }
                    WsMessage::Ping(_) | WsMessage::Pong(_) => continue,
                    WsMessage::Close(_) => return Poll::Ready(None),
                    WsMessage::Frame(_) => continue,
                },
            }
        }
    }
}

impl<S> Sink<HubFrame> for TungsteniteHubAdapter<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    type Error = HubTransportError;

    fn poll_ready(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::result::Result<(), Self::Error>> {
        Pin::new(&mut self.ws)
            .poll_ready(cx)
            .map_err(|e| HubTransportError(e.to_string()))
    }

    fn start_send(
        mut self: Pin<&mut Self>,
        item: HubFrame,
    ) -> std::result::Result<(), Self::Error> {
        let msg = match item {
            HubFrame::Text(s) => WsMessage::Text(s.into()),
            HubFrame::Binary(b) => WsMessage::Binary(b.into()),
            HubFrame::Ping => WsMessage::Ping(Vec::new().into()),
        };
        Pin::new(&mut self.ws)
            .start_send(msg)
            .map_err(|e| HubTransportError(e.to_string()))
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::result::Result<(), Self::Error>> {
        Pin::new(&mut self.ws)
            .poll_flush(cx)
            .map_err(|e| HubTransportError(e.to_string()))
    }

    fn poll_close(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::result::Result<(), Self::Error>> {
        Pin::new(&mut self.ws)
            .poll_close(cx)
            .map_err(|e| HubTransportError(e.to_string()))
    }
}

/// Serve a [`Hub`] over TLS WebSockets (`wss://.../v2/ws`) for peer relays.
pub async fn serve_tls_ws_listener(
    listener: TcpListener,
    tls: Arc<rustls::ServerConfig>,
    hub: Arc<Hub>,
    mut shut: watch::Receiver<bool>,
) {
    let acceptor = TlsAcceptor::from(tls);
    let mut begun = hub.config().begun();
    loop {
        let accepted = tokio::select! {
            _ = shut.changed() => break,
            res = listener.accept() => res,
        };
        let (tcp, peer_addr) = match accepted {
            Ok(v) => v,
            Err(e) => {
                tracing::debug!("peer relay tcp accept error: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let _ = tcp.set_nodelay(true);
        let acceptor = acceptor.clone();
        let hub = hub.clone();
        let task = tokio::spawn(async move {
            let Ok(Ok(tls_stream)) =
                tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp)).await
            else {
                return;
            };
            let captured_host = Arc::new(Mutex::new(String::new()));
            let host_slot = captured_host.clone();
            let mut ws_cfg = WebSocketConfig::default();
            let max_frame = MAX_TEXT_FRAME_BYTES.max(MAX_RELAY_FRAME_BYTES);
            ws_cfg.max_message_size = Some(max_frame);
            ws_cfg.max_frame_size = Some(max_frame);
            ws_cfg.read_buffer_size = READ_BUFFER;
            let upgraded = tokio::time::timeout(
                Duration::from_secs(10),
                accept_hdr_async_with_config(
                    tls_stream,
                    move |req: &WsRequest,
                          resp: WsResponse|
                          -> std::result::Result<WsResponse, ErrorResponse> {
                        if req.uri().path() != "/v2/ws" {
                            let mut err = ErrorResponse::new(Some("not found".into()));
                            *err.status_mut() = StatusCode::NOT_FOUND;
                            return Err(err);
                        }
                        let host = req
                            .headers()
                            .get(HOST)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        *host_slot.lock().unwrap() = host;
                        Ok(resp)
                    },
                    Some(ws_cfg),
                ),
            )
            .await;
            let Ok(Ok(ws)) = upgraded else {
                return;
            };
            let host = captured_host.lock().unwrap().clone();
            // It's counted there from now on.
            tokio::spawn(async move {
                hub.serve_stream(TungsteniteHubAdapter::new(ws), peer_addr, host)
                    .await
            });
        });
        begun.add(Some(peer_addr.ip()), task.abort_handle());
    }
}

/// Framed `HubFrame` stream over a QUIC bidirectional stream.
pub struct HubQuicStream {
    in_rx: mpsc::Receiver<std::result::Result<HubFrame, HubTransportError>>,
    out_tx: fmpsc::Sender<HubFrame>,
    reader: JoinHandle<()>,
    writer: JoinHandle<()>,
    _conn: Connection,
    _endpoint: Option<Endpoint>,
}

impl Drop for HubQuicStream {
    fn drop(&mut self) {
        self.reader.abort();
        self.writer.abort();
    }
}

impl HubQuicStream {
    pub fn new(
        mut send: SendStream,
        mut recv: RecvStream,
        conn: Connection,
        endpoint: Option<Endpoint>,
    ) -> Self {
        // QUIC itself holds what's on its way.
        let (in_tx, in_rx) = mpsc::channel(1);
        let (out_tx, mut out_rx) = fmpsc::channel::<HubFrame>(1);

        let reader = tokio::spawn(async move {
            loop {
                let mut hdr = [0u8; 5];
                match recv.read_exact(&mut hdr).await {
                    Ok(()) => {}
                    Err(quinn::ReadExactError::FinishedEarly(0)) => break,
                    Err(e) => {
                        let _ = in_tx.send(Err(HubTransportError(e.to_string()))).await;
                        break;
                    }
                }
                let kind = hdr[0];
                let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
                let max = match kind {
                    FRAME_TEXT => MAX_TEXT_FRAME_BYTES,
                    FRAME_BINARY => MAX_RELAY_FRAME_BYTES,
                    other => {
                        let _ = in_tx
                            .send(Err(HubTransportError(format!(
                                "unknown QUIC hub frame {other}"
                            ))))
                            .await;
                        break;
                    }
                };
                if len > max {
                    let _ = in_tx
                        .send(Err(HubTransportError(format!(
                            "QUIC hub frame length {len} exceeds {max}"
                        ))))
                        .await;
                    break;
                }
                let mut buf = vec![0u8; len];
                if let Err(e) = recv.read_exact(&mut buf).await {
                    let _ = in_tx.send(Err(HubTransportError(e.to_string()))).await;
                    break;
                }
                let frame = match kind {
                    FRAME_TEXT => match String::from_utf8(buf) {
                        Ok(s) => HubFrame::Text(s),
                        Err(_) => {
                            let _ = in_tx
                                .send(Err(HubTransportError("invalid UTF-8 text frame".into())))
                                .await;
                            break;
                        }
                    },
                    _ => HubFrame::Binary(buf),
                };
                if in_tx.send(Ok(frame)).await.is_err() {
                    break;
                }
            }
        });

        let to = conn.clone();
        let writer = tokio::spawn(async move {
            while let Some(frame) = out_rx.next().await {
                let path = to.stats().path;
                let room = fileshare_core::quic::room(path.cwnd, path.rtt, WINDOW.into());
                to.set_send_window(room);
                let (kind, bytes): (u8, &[u8]) = match &frame {
                    HubFrame::Text(s) => (FRAME_TEXT, s.as_bytes()),
                    HubFrame::Binary(b) => (FRAME_BINARY, b.as_slice()),
                    HubFrame::Ping => continue,
                };
                let mut hdr = [0u8; 5];
                hdr[0] = kind;
                hdr[1..5].copy_from_slice(&(bytes.len() as u32).to_be_bytes());
                if send.write_all(&hdr).await.is_err() || send.write_all(bytes).await.is_err() {
                    break;
                }
            }
            let _ = send.finish();
            let _ = send.stopped().await;
        });

        Self {
            in_rx,
            out_tx,
            reader,
            writer,
            _conn: conn,
            _endpoint: endpoint,
        }
    }
}

impl Stream for HubQuicStream {
    type Item = std::result::Result<HubFrame, HubTransportError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.in_rx.poll_recv(cx)
    }
}

impl Sink<HubFrame> for HubQuicStream {
    type Error = HubTransportError;

    fn poll_ready(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::result::Result<(), Self::Error>> {
        Pin::new(&mut self.out_tx)
            .poll_ready(cx)
            .map_err(|e| HubTransportError(e.to_string()))
    }

    fn start_send(
        mut self: Pin<&mut Self>,
        item: HubFrame,
    ) -> std::result::Result<(), Self::Error> {
        Pin::new(&mut self.out_tx)
            .start_send(item)
            .map_err(|e| HubTransportError(e.to_string()))
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::result::Result<(), Self::Error>> {
        Pin::new(&mut self.out_tx)
            .poll_flush(cx)
            .map_err(|e| HubTransportError(e.to_string()))
    }

    fn poll_close(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::result::Result<(), Self::Error>> {
        let closed = ready!(Pin::new(&mut self.out_tx).poll_close(cx));
        // What hasn't arrived by the time this is dropped goes with the connection.
        if !self.writer.is_finished() {
            let _ = ready!(Pin::new(&mut self.writer).poll(cx));
        }
        Poll::Ready(closed.map_err(|e| HubTransportError(e.to_string())))
    }
}

/// What's on its way is at most this: by default just enough for 100 Mbit/s when
/// an answer takes 100 ms. A server keeps as much for each device.
const WINDOW: u32 = 4 << 20;

fn quic_transport_config() -> Arc<quinn::TransportConfig> {
    let mut cfg = quinn::TransportConfig::default();
    cfg.max_concurrent_bidi_streams(2u8.into());
    cfg.max_concurrent_uni_streams(0u8.into());
    cfg.stream_receive_window(WINDOW.into());
    cfg.send_window(WINDOW.into());
    cfg.congestion_controller_factory(fileshare_core::quic::pace());
    cfg.keep_alive_interval(Some(Duration::from_secs(10)));
    if let Ok(idle) = Duration::from_secs(30).try_into() {
        cfg.max_idle_timeout(Some(idle));
    }
    Arc::new(cfg)
}

/// Bind a QUIC server endpoint using the hub's Ed25519 identity certificate.
pub fn bind_quic_server(
    bind: SocketAddr,
    identity: &Identity,
    sans: &[String],
) -> Result<Endpoint> {
    let tls = server_tls_config(identity, sans, Some(QUIC_ALPN))?;
    let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from((*tls).clone())
            .map_err(|e| Error::Other(format!("quinn server config: {e}")))?,
    ));
    server_cfg.transport_config(quic_transport_config());
    Endpoint::server(server_cfg, bind).map_err(Error::Io)
}

/// Accept QUIC relay sessions on `endpoint` and drive each through [`Hub::serve_stream`].
pub async fn serve_quic(endpoint: Endpoint, hub: Arc<Hub>, mut shut: watch::Receiver<bool>) {
    let mut begun = hub.config().begun();
    loop {
        let incoming = tokio::select! {
            _ = shut.changed() => break,
            res = endpoint.accept() => match res {
                Some(inc) => inc,
                None => break,
            },
        };
        // Anyone can write any address on a datagram.
        if begun.is_busy() && !incoming.remote_address_validated() {
            let _ = incoming.retry();
            continue;
        }
        let from = incoming.remote_address().ip();
        let hub = hub.clone();
        let task = tokio::spawn(async move {
            let Ok(Ok(conn)) = tokio::time::timeout(Duration::from_secs(10), incoming).await else {
                return;
            };
            let remote = conn.remote_address();
            let Ok(Ok((send, mut recv))) =
                tokio::time::timeout(Duration::from_secs(10), conn.accept_bi()).await
            else {
                return;
            };
            let Ok(Ok(host)) =
                tokio::time::timeout(Duration::from_secs(5), read_host_preamble(&mut recv)).await
            else {
                return;
            };
            let stream = HubQuicStream::new(send, recv, conn, None);
            tokio::spawn(async move { hub.serve_stream(stream, remote, host).await });
        });
        begun.add(Some(from), task.abort_handle());
    }
    endpoint.close(0u32.into(), b"shutdown");
}

async fn read_host_preamble(recv: &mut RecvStream) -> Result<String> {
    let mut len_buf = [0u8; 2];
    recv.read_exact(&mut len_buf)
        .await
        .map_err(|e| Error::Io(std::io::Error::other(e)))?;
    let len = u16::from_be_bytes(len_buf) as usize;
    if len > MAX_QUIC_HOST_BYTES {
        return Err(Error::malformed("QUIC relay host header too long"));
    }
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf)
        .await
        .map_err(|e| Error::Io(std::io::Error::other(e)))?;
    String::from_utf8(buf).map_err(|_| Error::malformed("invalid UTF-8 QUIC relay host"))
}

/// Connect to a QUIC rendezvous/relay server (`quic://host[:port]`).
pub(crate) async fn connect_quic(to: To<'_>) -> Result<Opened> {
    let To { url, authority, .. } = to;
    let port = url.port().unwrap_or(4433);
    let host_str = url
        .host_str()
        .ok_or_else(|| Error::malformed("quic URL missing host"))?;
    let host_clean = host_str.trim_start_matches('[').trim_end_matches(']');
    let server_name = ServerName::try_from(host_clean.to_string())
        .or_else(|_| ServerName::try_from("fileshare.invalid".to_string()))
        .map_err(|_| Error::malformed("invalid QUIC server name"))?;
    let sni = match server_name {
        ServerName::DnsName(d) => d.as_ref().to_string(),
        ServerName::IpAddress(_) => "fileshare.invalid".to_string(),
        _ => "fileshare.invalid".to_string(),
    };

    let connect = |target: SocketAddr, _| {
        let sni = &sni;
        async move {
            let mut endpoint = match to.from {
                Some(from) => Endpoint::new(
                    quinn::EndpointConfig::default(),
                    None,
                    from.socket(target, socket2::Type::DGRAM)?.into(),
                    Arc::new(quinn::TokioRuntime),
                )?,
                None if target.is_ipv6() => Endpoint::client((Ipv6Addr::UNSPECIFIED, 0).into())?,
                None => Endpoint::client((Ipv4Addr::UNSPECIFIED, 0).into())?,
            };
            let key = Arc::new(Mutex::new(None));
            let tls = client_tls_config(to.expected, Some(key.clone()), Some(QUIC_ALPN))?;
            let mut quic_cfg = quinn::ClientConfig::new(Arc::new(
                QuicClientConfig::try_from((*tls).clone())
                    .map_err(|e| Error::Other(format!("quinn client config: {e}")))?,
            ));
            quic_cfg.transport_config(quic_transport_config());
            endpoint.set_default_client_config(quic_cfg);
            let connecting = endpoint
                .connect(target, sni)
                .map_err(|e| Error::Io(std::io::Error::other(e)))?;
            let refused = |e| std::io::Error::new(std::io::ErrorKind::ConnectionRefused, e);
            let conn = connecting.await.map_err(refused)?;
            let key = *key.lock().unwrap();
            Ok::<_, Error>((endpoint, conn, key, target))
        }
    };
    let connected = async {
        let all = tokio::net::lookup_host((host_clean, port)).await?;
        first_of(all, connect).await
    };
    let connected = tokio::time::timeout(to.timeout, connected).await;
    let (endpoint, conn, key, target) = connected.map_err(|_| Error::Timeout)??;

    let (mut send, recv) = tokio::time::timeout(to.timeout, conn.open_bi())
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|e| Error::Io(std::io::Error::other(e)))?;

    let host_bytes = authority.as_bytes();
    if host_bytes.len() > MAX_QUIC_HOST_BYTES {
        return Err(Error::malformed("QUIC relay authority too long"));
    }
    let mut pre = Vec::with_capacity(2 + host_bytes.len());
    pre.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
    pre.extend_from_slice(host_bytes);
    send.write_all(&pre)
        .await
        .map_err(|e| Error::Io(std::io::Error::other(e)))?;

    Ok(Opened {
        stream: Box::pin(HubQuicStream::new(send, recv, conn, Some(endpoint))),
        key,
        via: match to.from {
            Some(from) => Some(from.name.clone()),
            None => route_to(target).and_then(name_of),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_cert_roundtrips_peer_id() {
        let id = Identity::generate();
        let (cert, _key) = identity_certificate(&id, &["127.0.0.1".into()]).unwrap();
        let got = extract_ed25519_spki(cert.as_ref()).expect("extracts ed25519 SPKI");
        assert_eq!(got, id.peer_id().0);
    }
}
