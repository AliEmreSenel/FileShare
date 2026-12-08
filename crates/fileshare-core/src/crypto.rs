//! Pluggable secure-channel suites.
//!
//! A [`SecureSuite`] turns a raw [`Link`] into an authenticated, encrypted
//! [`SecureChannel`] whose remote end is a verified [`PeerId`]. Suites are
//! negotiated with a small cleartext preamble so new ones (TLS 1.3 with raw
//! public keys, post-quantum hybrids, Blip's native handshake ...) can be
//! added without touching the engine.
//!
//! Preamble (initiator → responder):
//! ```text
//! "FSV2" | u8 n | n × (u8 len | suite id) | u8 flags | u8 len | nameplate
//! ```
//! `flags & 1` means the initiator wants a PAKE-bound handshake; the
//! nameplate (the public half of a transfer code) selects the code.
//! Responder answers `u8 len | chosen suite id` (len 0 = no common suite).

use crate::{
    id::PeerId,
    transport::{AsyncLink, Link, LinkInfo},
    Error, Identity, Result,
};
use async_trait::async_trait;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};

const MAGIC: &[u8; 4] = b"FSV2";

#[async_trait]
pub trait FrameSender: Send {
    async fn send(&mut self, msg: &[u8]) -> Result<()>;
}

#[async_trait]
pub trait FrameReceiver: Send {
    async fn recv(&mut self) -> Result<Vec<u8>>;
}

/// An authenticated, encrypted, message-oriented channel.
pub struct SecureChannel {
    pub remote: PeerId,
    pub suite: &'static str,
    pub info: LinkInfo,
    /// Unique per session; can be shown or used for channel binding.
    pub handshake_hash: Vec<u8>,
    pub tx: Box<dyn FrameSender>,
    pub rx: Box<dyn FrameReceiver>,
}

/// Inputs to a handshake.
#[derive(Clone, Debug, Default)]
pub struct HandshakeParams {
    /// If set, the handshake fails unless the remote proves this identity.
    pub expect: Option<PeerId>,
    /// Shared low-entropy secret (transfer code). Binds the handshake with
    /// SPAKE2 so a relaying server that knows the nameplate still cannot MITM.
    pub pake: Option<PakeCode>,
}

/// A transfer code `nameplate-secret`, e.g. `4721-violet-otter-tango`.
/// The nameplate is public routing info; the secret never leaves the device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PakeCode {
    pub nameplate: String,
    pub secret: String,
}

impl PakeCode {
    pub fn parse(code: &str) -> Result<Self> {
        let (n, s) = code
            .trim()
            .split_once('-')
            .ok_or_else(|| Error::malformed("code must look like 1234-word-word"))?;
        if n.is_empty() || n.len() > 32 || s.len() < 3 {
            return Err(Error::malformed("code too short"));
        }
        Ok(Self { nameplate: n.to_string(), secret: s.to_lowercase() })
    }
    pub fn generate(nameplate: &str, words: usize) -> Self {
        let mut b = vec![0u8; words];
        getrandom::fill(&mut b).expect("OS randomness unavailable");
        let secret = b
            .iter()
            .map(|x| crate::id::sas_word(*x))
            .collect::<Vec<_>>()
            .join("-");
        Self { nameplate: nameplate.to_string(), secret }
    }
}

impl std::fmt::Display for PakeCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}-{}", self.nameplate, self.secret)
    }
}

#[async_trait]
pub trait SecureSuite: Send + Sync + 'static {
    fn id(&self) -> &'static str;
    async fn initiate(&self, link: Link, me: &Identity, p: &HandshakeParams) -> Result<SecureChannel>;
    async fn respond(&self, link: Link, me: &Identity, p: &HandshakeParams) -> Result<SecureChannel>;
}

/// Run the initiator side: preamble, then the first mutually supported suite.
pub async fn connect(
    suites: &[Arc<dyn SecureSuite>],
    mut link: Link,
    me: &Identity,
    p: &HandshakeParams,
) -> Result<SecureChannel> {
    let mut pre = Vec::with_capacity(64);
    pre.extend_from_slice(MAGIC);
    pre.push(suites.len() as u8);
    for s in suites {
        put_str(&mut pre, s.id());
    }
    pre.push(p.pake.is_some() as u8);
    put_str(&mut pre, p.pake.as_ref().map(|c| c.nameplate.as_str()).unwrap_or(""));
    link.io.write_all(&pre).await?;
    link.io.flush().await?;
    let chosen = get_str(&mut link.io).await?;
    let suite = suites
        .iter()
        .find(|s| s.id() == chosen)
        .ok_or_else(|| Error::Handshake("no common secure suite".into()))?;
    let ch = suite.initiate(link, me, p).await?;
    check_expect(&ch, p)?;
    Ok(ch)
}

/// What the responder learned from the preamble.
#[derive(Clone, Debug)]
pub struct Preamble {
    pub suites: Vec<String>,
    pub pake: bool,
    pub nameplate: String,
}

/// Run the responder side. `params` maps the preamble to handshake
/// parameters (e.g. looks up the code for a nameplate).
pub async fn accept(
    suites: &[Arc<dyn SecureSuite>],
    mut link: Link,
    me: &Identity,
    params: impl FnOnce(&Preamble) -> Result<HandshakeParams>,
) -> Result<SecureChannel> {
    let mut magic = [0u8; 4];
    link.io.read_exact(&mut magic).await?;
    if &magic != MAGIC {
        return Err(Error::Handshake("bad magic".into()));
    }
    let n = link.io.read_u8().await? as usize;
    if n == 0 || n > 16 {
        return Err(Error::Handshake("bad suite count".into()));
    }
    let mut offered = Vec::with_capacity(n);
    for _ in 0..n {
        offered.push(get_str(&mut link.io).await?);
    }
    let pake = link.io.read_u8().await? & 1 == 1;
    let nameplate = get_str(&mut link.io).await?;
    let pre = Preamble { suites: offered, pake, nameplate };
    let chosen = pre
        .suites
        .iter()
        .find_map(|o| suites.iter().find(|s| s.id() == o))
        .cloned();
    let mut reply = Vec::new();
    put_str(&mut reply, chosen.as_ref().map(|s| s.id()).unwrap_or(""));
    link.io.write_all(&reply).await?;
    link.io.flush().await?;
    let suite = chosen.ok_or_else(|| Error::Handshake("no common secure suite".into()))?;
    let p = params(&pre)?;
    if pre.pake != p.pake.is_some() {
        return Err(Error::Handshake("PAKE expectation mismatch".into()));
    }
    let ch = suite.respond(link, me, &p).await?;
    check_expect(&ch, &p)?;
    Ok(ch)
}

fn check_expect(ch: &SecureChannel, p: &HandshakeParams) -> Result<()> {
    match p.expect {
        Some(e) if e != ch.remote => Err(Error::Auth(format!(
            "expected peer {} but got {}",
            e.fingerprint(),
            ch.remote.fingerprint()
        ))),
        _ => Ok(()),
    }
}

fn put_str(v: &mut Vec<u8>, s: &str) {
    let b = &s.as_bytes()[..s.len().min(255)];
    v.push(b.len() as u8);
    v.extend_from_slice(b);
}

async fn get_str(r: &mut Box<dyn AsyncLink>) -> Result<String> {
    let n = r.read_u8().await? as usize;
    let mut b = vec![0u8; n];
    r.read_exact(&mut b).await?;
    String::from_utf8(b).map_err(|_| Error::Handshake("non-utf8 preamble".into()))
}

// ---------------------------------------------------------------------------
// Noise XX (+ optional SPAKE2 binding)
// ---------------------------------------------------------------------------

#[cfg(feature = "noise")]
pub mod noise {
    use super::*;
    use snow::{Builder, HandshakeState, StatelessTransportState};

    const MAX_NOISE: usize = 65535;
    const TAG: usize = 16;
    const MAX_RECORD_PLAIN: usize = MAX_NOISE - TAG - 1;
    const IDENTITY_CONTEXT: &[u8] = b"fileshare v2 noise identity\0";
    const CONFIRM: &[u8] = b"fileshare v2 confirm";

    /// Noise XX with Ed25519 identity binding: each side signs
    /// (its Noise static key ‖ the transcript hash) with its device key and
    /// sends it inside the encrypted handshake payload.
    pub struct NoiseXx;

    /// Same construction with AES-256-GCM/SHA-256, implementable purely
    /// with WebCrypto, so browsers can be first-class peers.
    pub struct NoiseXxAesGcm;

    pub const SUITE_CHACHA: &str = "noise-xx-25519-chachapoly-blake2s";
    pub const SUITE_AESGCM: &str = "noise-xx-25519-aesgcm-sha256";

    #[async_trait]
    impl SecureSuite for NoiseXx {
        fn id(&self) -> &'static str {
            SUITE_CHACHA
        }
        async fn initiate(&self, link: Link, me: &Identity, p: &HandshakeParams) -> Result<SecureChannel> {
            run(link, me, p, true, Flavor::ChaCha).await
        }
        async fn respond(&self, link: Link, me: &Identity, p: &HandshakeParams) -> Result<SecureChannel> {
            run(link, me, p, false, Flavor::ChaCha).await
        }
    }

    #[async_trait]
    impl SecureSuite for NoiseXxAesGcm {
        fn id(&self) -> &'static str {
            SUITE_AESGCM
        }
        async fn initiate(&self, link: Link, me: &Identity, p: &HandshakeParams) -> Result<SecureChannel> {
            run(link, me, p, true, Flavor::AesGcm).await
        }
        async fn respond(&self, link: Link, me: &Identity, p: &HandshakeParams) -> Result<SecureChannel> {
            run(link, me, p, false, Flavor::AesGcm).await
        }
    }

    #[derive(Clone, Copy)]
    enum Flavor {
        ChaCha,
        AesGcm,
    }

    impl Flavor {
        fn pattern(self, psk: bool) -> &'static str {
            match (self, psk) {
                (Flavor::ChaCha, false) => "Noise_XX_25519_ChaChaPoly_BLAKE2s",
                (Flavor::ChaCha, true) => "Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s",
                (Flavor::AesGcm, false) => "Noise_XX_25519_AESGCM_SHA256",
                (Flavor::AesGcm, true) => "Noise_XXpsk3_25519_AESGCM_SHA256",
            }
        }
        fn id(self) -> &'static str {
            match self {
                Flavor::ChaCha => SUITE_CHACHA,
                Flavor::AesGcm => SUITE_AESGCM,
            }
        }
    }

    fn hs_err(e: snow::Error) -> Error {
        Error::Handshake(e.to_string())
    }

    async fn write_rec(io: &mut Box<dyn AsyncLink>, b: &[u8]) -> Result<()> {
        io.write_u16(b.len() as u16).await?;
        io.write_all(b).await?;
        io.flush().await?;
        Ok(())
    }

    async fn read_rec(io: &mut (impl AsyncReadExt + Unpin)) -> Result<Vec<u8>> {
        let n = io.read_u16().await? as usize;
        let mut b = vec![0u8; n];
        io.read_exact(&mut b).await?;
        Ok(b)
    }

    async fn pake(io: &mut Box<dyn AsyncLink>, code: &PakeCode, initiator: bool) -> Result<Vec<u8>> {
        use spake2::{Ed25519Group, Identity as SId, Password, Spake2};
        let (state, out) = Spake2::<Ed25519Group>::start_symmetric(
            &Password::new(code.secret.as_bytes()),
            &SId::new(format!("fileshare v2 pake/{}", code.nameplate).as_bytes()),
        );
        // Both sides send first; order only matters for deadlock-freedom on
        // tiny buffers, so the initiator writes then reads and vice versa.
        let theirs = if initiator {
            write_rec(io, &out).await?;
            read_rec(io).await?
        } else {
            let t = read_rec(io).await?;
            write_rec(io, &out).await?;
            t
        };
        state
            .finish(&theirs)
            .map_err(|_| Error::Auth("PAKE failed (wrong code?)".into()))
    }

    fn identity_payload(me: &Identity, static_pub: &[u8], transcript: &[u8]) -> Vec<u8> {
        let mut msg = IDENTITY_CONTEXT.to_vec();
        msg.extend_from_slice(static_pub);
        msg.extend_from_slice(transcript);
        let sig = me.sign(&msg);
        let mut out = Vec::with_capacity(96);
        out.extend_from_slice(me.peer_id().as_bytes());
        out.extend_from_slice(&sig);
        out
    }

    fn verify_identity(payload: &[u8], remote_static: &[u8], transcript: &[u8]) -> Result<PeerId> {
        if payload.len() != 96 {
            return Err(Error::Auth("bad identity payload".into()));
        }
        let peer = PeerId(payload[..32].try_into().unwrap());
        let sig: [u8; 64] = payload[32..].try_into().unwrap();
        let mut msg = IDENTITY_CONTEXT.to_vec();
        msg.extend_from_slice(remote_static);
        msg.extend_from_slice(transcript);
        peer.verify(&msg, &sig)?;
        Ok(peer)
    }

    async fn run(mut link: Link, me: &Identity, p: &HandshakeParams, initiator: bool, flavor: Flavor) -> Result<SecureChannel> {
        let psk = match &p.pake {
            Some(code) => Some(pake(&mut link.io, code, initiator).await?),
            None => None,
        };
        let pattern = flavor.pattern(psk.is_some());
        let params: snow::params::NoiseParams = pattern.parse().map_err(hs_err)?;
        let builder = Builder::new(params.clone());
        let kp = builder.generate_keypair().map_err(hs_err)?;
        let mut b = Builder::new(params).local_private_key(&kp.private).map_err(hs_err)?;
        let psk: Option<[u8; 32]> = psk
            .map(|k| k.as_slice().try_into().map_err(|_| Error::Handshake("bad PAKE key".into())))
            .transpose()?;
        if let Some(k) = &psk {
            b = b.psk(3, k).map_err(hs_err)?;
        }
        let mut hs: HandshakeState = if initiator {
            b.build_initiator().map_err(hs_err)?
        } else {
            b.build_responder().map_err(hs_err)?
        };
        let mut buf = vec![0u8; MAX_NOISE];
        let remote: PeerId;
        if initiator {
            // -> e
            let n = hs.write_message(&[], &mut buf).map_err(hs_err)?;
            write_rec(&mut link.io, &buf[..n]).await?;
            // <- e, ee, s, es + responder identity
            let msg = read_rec(&mut link.io).await?;
            let mut pl = vec![0u8; MAX_NOISE];
            let transcript = hs.get_handshake_hash().to_vec();
            let k = hs.read_message(&msg, &mut pl).map_err(hs_err)?;
            let rs = hs.get_remote_static().ok_or_else(|| Error::Handshake("no remote static".into()))?.to_vec();
            remote = verify_identity(&pl[..k], &rs, &transcript)?;
            // -> s, se + initiator identity
            let transcript = hs.get_handshake_hash().to_vec();
            let payload = identity_payload(me, &kp.public, &transcript);
            let n = hs.write_message(&payload, &mut buf).map_err(hs_err)?;
            write_rec(&mut link.io, &buf[..n]).await?;
        } else {
            let msg = read_rec(&mut link.io).await?;
            let mut pl = vec![0u8; MAX_NOISE];
            hs.read_message(&msg, &mut pl).map_err(hs_err)?;
            let transcript = hs.get_handshake_hash().to_vec();
            let payload = identity_payload(me, &kp.public, &transcript);
            let n = hs.write_message(&payload, &mut buf).map_err(hs_err)?;
            write_rec(&mut link.io, &buf[..n]).await?;
            let msg = read_rec(&mut link.io).await?;
            let transcript = hs.get_handshake_hash().to_vec();
            let k = hs.read_message(&msg, &mut pl).map_err(hs_err)?;
            let rs = hs.get_remote_static().ok_or_else(|| Error::Handshake("no remote static".into()))?.to_vec();
            remote = verify_identity(&pl[..k], &rs, &transcript)?;
        }
        let handshake_hash = hs.get_handshake_hash().to_vec();
        let ts = Arc::new(hs.into_stateless_transport_mode().map_err(hs_err)?);
        // Key confirmation: in XX the initiator's final message is otherwise
        // unacknowledged, so a wrong PAKE code or a tampered final message
        // would only surface later. The responder proves it derived the same
        // keys by sending an authenticated record (nonce 0) first.
        if initiator {
            let rec = read_rec(&mut link.io).await?;
            let mut out = vec![0u8; MAX_NOISE];
            let n = ts.read_message(0, &rec, &mut out).map_err(|_| Error::Auth("key confirmation failed (wrong code or MITM)".into()))?;
            if &out[..n] != CONFIRM {
                return Err(Error::Auth("bad key confirmation".into()));
            }
        } else {
            let n = ts.write_message(0, CONFIRM, &mut buf).map_err(hs_err)?;
            write_rec(&mut link.io, &buf[..n]).await?;
        }
        let (tx_nonce, rx_nonce) = if initiator { (0, 1) } else { (1, 0) };
        let (r, w) = tokio::io::split(link.io);
        Ok(SecureChannel {
            remote,
            suite: flavor.id(),
            info: link.info,
            handshake_hash,
            tx: Box::new(NoiseTx { io: w, ts: ts.clone(), nonce: tx_nonce, buf: vec![0u8; MAX_NOISE] }),
            rx: Box::new(NoiseRx { io: r, ts, nonce: rx_nonce, buf: vec![0u8; MAX_NOISE] }),
        })
    }

    struct NoiseTx {
        io: WriteHalf<Box<dyn AsyncLink>>,
        ts: Arc<StatelessTransportState>,
        nonce: u64,
        buf: Vec<u8>,
    }

    #[async_trait]
    impl FrameSender for NoiseTx {
        async fn send(&mut self, msg: &[u8]) -> Result<()> {
            if msg.len() > crate::wire::MAX_MESSAGE {
                return Err(Error::protocol("frame too large"));
            }
            let mut pieces = msg.chunks(MAX_RECORD_PLAIN).peekable();
            let mut plain = Vec::with_capacity(MAX_RECORD_PLAIN + 1);
            // Always emit at least one record, even for empty messages.
            let mut first = true;
            while first || pieces.peek().is_some() {
                first = false;
                let piece = pieces.next().unwrap_or(&[]);
                plain.clear();
                plain.push(pieces.peek().is_some() as u8);
                plain.extend_from_slice(piece);
                let n = self
                    .ts
                    .write_message(self.nonce, &plain, &mut self.buf)
                    .map_err(|e| Error::Other(e.to_string()))?;
                self.nonce += 1;
                self.io.write_u16(n as u16).await?;
                self.io.write_all(&self.buf[..n]).await?;
            }
            self.io.flush().await?;
            Ok(())
        }
    }

    struct NoiseRx {
        io: ReadHalf<Box<dyn AsyncLink>>,
        ts: Arc<StatelessTransportState>,
        nonce: u64,
        buf: Vec<u8>,
    }

    #[async_trait]
    impl FrameReceiver for NoiseRx {
        async fn recv(&mut self) -> Result<Vec<u8>> {
            let mut out = Vec::new();
            loop {
                let rec = read_rec(&mut self.io).await.map_err(|e| match e {
                    Error::Io(io) if io.kind() == std::io::ErrorKind::UnexpectedEof => Error::Closed,
                    e => e,
                })?;
                let n = self
                    .ts
                    .read_message(self.nonce, &rec, &mut self.buf)
                    .map_err(|_| Error::Integrity("record authentication failed".into()))?;
                self.nonce += 1;
                if n == 0 {
                    return Err(Error::malformed("empty record"));
                }
                out.extend_from_slice(&self.buf[1..n]);
                if out.len() > crate::wire::MAX_MESSAGE {
                    return Err(Error::malformed("frame too large"));
                }
                if self.buf[0] == 0 {
                    return Ok(out);
                }
            }
        }
    }
}

#[cfg(all(test, feature = "noise"))]
mod tests {
    use super::*;
    use crate::transport::LinkInfo;

    fn pair() -> (Link, Link) {
        let (a, b) = tokio::io::duplex(1 << 20);
        let info = LinkInfo { transport: "test".into(), remote: "test://".into(), relayed: false };
        (Link { io: Box::new(a), info: info.clone() }, Link { io: Box::new(b), info })
    }

    fn suites() -> Vec<Arc<dyn SecureSuite>> {
        vec![Arc::new(noise::NoiseXx), Arc::new(noise::NoiseXxAesGcm)]
    }

    #[tokio::test]
    async fn aesgcm_suite_negotiates_when_preferred() {
        let (a, b) = pair();
        let (ia, ib) = (Identity::generate(), Identity::generate());
        let s2 = suites();
        let t = tokio::spawn(async move { accept(&s2, b, &ib, |_| Ok(HandshakeParams::default())).await.unwrap() });
        let only_aes: Vec<Arc<dyn SecureSuite>> = vec![Arc::new(noise::NoiseXxAesGcm)];
        let mut ca = connect(&only_aes, a, &ia, &HandshakeParams::default()).await.unwrap();
        let mut cb = t.await.unwrap();
        assert_eq!(ca.suite, noise::SUITE_AESGCM);
        ca.tx.send(b"x").await.unwrap();
        assert_eq!(cb.rx.recv().await.unwrap(), b"x");
    }

    #[tokio::test]
    async fn noise_roundtrip_large_frames() {
        let (a, b) = pair();
        let (ia, ib) = (Identity::generate(), Identity::generate());
        let (pa, pb) = (ia.peer_id(), ib.peer_id());
        let s = suites();
        let s2 = suites();
        let t = tokio::spawn(async move {
            accept(&s2, b, &ib, |_| Ok(HandshakeParams::default())).await.unwrap()
        });
        let mut ca = connect(&s, a, &ia, &HandshakeParams { expect: Some(pb), pake: None }).await.unwrap();
        let mut cb = t.await.unwrap();
        assert_eq!(ca.remote, pb);
        assert_eq!(cb.remote, pa);
        assert_eq!(ca.handshake_hash, cb.handshake_hash);
        let big: Vec<u8> = (0..1_500_000u32).map(|i| i as u8).collect();
        let big2 = big.clone();
        let w = tokio::spawn(async move {
            ca.tx.send(&big2).await.unwrap();
            ca.tx.send(&[]).await.unwrap();
            ca
        });
        assert_eq!(cb.rx.recv().await.unwrap(), big);
        assert_eq!(cb.rx.recv().await.unwrap(), Vec::<u8>::new());
        let mut ca = w.await.unwrap();
        // And the other direction.
        cb.tx.send(b"pong").await.unwrap();
        assert_eq!(ca.rx.recv().await.unwrap(), b"pong");
    }

    #[tokio::test]
    async fn wrong_expected_peer_is_rejected() {
        let (a, b) = pair();
        let (ia, ib) = (Identity::generate(), Identity::generate());
        let s2 = suites();
        tokio::spawn(async move { accept(&s2, b, &ib, |_| Ok(HandshakeParams::default())).await });
        let other = Identity::generate().peer_id();
        let r = connect(&suites(), a, &ia, &HandshakeParams { expect: Some(other), pake: None }).await;
        assert!(matches!(r, Err(Error::Auth(_))));
    }

    #[tokio::test]
    async fn pake_binds_code() {
        for (ca, cb, ok) in [("12-alpha-beta", "12-alpha-beta", true), ("12-alpha-beta", "12-alpha-gamma", false)] {
            let (a, b) = pair();
            let (ia, ib) = (Identity::generate(), Identity::generate());
            let s2 = suites();
            let cb = PakeCode::parse(cb).unwrap();
            let t = tokio::spawn(async move {
                accept(&s2, b, &ib, move |pre| {
                    assert_eq!(pre.nameplate, "12");
                    Ok(HandshakeParams { expect: None, pake: Some(cb) })
                })
                .await
            });
            let r = connect(&suites(), a, &ia, &HandshakeParams { expect: None, pake: Some(PakeCode::parse(ca).unwrap()) }).await;
            assert_eq!(r.is_ok(), ok);
            if !ok {
                let _ = t.await;
            } else {
                assert!(t.await.unwrap().is_ok());
            }
        }
    }
}
