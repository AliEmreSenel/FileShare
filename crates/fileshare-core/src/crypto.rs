//! Pluggable secure-channel suites.
//!
//! A [`SecureSuite`] turns a raw [`Link`] into an authenticated, encrypted
//! [`SecureChannel`] whose remote end is a verified [`PeerId`]. Suites are
//! negotiated with a small cleartext preamble so new ones (TLS 1.3 with raw
//! public keys, post-quantum hybrids ...) can be
//! added without touching the engine.
//!
//! Preamble (initiator → responder):
//! ```text
//! "FSV2" | u8 n | n × (u8 len | suite id) | u8 flags | u8 len | nameplate
//! ```
//! `flags & 1` means the initiator wants a PAKE-bound handshake; the
//! nameplate (the public half of a transfer code) selects the code.
//! `flags & 2` means the preamble is bound into the handshake: both sides
//! use `preamble ‖ reply` as the Noise prologue, so a man in the middle who
//! rewrites the offered suites (to force a less preferred one) breaks the
//! handshake. Initiators always set it; responders still accept preambles
//! without it from older initiators.
//! Responder answers `u8 len | chosen suite id` (len 0 = no common suite).

use crate::{
    hidden,
    id::PeerId,
    transport::{AsyncLink, Link, LinkInfo},
    Error, Identity, Result,
};
use async_trait::async_trait;
use std::{
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc,
    },
    task::{Context, Poll},
};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf, ReadHalf, WriteHalf,
};

const MAGIC: &[u8; 4] = b"FSV2";
const FLAG_PAKE: u8 = 1;
const FLAG_BOUND: u8 = 2;

#[async_trait]
pub trait FrameSender: Send {
    /// It may wait for more to go with it.
    async fn put(&mut self, msg: &[u8]) -> Result<()>;
    /// Nothing waits any more.
    async fn flush(&mut self) -> Result<()>;
    async fn send(&mut self, msg: &[u8]) -> Result<()> {
        self.put(msg).await?;
        self.flush().await
    }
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
    /// How many bytes came so far. A message can take a slow link a minute;
    /// this shows that it's coming.
    pub received: Arc<AtomicU64>,
    /// How often sending had to wait, and went on: whoever is there, or on the
    /// way there, took something. A link that has died doesn't get so far.
    pub taken: Arc<AtomicU64>,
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
#[derive(Clone, PartialEq, Eq)]
pub struct PakeCode {
    pub nameplate: String,
    pub secret: String,
}

impl std::fmt::Debug for PakeCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PakeCode")
            .field("nameplate", &self.nameplate)
            .finish_non_exhaustive()
    }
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
        Ok(Self {
            nameplate: n.to_string(),
            secret: s.to_lowercase(),
        })
    }
    pub fn generate(nameplate: &str, words: usize) -> Self {
        let mut b = vec![0u8; words];
        getrandom::fill(&mut b).expect("OS randomness unavailable");
        let secret = b
            .iter()
            .map(|x| crate::id::sas_word(*x))
            .collect::<Vec<_>>()
            .join("-");
        Self {
            nameplate: nameplate.to_string(),
            secret,
        }
    }
}

impl std::fmt::Display for PakeCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}-{}", self.nameplate, self.secret)
    }
}

/// Called on the initiator after the responder proves its identity and before
/// sending message 3; holding the returned guard serializes that step per peer.
#[async_trait]
pub trait HandshakeGate: Send + Sync {
    async fn before_finish(&self, remote: PeerId) -> Result<tokio::sync::OwnedMutexGuard<bool>>;
}

/// A suite runs its handshake after the preamble. `prologue` is the
/// cleartext negotiation both sides saw (empty for legacy initiators); the
/// handshake must fail unless both sides saw the same bytes.
#[async_trait]
pub trait SecureSuite: Send + Sync + 'static {
    fn id(&self) -> &'static str;
    async fn initiate(
        &self,
        link: Link,
        me: &Identity,
        p: &HandshakeParams,
        prologue: &[u8],
    ) -> Result<SecureChannel>;
    async fn initiate_gated(
        &self,
        link: Link,
        me: &Identity,
        p: &HandshakeParams,
        prologue: &[u8],
        _gate: Option<Arc<dyn HandshakeGate>>,
    ) -> Result<SecureChannel> {
        self.initiate(link, me, p, prologue).await
    }
    async fn respond(
        &self,
        link: Link,
        me: &Identity,
        p: &HandshakeParams,
        prologue: &[u8],
    ) -> Result<SecureChannel>;
    async fn respond_with(
        &self,
        link: Link,
        me: &Identity,
        p: &HandshakeParams,
        prologue: &[u8],
        _confirm: Option<&(dyn Fn(PeerId) -> Result<()> + Send + Sync)>,
    ) -> Result<SecureChannel> {
        self.respond(link, me, p, prologue).await
    }
}

/// Run the initiator side: preamble, then the first mutually supported suite.
pub async fn connect(
    suites: &[Arc<dyn SecureSuite>],
    link: Link,
    me: &Identity,
    p: &HandshakeParams,
) -> Result<SecureChannel> {
    connect_gated(suites, link, me, p, None).await
}

/// Like [`connect`], but asks `gate` after the responder proves its identity
/// and before sending message 3.
pub async fn connect_gated(
    suites: &[Arc<dyn SecureSuite>],
    mut link: Link,
    me: &Identity,
    p: &HandshakeParams,
    gate: Option<Arc<dyn HandshakeGate>>,
) -> Result<SecureChannel> {
    let mut pre = Vec::with_capacity(64);
    pre.extend_from_slice(MAGIC);
    pre.push(suites.len() as u8);
    for s in suites {
        put_str(&mut pre, s.id());
    }
    pre.push(FLAG_BOUND | if p.pake.is_some() { FLAG_PAKE } else { 0 });
    put_str(
        &mut pre,
        p.pake.as_ref().map(|c| c.nameplate.as_str()).unwrap_or(""),
    );
    link.io.write_all(&pre).await?;
    link.io.flush().await?;
    let chosen = get_str(&mut link.io).await?;
    let suite = suites
        .iter()
        .find(|s| s.id() == chosen)
        .ok_or_else(|| Error::Handshake("no common secure suite".into()))?;
    put_str(&mut pre, &chosen);
    let ch = suite.initiate_gated(link, me, p, &pre, gate).await?;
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
    link: Link,
    me: &Identity,
    params: impl FnOnce(&Preamble) -> Result<HandshakeParams>,
) -> Result<SecureChannel> {
    accept_with(suites, link, me, params, |_| Ok(())).await
}

/// Like [`accept`], but calls `confirm` after the initiator is verified and
/// before sending key confirmation.
pub async fn accept_with(
    suites: &[Arc<dyn SecureSuite>],
    mut link: Link,
    me: &Identity,
    params: impl FnOnce(&Preamble) -> Result<HandshakeParams>,
    confirm: impl Fn(PeerId) -> Result<()> + Send + Sync,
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
    let flags = link.io.read_u8().await?;
    let nameplate = get_str(&mut link.io).await?;
    let pre = Preamble {
        suites: offered,
        pake: flags & FLAG_PAKE != 0,
        nameplate,
    };
    let own: Vec<_> = suites.iter().map(|s| s.id().to_string()).collect();
    let chosen = pick(&pre.suites, &own);
    let chosen = suites.iter().find(|s| Some(s.id()) == chosen).cloned();
    let mut reply = Vec::new();
    put_str(&mut reply, chosen.as_ref().map(|s| s.id()).unwrap_or(""));
    link.io.write_all(&reply).await?;
    link.io.flush().await?;
    let suite = chosen.ok_or_else(|| Error::Handshake("no common secure suite".into()))?;
    let p = params(&pre)?;
    if pre.pake != p.pake.is_some() {
        return Err(Error::Handshake("PAKE expectation mismatch".into()));
    }
    // The preamble as the initiator sent it (every field was read whole,
    // so this re-encoding is byte-for-byte what came over the wire).
    let mut prologue = Vec::new();
    if flags & FLAG_BOUND != 0 {
        prologue.extend_from_slice(MAGIC);
        prologue.push(pre.suites.len() as u8);
        for s in &pre.suites {
            put_str(&mut prologue, s);
        }
        prologue.push(flags);
        put_str(&mut prologue, &pre.nameplate);
        prologue.extend_from_slice(&reply);
    }
    let ch = suite
        .respond_with(link, me, &p, &prologue, Some(&confirm))
        .await?;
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

/// Each has first what's fastest for it. AES is that only where the processor
/// does it, and slow elsewhere: if one of the two doesn't have it first, neither
/// has.
fn pick<'a>(theirs: &'a [String], own: &'a [String]) -> Option<&'a str> {
    let does_aes = own.first().is_some_and(|s| s.contains("aesgcm"));
    let (order, other) = if does_aes {
        (theirs, own)
    } else {
        (own, theirs)
    };
    order.iter().find(|s| other.contains(s)).map(|s| s.as_str())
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
    use crate::Purpose;
    use snow::{Builder, HandshakeState, StatelessTransportState};

    const MAX_NOISE: usize = 65535;
    const TAG: usize = 16;
    /// With its length before it, a whole record is two frames of a relay.
    const MAX_RECORD_PLAIN: usize = MAX_NOISE - 1 - TAG - 1;
    const CONFIRM: &[u8] = b"fileshare v2 confirm";

    /// Noise XX with Ed25519 identity binding: each side signs
    /// (its Noise static key ‖ the transcript hash) with its device key and
    /// sends it inside the encrypted handshake payload.
    pub struct NoiseXx;

    /// Same construction with AES-256-GCM/SHA-256: several times as fast where
    /// the processor can do it, and slow where it can't.
    pub struct NoiseXxAesGcm;

    /// As version 0.2 did it, without a sign that they know whom they call. It's
    /// only for calling such a device, so that both hear of it (`engine::apart`).
    struct Older;

    /// What this device takes, the fastest first.
    pub fn suites() -> Vec<Arc<dyn SecureSuite>> {
        let mut all: Vec<Arc<dyn SecureSuite>> = vec![Arc::new(NoiseXx), Arc::new(NoiseXxAesGcm)];
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        let does_aes = is_x86_feature_detected!("aes") && is_x86_feature_detected!("pclmulqdq");
        #[cfg(target_arch = "aarch64")]
        let does_aes = std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull");
        #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
        let does_aes = false;
        if does_aes {
            all.reverse();
        }
        all.push(Arc::new(Older));
        all
    }

    pub const SUITE_CHACHA: &str = "noise5-xx-25519-chachapoly-blake2s";
    pub const SUITE_AESGCM: &str = "noise5-xx-25519-aesgcm-sha256";
    pub(crate) const SUITE_OLDER: &str = "noise-xx-25519-chachapoly-blake2s";

    #[async_trait]
    impl SecureSuite for NoiseXx {
        fn id(&self) -> &'static str {
            SUITE_CHACHA
        }
        async fn initiate(
            &self,
            link: Link,
            me: &Identity,
            p: &HandshakeParams,
            prologue: &[u8],
        ) -> Result<SecureChannel> {
            run(link, me, p, prologue, true, Flavor::ChaCha, None, None).await
        }
        async fn initiate_gated(
            &self,
            link: Link,
            me: &Identity,
            p: &HandshakeParams,
            prologue: &[u8],
            gate: Option<Arc<dyn HandshakeGate>>,
        ) -> Result<SecureChannel> {
            run(link, me, p, prologue, true, Flavor::ChaCha, gate, None).await
        }
        async fn respond(
            &self,
            link: Link,
            me: &Identity,
            p: &HandshakeParams,
            prologue: &[u8],
        ) -> Result<SecureChannel> {
            run(link, me, p, prologue, false, Flavor::ChaCha, None, None).await
        }
        async fn respond_with(
            &self,
            link: Link,
            me: &Identity,
            p: &HandshakeParams,
            prologue: &[u8],
            confirm: Option<&(dyn Fn(PeerId) -> Result<()> + Send + Sync)>,
        ) -> Result<SecureChannel> {
            run(link, me, p, prologue, false, Flavor::ChaCha, None, confirm).await
        }
    }

    #[async_trait]
    impl SecureSuite for NoiseXxAesGcm {
        fn id(&self) -> &'static str {
            SUITE_AESGCM
        }
        async fn initiate(
            &self,
            link: Link,
            me: &Identity,
            p: &HandshakeParams,
            prologue: &[u8],
        ) -> Result<SecureChannel> {
            run(link, me, p, prologue, true, Flavor::AesGcm, None, None).await
        }
        async fn initiate_gated(
            &self,
            link: Link,
            me: &Identity,
            p: &HandshakeParams,
            prologue: &[u8],
            gate: Option<Arc<dyn HandshakeGate>>,
        ) -> Result<SecureChannel> {
            run(link, me, p, prologue, true, Flavor::AesGcm, gate, None).await
        }
        async fn respond(
            &self,
            link: Link,
            me: &Identity,
            p: &HandshakeParams,
            prologue: &[u8],
        ) -> Result<SecureChannel> {
            run(link, me, p, prologue, false, Flavor::AesGcm, None, None).await
        }
        async fn respond_with(
            &self,
            link: Link,
            me: &Identity,
            p: &HandshakeParams,
            prologue: &[u8],
            confirm: Option<&(dyn Fn(PeerId) -> Result<()> + Send + Sync)>,
        ) -> Result<SecureChannel> {
            run(link, me, p, prologue, false, Flavor::AesGcm, None, confirm).await
        }
    }

    #[async_trait]
    impl SecureSuite for Older {
        fn id(&self) -> &'static str {
            SUITE_OLDER
        }
        async fn initiate(
            &self,
            link: Link,
            me: &Identity,
            p: &HandshakeParams,
            prologue: &[u8],
        ) -> Result<SecureChannel> {
            run(link, me, p, prologue, true, Flavor::Older, None, None).await
        }
        async fn initiate_gated(
            &self,
            link: Link,
            me: &Identity,
            p: &HandshakeParams,
            prologue: &[u8],
            gate: Option<Arc<dyn HandshakeGate>>,
        ) -> Result<SecureChannel> {
            run(link, me, p, prologue, true, Flavor::Older, gate, None).await
        }
        async fn respond(
            &self,
            _: Link,
            _: &Identity,
            _: &HandshakeParams,
            _: &[u8],
        ) -> Result<SecureChannel> {
            Err(Error::Unsupported("they have an older version".into()))
        }
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Flavor {
        ChaCha,
        AesGcm,
        Older,
    }

    impl Flavor {
        fn pattern(self, psk: bool) -> &'static str {
            match (self, psk) {
                (Flavor::ChaCha | Flavor::Older, false) => "Noise_XX_25519_ChaChaPoly_BLAKE2s",
                (Flavor::ChaCha | Flavor::Older, true) => "Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s",
                (Flavor::AesGcm, false) => "Noise_XX_25519_AESGCM_SHA256",
                (Flavor::AesGcm, true) => "Noise_XXpsk3_25519_AESGCM_SHA256",
            }
        }
        fn id(self) -> &'static str {
            match self {
                Flavor::ChaCha => SUITE_CHACHA,
                Flavor::AesGcm => SUITE_AESGCM,
                Flavor::Older => SUITE_OLDER,
            }
        }
    }

    fn hs_err(e: snow::Error) -> Error {
        Error::Handshake(e.to_string())
    }

    async fn write_rec(io: &mut Box<dyn AsyncLink>, b: &[u8]) -> Result<()> {
        // At once, as a system may send each write on its own.
        io.write_all(&[&(b.len() as u16).to_be_bytes(), b].concat())
            .await?;
        io.flush().await?;
        Ok(())
    }

    async fn read_rec(io: &mut (impl AsyncReadExt + Unpin)) -> Result<Vec<u8>> {
        let mut b = Vec::new();
        read_into(&mut b, io).await?;
        Ok(b)
    }

    async fn read_into(b: &mut Vec<u8>, io: &mut (impl AsyncReadExt + Unpin)) -> Result<()> {
        b.resize(io.read_u16().await? as usize, 0);
        io.read_exact(b).await?;
        Ok(())
    }

    async fn pake(
        io: &mut Box<dyn AsyncLink>,
        code: &PakeCode,
        initiator: bool,
    ) -> Result<Vec<u8>> {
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
        // A malformed SPAKE2 message is not a guess at the code: no Auth
        // error (those count towards burning the code).
        state
            .finish(&theirs)
            .map_err(|_| Error::Handshake("malformed PAKE message".into()))
    }

    /// With a code, a failure once the final message carries the
    /// code-derived key means the code was wrong (or the final message was
    /// tampered with): an Auth error, which counts as a guess.
    fn wrong_code(pake: bool, e: Error) -> Error {
        match e {
            Error::Auth(_) => e,
            _ if pake => Error::Auth("wrong code".into()),
            _ => e,
        }
    }

    fn identity_payload(me: &Identity, static_pub: &[u8], transcript: &[u8]) -> Vec<u8> {
        let sig = me.sign(Purpose::Handshake, &[static_pub, transcript]);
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
        peer.verify(Purpose::Handshake, &[remote_static, transcript], &sig)?;
        Ok(peer)
    }

    #[allow(clippy::too_many_arguments)]
    async fn run(
        mut link: Link,
        me: &Identity,
        p: &HandshakeParams,
        prologue: &[u8],
        initiator: bool,
        flavor: Flavor,
        gate: Option<Arc<dyn HandshakeGate>>,
        confirm: Option<&(dyn Fn(PeerId) -> Result<()> + Send + Sync)>,
    ) -> Result<SecureChannel> {
        let psk = match &p.pake {
            Some(code) => Some(pake(&mut link.io, code, initiator).await?),
            None => None,
        };
        let with_code = psk.is_some();
        let pattern = flavor.pattern(with_code);
        let params: snow::params::NoiseParams = pattern.parse().map_err(hs_err)?;
        let builder = Builder::new(params.clone());
        let kp = builder.generate_keypair().map_err(hs_err)?;
        let mut b = Builder::new(params)
            .local_private_key(&kp.private)
            .map_err(hs_err)?
            .prologue(prologue)
            .map_err(hs_err)?;
        let psk: Option<[u8; 32]> = psk
            .map(|k| {
                k.as_slice()
                    .try_into()
                    .map_err(|_| Error::Handshake("bad PAKE key".into()))
            })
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
        let mut done: Option<tokio::sync::OwnedMutexGuard<bool>> = None;
        if initiator {
            // -> e, and that we know who we're calling
            let n = hs.write_message(&[], &mut buf).map_err(hs_err)?;
            let mut first = buf[..n].to_vec();
            let knocks = !with_code && flavor != Flavor::Older;
            if let Some(peer) = p.expect.as_ref().filter(|_| knocks) {
                first.extend(hidden::knock(peer, prologue, &first));
            }
            write_rec(&mut link.io, &first).await?;
            // <- e, ee, s, es + responder identity
            let msg = read_rec(&mut link.io).await?;
            let mut pl = vec![0u8; MAX_NOISE];
            let transcript = hs.get_handshake_hash().to_vec();
            let k = hs.read_message(&msg, &mut pl).map_err(hs_err)?;
            let rs = hs
                .get_remote_static()
                .ok_or_else(|| Error::Handshake("no remote static".into()))?
                .to_vec();
            remote = verify_identity(&pl[..k], &rs, &transcript)?;
            if let Some(g) = gate {
                done = Some(g.before_finish(remote).await?);
            }
            // -> s, se + initiator identity
            let transcript = hs.get_handshake_hash().to_vec();
            let payload = identity_payload(me, &kp.public, &transcript);
            let n = hs.write_message(&payload, &mut buf).map_err(hs_err)?;
            write_rec(&mut link.io, &buf[..n]).await?;
        } else {
            let mut msg = read_rec(&mut link.io).await?;
            // Only who knows this device, or has its code, hears who it is.
            if !with_code {
                let knock = msg.split_off(msg.len().saturating_sub(32));
                if knock != hidden::knock(&me.peer_id(), prologue, &msg) {
                    return Err(Error::Handshake("they don't know this device".into()));
                }
            }
            let mut pl = vec![0u8; MAX_NOISE];
            hs.read_message(&msg, &mut pl).map_err(hs_err)?;
            let transcript = hs.get_handshake_hash().to_vec();
            let payload = identity_payload(me, &kp.public, &transcript);
            let n = hs.write_message(&payload, &mut buf).map_err(hs_err)?;
            write_rec(&mut link.io, &buf[..n]).await?;
            let msg = read_rec(&mut link.io).await?;
            let transcript = hs.get_handshake_hash().to_vec();
            let k = hs
                .read_message(&msg, &mut pl)
                .map_err(|e| wrong_code(with_code, hs_err(e)))?;
            let rs = hs
                .get_remote_static()
                .ok_or_else(|| Error::Handshake("no remote static".into()))?
                .to_vec();
            remote = verify_identity(&pl[..k], &rs, &transcript)?;
        }
        let handshake_hash = hs.get_handshake_hash().to_vec();
        let ts = Arc::new(hs.into_stateless_transport_mode().map_err(hs_err)?);
        // Key confirmation: in XX the initiator's final message is otherwise
        // unacknowledged, so a wrong PAKE code or a tampered final message
        // would only surface later. The responder proves it derived the same
        // keys by sending an authenticated record (nonce 0) first.
        if initiator {
            // The responder hangs up instead of confirming when the code
            // was wrong.
            let res = async {
                let rec = read_rec(&mut link.io)
                    .await
                    .map_err(|e| wrong_code(with_code, e))?;
                let mut out = vec![0u8; MAX_NOISE];
                let n = ts.read_message(0, &rec, &mut out).map_err(|_| {
                    Error::Auth("key confirmation failed (wrong code or MITM)".into())
                })?;
                if &out[..n] != CONFIRM {
                    return Err(Error::Auth("bad key confirmation".into()));
                }
                Ok(())
            }
            .await;
            if let Some(done) = done.as_deref_mut() {
                if res.is_ok() || matches!(res, Err(Error::Auth(_))) {
                    *done = true;
                }
            }
            res?;
        } else {
            if let Some(confirm) = confirm {
                confirm(remote)?;
            }
            let n = ts.write_message(0, CONFIRM, &mut buf).map_err(hs_err)?;
            write_rec(&mut link.io, &buf[..n]).await?;
        }
        let (tx_nonce, rx_nonce) = if initiator { (0, 1) } else { (1, 0) };
        let (r, w) = tokio::io::split(link.io);
        let received = Arc::<AtomicU64>::default();
        let taken = Arc::<AtomicU64>::default();
        Ok(SecureChannel {
            remote,
            suite: flavor.id(),
            info: link.info,
            handshake_hash,
            tx: Box::new(NoiseTx {
                io: Waited(w, false, taken.clone()),
                ts: ts.clone(),
                nonce: tx_nonce,
                buf: vec![0u8; 2 + MAX_NOISE],
                used: 0,
            }),
            rx: Box::new(NoiseRx {
                // Of a large one, only the start goes through this.
                io: BufReader::with_capacity(16 << 10, Counted(r, received.clone())),
                ts,
                nonce: rx_nonce,
                record: Vec::new(),
                buf: vec![0u8; MAX_NOISE],
            }),
            received,
            taken,
        })
    }

    /// Counts how often it had to wait to write, and could go on. Whether it
    /// waits now comes second.
    struct Waited(WriteHalf<Box<dyn AsyncLink>>, bool, Arc<AtomicU64>);

    impl AsyncWrite for Waited {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let wrote = Pin::new(&mut self.0).poll_write(cx, data);
            if self.1 && matches!(wrote, Poll::Ready(Ok(_))) {
                self.2.fetch_add(1, Relaxed);
            }
            self.1 = wrote.is_pending();
            wrote
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    struct NoiseTx {
        io: Waited,
        ts: Arc<StatelessTransportState>,
        nonce: u64,
        /// Records that aren't sent yet, each with its length before it, and
        /// how much that is.
        buf: Vec<u8>,
        used: usize,
    }

    impl NoiseTx {
        /// At once: a relay sends each write on its own.
        async fn write(&mut self) -> Result<()> {
            let used = std::mem::take(&mut self.used);
            self.io.write_all(&self.buf[..used]).await?;
            Ok(())
        }
    }

    #[async_trait]
    impl FrameSender for NoiseTx {
        async fn put(&mut self, msg: &[u8]) -> Result<()> {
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
                if self.used + 2 + plain.len() + TAG > self.buf.len() {
                    self.write().await?;
                }
                let (len, record) = self.buf[self.used..].split_at_mut(2);
                let n = self
                    .ts
                    .write_message(self.nonce, &plain, record)
                    .map_err(|e| Error::Other(e.to_string()))?;
                self.nonce += 1;
                len.copy_from_slice(&(n as u16).to_be_bytes());
                self.used += 2 + n;
            }
            Ok(())
        }

        async fn flush(&mut self) -> Result<()> {
            self.write().await?;
            self.io.flush().await?;
            Ok(())
        }
    }

    /// Counts what's read, as it comes.
    struct Counted(ReadHalf<Box<dyn AsyncLink>>, Arc<AtomicU64>);

    impl AsyncRead for Counted {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let before = buf.filled().len();
            let read = Pin::new(&mut self.0).poll_read(cx, buf);
            self.1
                .fetch_add((buf.filled().len() - before) as u64, Relaxed);
            read
        }
    }

    struct NoiseRx {
        io: BufReader<Counted>,
        ts: Arc<StatelessTransportState>,
        nonce: u64,
        /// The last one, as it came, and what's in it.
        record: Vec<u8>,
        buf: Vec<u8>,
    }

    #[async_trait]
    impl FrameReceiver for NoiseRx {
        async fn recv(&mut self) -> Result<Vec<u8>> {
            let mut out = Vec::new();
            loop {
                let read = read_into(&mut self.record, &mut self.io).await;
                read.map_err(|e| match e {
                    Error::Io(io) if io.kind() == std::io::ErrorKind::UnexpectedEof => {
                        Error::Closed
                    }
                    e => e,
                })?;
                let n = self
                    .ts
                    .read_message(self.nonce, &self.record, &mut self.buf)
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

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn who_someone_is_counts_for_one_connection() {
            let me = Identity::generate();
            let says = identity_payload(&me, &[1; 32], &[2; 32]);
            let is = |key, said| verify_identity(&says, &[key; 32], &[said; 32]);
            assert_eq!(is(1, 2).unwrap(), me.peer_id());
            assert!(is(3, 2).is_err() && is(1, 3).is_err());
        }
    }
}

#[cfg(all(test, feature = "noise"))]
mod tests {
    use super::*;
    use crate::transport::LinkInfo;

    fn pair() -> (Link, Link) {
        let (a, b) = tokio::io::duplex(1 << 20);
        let info = LinkInfo {
            transport: "test".into(),
            remote: "test://".into(),
            relayed: false,
            via: None,
        };
        (
            Link {
                io: Box::new(a),
                info: info.clone(),
            },
            Link {
                io: Box::new(b),
                info,
            },
        )
    }

    fn suites() -> Vec<Arc<dyn SecureSuite>> {
        vec![Arc::new(noise::NoiseXx), Arc::new(noise::NoiseXxAesGcm)]
    }

    /// AES if both can do it quickly, or if there's nothing else. Something
    /// that both take always.
    #[test]
    fn the_slower_one_picks_the_cipher() {
        let (c, a) = (noise::SUITE_CHACHA, noise::SUITE_AESGCM);
        let list = |all: &[&str]| all.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        for (theirs, own, picked) in [
            (&[a, c][..], &[a, c][..], Some(a)),
            (&[a, c], &[c, a], Some(c)),
            (&[c, a], &[a, c], Some(c)),
            (&[c, a], &[c, a], Some(c)),
            (&[a], &[c, a], Some(a)),
            (&[c, a], &[a], Some(a)),
            (&["new", c], &[a, c], Some(c)),
            (&["new"], &[a, c], None),
        ] {
            assert_eq!(pick(&list(theirs), &list(own)), picked);
        }
        // Both, and how older versions did it.
        assert_eq!(noise::suites().len(), 3);
    }

    /// Notes how long each write is.
    struct Notes(Box<dyn AsyncLink>, Arc<std::sync::Mutex<Vec<usize>>>);

    impl AsyncRead for Notes {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for Notes {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.1.lock().unwrap().push(data.len());
            Pin::new(&mut self.0).poll_write(cx, data)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    /// A relay sends every write on its own, and some systems wait with the
    /// second until the first has arrived.
    #[tokio::test]
    async fn each_message_goes_out_at_once() {
        let (mut a, b) = pair();
        let wrote = Arc::<std::sync::Mutex<Vec<usize>>>::default();
        a.io = Box::new(Notes(a.io, wrote.clone()));
        let (ia, ib) = (Identity::generate(), Identity::generate());
        let params = to(&ib);
        let (all, theirs) = (suites(), suites());
        let (mut a, mut b) = tokio::try_join!(
            connect(&all, a, &ia, &params),
            accept(&theirs, b, &ib, |_| Ok(HandshakeParams::default())),
        )
        .unwrap();
        for (len, writes) in [(0, 1), (100, 1), (65_517, 1), (65_518, 2), (200_000, 4)] {
            wrote.lock().unwrap().clear();
            let sent = vec![7; len];
            a.tx.send(&sent).await.unwrap();
            assert_eq!(b.rx.recv().await.unwrap(), sent);
            let wrote = wrote.lock().unwrap();
            assert_eq!(wrote.len(), writes, "{len}");
            assert!(wrote.iter().all(|n| *n <= 65_536), "{wrote:?}");
        }
        // Those that are there at the same time go together.
        wrote.lock().unwrap().clear();
        for n in 0..100 {
            a.tx.put(&[n; 100]).await.unwrap();
        }
        assert!(wrote.lock().unwrap().is_empty());
        a.tx.flush().await.unwrap();
        for n in 0..100 {
            assert_eq!(b.rx.recv().await.unwrap(), [n; 100]);
        }
        assert_eq!(wrote.lock().unwrap().len(), 1);
    }

    fn to(whom: &Identity) -> HandshakeParams {
        HandshakeParams {
            expect: Some(whom.peer_id()),
            pake: None,
        }
    }

    #[tokio::test]
    async fn aesgcm_suite_negotiates_when_preferred() {
        let (a, b) = pair();
        let (ia, ib) = (Identity::generate(), Identity::generate());
        let params = to(&ib);
        let s2 = suites();
        let t = tokio::spawn(async move {
            accept(&s2, b, &ib, |_| Ok(HandshakeParams::default()))
                .await
                .unwrap()
        });
        let only_aes: Vec<Arc<dyn SecureSuite>> = vec![Arc::new(noise::NoiseXxAesGcm)];
        let mut ca = connect(&only_aes, a, &ia, &params).await.unwrap();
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
            accept(&s2, b, &ib, |_| Ok(HandshakeParams::default()))
                .await
                .unwrap()
        });
        let mut ca = connect(
            &s,
            a,
            &ia,
            &HandshakeParams {
                expect: Some(pb),
                pake: None,
            },
        )
        .await
        .unwrap();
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
    async fn only_who_knows_a_device_hears_who_it_is() {
        for knows in [Some(Identity::generate().peer_id()), None] {
            let (a, b) = pair();
            let (ia, ib) = (Identity::generate(), Identity::generate());
            let s2 = suites();
            let params = |_: &Preamble| Ok(HandshakeParams::default());
            let t = tokio::spawn(async move { accept(&s2, b, &ib, params).await });
            let params = HandshakeParams {
                expect: knows,
                pake: None,
            };
            assert!(connect(&suites(), a, &ia, &params).await.is_err());
            let e = t.await.unwrap().err().unwrap();
            assert!(e.to_string().contains("don't know this device"), "{e}");
        }
    }

    /// A man in the middle copying bytes between `a` (initiator side) and
    /// `b` (responder side) and rewriting the initiator's preamble.
    fn mitm(rewrite: impl FnOnce(Vec<u8>) -> Vec<u8> + Send + 'static) -> (Link, Link) {
        let (a, mut a_far) = tokio::io::duplex(1 << 20);
        let (b, mut b_far) = tokio::io::duplex(1 << 20);
        tokio::spawn(async move {
            // FSV2 | n | n × str | flags | str
            async fn str_into(r: &mut tokio::io::DuplexStream, out: &mut Vec<u8>) {
                let n = r.read_u8().await.unwrap();
                out.push(n);
                let mut s = vec![0u8; n as usize];
                r.read_exact(&mut s).await.unwrap();
                out.extend(s);
            }
            let mut pre = vec![0u8; 5];
            a_far.read_exact(&mut pre).await.unwrap();
            for _ in 0..pre[4] {
                str_into(&mut a_far, &mut pre).await;
            }
            pre.push(a_far.read_u8().await.unwrap());
            str_into(&mut a_far, &mut pre).await;
            b_far.write_all(&rewrite(pre)).await.unwrap();
            let (mut ar, mut aw) = tokio::io::split(a_far);
            let (mut br, mut bw) = tokio::io::split(b_far);
            // Pass end-of-stream on, so a side that gave up is seen to.
            let up = async {
                let _ = tokio::io::copy(&mut ar, &mut bw).await;
                let _ = bw.shutdown().await;
            };
            let down = async {
                let _ = tokio::io::copy(&mut br, &mut aw).await;
                let _ = aw.shutdown().await;
            };
            tokio::join!(up, down);
        });
        let info = LinkInfo {
            transport: "test".into(),
            remote: "test://".into(),
            relayed: false,
            via: None,
        };
        (
            Link {
                io: Box::new(a),
                info: info.clone(),
            },
            Link {
                io: Box::new(b),
                info,
            },
        )
    }

    fn encode_pre(suites: &[&str], flags: u8) -> Vec<u8> {
        let mut v = MAGIC.to_vec();
        v.push(suites.len() as u8);
        for s in suites {
            put_str(&mut v, s);
        }
        v.push(flags);
        put_str(&mut v, "");
        v
    }

    #[tokio::test]
    async fn rewriting_the_offered_suites_breaks_the_handshake() {
        // Both peers prefer ChaCha; the attacker offers only AES-GCM.
        let (a, b) = mitm(|_| encode_pre(&[noise::SUITE_AESGCM], FLAG_BOUND));
        let (ia, ib) = (Identity::generate(), Identity::generate());
        let s2 = suites();
        let t =
            tokio::spawn(
                async move { accept(&s2, b, &ib, |_| Ok(HandshakeParams::default())).await },
            );
        let r = connect(&suites(), a, &ia, &HandshakeParams::default()).await;
        assert!(r.is_err(), "downgraded handshake must fail");
        assert!(t.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn stripping_the_bound_flag_breaks_the_handshake() {
        let (a, b) = mitm(|_| encode_pre(&[noise::SUITE_AESGCM], 0));
        let (ia, ib) = (Identity::generate(), Identity::generate());
        let s2 = suites();
        let t =
            tokio::spawn(
                async move { accept(&s2, b, &ib, |_| Ok(HandshakeParams::default())).await },
            );
        assert!(connect(&suites(), a, &ia, &HandshakeParams::default())
            .await
            .is_err());
        assert!(t.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn untouched_preamble_passes_through_the_relay() {
        let (a, b) = mitm(|pre| pre);
        let (ia, ib) = (Identity::generate(), Identity::generate());
        let params = to(&ib);
        let s2 = suites();
        let t =
            tokio::spawn(
                async move { accept(&s2, b, &ib, |_| Ok(HandshakeParams::default())).await },
            );
        let ca = connect(&suites(), a, &ia, &params).await.unwrap();
        assert_eq!(ca.suite, noise::SUITE_CHACHA);
        assert_eq!(t.await.unwrap().unwrap().handshake_hash, ca.handshake_hash);
    }

    #[tokio::test]
    async fn older_initiators_without_binding_still_connect() {
        let (mut a, b) = pair();
        let (ia, ib) = (Identity::generate(), Identity::generate());
        let params = to(&ib);
        let s2 = suites();
        let t =
            tokio::spawn(
                async move { accept(&s2, b, &ib, |_| Ok(HandshakeParams::default())).await },
            );
        a.io.write_all(&encode_pre(&[noise::SUITE_CHACHA], 0))
            .await
            .unwrap();
        assert_eq!(get_str(&mut a.io).await.unwrap(), noise::SUITE_CHACHA);
        let ca = noise::NoiseXx.initiate(a, &ia, &params, &[]).await.unwrap();
        assert_eq!(t.await.unwrap().unwrap().handshake_hash, ca.handshake_hash);
    }

    #[tokio::test]
    async fn a_wrong_code_is_an_auth_error_on_both_sides() {
        let (a, b) = pair();
        let (ia, ib) = (Identity::generate(), Identity::generate());
        let s2 = suites();
        let t = tokio::spawn(async move {
            accept(&s2, b, &ib, |_| {
                Ok(HandshakeParams {
                    expect: None,
                    pake: Some(PakeCode::parse("7-alpha-beta").unwrap()),
                })
            })
            .await
        });
        let r = connect(
            &suites(),
            a,
            &ia,
            &HandshakeParams {
                expect: None,
                pake: Some(PakeCode::parse("7-alpha-gamma").unwrap()),
            },
        )
        .await;
        assert!(matches!(r, Err(Error::Auth(_))), "{:?}", r.err());
        let r = t.await.unwrap();
        assert!(matches!(r, Err(Error::Auth(_))), "{:?}", r.err());
    }

    #[tokio::test]
    async fn pake_binds_code() {
        for (ca, cb, ok) in [
            ("12-alpha-beta", "12-alpha-beta", true),
            ("12-alpha-beta", "12-alpha-gamma", false),
        ] {
            let (a, b) = pair();
            let (ia, ib) = (Identity::generate(), Identity::generate());
            let s2 = suites();
            let cb = PakeCode::parse(cb).unwrap();
            let t = tokio::spawn(async move {
                accept(&s2, b, &ib, move |pre| {
                    assert_eq!(pre.nameplate, "12");
                    Ok(HandshakeParams {
                        expect: None,
                        pake: Some(cb),
                    })
                })
                .await
            });
            let r = connect(
                &suites(),
                a,
                &ia,
                &HandshakeParams {
                    expect: None,
                    pake: Some(PakeCode::parse(ca).unwrap()),
                },
            )
            .await;
            assert_eq!(r.is_ok(), ok);
            if !ok {
                let _ = t.await;
            } else {
                assert!(t.await.unwrap().is_ok());
            }
        }
    }
}
