#![no_main]

use async_trait::async_trait;
use fileshare_core::{
    crypto::{self, HandshakeParams, PakeCode, SecureChannel, SecureSuite},
    transport::{Link, LinkInfo},
    Error, Identity, Result,
};
use libfuzzer_sys::fuzz_target;
use std::{
    io,
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

// `AsyncLink` requires `'static`, so copy into an owned buffer per run.
struct VecLink {
    data: Vec<u8>,
    pos: usize,
}

impl AsyncRead for VecLink {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let rem = &self.data[self.pos..];
        let n = rem.len().min(buf.remaining());
        buf.put_slice(&rem[..n]);
        self.pos += n;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for VecLink {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

struct DummySuite(&'static str);

#[async_trait]
impl SecureSuite for DummySuite {
    fn id(&self) -> &'static str {
        self.0
    }
    async fn initiate(&self, _link: Link, _me: &Identity, _p: &HandshakeParams, _prologue: &[u8]) -> Result<SecureChannel> {
        Err(Error::Handshake("fuzz stop".into()))
    }
    async fn respond(&self, _link: Link, _me: &Identity, _p: &HandshakeParams, _prologue: &[u8]) -> Result<SecureChannel> {
        Err(Error::Handshake("fuzz stop".into()))
    }
}

static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
static ID: OnceLock<Identity> = OnceLock::new();
static SUITES: OnceLock<Vec<Arc<dyn SecureSuite>>> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let rt = RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("tokio runtime")
    });
    let id = ID.get_or_init(|| Identity::from_seed([0x42; 32]));
    let suites = SUITES.get_or_init(|| {
        vec![
            Arc::new(DummySuite(crypto::noise::SUITE_CHACHA)),
            Arc::new(DummySuite(crypto::noise::SUITE_AESGCM)),
        ]
    });

    // Exercise Preamble parser via crypto::accept (both PAKE and non-PAKE branches).
    for allow_pake in [false, true] {
        let link = Link {
            io: Box::new(VecLink { data: data.to_vec(), pos: 0 }),
            info: LinkInfo {
                transport: "fuzz".into(),
                remote: "fuzz://peer".into(),
                relayed: false,
                via: None,
            },
        };
        let _ = rt.block_on(crypto::accept(suites, link, id, |pre| {
            assert!(!pre.suites.is_empty() && pre.suites.len() <= 16);
            for s in &pre.suites {
                assert!(s.len() <= 255);
            }
            assert!(pre.nameplate.len() <= 255);
            if allow_pake && pre.pake {
                Ok(HandshakeParams {
                    expect: None,
                    pake: Some(PakeCode {
                        nameplate: pre.nameplate.clone(),
                        secret: "alpha-beta-gamma".into(),
                    }),
                })
            } else {
                Ok(HandshakeParams::default())
            }
        }));
    }

    if let Ok(s) = std::str::from_utf8(data) {
        let _ = PakeCode::parse(s);
    }
});
