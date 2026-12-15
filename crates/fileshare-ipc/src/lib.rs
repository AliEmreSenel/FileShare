//! Local IPC protocol (`docs/IPC.md`), [`Backend`] trait, [`IpcBackend`], and [`EmbeddedBackend`].

pub mod backend;
pub mod client;
pub mod embedded;
pub mod endpoint;
pub mod error;
pub mod protocol;
pub mod qr;
pub mod server;

pub use backend::{dispatch_rpc, Backend};
pub use client::{IpcBackend, IpcClientConfig};
pub use embedded::{
    BlipHandler, ConfigHandler, EmbeddedBackend, IdentityBackend, MethodHandler, TransferBridge,
};
pub use endpoint::Endpoint;
pub use error::{codes, IpcError, Result};
pub use protocol::*;
pub use qr::{format_code_qr, format_peer_qr, parse_qr_uri, ParsedQr};
pub use server::IpcServer;
