//! Authenticated UDP TURN service and client. QUIC uses TURN Send and Data
//! indications when no direct candidate pair succeeds.

mod client;
mod server;
mod table;

use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::STANDARD, Engine};
use fileshare_core::{Error, Result};
use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use sha1::Sha1;

pub use client::{TurnClient, TurnEndpoint};
pub use server::{serve, Carry, Credentials, TurnConfig, TurnLimits};

pub(crate) fn long_term_key(username: &str, realm: &str, password: &str) -> [u8; 16] {
    let mut hash = Md5::new();
    hash.update(username.as_bytes());
    hash.update(b":");
    hash.update(realm.as_bytes());
    hash.update(b":");
    hash.update(password.as_bytes());
    hash.finalize().into()
}

/// Generate a TURN REST password for a username of the form
/// `unix-expiration:account`. Keep the shared secret on the server.
pub fn rest_password(secret: &[u8], username: &str) -> Result<String> {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret)
        .map_err(|_| Error::Auth("invalid TURN REST secret".into()))?;
    mac.update(username.as_bytes());
    Ok(STANDARD.encode(mac.finalize().into_bytes()))
}

pub(crate) fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
