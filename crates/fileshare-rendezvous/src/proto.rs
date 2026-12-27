//! Wire types, size bounds, and codecs for the v2 rendezvous/relay protocol
//! specified in `docs/RENDEZVOUS.md`.

use crate::pass::{SignedRelayPass, MAX_PASSES_PER_AUTH};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use fileshare_core::id::PeerId;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::str::FromStr;

/// Starts the signature of a login at a server known by its name.
pub const AUTH_CONTEXT: &[u8] = b"fileshare v2 rendezvous auth\0";

/// Starts the signature of a login at a server known by its key.
pub const KEY_LOGIN_CONTEXT: &[u8] = b"fileshare v2 rendezvous login\0";

/// What a server's challenge says if it takes logins by key.
pub const LOGIN_BY_KEY: u8 = 2;

/// To read into, for each connection. It's all written to each time, so it isn't
/// as large as it may be. What's larger still fits.
#[cfg(not(target_os = "wasi"))]
pub(crate) const READ_BUFFER: usize = 16 << 10;

/// Maximum JSON text frame accepted by client or server (covers 1 MiB base64 mailbox put + JSON framing).
pub const MAX_TEXT_FRAME_BYTES: usize = 2 * 1024 * 1024;

/// Mail goes in pieces of this size, one after the other is answered: what's
/// relayed over the same connection gets its turn in between, and who has no
/// room for it says so after the first.
pub const MAIL_PIECE: usize = 32 * 1024;

/// Bytes a second that are expected of any connection.
pub const SLOWEST: u64 = 8 * 1024;

/// Maximum payload carried in a single binary relay frame.
pub const MAX_RELAY_PAYLOAD_BYTES: usize = 64 * 1024;

/// Maximum binary relay frame size (`u32be channel | payload`).
pub const MAX_RELAY_FRAME_BYTES: usize = 4 + MAX_RELAY_PAYLOAD_BYTES;

/// Maximum serialized `SignedPeerRecord` accepted on the wire.
pub const MAX_SIGNED_RECORD_WIRE_BYTES: usize = 16 * 1024;

/// Maximum length of a nameplate string.
pub const MAX_NAMEPLATE_LEN: usize = 32;

/// Maximum length of a mailbox item id (`mid`).
pub const MAX_MAILBOX_ID_LEN: usize = 64;

/// Maximum records returned in a single `records` response.
pub const MAX_RECORDS_PER_RESPONSE: usize = 64;

/// Protocol / codec errors in `fileshare-rendezvous`.
#[derive(Debug, thiserror::Error)]
pub enum ProtoError {
    #[error("message too large ({size} > {max})")]
    TooLarge { size: usize, max: usize },
    #[error("invalid JSON message: {0}")]
    Json(#[from] serde_json::Error),
    #[error("malformed relay frame: {0}")]
    Frame(String),
    #[error("invalid field: {0}")]
    InvalidField(String),
}

/// Transport-agnostic hub frame representation (WebSocket or QUIC).
#[derive(Clone, Debug)]
pub enum HubFrame {
    Text(String),
    Binary(Vec<u8>),
    /// Asks the other end whether it's still there. A WebSocket's stream
    /// yields one when it's time to send it; QUIC asks by itself.
    Ping,
}

/// Notices that the other end of a WebSocket is gone. A device that drops off
/// the network doesn't say so, and nothing else would tell.
pub struct Pulse {
    tick: tokio::time::Interval,
    unanswered: u8,
}

impl Default for Pulse {
    fn default() -> Self {
        Self::every(std::time::Duration::from_secs(30))
    }
}

impl Pulse {
    pub fn every(period: std::time::Duration) -> Self {
        let start = tokio::time::Instant::now() + period;
        let mut tick = tokio::time::interval_at(start, period);
        // Counts how often it asked, not how long nobody looked.
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        Self {
            tick,
            unanswered: 0,
        }
    }

    /// Something came from the other end.
    pub fn heard(&mut self) {
        self.unanswered = 0;
    }

    /// What the stream yields while nothing comes: a ping to send, or its end
    /// after two that nothing followed.
    pub fn poll(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<HubFrame, HubTransportError>>> {
        self.tick.poll_tick(cx).map(|_| {
            self.unanswered += 1;
            (self.unanswered <= 2).then_some(Ok(HubFrame::Ping))
        })
    }
}

/// Transport error passed to [`crate::server::Hub::serve_stream`].
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct HubTransportError(pub String);

/// Server-advertised limits sent inside the authentication challenge.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    pub max_signal_bytes: usize,
    pub relay_bytes_per_sec: u64,
    pub relay_max_channels: usize,
    pub mailbox_max_bytes: usize,
    pub mailbox_max_items: usize,
    /// It takes mail in pieces.
    #[serde(default)]
    pub mailbox_pieces: bool,
    pub nameplate_ttl_secs: u64,
    pub record_ttl_secs: u64,
    #[serde(default)]
    pub stun: Vec<String>,
    #[serde(default)]
    pub turn: Vec<String>,
    /// Who may use the relay. Absent in older servers, which are open.
    #[serde(default)]
    pub relay_access: RelayAccess,
    /// Issuer keys whose relay passes this server accepts. A client
    /// presents only passes from these issuers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pass_issuers: Vec<PeerId>,
    /// Optional operator group tags advertised by this relay.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
}

/// Relay access policy, as advertised to clients.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayAccess {
    /// Any authenticated peer.
    #[default]
    Open,
    /// Only peers on the operator's allowlist.
    Allowlist,
    /// Allowlisted peers and holders of a pass from a trusted issuer.
    Pass,
}

/// A peer's relay standing on one server, returned by `relay_usage`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayUsage {
    /// The peer may open relay channels by itself (it is allowlisted, holds
    /// a pass, or the relay is open). Unauthorized peers can still be
    /// reached through the relay by authorized ones.
    pub authorized: bool,
    pub bytes_per_sec: u64,
    pub max_channels: usize,
    pub day_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub day_limit: Option<u64>,
    pub month_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub month_limit: Option<u64>,
    /// When the pass that authorizes this peer expires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pass_expires: Option<u64>,
}

/// A short-lived TURN login issued after authentication (TURN REST:
/// `username = "<expiry>:<peer id>"`, `password = base64(HMAC-SHA1(secret,
/// username))`). The TURN server checks it with the shared secret alone.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnCredential {
    /// `turn:host:port` URIs (UDP).
    pub urls: Vec<String>,
    pub username: String,
    pub password: String,
    /// Unix seconds after which the TURN server refuses the login.
    pub expires: u64,
    /// How many seconds that is from now on, for those with another clock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lasts: Option<u64>,
}

impl std::fmt::Debug for TurnCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TurnCredential")
            .field("urls", &self.urls)
            .field("username", &self.username)
            .field("expires", &self.expires)
            .finish_non_exhaustive()
    }
}

/// Upper bounds on issued TURN logins, checked by clients.
pub const MAX_TURN_CREDENTIALS: usize = 4;
pub const MAX_TURN_URLS: usize = 8;

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_signal_bytes: 16_384,
            relay_bytes_per_sec: 5_242_880,
            relay_max_channels: 8,
            mailbox_max_bytes: 1_048_576,
            mailbox_max_items: 32,
            mailbox_pieces: false,
            nameplate_ttl_secs: 600,
            record_ttl_secs: 3600,
            stun: Vec::new(),
            turn: Vec::new(),
            relay_access: RelayAccess::Open,
            pass_issuers: Vec::new(),
            groups: Vec::new(),
        }
    }
}

/// Wrapper for base64-encoded binary values in JSON messages (standard base64 with padding).
#[derive(Clone, PartialEq, Eq)]
pub struct B64Bytes(pub Vec<u8>);

impl std::fmt::Debug for B64Bytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "B64Bytes({} bytes)", self.0.len())
    }
}

impl From<Vec<u8>> for B64Bytes {
    fn from(v: Vec<u8>) -> Self {
        Self(v)
    }
}

impl Serialize for B64Bytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&B64.encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for B64Bytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        if s.len() > MAX_TEXT_FRAME_BYTES {
            return Err(serde::de::Error::custom("base64 field too large"));
        }
        B64.decode(s.as_bytes())
            .map(B64Bytes)
            .map_err(|_| serde::de::Error::custom("invalid standard base64"))
    }
}

mod serde_peer_id {
    use super::*;

    pub fn serialize<S: Serializer>(peer: &PeerId, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&peer.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<PeerId, D::Error> {
        let s = String::deserialize(deserializer)?;
        if s.len() > 128 {
            return Err(serde::de::Error::custom("peer id too long"));
        }
        PeerId::from_str(&s).map_err(|_| serde::de::Error::custom("invalid peer id"))
    }
}

/// Summary metadata for a stored mailbox item.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailboxEntry {
    pub mid: String,
    #[serde(with = "serde_peer_id")]
    pub from: PeerId,
    pub size: usize,
    pub expires: u64,
}

/// Which piece of which mail this is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Piece {
    /// The sender's number for the mail. It takes the place of an earlier one
    /// with the same number that's from it and to the same device.
    pub nr: u64,
    /// How much of it came before.
    pub at: usize,
    /// How much there is in all.
    pub len: usize,
}

/// Messages sent from Client -> Server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ClientMsg {
    Auth {
        #[serde(with = "serde_peer_id")]
        peer: PeerId,
        sig: B64Bytes,
        /// Relay passes for the issuers listed in the challenge.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        passes: Vec<SignedRelayPass>,
    },
    Publish {
        record: B64Bytes,
    },
    Lookup {
        id: u64,
        #[serde(with = "serde_peer_id")]
        peer: PeerId,
    },
    ClaimNameplate {
        id: u64,
        /// Optional requested nameplate; omitted in standard server-allocated mode.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nameplate: Option<String>,
    },
    LookupNameplate {
        id: u64,
        nameplate: String,
    },
    ReleaseNameplate {
        nameplate: String,
    },
    Signal {
        #[serde(with = "serde_peer_id")]
        to: PeerId,
        data: serde_json::Value,
    },
    RelayOpen {
        #[serde(with = "serde_peer_id")]
        to: PeerId,
        chan: u32,
    },
    RelayAccept {
        chan: u32,
    },
    RelayClose {
        chan: u32,
    },
    MailboxPut {
        id: u64,
        #[serde(with = "serde_peer_id")]
        to: PeerId,
        blob: B64Bytes,
        ttl: u64,
        /// Without it, it's all there is.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        piece: Option<Piece>,
    },
    MailboxList {
        id: u64,
    },
    MailboxGet {
        id: u64,
        mid: String,
        /// Only a piece from here on. Older servers give all of it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        at: Option<usize>,
    },
    MailboxDelete {
        id: u64,
        mid: String,
    },
    RelayUsage {
        id: u64,
    },
    /// Ask the server to open `ws://<our observed IP>:<port>/v2/ws` and
    /// report the key that answers: checks we can serve as a peer relay.
    Probe {
        id: u64,
        port: u16,
    },
    /// Fresh TURN logins; answered with `turn_credentials` (empty when the
    /// server issues none to this peer).
    TurnCredentials {
        id: u64,
    },
    /// Replace the relay passes presented at `auth`; answered with
    /// `relay_usage`.
    Present {
        id: u64,
        #[serde(default)]
        passes: Vec<SignedRelayPass>,
    },
}

/// Messages sent from Server -> Client.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ServerMsg {
    Challenge {
        nonce: B64Bytes,
        #[serde(with = "serde_peer_id")]
        server: PeerId,
        limits: Limits,
        /// See [`LOGIN_BY_KEY`]. Older servers don't send it.
        #[serde(default)]
        login: u8,
    },
    Welcome {
        observed: String,
        /// TURN logins for this peer, when the server runs TURN and the
        /// peer may relay. Refresh with `turn_credentials`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        turn: Vec<TurnCredential>,
    },
    Error {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<u64>,
        code: String,
        message: String,
    },
    Ok {
        id: u64,
    },
    Records {
        id: u64,
        records: Vec<B64Bytes>,
    },
    Nameplate {
        id: u64,
        nameplate: String,
    },
    Signal {
        #[serde(with = "serde_peer_id")]
        from: PeerId,
        data: serde_json::Value,
    },
    RelayIncoming {
        #[serde(with = "serde_peer_id")]
        from: PeerId,
        chan: u32,
    },
    RelayReady {
        chan: u32,
    },
    RelayClose {
        chan: u32,
        /// Why, if it wasn't the other device that closed it. Older servers
        /// said so in an [`ServerMsg::Error`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        code: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<String>,
    },
    Mailbox {
        id: u64,
        items: Vec<MailboxEntry>,
    },
    MailboxItem {
        id: u64,
        mid: String,
        #[serde(with = "serde_peer_id")]
        from: PeerId,
        blob: B64Bytes,
    },
    RelayUsage {
        id: u64,
        usage: RelayUsage,
    },
    TurnCredentials {
        id: u64,
        turn: Vec<TurnCredential>,
    },
    Probe {
        id: u64,
        /// The address that was dialled.
        target: String,
        #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_peer_id")]
        server: Option<PeerId>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
}

mod opt_peer_id {
    use super::*;
    pub fn serialize<S: Serializer>(p: &Option<PeerId>, s: S) -> Result<S::Ok, S::Error> {
        match p {
            Some(p) => s.serialize_some(&p.to_string()),
            None => s.serialize_none(),
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<PeerId>, D::Error> {
        let v: Option<String> = Option::deserialize(d)?;
        v.map(|s| PeerId::from_str(&s).map_err(|_| serde::de::Error::custom("invalid peer id")))
            .transpose()
    }
}

impl ClientMsg {
    pub fn encode_json(&self) -> Result<String, ProtoError> {
        let s = serde_json::to_string(self)?;
        if s.len() > MAX_TEXT_FRAME_BYTES {
            return Err(ProtoError::TooLarge {
                size: s.len(),
                max: MAX_TEXT_FRAME_BYTES,
            });
        }
        Ok(s)
    }

    pub fn decode_json(text: &str, max_bytes: usize) -> Result<Self, ProtoError> {
        let limit = max_bytes.min(MAX_TEXT_FRAME_BYTES);
        if text.len() > limit {
            return Err(ProtoError::TooLarge {
                size: text.len(),
                max: limit,
            });
        }
        let msg: Self = serde_json::from_str(text)?;
        msg.validate_bounds()?;
        Ok(msg)
    }

    fn validate_bounds(&self) -> Result<(), ProtoError> {
        match self {
            ClientMsg::Auth { sig, .. } if sig.0.len() != 64 => {
                Err(ProtoError::InvalidField("auth sig must be 64 bytes".into()))
            }
            ClientMsg::Auth { passes, .. } | ClientMsg::Present { passes, .. }
                if passes.len() > MAX_PASSES_PER_AUTH =>
            {
                Err(ProtoError::InvalidField("too many relay passes".into()))
            }
            ClientMsg::Publish { record } if record.0.len() > MAX_SIGNED_RECORD_WIRE_BYTES => {
                Err(ProtoError::TooLarge {
                    size: record.0.len(),
                    max: MAX_SIGNED_RECORD_WIRE_BYTES,
                })
            }
            ClientMsg::ClaimNameplate {
                nameplate: Some(np),
                ..
            }
            | ClientMsg::LookupNameplate { nameplate: np, .. }
            | ClientMsg::ReleaseNameplate { nameplate: np } => validate_nameplate(np),
            ClientMsg::MailboxGet { mid, .. } | ClientMsg::MailboxDelete { mid, .. } => {
                validate_mid(mid)
            }
            _ => Ok(()),
        }
    }

    /// Whether it has to do with what's kept on the server's disk.
    pub fn is_mail(&self) -> bool {
        use ClientMsg::*;
        matches!(
            self,
            MailboxPut { .. } | MailboxGet { .. } | MailboxDelete { .. }
        )
    }
}

impl ServerMsg {
    pub fn encode_json(&self) -> Result<String, ProtoError> {
        let s = serde_json::to_string(self)?;
        if s.len() > MAX_TEXT_FRAME_BYTES {
            return Err(ProtoError::TooLarge {
                size: s.len(),
                max: MAX_TEXT_FRAME_BYTES,
            });
        }
        Ok(s)
    }

    pub fn decode_json(text: &str, max_bytes: usize) -> Result<Self, ProtoError> {
        let limit = max_bytes.min(MAX_TEXT_FRAME_BYTES);
        if text.len() > limit {
            return Err(ProtoError::TooLarge {
                size: text.len(),
                max: limit,
            });
        }
        let msg: Self = serde_json::from_str(text)?;
        msg.validate_bounds()?;
        Ok(msg)
    }

    fn validate_bounds(&self) -> Result<(), ProtoError> {
        match self {
            ServerMsg::Challenge { nonce, .. } if nonce.0.len() != 32 => Err(
                ProtoError::InvalidField("challenge nonce must be 32 bytes".into()),
            ),
            ServerMsg::Welcome { turn, .. } | ServerMsg::TurnCredentials { turn, .. } => {
                if turn.len() > MAX_TURN_CREDENTIALS
                    || turn.iter().any(|c| {
                        c.urls.len() > MAX_TURN_URLS
                            || c.urls.iter().any(|u| u.len() > 512)
                            || c.username.len() > 256
                            || c.password.len() > 256
                    })
                {
                    return Err(ProtoError::InvalidField(
                        "turn credentials out of bounds".into(),
                    ));
                }
                Ok(())
            }
            ServerMsg::Records { records, .. } => {
                if records.len() > MAX_RECORDS_PER_RESPONSE {
                    return Err(ProtoError::TooLarge {
                        size: records.len(),
                        max: MAX_RECORDS_PER_RESPONSE,
                    });
                }
                for r in records {
                    if r.0.len() > MAX_SIGNED_RECORD_WIRE_BYTES {
                        return Err(ProtoError::TooLarge {
                            size: r.0.len(),
                            max: MAX_SIGNED_RECORD_WIRE_BYTES,
                        });
                    }
                }
                Ok(())
            }
            ServerMsg::Nameplate { nameplate, .. } => validate_nameplate(nameplate),
            ServerMsg::MailboxItem { mid, .. } => validate_mid(mid),
            _ => Ok(()),
        }
    }
}

/// Validate a nameplate identifier.
pub fn validate_nameplate(np: &str) -> Result<(), ProtoError> {
    if np.is_empty() || np.len() > MAX_NAMEPLATE_LEN {
        return Err(ProtoError::InvalidField(
            "nameplate length out of range".into(),
        ));
    }
    if !np
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(ProtoError::InvalidField(
            "nameplate contains invalid characters".into(),
        ));
    }
    Ok(())
}

/// Validate a mailbox item identifier.
pub fn validate_mid(mid: &str) -> Result<(), ProtoError> {
    if mid.is_empty() || mid.len() > MAX_MAILBOX_ID_LEN {
        return Err(ProtoError::InvalidField(
            "mailbox id length out of range".into(),
        ));
    }
    if !mid
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(ProtoError::InvalidField(
            "mailbox id contains invalid characters".into(),
        ));
    }
    Ok(())
}

/// What a device signs to log in at a server that it knows by its key.
///
/// This and [`auth_signing_input`] say which server is meant, so that a login
/// is worth nothing at any other. The one it's for could pass it on.
pub fn key_login_signing_input(nonce: &[u8; 32], server: &PeerId) -> Vec<u8> {
    [KEY_LOGIN_CONTEXT, nonce, &server.0].concat()
}

/// What a device signs to log in at a server that it only knows by its name:
/// `'fileshare v2 rendezvous auth\0' || nonce || host`.
pub fn auth_signing_input(nonce: &[u8; 32], host: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(AUTH_CONTEXT.len() + 32 + host.len());
    out.extend_from_slice(AUTH_CONTEXT);
    out.extend_from_slice(nonce);
    out.extend_from_slice(host.as_bytes());
    out
}

/// Encode a binary relay frame (`u32be channel | payload`).
pub fn encode_relay_frame(chan: u32, payload: &[u8]) -> Result<Vec<u8>, ProtoError> {
    if payload.len() > MAX_RELAY_PAYLOAD_BYTES {
        return Err(ProtoError::TooLarge {
            size: payload.len(),
            max: MAX_RELAY_PAYLOAD_BYTES,
        });
    }
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&chan.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decode a binary relay frame (`u32be channel | payload`) enforcing frame bounds.
pub fn decode_relay_frame(frame: &[u8]) -> Result<(u32, &[u8]), ProtoError> {
    if frame.len() < 4 {
        return Err(ProtoError::Frame("relay frame shorter than 4 bytes".into()));
    }
    if frame.len() > MAX_RELAY_FRAME_BYTES {
        return Err(ProtoError::TooLarge {
            size: frame.len(),
            max: MAX_RELAY_FRAME_BYTES,
        });
    }
    let chan = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
    Ok((chan, &frame[4..]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use fileshare_core::Identity;

    #[test]
    fn json_messages_roundtrip_and_match_spec_tags() {
        let id = Identity::generate().peer_id();
        let challenge = ServerMsg::Challenge {
            nonce: B64Bytes(vec![7u8; 32]),
            server: id,
            limits: Limits::default(),
            login: LOGIN_BY_KEY,
        };
        let s = challenge.encode_json().unwrap();
        let v: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert_eq!(v["t"], "challenge");
        assert_eq!(v["server"], id.to_string());
        assert_eq!(
            ServerMsg::decode_json(&s, MAX_TEXT_FRAME_BYTES).unwrap(),
            challenge
        );

        let auth = ClientMsg::Auth {
            peer: id,
            sig: B64Bytes(vec![9u8; 64]),
            passes: Vec::new(),
        };
        let s = auth.encode_json().unwrap();
        let v: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert_eq!(v["t"], "auth");
        assert_eq!(v["peer"], id.to_string());
        assert_eq!(
            ClientMsg::decode_json(&s, MAX_TEXT_FRAME_BYTES).unwrap(),
            auth
        );

        let claim = ClientMsg::ClaimNameplate {
            id: 8,
            nameplate: None,
        };
        let s = claim.encode_json().unwrap();
        assert_eq!(s, r#"{"t":"claim_nameplate","id":8}"#);
        assert_eq!(
            ClientMsg::decode_json(&s, MAX_TEXT_FRAME_BYTES).unwrap(),
            claim
        );
    }

    #[test]
    fn relay_frame_codec_enforces_bounds() {
        let frame = encode_relay_frame(0x0102_0304, b"hello").unwrap();
        assert_eq!(frame, b"\x01\x02\x03\x04hello");
        assert_eq!(
            decode_relay_frame(&frame).unwrap(),
            (0x0102_0304, b"hello".as_slice())
        );

        assert!(decode_relay_frame(&[1, 2, 3]).is_err());
        let oversized = vec![0u8; MAX_RELAY_FRAME_BYTES + 1];
        assert!(decode_relay_frame(&oversized).is_err());
        assert!(encode_relay_frame(1, &vec![0u8; MAX_RELAY_PAYLOAD_BYTES + 1]).is_err());
    }

    #[test]
    fn decode_rejects_oversized_and_bad_fields() {
        let huge = "a".repeat(1025);
        assert!(ClientMsg::decode_json(&huge, 1024).is_err());

        let id = Identity::generate().peer_id();
        let bad_sig = format!(r#"{{"t":"auth","peer":"{id}","sig":"AAAA"}}"#);
        assert!(ClientMsg::decode_json(&bad_sig, MAX_TEXT_FRAME_BYTES).is_err());

        let bad_np = r#"{"t":"lookup_nameplate","id":1,"nameplate":"../evil"}"#;
        assert!(ClientMsg::decode_json(bad_np, MAX_TEXT_FRAME_BYTES).is_err());
    }
}
