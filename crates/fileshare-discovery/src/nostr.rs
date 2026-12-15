//! Nostr relay discovery backend (NIP-01 parameterized replaceable events).
//!
//! Peer records are published as kind `34250` (configurable within
//! `30000..=39999`) events with a `["d", "<peer id>"]` tag, signed by a Nostr
//! secp256k1 keypair derived via a domain-separated KDF from the device seed.
//! Event `content` holds the base64-encoded [`SignedPeerRecord`] postcard, so
//! authenticity never relies on the Nostr keypair or relay.

use crate::{
    common::{
        decode_and_verify_record, encode_signed_record, verify_now, RelayAnnouncement,
        SignedRelayAnnouncement, MAX_WIRE_RECORD_BYTES,
    },
    config::NostrConfig,
};
use async_trait::async_trait;
use data_encoding::{BASE64, BASE64_NOPAD};
use fileshare_core::{
    discovery::{Discovery, PeerRecord, SignedPeerRecord},
    store::now_secs,
    Error, Identity, PeerId, Result,
};
use futures::{SinkExt, StreamExt};
use k256::schnorr::{Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
use tokio_tungstenite::{
    connect_async_with_config,
    tungstenite::{protocol::WebSocketConfig, Message},
};

/// Domain-separation context for deriving the device's Nostr secp256k1 key.
pub const NOSTR_KEY_CONTEXT: &str = "fileshare v2 nostr key";
/// Parameterized replaceable Nostr kind for FileShare relay announcements.
pub const RELAY_ANNOUNCE_NOSTR_KIND: u16 = 30079;
/// Maximum WebSocket frame/message size accepted from Nostr relays.
const MAX_RELAY_MSG_BYTES: usize = 64 * 1024;
/// Maximum base64 `content` length accepted inside a Nostr event.
const MAX_NOSTR_CONTENT_LEN: usize = MAX_WIRE_RECORD_BYTES * 4 / 3 + 16;

static SUB_COUNTER: AtomicU64 = AtomicU64::new(1);

/// A NIP-01 Nostr event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NostrEvent {
    pub id: String,
    pub pubkey: String,
    pub created_at: u64,
    pub kind: u16,
    pub tags: Vec<Vec<String>>,
    pub content: String,
    pub sig: String,
}

/// Derive a deterministic Nostr BIP-340 Schnorr [`SigningKey`] from `identity`.
pub fn derive_nostr_keypair(identity: &Identity) -> Result<SigningKey> {
    let mut secret = blake3::derive_key(NOSTR_KEY_CONTEXT, &identity.seed());
    for _ in 0..16 {
        if let Ok(sk) = SigningKey::from_slice(&secret) {
            return Ok(sk);
        }
        secret = *blake3::hash(&secret).as_bytes();
    }
    Err(Error::Other("failed to derive valid secp256k1 key".into()))
}

/// Compute the canonical NIP-01 SHA-256 event id.
pub fn compute_event_id(
    pubkey_hex: &str,
    created_at: u64,
    kind: u16,
    tags: &[Vec<String>],
    content: &str,
) -> Result<[u8; 32]> {
    let canonical = serde_json::to_string(&serde_json::json!([
        0, pubkey_hex, created_at, kind, tags, content
    ]))
    .map_err(|e| Error::Other(format!("failed to serialize nostr event: {e}")))?;
    let digest = Sha256::digest(canonical.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

fn sign_nostr_event(
    identity: &Identity,
    kind: u16,
    tags: Vec<Vec<String>>,
    content: String,
    created_at: u64,
) -> Result<NostrEvent> {
    if !(30000..=39999).contains(&kind) {
        return Err(Error::malformed(
            "nostr kind must be in 30000..=39999 parameterized replaceable range",
        ));
    }
    let sk = derive_nostr_keypair(identity)?;
    let pubkey_hex = hex::encode(sk.verifying_key().to_bytes());
    let id_bytes = compute_event_id(&pubkey_hex, created_at, kind, &tags, &content)?;
    let id = hex::encode(id_bytes);

    let mut aux_rand = [0u8; 32];
    getrandom::fill(&mut aux_rand).map_err(|e| Error::Other(e.to_string()))?;
    let sig = sk
        .sign_raw(&id_bytes, &aux_rand)
        .map_err(|e| Error::Other(format!("nostr schnorr sign failed: {e}")))?;

    Ok(NostrEvent {
        id,
        pubkey: pubkey_hex,
        created_at,
        kind,
        tags,
        content,
        sig: hex::encode(sig.to_bytes()),
    })
}

fn verify_nostr_envelope(event: &NostrEvent, expected_kind: u16) -> Result<(String, Vec<u8>)> {
    if !(30000..=39999).contains(&event.kind) || event.kind != expected_kind {
        return Err(Error::malformed("unexpected nostr event kind"));
    }
    if event.content.len() > MAX_NOSTR_CONTENT_LEN {
        return Err(Error::malformed("nostr event content too large"));
    }
    if event.tags.len() > 64 {
        return Err(Error::malformed("nostr event has too many tags"));
    }

    let d_tag = event
        .tags
        .iter()
        .find(|t| t.len() >= 2 && t[0] == "d")
        .map(|t| t[1].clone())
        .ok_or_else(|| Error::malformed("nostr event missing 'd' tag"))?;

    let pk_bytes = decode_hex_fixed::<32>(&event.pubkey)?;
    let id_bytes = decode_hex_fixed::<32>(&event.id)?;
    let sig_bytes = decode_hex_fixed::<64>(&event.sig)?;

    if event.pubkey != hex::encode(pk_bytes) || event.id != hex::encode(id_bytes) {
        return Err(Error::malformed("nostr hex fields must be lowercase"));
    }

    let expected_id = compute_event_id(
        &event.pubkey,
        event.created_at,
        event.kind,
        &event.tags,
        &event.content,
    )?;
    if expected_id != id_bytes {
        return Err(Error::Auth("nostr event id mismatch".into()));
    }

    let vk = VerifyingKey::from_bytes(&pk_bytes.into())
        .map_err(|_| Error::Auth("invalid nostr pubkey".into()))?;
    let sig = Signature::from_bytes(&sig_bytes)
        .map_err(|_| Error::Auth("invalid nostr schnorr signature".into()))?;
    vk.verify_raw(&id_bytes, &sig)
        .map_err(|_| Error::Auth("bad nostr schnorr signature".into()))?;

    let raw = BASE64
        .decode(event.content.as_bytes())
        .or_else(|_| BASE64_NOPAD.decode(event.content.as_bytes()))
        .map_err(|_| Error::malformed("invalid base64 in nostr event content"))?;
    Ok((d_tag, raw))
}

/// Construct and sign a parameterized replaceable NIP-01 event carrying `record`.
pub fn build_peer_event(
    identity: &Identity,
    record: &SignedPeerRecord,
    kind: u16,
    created_at: u64,
) -> Result<NostrEvent> {
    let raw = encode_signed_record(record)?;
    let content = BASE64.encode(&raw);
    let peer_str = identity.peer_id().to_string();
    sign_nostr_event(
        identity,
        kind,
        vec![vec!["d".to_string(), peer_str]],
        content,
        created_at,
    )
}

/// Construct and sign a NIP-01 kind `30079` event carrying a signed relay announcement.
pub fn build_relay_event(
    identity: &Identity,
    signed: &SignedRelayAnnouncement,
    created_at: u64,
) -> Result<NostrEvent> {
    let raw = postcard::to_stdvec(signed)?;
    let ann = signed.verify(0)?;
    if ann.peer != identity.peer_id() {
        return Err(Error::Auth("relay event identity mismatch".into()));
    }
    let mut tags = vec![
        vec!["d".to_string(), format!("fileshare-relay:{}", ann.peer)],
        vec!["t".to_string(), "fileshare-relay".to_string()],
    ];
    for g in &ann.groups {
        tags.push(vec![
            "t".to_string(),
            format!("fileshare-relay-group:{}", g.trim()),
        ]);
    }
    sign_nostr_event(
        identity,
        RELAY_ANNOUNCE_NOSTR_KIND,
        tags,
        BASE64.encode(&raw),
        created_at,
    )
}

/// Verify a kind `30079` relay announcement Nostr event.
pub fn verify_and_extract_relay_announcement(
    event: &NostrEvent,
    expected_peer: Option<&PeerId>,
    now: u64,
) -> Result<(SignedRelayAnnouncement, RelayAnnouncement)> {
    let (d_tag, raw) = verify_nostr_envelope(event, RELAY_ANNOUNCE_NOSTR_KIND)?;
    let signed: SignedRelayAnnouncement = postcard::from_bytes(&raw)?;
    let ann = signed.verify(now)?;
    if d_tag != format!("fileshare-relay:{}", ann.peer) {
        return Err(Error::Auth(
            "nostr relay event 'd' tag does not match peer".into(),
        ));
    }
    if let Some(p) = expected_peer {
        if &ann.peer != p {
            return Err(Error::Auth("relay announcement peer mismatch".into()));
        }
    }
    Ok((signed, ann))
}

/// Verify a Nostr event (ID + BIP-340 Schnorr signature + `d` tag) and the inner
/// [`SignedPeerRecord`] (Ed25519 signature + expiry + optional peer match).
pub fn verify_and_extract_record(
    event: &NostrEvent,
    expected_peer: Option<&PeerId>,
    expected_kind: u16,
    now: u64,
) -> Result<(SignedPeerRecord, PeerRecord)> {
    let (d_tag, raw) = verify_nostr_envelope(event, expected_kind)?;
    if let Some(peer) = expected_peer {
        if d_tag != peer.to_string() {
            return Err(Error::Auth(
                "nostr event 'd' tag does not match peer".into(),
            ));
        }
    }
    decode_and_verify_record(&raw, now, expected_peer)
}

fn decode_hex_fixed<const N: usize>(s: &str) -> Result<[u8; N]> {
    if s.len() != N * 2 {
        return Err(Error::malformed("unexpected hex length"));
    }
    let bytes = hex::decode(s).map_err(|_| Error::malformed("invalid hex"))?;
    bytes
        .try_into()
        .map_err(|_| Error::malformed("unexpected hex byte length"))
}

/// Nostr relay discovery backend using lightweight WebSockets (`tokio-tungstenite`).
pub struct NostrDiscovery {
    config: NostrConfig,
    identity: Identity,
}

impl NostrDiscovery {
    /// Construct a new Nostr discovery backend after validating configuration.
    pub fn new(config: NostrConfig, identity: &Identity) -> Result<Self> {
        if !(30000..=39999).contains(&config.kind) {
            return Err(Error::malformed(
                "nostr kind must be in 30000..=39999 parameterized replaceable range",
            ));
        }
        for relay in &config.relays {
            let url = url::Url::parse(relay)
                .map_err(|e| Error::malformed(format!("invalid nostr relay url {relay:?}: {e}")))?;
            if url.scheme() != "ws" && url.scheme() != "wss" {
                return Err(Error::malformed(format!(
                    "nostr relay url must use ws:// or wss://: {relay:?}"
                )));
            }
        }
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            #[allow(deprecated)]
            let _ = rustls::crypto::ring::default_provider().install_default();
        }

        Ok(Self {
            config,
            identity: identity.clone(),
        })
    }

    fn ws_config() -> WebSocketConfig {
        WebSocketConfig::default()
            .max_message_size(Some(MAX_RELAY_MSG_BYTES))
            .max_frame_size(Some(MAX_RELAY_MSG_BYTES))
    }

    fn connect_timeout(&self) -> Duration {
        Duration::from_secs(self.config.connect_timeout_secs.max(1))
    }

    fn request_timeout(&self) -> Duration {
        Duration::from_secs(self.config.request_timeout_secs.max(1))
    }
}

#[async_trait]
impl Discovery for NostrDiscovery {
    fn name(&self) -> &'static str {
        "nostr"
    }

    async fn publish(&self, record: &SignedPeerRecord) -> Result<()> {
        let _ = verify_now(record, Some(&self.identity.peer_id()))?;
        if self.config.relays.is_empty() {
            return Err(Error::Other("no nostr relays configured".into()));
        }

        let event = build_peer_event(&self.identity, record, self.config.kind, now_secs())?;
        let connect_to = self.connect_timeout();
        let req_to = self.request_timeout();
        let ws_cfg = Self::ws_config();

        let futs = self.config.relays.iter().map(|relay| {
            let ev = event.clone();
            async move { publish_to_relay(relay, &ev, ws_cfg, connect_to, req_to).await }
        });
        let results = futures::future::join_all(futs).await;

        let ok_count = results.iter().filter(|r| r.is_ok()).count();
        let required = self.config.publish_min_relays.min(self.config.relays.len());
        if ok_count >= required {
            Ok(())
        } else {
            let first_err = results
                .into_iter()
                .find_map(|r| r.err())
                .unwrap_or_else(|| Error::Other("nostr publish failed".into()));
            Err(first_err)
        }
    }

    async fn lookup(&self, peer: &PeerId) -> Result<Vec<SignedPeerRecord>> {
        if self.config.relays.is_empty() {
            return Ok(Vec::new());
        }

        let connect_to = self.connect_timeout();
        let req_to = self.request_timeout();
        let ws_cfg = Self::ws_config();
        let kind = self.config.kind;
        let max_events = self.config.max_events_per_lookup.clamp(1, 64);

        let futs = self.config.relays.iter().map(|relay| async move {
            lookup_on_relay(relay, peer, kind, max_events, ws_cfg, connect_to, req_to).await
        });
        let results = futures::future::join_all(futs).await;

        let mut any_ok = false;
        let mut out = Vec::new();
        let mut last_err = None;
        for res in results {
            match res {
                Ok(recs) => {
                    any_ok = true;
                    for r in recs {
                        if !out.contains(&r) {
                            out.push(r);
                        }
                    }
                }
                Err(e) => last_err = Some(e),
            }
        }

        if any_ok || !out.is_empty() {
            Ok(out)
        } else {
            Err(last_err.unwrap_or_else(|| Error::Other("all nostr relays failed".into())))
        }
    }
}

async fn publish_to_relay(
    relay_url: &str,
    event: &NostrEvent,
    ws_cfg: WebSocketConfig,
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<()> {
    let (mut ws, _) = tokio::time::timeout(
        connect_timeout,
        connect_async_with_config(relay_url, Some(ws_cfg), false),
    )
    .await
    .map_err(|_| Error::Timeout)?
    .map_err(|e| Error::Other(format!("nostr connect to {relay_url} failed: {e}")))?;

    let payload = serde_json::to_string(&serde_json::json!(["EVENT", event]))
        .map_err(|e| Error::Other(e.to_string()))?;
    tokio::time::timeout(request_timeout, ws.send(Message::Text(payload.into())))
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|e| Error::Other(format!("nostr send failed: {e}")))?;

    let deadline = tokio::time::Instant::now() + request_timeout;
    let res = loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            break Err(Error::Timeout);
        }
        match tokio::time::timeout(rem, ws.next()).await {
            Ok(Some(Ok(Message::Text(txt)))) => {
                if txt.len() > MAX_RELAY_MSG_BYTES {
                    continue;
                }
                let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(&txt) else {
                    continue;
                };
                if arr.first().and_then(|v| v.as_str()) == Some("OK")
                    && arr.get(1).and_then(|v| v.as_str()) == Some(event.id.as_str())
                {
                    let accepted = arr.get(2).and_then(|v| v.as_bool()).unwrap_or(false);
                    if accepted {
                        break Ok(());
                    } else {
                        let reason = arr
                            .get(3)
                            .and_then(|v| v.as_str())
                            .unwrap_or("rejected by relay");
                        break Err(Error::Protocol(format!(
                            "nostr relay rejected event: {reason}"
                        )));
                    }
                }
            }
            Ok(Some(Ok(Message::Ping(p)))) => {
                let _ = ws.send(Message::Pong(p)).await;
            }
            Ok(Some(Ok(Message::Close(_)))) | Ok(None) => {
                break Err(Error::Closed);
            }
            Ok(Some(Ok(_))) => {}
            Ok(Some(Err(e))) => break Err(Error::Other(format!("nostr ws error: {e}"))),
            Err(_) => break Err(Error::Timeout),
        }
    };

    let _ = ws.send(Message::Close(None)).await;
    res
}

async fn lookup_on_relay(
    relay_url: &str,
    peer: &PeerId,
    kind: u16,
    max_events: usize,
    ws_cfg: WebSocketConfig,
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<Vec<SignedPeerRecord>> {
    let (mut ws, _) = tokio::time::timeout(
        connect_timeout,
        connect_async_with_config(relay_url, Some(ws_cfg), false),
    )
    .await
    .map_err(|_| Error::Timeout)?
    .map_err(|e| Error::Other(format!("nostr connect to {relay_url} failed: {e}")))?;

    let sub_id = format!("fs2-{}", SUB_COUNTER.fetch_add(1, Ordering::Relaxed));
    let req = serde_json::json!([
        "REQ",
        sub_id,
        {
            "kinds": [kind],
            "#d": [peer.to_string()],
            "limit": max_events
        }
    ]);
    let req_str = serde_json::to_string(&req).map_err(|e| Error::Other(e.to_string()))?;
    tokio::time::timeout(request_timeout, ws.send(Message::Text(req_str.into())))
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|e| Error::Other(format!("nostr REQ send failed: {e}")))?;

    let mut out = Vec::new();
    let mut events_seen = 0usize;
    let deadline = tokio::time::Instant::now() + request_timeout;
    let now = now_secs();

    loop {
        if events_seen >= max_events {
            break;
        }
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            break;
        }
        match tokio::time::timeout(rem, ws.next()).await {
            Ok(Some(Ok(Message::Text(txt)))) => {
                if txt.len() > MAX_RELAY_MSG_BYTES {
                    continue;
                }
                let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(&txt) else {
                    continue;
                };
                let kind_str = arr.first().and_then(|v| v.as_str()).unwrap_or("");
                let sid = arr.get(1).and_then(|v| v.as_str()).unwrap_or("");
                if sid != sub_id {
                    continue;
                }
                match kind_str {
                    "EVENT" => {
                        events_seen += 1;
                        if let Some(ev_val) = arr.get(2) {
                            if let Ok(event) = serde_json::from_value::<NostrEvent>(ev_val.clone())
                            {
                                if let Ok((signed, _)) =
                                    verify_and_extract_record(&event, Some(peer), kind, now)
                                {
                                    if !out.contains(&signed) {
                                        out.push(signed);
                                    }
                                }
                            }
                        }
                    }
                    "EOSE" | "CLOSED" => break,
                    _ => {}
                }
            }
            Ok(Some(Ok(Message::Ping(p)))) => {
                let _ = ws.send(Message::Pong(p)).await;
            }
            Ok(Some(Ok(Message::Close(_)))) | Ok(None) => break,
            Ok(Some(Ok(_))) => {}
            Ok(Some(Err(_))) | Err(_) => break,
        }
    }

    if let Ok(close_sub) = serde_json::to_string(&serde_json::json!(["CLOSE", sub_id])) {
        let _ = ws.send(Message::Text(close_sub.into())).await;
    }
    let _ = ws.send(Message::Close(None)).await;

    Ok(out)
}

/// Publish a signed relay announcement (`kind: 30079`) to Nostr relays.
pub async fn publish_relay_announcement(
    relays: &[String],
    identity: &Identity,
    signed: &SignedRelayAnnouncement,
) -> Result<()> {
    if relays.is_empty() {
        return Ok(());
    }
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
    let ev = build_relay_event(identity, signed, now_secs())?;
    let mut ws_cfg = WebSocketConfig::default();
    ws_cfg.max_message_size = Some(MAX_RELAY_MSG_BYTES);
    ws_cfg.max_frame_size = Some(MAX_RELAY_MSG_BYTES);
    let results = futures::future::join_all(relays.iter().map(|r| {
        publish_to_relay(
            r,
            &ev,
            ws_cfg,
            Duration::from_secs(4),
            Duration::from_secs(4),
        )
    }))
    .await;
    if results.iter().any(|r| r.is_ok()) {
        Ok(())
    } else {
        Err(Error::Other(
            "all nostr relay announcement publishes failed".into(),
        ))
    }
}

/// Query Nostr relays (`kind: 30079`) for relay announcements, optionally
/// filtered by an operator group.
pub async fn query_relay_announcements(
    relays: &[String],
    group: Option<&str>,
    limit: usize,
) -> Vec<RelayAnnouncement> {
    if relays.is_empty() {
        return Vec::new();
    }
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
    let mut ws_cfg = WebSocketConfig::default();
    ws_cfg.max_message_size = Some(MAX_RELAY_MSG_BYTES);
    ws_cfg.max_frame_size = Some(MAX_RELAY_MSG_BYTES);
    let tag_filter = match group {
        Some(g) => format!("fileshare-relay-group:{}", g.trim()),
        None => "fileshare-relay".to_string(),
    };
    let futs = relays
        .iter()
        .map(|r| query_relay_announcements_on(r, &tag_filter, limit, ws_cfg));
    let mut seen: std::collections::HashMap<PeerId, RelayAnnouncement> =
        std::collections::HashMap::new();
    for ann in futures::future::join_all(futs).await.into_iter().flatten() {
        let replace = seen.get(&ann.peer).is_none_or(|prev| ann.ts > prev.ts);
        if replace {
            seen.insert(ann.peer, ann);
        }
    }
    seen.into_values().take(limit).collect()
}

async fn query_relay_announcements_on(
    relay_url: &str,
    tag_filter: &str,
    limit: usize,
    ws_cfg: WebSocketConfig,
) -> Vec<RelayAnnouncement> {
    let connect = tokio::time::timeout(
        Duration::from_secs(4),
        connect_async_with_config(relay_url, Some(ws_cfg), false),
    )
    .await;
    let Ok(Ok((mut ws, _))) = connect else {
        return Vec::new();
    };
    let sub_id = format!("fsr-{}", SUB_COUNTER.fetch_add(1, Ordering::Relaxed));
    let req = serde_json::json!([
        "REQ",
        sub_id,
        {
            "kinds": [RELAY_ANNOUNCE_NOSTR_KIND],
            "#t": [tag_filter],
            "limit": limit.clamp(1, 64),
        }
    ]);
    let Ok(req_str) = serde_json::to_string(&req) else {
        return Vec::new();
    };
    if ws.send(Message::Text(req_str.into())).await.is_err() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    let now = now_secs();
    loop {
        if out.len() >= limit {
            break;
        }
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            break;
        }
        match tokio::time::timeout(rem, ws.next()).await {
            Ok(Some(Ok(Message::Text(txt)))) if txt.len() <= MAX_RELAY_MSG_BYTES => {
                let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(&txt) else {
                    continue;
                };
                if arr.get(1).and_then(|v| v.as_str()) != Some(sub_id.as_str()) {
                    continue;
                }
                match arr.first().and_then(|v| v.as_str()) {
                    Some("EVENT") => {
                        if let Some(ev_val) = arr.get(2) {
                            if let Ok(event) = serde_json::from_value::<NostrEvent>(ev_val.clone())
                            {
                                if let Ok((_, ann)) =
                                    verify_and_extract_relay_announcement(&event, None, now)
                                {
                                    out.push(ann);
                                }
                            }
                        }
                    }
                    Some("EOSE" | "CLOSED") => break,
                    _ => {}
                }
            }
            Ok(Some(Ok(Message::Ping(p)))) => {
                let _ = ws.send(Message::Pong(p)).await;
            }
            Ok(Some(Ok(_))) => {}
            _ => break,
        }
    }
    if let Ok(close) = serde_json::to_string(&serde_json::json!(["CLOSE", sub_id])) {
        let _ = ws.send(Message::Text(close.into())).await;
    }
    let _ = ws.send(Message::Close(None)).await;
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use fileshare_core::transport::Address;

    fn sample_record(id: &Identity, expires_at: u64) -> SignedPeerRecord {
        PeerRecord {
            peer: id.peer_id(),
            seq: 99,
            expires_at,
            name: Some("nostr-node".to_string()),
            handle: None,
            addresses: vec![Address::new("quic://203.0.113.10:4433").unwrap()],
        }
        .sign(id)
        .unwrap()
    }

    #[test]
    fn nostr_key_derivation_is_domain_separated_and_deterministic() {
        let id_a = Identity::generate();
        let id_b = Identity::generate();
        let sk1 = derive_nostr_keypair(&id_a).unwrap();
        let sk2 = derive_nostr_keypair(&id_a).unwrap();
        let sk_b = derive_nostr_keypair(&id_b).unwrap();

        assert_eq!(sk1.to_bytes(), sk2.to_bytes());
        assert_ne!(sk1.to_bytes(), sk_b.to_bytes());
        // Must not reuse raw Ed25519 seed bytes directly.
        assert_ne!(sk1.to_bytes().as_slice(), id_a.seed().as_slice());
    }

    #[test]
    fn nostr_event_roundtrip_and_rejection_of_forged_or_expired() {
        let id = Identity::generate();
        let attacker = Identity::generate();
        let now = now_secs();
        let signed = sample_record(&id, now + 600);

        let ev = build_peer_event(&id, &signed, 34250, now).unwrap();
        assert_eq!(ev.kind, 34250);
        assert_eq!(
            ev.tags,
            vec![vec!["d".to_string(), id.peer_id().to_string()]]
        );

        let (dec_signed, dec_rec) =
            verify_and_extract_record(&ev, Some(&id.peer_id()), 34250, now).unwrap();
        assert_eq!(dec_signed, signed);
        assert_eq!(dec_rec.peer, id.peer_id());

        // Reject kind outside expected / range.
        assert!(verify_and_extract_record(&ev, Some(&id.peer_id()), 34251, now).is_err());

        // Reject wrong d-tag expectation.
        assert!(verify_and_extract_record(&ev, Some(&attacker.peer_id()), 34250, now).is_err());

        // Reject tampered Nostr sig.
        let mut bad_sig = ev.clone();
        bad_sig.sig = "00".repeat(64);
        assert!(verify_and_extract_record(&bad_sig, Some(&id.peer_id()), 34250, now).is_err());

        // Reject tampered event id.
        let mut bad_id = ev.clone();
        bad_id.id = "ff".repeat(32);
        assert!(verify_and_extract_record(&bad_id, Some(&id.peer_id()), 34250, now).is_err());

        // Reject expired SignedPeerRecord inside a valid Nostr event.
        assert!(verify_and_extract_record(&ev, Some(&id.peer_id()), 34250, now + 700).is_err());

        // Attacker wraps a forged/other-peer SignedPeerRecord inside a validly-signed Nostr event
        // claiming `d = victim_peer_id`: must be rejected because inner FileShare sig binds to peer!
        let attacker_rec = sample_record(&attacker, now + 600);
        let mut spoofed_ev = build_peer_event(&attacker, &attacker_rec, 34250, now).unwrap();
        spoofed_ev.tags = vec![vec!["d".to_string(), id.peer_id().to_string()]];
        let sk_att = derive_nostr_keypair(&attacker).unwrap();
        let id_bytes = compute_event_id(
            &spoofed_ev.pubkey,
            spoofed_ev.created_at,
            spoofed_ev.kind,
            &spoofed_ev.tags,
            &spoofed_ev.content,
        )
        .unwrap();
        spoofed_ev.id = hex::encode(id_bytes);
        spoofed_ev.sig = hex::encode(sk_att.sign_raw(&id_bytes, &[7u8; 32]).unwrap().to_bytes());
        assert!(verify_and_extract_record(&spoofed_ev, Some(&id.peer_id()), 34250, now).is_err());

        // Reject oversized content.
        let mut oversized = ev.clone();
        oversized.content = "A".repeat(MAX_NOSTR_CONTENT_LEN + 10);
        assert!(verify_and_extract_record(&oversized, Some(&id.peer_id()), 34250, now).is_err());
    }

    #[test]
    fn nostr_relay_announcement_roundtrip_and_spoof_rejection() {
        let relay = Identity::generate();
        let other = Identity::generate();
        let now = now_secs();
        let ann = RelayAnnouncement {
            peer: relay.peer_id(),
            urls: vec!["wss://relay.example:7480/v2/ws".into()],
            groups: vec!["crew".into()],
            access: "pass".into(),
            ts: now,
            expires_at: now + 3600,
        };
        let signed = ann.sign(&relay).unwrap();
        let ev = build_relay_event(&relay, &signed, now).unwrap();
        assert_eq!(ev.kind, RELAY_ANNOUNCE_NOSTR_KIND);
        assert!(ev
            .tags
            .iter()
            .any(|t| t == &vec!["t".to_string(), "fileshare-relay-group:crew".to_string()]));

        let (got_signed, got_ann) =
            verify_and_extract_relay_announcement(&ev, Some(&relay.peer_id()), now).unwrap();
        assert_eq!(got_signed, signed);
        assert_eq!(got_ann, ann);
        assert!(verify_and_extract_relay_announcement(&ev, Some(&other.peer_id()), now).is_err());
    }
}
