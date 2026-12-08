//! Human-friendly formatting, offer rendering, and terminal QR codes.

use fileshare_core::{
    discovery::PeerRecord,
    engine::{FileSummary, TransferSummary},
    manifest::safe_join,
    store::{PeerEntry, Status},
    wire::Role,
};
use fileshare_ipc::{BlipDeviceInfo, BlipStatus, StatusResult};
use qrcode::{render::unicode, QrCode};
use std::path::Path;

pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut val = bytes as f64;
    let mut idx = 0usize;
    while val >= 1024.0 && idx + 1 < UNITS.len() {
        val /= 1024.0;
        idx += 1;
    }
    format!("{val:.2} {}", UNITS[idx])
}

pub fn hash_prefix(root: &str) -> &str {
    &root[..root.len().min(16)]
}

pub fn format_status(st: &StatusResult) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Name:        {}\n",
        st.name.as_deref().unwrap_or("<unnamed>")
    ));
    out.push_str(&format!("Peer ID:     {}\n", st.peer_id));
    out.push_str(&format!("Fingerprint: {}\n", st.fingerprint));
    out.push_str(&format!("Version:     {}\n", st.version));
    let listen = if st.listen.is_empty() {
        "<none>".to_string()
    } else {
        st.listen
            .iter()
            .map(|a| a.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let disc = if st.discovery.is_empty() {
        "<none>".to_string()
    } else {
        st.discovery.join(", ")
    };
    out.push_str(&format!("Listen:      {listen}\n"));
    out.push_str(&format!("Discovery:   {disc}\n"));
    out
}

pub fn status_label(status: &Status, paused_local: bool, paused_remote: bool) -> String {
    let base = match status {
        Status::Offered => "Offered".to_string(),
        Status::AwaitingDecision => "AwaitingDecision".to_string(),
        Status::Active => "Active".to_string(),
        Status::Completed => "Completed".to_string(),
        Status::Rejected { reason } => format!("Rejected ({reason})"),
        Status::Cancelled { by_local, reason } => {
            let who = if *by_local { "local" } else { "remote" };
            format!("Cancelled by {who} ({reason})")
        }
        Status::Failed { reason } => format!("Failed ({reason})"),
    };
    match (paused_local, paused_remote) {
        (true, true) => format!("{base} [paused: local+remote]"),
        (true, false) => format!("{base} [paused: local]"),
        (false, true) => format!("{base} [paused: remote]"),
        (false, false) => base,
    }
}

/// The status line, with why a transfer is not moving when it isn't.
pub fn transfer_state(t: &TransferSummary) -> String {
    let mut s = status_label(&t.status, t.paused_local, t.paused_remote && t.remote_pause.is_none());
    if t.status.is_terminal() {
        return s;
    }
    if t.paused_remote {
        if let Some(why) = t.remote_pause {
            s.push_str(&format!(" [{}]", remote_pause_text(why, t.peer_name.as_deref())));
        }
    }
    if t.waiting_for_unmetered {
        s.push_str(" [waiting for an unmetered network: `fsh use-metered` to continue anyway]");
    }
    if t.checking {
        s.push_str(" [checking data from before the restart]");
    }
    if let Some(r) = &t.paused_reason {
        s.push_str(&format!(" — {r}"));
    }
    s
}

/// Why the other device holds a transfer, in words.
pub fn remote_pause_text(why: fileshare_core::wire::PauseWhy, peer: Option<&str>) -> String {
    use fileshare_core::wire::PauseWhy;
    let who = peer.unwrap_or("the other device");
    match why {
        PauseWhy::User => format!("paused on {who}"),
        PauseWhy::Metered => format!("{who} is on a metered network (mobile data) and waits for Wi-Fi"),
        PauseWhy::CantSave => {
            format!("{who} can't save the files right now (disk full or folder not writable); it continues once they fix it")
        }
    }
}

/// `2.5 MB/s`, or "unlimited".
pub fn human_rate(limit: Option<u64>) -> String {
    match limit {
        Some(l) => format!("{}/s", human_bytes(l)),
        None => "unlimited".into(),
    }
}

/// Parse `2MB/s`, `500k`, `1.5MiB`, `750000`, or `off` / `none` / `0`
/// (no limit). k/M/G are powers of 1000; KiB/MiB/GiB of 1024.
pub fn parse_rate(s: &str) -> Result<Option<u64>, String> {
    let t = s.trim().to_ascii_lowercase();
    let t = t.strip_suffix("/s").or_else(|| t.strip_suffix("ps")).unwrap_or(&t).trim();
    if matches!(t, "off" | "none" | "unlimited" | "0" | "") {
        return Ok(None);
    }
    let split = t.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(t.len());
    let (num, unit) = t.split_at(split);
    let n: f64 = num.parse().map_err(|_| format!("not a speed: {s:?} (try 2MB/s, 500k or off)"))?;
    let mult: f64 = match unit.trim() {
        "" | "b" => 1.0,
        "k" | "kb" => 1e3,
        "kib" => 1024.0,
        "m" | "mb" => 1e6,
        "mib" => 1024.0 * 1024.0,
        "g" | "gb" => 1e9,
        "gib" => 1024.0 * 1024.0 * 1024.0,
        other => return Err(format!("unknown unit {other:?} in {s:?} (use k, MB, MiB ...)")),
    };
    let bytes = (n * mult).round();
    if bytes < 1.0 {
        return Ok(None);
    }
    Ok(Some(bytes as u64))
}

fn is_blip_transfer(t: &TransferSummary) -> bool {
    t.peer_fingerprint.starts_with("blip://")
}

pub fn format_transfer_row(t: &TransferSummary) -> String {
    let role = match t.role {
        Role::Sender => "SEND",
        Role::Receiver => "RECV",
    };
    let peer = t
        .peer_name
        .clone()
        .unwrap_or_else(|| t.peer_fingerprint.clone());
    let pct = if t.bytes_total == 0 {
        if t.status == Status::Completed {
            100.0
        } else {
            0.0
        }
    } else {
        (t.bytes_done as f64 / t.bytes_total as f64) * 100.0
    };
    let blip = is_blip_transfer(t);
    let paths = if t.paths.is_empty() {
        if blip {
            "blip".to_string()
        } else {
            "offline".to_string()
        }
    } else {
        let joined = t
            .paths
            .iter()
            .map(|p| {
                if p.relayed {
                    format!("relayed/{}", p.transport)
                } else {
                    format!("direct/{}", p.transport)
                }
            })
            .collect::<Vec<_>>()
            .join(",");
        if blip {
            format!("blip:{joined}")
        } else {
            joined
        }
    };
    format!(
        "{}  {}  {:18}  {:>6.1}%  {}/{}  [{}]  {}",
        t.id,
        role,
        peer,
        pct,
        human_bytes(t.bytes_done),
        human_bytes(t.bytes_total),
        paths,
        transfer_state(t)
    )
}

/// Render the full offer details required before accepting (`accept` / `receive` / `show`).
pub fn format_full_offer(
    t: &TransferSummary,
    only: Option<&[u32]>,
    dest_override: Option<&Path>,
) -> String {
    let mut out = String::new();
    let blip = is_blip_transfer(t);
    let role = match t.role {
        Role::Sender => "Outbound Offer",
        Role::Receiver => "Incoming Offer",
    };
    out.push_str(&format!("=== {role}: {} ===\n", t.id));
    if blip {
        out.push_str("Protocol:    blip\n");
        out.push_str(&format!(
            "Peer:        {}\n",
            t.peer_name.as_deref().unwrap_or("<unnamed>")
        ));
        out.push_str(&format!("Blip Peer:   {}\n", t.peer_fingerprint));
        out.push_str("SAS words:   <none (Blip transfer)>\n");
    } else {
        out.push_str(&format!(
            "Peer:        {} ({})\n",
            t.peer_name.as_deref().unwrap_or("<unnamed>"),
            t.peer
        ));
        out.push_str(&format!("Fingerprint: {}\n", t.peer_fingerprint));
        out.push_str(&format!("SAS words:   {}\n", t.sas));
        out.push_str(&format!(
            "Verified:    {}\n",
            if t.peer_verified {
                "YES (verified contact)"
            } else {
                "NO (UNVERIFIED — verify fingerprint or SAS words!)"
            }
        ));
    }
    out.push_str(&format!("Status:      {}\n", transfer_state(t)));
    if t.rate_limit.is_some() {
        out.push_str(&format!("Speed limit: {}\n", human_rate(t.rate_limit)));
    }
    if t.allow_metered {
        out.push_str("Mobile data: allowed for this transfer\n");
    }
    if let Some(ref msg) = t.message {
        out.push_str(&format!("Message:     {msg}\n"));
    }
    if !t.paths.is_empty() {
        let pdesc: Vec<String> = t
            .paths
            .iter()
            .map(|p| {
                let kind = if p.relayed { "relayed" } else { "direct" };
                format!("{kind} via {} ({})", p.transport, p.remote)
            })
            .collect();
        out.push_str(&format!("Paths:       {}\n", pdesc.join(", ")));
    }

    let base_dest = dest_override.or(t.dest_dir.as_deref());
    out.push_str("Files:\n");
    let mut selected_total: u64 = 0;
    let mut all_total: u64 = 0;
    let mut selected_count: usize = 0;
    for f in &t.files {
        all_total = all_total.saturating_add(f.size);
        let is_selected = only.map_or(f.accepted, |sel| sel.contains(&f.index));
        if is_selected {
            selected_total = selected_total.saturating_add(f.size);
            selected_count += 1;
        }
        let mark = if is_selected { "[x]" } else { "[ ]" };
        let mut dest_str = resolved_destination(f, base_dest);
        if f.priority != fileshare_core::store::FilePriority::Normal {
            dest_str.push_str(&format!("  (priority: {})", format!("{:?}", f.priority).to_lowercase()));
        }
        if let Some(why) = &f.failed {
            dest_str.push_str(&format!("\n      ! {why}"));
        }
        if f.root.is_empty() {
            out.push_str(&format!(
                "  {mark} [{idx}] {path}  ({hsize} / {bytes} B)\n      -> {dest}\n",
                idx = f.index,
                path = f.path,
                hsize = human_bytes(f.size),
                bytes = f.size,
                dest = dest_str,
            ));
        } else {
            out.push_str(&format!(
                "  {mark} [{idx}] {path}  ({hsize} / {bytes} B, blake3:{hash}…)\n      -> {dest}\n",
                idx = f.index,
                path = f.path,
                hsize = human_bytes(f.size),
                bytes = f.size,
                hash = hash_prefix(&f.root),
                dest = dest_str,
            ));
        }
    }
    out.push_str(&format!(
        "Total:       {} files ({} / {} B)",
        t.files.len(),
        human_bytes(all_total),
        all_total
    ));
    if only.is_some() {
        out.push_str(&format!(
            "  |  Selected: {} files ({} / {} B)",
            selected_count,
            human_bytes(selected_total),
            selected_total
        ));
    }
    out.push('\n');
    out
}

fn resolved_destination(f: &FileSummary, base_dest: Option<&Path>) -> String {
    if let Some(dir) = base_dest {
        if let Ok(joined) = safe_join(dir, &f.path) {
            return joined.display().to_string();
        }
    }
    f.destination
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| f.path.clone())
}

pub fn format_peers(peers: &[PeerEntry]) -> String {
    if peers.is_empty() {
        return "No known peers.\n".to_string();
    }
    let mut out = String::new();
    for p in peers {
        let id = p
            .peer
            .map(|id| id.to_string())
            .unwrap_or_else(|| "<unknown>".into());
        let fp = p
            .peer
            .map(|id| id.fingerprint())
            .unwrap_or_else(|| "----".into());
        let badge = if p.verified { "[verified]" } else { "[unverified]" };
        let auto = if p.auto_accept { " [auto-accept]" } else { "" };
        let name = p.name.as_deref().unwrap_or("<unnamed>");
        let addrs: Vec<&str> = p.addresses.iter().map(|a| a.as_str()).collect();
        out.push_str(&format!(
            "{name}  {fp}  {badge}{auto}\n  peer: {id}\n  addrs: {}\n",
            if addrs.is_empty() {
                "<none>".into()
            } else {
                addrs.join(", ")
            }
        ));
        if let Some(ref d) = p.dest_dir {
            out.push_str(&format!("  dest: {}\n", d.display()));
        }
    }
    out
}

pub fn format_nearby(records: &[PeerRecord]) -> String {
    if records.is_empty() {
        return "No nearby peers discovered.\n".to_string();
    }
    let mut out = String::new();
    for r in records {
        let addrs: Vec<&str> = r.addresses.iter().map(|a| a.as_str()).collect();
        out.push_str(&format!(
            "{}  {}  peer={}  addrs={}\n",
            r.name.as_deref().unwrap_or("<unnamed>"),
            r.peer.fingerprint(),
            r.peer,
            addrs.join(", ")
        ));
    }
    out
}

pub fn status_to_json(st: &StatusResult) -> serde_json::Value {
    serde_json::json!({
        "peer_id": st.peer_id.to_string(),
        "fingerprint": st.fingerprint,
        "name": st.name,
        "listen": st.listen,
        "discovery": st.discovery,
        "version": st.version,
    })
}

pub fn transfer_to_json(t: &TransferSummary) -> serde_json::Value {
    let mut v = serde_json::to_value(t).unwrap_or(serde_json::Value::Null);
    if let Some(obj) = v.as_object_mut() {
        obj.insert("id".into(), serde_json::Value::String(t.id.to_string()));
        obj.insert("peer".into(), serde_json::Value::String(t.peer.to_string()));
        if is_blip_transfer(t) {
            obj.insert("protocol".into(), serde_json::Value::String("blip".into()));
        }
    }
    v
}

pub fn format_blip_status(st: &BlipStatus) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Available:   {}\n",
        if st.available { "yes" } else { "no" }
    ));
    out.push_str(&format!("Level:       {}\n", st.level));
    out.push_str(&format!(
        "Logged in:   {}\n",
        if st.logged_in { "yes" } else { "no" }
    ));
    out.push_str(&format!(
        "Connected:   {}\n",
        if st.connected { "yes" } else { "no" }
    ));
    if let Some(ref email) = st.email {
        out.push_str(&format!("Email:       {email}\n"));
    }
    if let Some(ref uid) = st.user_id {
        out.push_str(&format!("User ID:     {uid}\n"));
    }
    if let Some(ref did) = st.device_id {
        out.push_str(&format!("Device ID:   {did}\n"));
    }
    if let Some(ref origin) = st.origin {
        out.push_str(&format!("Origin:      {origin}\n"));
    }
    if let Some(ref err) = st.last_error {
        out.push_str(&format!("Last error:  {err}\n"));
    }
    out
}

pub fn format_blip_devices(devices: &[BlipDeviceInfo]) -> String {
    if devices.is_empty() {
        return "No Blip devices found.\n".to_string();
    }
    let mut out = String::new();
    for d in devices {
        let name = if d.contact_name.is_empty() {
            "<unnamed>"
        } else {
            &d.contact_name
        };
        let status = if d.online { "online" } else { "offline" };
        let contact = if d.is_contact { " [contact]" } else { "" };
        out.push_str(&format!(
            "{name}  {}  [{status}]{contact}\n  device: {}  ({})\n",
            d.handle, d.device_name, d.address
        ));
    }
    out
}

pub fn peer_entry_to_json(p: &PeerEntry) -> serde_json::Value {
    let mut v = serde_json::to_value(p).unwrap_or(serde_json::Value::Null);
    if let Some(obj) = v.as_object_mut() {
        if let Some(peer) = p.peer {
            obj.insert("peer".into(), serde_json::Value::String(peer.to_string()));
            obj.insert(
                "fingerprint".into(),
                serde_json::Value::String(peer.fingerprint()),
            );
        }
    }
    v
}

pub fn peer_record_to_json(r: &PeerRecord) -> serde_json::Value {
    let mut v = serde_json::to_value(r).unwrap_or(serde_json::Value::Null);
    if let Some(obj) = v.as_object_mut() {
        obj.insert("peer".into(), serde_json::Value::String(r.peer.to_string()));
        obj.insert(
            "fingerprint".into(),
            serde_json::Value::String(r.peer.fingerprint()),
        );
    }
    v
}

pub fn render_qr_unicode(data: &str) -> Result<String, String> {
    let code = QrCode::new(data.as_bytes()).map_err(|e| format!("QR encode error: {e}"))?;
    Ok(code
        .render::<unicode::Dense1x2>()
        .dark_color(unicode::Dense1x2::Light)
        .light_color(unicode::Dense1x2::Dark)
        .quiet_zone(true)
        .build())
}

#[cfg(test)]
mod rate_tests {
    use super::parse_rate;

    #[test]
    fn parses_speeds() {
        assert_eq!(parse_rate("2MB/s"), Ok(Some(2_000_000)));
        assert_eq!(parse_rate("500k"), Ok(Some(500_000)));
        assert_eq!(parse_rate("1.5MiB"), Ok(Some(1_572_864)));
        assert_eq!(parse_rate("750000"), Ok(Some(750_000)));
        assert_eq!(parse_rate("10 kbps"), Ok(Some(10_000)));
        assert_eq!(parse_rate("off"), Ok(None));
        assert_eq!(parse_rate("0"), Ok(None));
        assert!(parse_rate("fast").is_err());
        assert!(parse_rate("3 parsecs").is_err());
    }
}
