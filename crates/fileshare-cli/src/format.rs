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
    let mut s = status_label(
        &t.status,
        t.paused_local,
        t.paused_remote && t.remote_pause.is_none(),
    );
    if t.status.is_terminal() {
        return s;
    }
    if t.paused_remote {
        if let Some(why) = t.remote_pause {
            s.push_str(&format!(
                " [{}]",
                remote_pause_text(why, t.peer_name.as_deref())
            ));
        }
    }
    if let Some(h) = &t.preparing {
        s = format!(
            "Preparing [reading and hashing the files before offering them: {}]",
            hashing_text(h)
        );
    }
    if t.waiting_for_unmetered {
        s.push_str(" [waiting for an unmetered network: `fsh use-metered` to continue anyway]");
    }
    if let Some(h) = &t.checking_progress {
        s.push_str(&format!(
            " [checking data from before the restart: {}]",
            hashing_text(h)
        ));
    } else if t.checking {
        s.push_str(" [checking data from before the restart]");
    }
    if let Some(r) = &t.paused_reason {
        s.push_str(&format!(" — {r}"));
    }
    s
}

/// `42% of 1.2 GiB, file 2 of 5: name`
pub fn hashing_text(h: &fileshare_core::engine::Hashing) -> String {
    let pct = if h.bytes_total == 0 {
        100.0
    } else {
        h.bytes_done as f64 * 100.0 / h.bytes_total as f64
    };
    let mut s = format!("{pct:.0}% of {}", human_bytes(h.bytes_total));
    if h.files_total > 1 {
        s.push_str(&format!(
            ", file {} of {}",
            (h.files_done + 1).min(h.files_total),
            h.files_total
        ));
    }
    if let Some(c) = &h.current {
        s.push_str(&format!(": {c}"));
    }
    s
}

/// Rates per second from activity samples: now, average, peak, and a
/// sparkline at most `width` wide.
fn activity_row(label: &str, per_sec: &[u64], total: u64, width: usize) -> String {
    let now = per_sec.last().copied().unwrap_or(0);
    let avg = if per_sec.is_empty() {
        0
    } else {
        per_sec.iter().sum::<u64>() / per_sec.len() as u64
    };
    let peak = per_sec.iter().copied().max().unwrap_or(0);
    format!(
        "{label:<11}{:>14}{:>14}{:>14}{:>12}  {}\n",
        format!("{}/s", human_bytes(now)),
        format!("{}/s", human_bytes(avg)),
        format!("{}/s", human_bytes(peak)),
        human_bytes(total),
        sparkline(per_sec, width),
    )
}

/// One character per column, each the busiest second it covers.
pub fn sparkline(values: &[u64], width: usize) -> String {
    const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    if values.is_empty() || width == 0 {
        return String::new();
    }
    let cols = width.min(values.len());
    let per = values.len().div_ceil(cols);
    let buckets: Vec<u64> = values
        .chunks(per)
        .map(|c| c.iter().copied().max().unwrap_or(0))
        .collect();
    let max = buckets.iter().copied().max().unwrap_or(0);
    buckets
        .iter()
        .map(|&v| {
            if v == 0 || max == 0 {
                ' '
            } else {
                BARS[((v as f64 / max as f64) * 7.0).round() as usize]
            }
        })
        .collect()
}

/// The activity monitor as text.
pub fn format_activity(s: &fileshare_core::engine::activity::ActivitySnapshot) -> String {
    let secs = s.per_second.len();
    let pick = |f: fn(&fileshare_core::engine::activity::ActivitySample) -> u64| {
        s.per_second.iter().map(f).collect::<Vec<u64>>()
    };
    let mut out = format!(
        "{:<11}{:>14}{:>14}{:>14}{:>12}  last {secs}s\n",
        "",
        "now",
        format!("avg {secs}s"),
        "peak",
        "total"
    );
    out.push_str(&activity_row(
        "Download",
        &pick(|v| v.net_in),
        s.totals.net_in,
        60,
    ));
    out.push_str(&activity_row(
        "Upload",
        &pick(|v| v.net_out),
        s.totals.net_out,
        60,
    ));
    out.push_str(&activity_row(
        "Disk write",
        &pick(|v| v.disk_write),
        s.totals.disk_write,
        60,
    ));
    out.push_str(&activity_row(
        "Disk read",
        &pick(|v| v.disk_read),
        s.totals.disk_read,
        60,
    ));
    out
}

/// Why the other device holds a transfer, in words.
pub fn remote_pause_text(why: fileshare_core::wire::PauseWhy, peer: Option<&str>) -> String {
    use fileshare_core::wire::PauseWhy;
    let who = peer.unwrap_or("the other device");
    match why {
        PauseWhy::User => format!("paused on {who}"),
        PauseWhy::Metered => {
            format!("{who} is on a metered network (mobile data) and waits for Wi-Fi")
        }
        PauseWhy::CantSave => {
            format!("{who} can't save the files right now (disk full or folder not writable); it continues once they fix it")
        }
        PauseWhy::Failed => format!("it failed on {who}; it continues if they retry it there"),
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
    let t = t
        .strip_suffix("/s")
        .or_else(|| t.strip_suffix("ps"))
        .unwrap_or(&t)
        .trim();
    if matches!(t, "off" | "none" | "unlimited" | "0" | "") {
        return Ok(None);
    }
    let split = t
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(t.len());
    let (num, unit) = t.split_at(split);
    let n: f64 = num
        .parse()
        .map_err(|_| format!("not a speed: {s:?} (try 2MB/s, 500k or off)"))?;
    let mult: f64 = match unit.trim() {
        "" | "b" => 1.0,
        "k" | "kb" => 1e3,
        "kib" => 1024.0,
        "m" | "mb" => 1e6,
        "mib" => 1024.0 * 1024.0,
        "g" | "gb" => 1e9,
        "gib" => 1024.0 * 1024.0 * 1024.0,
        other => {
            return Err(format!(
                "unknown unit {other:?} in {s:?} (use k, MB, MiB ...)"
            ))
        }
    };
    let bytes = (n * mult).round();
    if bytes < 1.0 {
        return Ok(None);
    }
    Ok(Some(bytes as u64))
}

/// The other network a transfer goes over, when it isn't FileShare's own:
/// its name in output, and in a sentence.
fn foreign_protocol(t: &TransferSummary) -> Option<(&str, &str)> {
    let (scheme, _) = t.peer_fingerprint.split_once("://")?;
    Some(match scheme {
        "blip" => (scheme, "Blip"),
        "bluetooth" => (scheme, "Bluetooth"),
        plugin => (plugin, plugin),
    })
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
    let foreign = foreign_protocol(t);
    let paths = if t.paths.is_empty() {
        if let Some((protocol, _)) = foreign {
            protocol.to_string()
        } else if t.preparing.is_some() {
            "hashing".to_string()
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
        match foreign {
            Some((protocol, _)) => format!("{protocol}:{joined}"),
            None => joined,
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
    let role = match t.role {
        Role::Sender => "Outbound Offer",
        Role::Receiver => "Incoming Offer",
    };
    out.push_str(&format!("=== {role}: {} ===\n", t.id));
    if let Some((protocol, name)) = foreign_protocol(t) {
        out.push_str(&format!("Protocol:    {protocol}\n"));
        out.push_str(&format!(
            "Peer:        {}\n",
            t.peer_name.as_deref().unwrap_or("<unnamed>")
        ));
        out.push_str(&format!(
            "{:<12} {}\n",
            format!("{name} Peer:"),
            t.peer_fingerprint
        ));
        out.push_str(&format!("SAS words:   <none ({name} transfer)>\n"));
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
                let from = p.via.iter().map(|i| format!(" from {i}"));
                let from: String = from.collect();
                format!("{kind} via {}{from} ({})", p.transport, p.remote)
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
            dest_str.push_str(&format!(
                "  (priority: {})",
                format!("{:?}", f.priority).to_lowercase()
            ));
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
        let badge = if p.verified {
            "[verified]"
        } else {
            "[unverified]"
        };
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
        if let Some((protocol, _)) = foreign_protocol(t) {
            obj.insert(
                "protocol".into(),
                serde_json::Value::String(protocol.into()),
            );
        }
    }
    v
}

/// `bluetooth.status`, for people to read.
pub fn format_bluetooth_status(v: &serde_json::Value) -> String {
    let text = |k: &str| v.get(k).and_then(|x| x.as_str()).map(str::to_string);
    let yes = |k: &str| v.get(k).and_then(|x| x.as_bool()).unwrap_or(false);
    let state = |on: bool, problem: Option<String>| match (on, problem) {
        (true, _) => "on".to_string(),
        (false, Some(p)) => format!("off ({p})"),
        (false, None) => "off".to_string(),
    };
    let mut out = String::new();
    let adapter = v.get("adapter").filter(|a| !a.is_null());
    out.push_str(&format!(
        "Adapter:     {}\n",
        match adapter {
            Some(a) => format!(
                "{} {}{}",
                a.get("name")
                    .and_then(|x| x.as_str())
                    .unwrap_or("<unnamed>"),
                a.get("address").and_then(|x| x.as_str()).unwrap_or(""),
                if a.get("powered").and_then(|x| x.as_bool()) == Some(true) {
                    ""
                } else {
                    " (off)"
                }
            ),
            None => "none".to_string(),
        }
    ));
    if yes("files") {
        out.push_str(&format!(
            "Receiving:   {}\n",
            state(yes("receiving"), text("receive_problem"))
        ));
    } else {
        out.push_str("Files:       not over Bluetooth on this platform\n");
    }
    if yes("discovery") {
        out.push_str(&format!(
            "LE discovery: {}\n",
            state(yes("discovering"), text("discovery_problem"))
        ));
    }
    out
}

/// A plugin of `plugin.list`: what it is and what it shows.
pub fn format_plugin(p: &serde_json::Value) -> String {
    let text = |v: &serde_json::Value| v.as_str().unwrap_or("").to_string();
    let list = |v: &serde_json::Value| v.as_array().cloned().unwrap_or_default();
    let id = text(&p["id"]);
    let mut out = format!("{id}: {} {}\n", text(&p["name"]), text(&p["version"]));
    let view = &p["view"];
    for line in [&view["problem"], &view["note"]] {
        if let Some(line) = line.as_str() {
            out.push_str(&format!("  {line}\n"));
        }
    }
    for who in list(&view["people"]) {
        let name = text(&who["name"]);
        out.push_str(&format!(
            "  {name:<28} fsh send FILE --to {:?}\n",
            text(&who["to"])
        ));
    }
    for a in list(&view["actions"]) {
        let state = match (a["on"].as_bool(), a["busy"] == true) {
            (Some(true), _) => " (on)",
            (Some(false), _) => " (off)",
            (None, true) => " (now)",
            (None, false) => "",
        };
        let title = format!("{}{state}", text(&a["title"]));
        let switch = if a["on"].is_boolean() { " on|off" } else { "" };
        out.push_str(&format!(
            "  {title:<28} fsh plugin use {id} {}{switch}\n",
            text(&a["id"])
        ));
    }
    out
}

/// `bluetooth.devices`, one per line.
pub fn format_bluetooth_devices(v: &serde_json::Value) -> String {
    let list = v.as_array().cloned().unwrap_or_default();
    if list.is_empty() {
        return "No devices that take files over Bluetooth found. --scan also looks for unpaired ones (make them visible first).\n".to_string();
    }
    let mut out = String::new();
    for d in list {
        let s = |k: &str| d.get(k).and_then(|x| x.as_str()).unwrap_or("");
        let paired = d.get("paired").and_then(|x| x.as_bool()) == Some(true);
        out.push_str(&format!(
            "bluetooth://{}  {:24}  {}{}{}\n",
            s("address"),
            if s("name").is_empty() {
                "<unnamed>"
            } else {
                s("name")
            },
            if s("kind").is_empty() {
                "device"
            } else {
                s("kind")
            },
            if paired { ", paired" } else { "" },
            match s("peer") {
                "" => String::new(),
                peer => format!(", runs FileShare (faster: --to {peer})"),
            }
        ));
    }
    out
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

#[cfg(test)]
mod activity_tests {
    use super::*;
    use fileshare_core::engine::{
        activity::{ActivitySample, ActivitySnapshot},
        Hashing,
    };

    #[test]
    fn sparkline_scales_to_the_peak_and_squeezes_to_width() {
        assert_eq!(sparkline(&[0, 1, 2, 4, 8], 5), " ▂▃▅█");
        // 120 seconds into 60 columns: each column is the busiest of two.
        let v: Vec<u64> = (0..120).map(|i| if i == 119 { 10 } else { 0 }).collect();
        let s = sparkline(&v, 60);
        assert_eq!(s.chars().count(), 60);
        assert!(s.ends_with('█') && s.trim_end_matches('█').trim().is_empty());
        assert_eq!(sparkline(&[], 10), "");
    }

    #[test]
    fn activity_shows_now_average_peak_and_total() {
        let mut per_second = vec![ActivitySample::default(); 4];
        per_second[1].net_in = 4096;
        per_second[3].net_in = 2048;
        let snap = ActivitySnapshot {
            per_second,
            totals: ActivitySample {
                net_in: 9999,
                ..Default::default()
            },
            uptime_secs: 4,
        };
        let text = format_activity(&snap);
        let down = text.lines().find(|l| l.starts_with("Download")).unwrap();
        // now 2 KiB/s, average 1.5 KiB/s, peak 4 KiB/s.
        assert!(
            down.contains("2.00 KiB/s")
                && down.contains("1.50 KiB/s")
                && down.contains("4.00 KiB/s"),
            "{down}"
        );
        assert!(text.contains("Disk write") && text.contains("last 4s"));
    }

    #[test]
    fn hashing_progress_reads_naturally() {
        let h = Hashing {
            bytes_done: 50,
            bytes_total: 200,
            files_done: 1,
            files_total: 3,
            current: Some("b.mov".into()),
        };
        assert_eq!(hashing_text(&h), "25% of 200 B, file 2 of 3: b.mov");
        let one = Hashing {
            bytes_done: 0,
            bytes_total: 0,
            files_done: 0,
            files_total: 1,
            current: None,
        };
        assert_eq!(hashing_text(&one), "100% of 0 B");
    }
}
