//! Human-friendly formatting, offer rendering, and terminal QR codes.

use fileshare_core::{
    discovery::PeerRecord,
    engine::{FileSummary, TransferSummary},
    manifest::safe_join,
    store::{PeerEntry, Status},
    wire::Role,
};
use fileshare_ipc::{Group, GroupPerson, Known, Servers, StatusResult, Way};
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
    if let Some(Servers { set, connected }) = st.servers {
        let only = if set > 0 && connected == 0 {
            ": people on other networks may be out of reach"
        } else {
            ""
        };
        out.push_str(&format!(
            "Servers:     {connected} of {set} connected{only}\n"
        ));
    }
    if st.restart {
        out.push_str("Some settings only count once FileShare was started again.\n");
    }
    out
}

pub fn status_label(status: &Status, paused_local: bool, paused_remote: bool) -> String {
    let base = match status {
        Status::Offered => "Offered".to_string(),
        Status::AwaitingDecision => "AwaitingDecision".to_string(),
        Status::Active | Status::PartDone => "Active".to_string(),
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
            s.push_str(&format!(" [{}]", remote_pause_text(why, t)));
        }
    }
    if let Some(h) = t.preparing.as_ref().filter(|_| !t.paused_local) {
        s = format!(
            "Preparing [reading and hashing the files before offering them: {}]",
            hashing_text(h)
        );
    }
    if t.unheard && t.preparing.is_none() {
        s.push_str(" [they'll be asked when their device is online]");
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

/// Why it doesn't go on, unless that's only as either side paused it.
pub fn waits_for(t: &TransferSummary) -> Option<String> {
    let theirs = || Some(remote_pause_text(t.remote_pause?, t));
    let theirs = || theirs().filter(|_| t.paused_remote);
    t.paused_reason.clone().or_else(theirs)
}

/// `42% of 1.2 GiB, file 2 of 5: name`
pub fn hashing_text(h: &fileshare_core::engine::Hashing) -> String {
    if h.bytes_total == 0 && h.percent() == 0 {
        return "looking for the files".into();
    }
    let mut s = format!("{}% of {}", h.percent(), human_bytes(h.bytes_total));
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
fn remote_pause_text(why: fileshare_core::wire::PauseWhy, t: &TransferSummary) -> String {
    use fileshare_core::wire::{PauseWhy, Role};
    let who = t.peer_name.as_deref().unwrap_or("the other device");
    match why {
        PauseWhy::User => format!("paused on {who}"),
        PauseWhy::Metered => {
            format!("{who} is on a metered network (mobile data) and waits for Wi-Fi")
        }
        PauseWhy::CantSave if t.role == Role::Receiver => {
            format!("{who} can't read the files right now (a removed drive?); it continues once they fix it")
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
/// (no limit). As everywhere in FileShare, a MB is 1024 KB.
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
    let rate = crate::relay::parse_size(t);
    let rate = rate.map_err(|e| format!("{e} (try 2MB/s, 500k or off)"))?;
    Ok(Some(rate).filter(|&r| r > 0))
}

/// The other network a transfer goes over, when it isn't FileShare's own:
/// its name in output, and in a sentence.
fn foreign_protocol(t: &TransferSummary) -> Option<(&str, &str)> {
    let (scheme, _) = t.peer_fingerprint.split_once("://")?;
    Some(match scheme {
        "bluetooth" => (scheme, "Bluetooth"),
        module => (module, module),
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
            } else if t.stranger {
                "NO, and not one of your contacts: they may call themselves anything"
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
    if let Some(p) = &t.parts {
        out.push_str("  These are only the files it's at now.\n");
        for (path, why) in &p.which {
            out.push_str(&format!("  [FAILED: {why}] {path}\n"));
        }
        all_total = t.bytes_total;
    }
    out.push_str(&format!(
        "Total:       {} files ({} / {} B)",
        t.file_count(),
        human_bytes(all_total),
        all_total
    ));
    if let Some(p) = &t.parts {
        out.push_str(&format!("  |  There: {} files", p.done));
        if t.missing_count() > 0 {
            out.push_str(&format!("  |  Not sent: {} files", t.missing_count()));
        }
    }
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

/// Someone with every way to reach them, the one that's used first.
pub fn format_person(p: &Known) -> String {
    let way = |w: &Way| {
        let name = w.name.as_ref().map(|n| format!("{n}  "));
        let auto = if p.accepts && w.sure {
            "  [auto-accept]"
        } else {
            ""
        };
        format!("{}{}{auto}", name.unwrap_or_default(), w.to)
    };
    let ways: Vec<_> = p.ways.iter().map(way).collect();
    ways.join("\n    or: ")
}

pub fn format_group(g: &Group) -> String {
    let named = |p: &GroupPerson| p.name.clone().unwrap_or_else(|| p.to.clone());
    let whose = match &g.owner {
        None => "yours".into(),
        Some(who) => format!("by {}", named(who)),
    };
    let asks = match g.asks {
        true => format!("  [join it with `fsh groups join {:?}`]", g.name),
        false => String::new(),
    };
    let mut out = format!("{}  ({whose})  {}{asks}\n", g.name, g.to);
    for p in &g.people {
        let how = match p.shares {
            Some(true) => "passes on what's sent",
            _ if p.to.contains("://") => "only gets what's sent",
            Some(false) if p.left => "left: only gets what you send",
            Some(false) => "said no: only gets what you send",
            None if p.unheard => "hasn't heard of it yet",
            None => "hasn't answered yet",
        };
        out.push_str(&format!("    {}  {how}\n", named(p)));
    }
    out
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
        } else if p.is_stranger() {
            "[not a contact]"
        } else {
            "[unverified]"
        };
        let auto = if p.auto_accept { " [auto-accept]" } else { "" };
        let blocked = if p.blocked { " [blocked]" } else { "" };
        let name = p.name.as_deref().unwrap_or("<unnamed>");
        let addrs: Vec<&str> = p.addresses.iter().map(|a| a.as_str()).collect();
        out.push_str(&format!(
            "{name}  {fp}  {badge}{auto}{blocked}\n  peer: {id}\n  addrs: {}\n",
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

fn format_module_action(module: &str, a: &serde_json::Value) -> String {
    let text = |k: &str| a[k].as_str().unwrap_or("");
    let state = match (a["on"].as_bool(), a["busy"] == true) {
        (Some(true), _) => " (on)",
        (Some(false), _) => " (off)",
        (None, true) => " (now)",
        (None, false) => "",
    };
    let value = match (a["on"].is_boolean(), a["input"].is_object()) {
        (true, _) => " on|off",
        (_, true) => " TEXT",
        _ => "",
    };
    let title = format!("{}{state}", text("title"));
    format!("{title:<28} fsh module use {module} {}{value}", text("id"))
}

fn text(v: &serde_json::Value) -> String {
    v.as_str().unwrap_or("").to_string()
}

fn list(v: &serde_json::Value) -> Vec<serde_json::Value> {
    v.as_array().cloned().unwrap_or_default()
}

fn comma(v: &serde_json::Value) -> String {
    list(v).iter().map(text).collect::<Vec<_>>().join(", ")
}

/// It moves files or has something to show; the others just work.
fn is_used(module: &serde_json::Value) -> bool {
    module["type"] == "transfer" || module["built_in"] != true
}

/// `module.list`.
pub fn format_modules(all: &serde_json::Value) -> String {
    let (used, quiet): (Vec<_>, Vec<_>) = list(all).into_iter().partition(is_used);
    let mut out: String = used.iter().map(format_module).collect();
    out.push_str("Part of FileShare:\n");
    for m in quiet {
        let state = if m["on"] == true { "on" } else { "off" };
        let [id, name, kind] = ["id", "name", "type"].map(|k| text(&m[k]));
        out.push_str(&format!("  {id:<12} {name:<20} {kind:<10} {state}\n"));
    }
    out.push_str("`fsh module show ID` has the details.\n");
    out
}

/// Whether a module takes part in, or may use, a function.
fn in_use(m: &serde_json::Value, f: &serde_json::Value, limited: bool) -> bool {
    let any = |of: &str| {
        let has = list(&m[of]);
        let wants = list(&f[of]);
        wants.is_empty() || wants.iter().any(|w| has.contains(w))
    };
    any("capabilities") && (!limited || any("needs"))
}

/// A module of `module.list` with all that's known of it, going by
/// `module.interface`.
pub fn format_module_details(m: &serde_json::Value, interface: &serde_json::Value) -> String {
    let says = |of: &str, name: &serde_json::Value| {
        let all = list(&interface[of]);
        let found = all.iter().find(|x| x["name"] == *name);
        found.map(|x| text(&x["says"])).unwrap_or_default()
    };
    let each = |of: &'static str| {
        let named = |v: &serde_json::Value| format!("{}: {}", text(v), says(of, v));
        move |v| named(&v)
    };
    let mut rows = vec![("Type", vec![each("types")(m["type"].clone())])];
    let can = list(&m["capabilities"]);
    rows.push(("Can", can.into_iter().map(each("capabilities")).collect()));
    rows.push((
        "Interface",
        vec![format!(
            "version {}; this FileShare has version {}",
            text(&m["interface"]),
            text(&interface["version"])
        )],
    ));
    let built_in = m["built_in"] == true;
    rows.push(match (built_in, m["on"] == true) {
        (true, true) => ("From", vec!["part of FileShare, on".into()]),
        (true, false) => ("From", vec!["part of FileShare, off".into()]),
        (false, _) => ("From", vec!["added".into(), text(&m["homepage"])]),
    });
    let needs = list(&m["needs"]);
    let limited = !built_in || !needs.is_empty();
    if m["trusted"] == true {
        rows.push(("Allowed", vec!["everything, as you trust it fully".into()]));
    } else if limited {
        rows.push(("Allowed", needs.into_iter().map(each("needs")).collect()));
    }
    let limited = limited && m["trusted"] != true;
    rows.push(("Folders", list(&m["folders"]).iter().map(text).collect()));
    let uses = list(&m["uses"])
        .into_iter()
        .map(|u| match u["optional"] == true {
            true => format!("{}, if it's there", text(&u["id"])),
            false => text(&u["id"]),
        });
    rows.push(("Works with", uses.collect()));
    if m["always"] == false {
        rows.push(("Used", vec!["only when picked".into()]));
    }
    if m["helper"].is_object() {
        let there = match m["helper"]["installed"] == true {
            true => "set up",
            false => "not set up",
        };
        let more = ["says", "script", "note"].map(|k| text(&m["helper"][k]));
        rows.push(("Helper", [vec![there.into()], more.into()].concat()));
    }
    if is_used(m) {
        let of = |who: &'static str| {
            let functions = list(&interface["functions"]).into_iter();
            let its_own = |f: &serde_json::Value| f["of"] == "module" || f["of"] == "chunks";
            let functions = functions.filter(move |f| its_own(f) == (who == "module"));
            let its = functions.filter(|f| in_use(m, f, limited));
            let names: Vec<_> = its.map(|f| text(&f["name"])).collect();
            vec![names.join(", ")]
        };
        rows.push(("Answers", of("module")));
        if limited {
            rows.push(("May ask for", of("fileshare")));
        }
    }
    let [id, name, version, description] =
        ["id", "name", "version", "description"].map(|k| text(&m[k]));
    let mut out = format!("{id}: {name} {version}\n  {description}\n");
    for (title, lines) in rows {
        let mut title = title;
        for line in lines.iter().filter(|l| !l.is_empty()) {
            out.push_str(&format!("  {title:<12} {line}\n"));
            title = "";
        }
    }
    out
}

/// `module.interface`.
pub fn format_interface(i: &serde_json::Value) -> String {
    let mut out = format!("Interface for modules, version {}\n", text(&i["version"]));
    for (title, of) in [
        ("Types", "types"),
        ("Capabilities", "capabilities"),
        ("Permissions", "needs"),
    ] {
        out.push_str(&format!("\n{title}\n"));
        for x in list(&i[of]) {
            out.push_str(&format!(
                "  {:<18} {}\n",
                text(&x["name"]),
                text(&x["says"])
            ));
        }
    }
    for (title, of) in [
        ("FileShare asks a module", "module"),
        ("FileShare has a module do with chunks", "chunks"),
        ("A module asks FileShare", "fileshare"),
        ("A module opens", "open"),
        ("A module calls", "crypto"),
    ] {
        out.push_str(&format!("\n{title}\n"));
        for f in list(&i["functions"]).iter().filter(|f| f["of"] == of) {
            let [name, params, result, says] =
                ["name", "params", "result", "says"].map(|k| text(&f[k]));
            let only = match [&f["capabilities"], &f["needs"]].map(comma) {
                [can, _] if !can.is_empty() => format!(" [can {can}]"),
                [_, needs] if !needs.is_empty() => format!(" [allowed {needs}]"),
                _ => String::new(),
            };
            out.push_str(&format!(
                "  {name}: {params} -> {result}{only}\n      {says}\n"
            ));
            if let Some(instead) = f["deprecated"].as_str() {
                out.push_str(&format!("      Going away. Instead: {instead}\n"));
            }
        }
    }
    out
}

/// A module of `module.list`: what it is and what it shows.
pub fn format_module(p: &serde_json::Value) -> String {
    let id = text(&p["id"]);
    let [name, version, kind] = ["name", "version", "type"].map(|k| text(&p[k]));
    let mut out = format!("{id}: {name} {version}, {kind}\n");
    if let Some(newer) = p["newer"].as_str() {
        let from = text(&p["from"]);
        out.push_str(&format!(
            "  Version {newer} wants more: fsh module install {from}\n"
        ));
    }
    let view = &p["view"];
    for line in [&view["problem"], &view["note"]] {
        if let Some(line) = line.as_str() {
            out.push_str(&format!("  {line}\n"));
        }
    }
    for who in list(&view["people"]) {
        let name = match who["online"] == true {
            true => format!("{} (online)", text(&who["name"])),
            false => text(&who["name"]),
        };
        out.push_str(&format!(
            "  {name:<28} fsh send FILE --to {:?}\n",
            text(&who["to"])
        ));
        for a in list(&who["actions"]) {
            out.push_str(&format!("    {}\n", format_module_action(&id, &a)));
        }
    }
    for a in list(&view["actions"]) {
        out.push_str(&format!("  {}\n", format_module_action(&id, &a)));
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
    use super::{human_bytes, parse_rate};

    #[test]
    fn parses_speeds() {
        // The same that's shown then.
        for shown in ["2.00 MiB/s", "500.00 KiB/s"] {
            let rate = parse_rate(shown).unwrap();
            assert_eq!(format!("{}/s", human_bytes(rate.unwrap())), shown);
        }
        assert_eq!(parse_rate("2MB/s"), Ok(Some(2 << 20)));
        assert_eq!(parse_rate("500k"), Ok(Some(500 << 10)));
        assert_eq!(parse_rate("1.5MiB"), Ok(Some(1_572_864)));
        assert_eq!(parse_rate("750000"), Ok(Some(750_000)));
        assert_eq!(parse_rate("10 kbps"), Ok(Some(10 << 10)));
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
        let empty = |files_done| Hashing {
            bytes_done: 0,
            bytes_total: 0,
            files_done,
            files_total: 1,
            current: None,
        };
        assert_eq!(hashing_text(&empty(0)), "looking for the files");
        assert_eq!(hashing_text(&empty(1)), "100% of 0 B");
    }
}
