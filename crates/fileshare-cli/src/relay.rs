//! `fsh relay`: relay passes and relay usage.

use crate::format::human_bytes;
use clap::{Args, Subcommand};
use fileshare_core::{id::PeerId, store::now_secs};
use fileshare_ipc::Backend;
use serde_json::{json, Value};
use std::sync::Arc;

#[derive(Debug, Args)]
pub struct RelayCmd {
    #[command(subcommand)]
    pub sub: RelaySub,
}

#[derive(Debug, Subcommand)]
pub enum RelaySub {
    /// Show relay passes and this device's standing on each server.
    Status,
    /// List configured and discovered relays with RTT, health, groups, and stars.
    List,
    /// Discover relays via Mainline DHT, Nostr, LAN, and verified contacts.
    Discover,
    /// Prefer a relay when multiple relays are available.
    Star { url: String },
    /// Remove preferred status from a relay.
    Unstar { url: String },
    /// Add a peer relay (`ws(s)|quic://host:port[/path][#<peer>]`).
    Add { spec: String },
    /// Remove a configured peer relay.
    Remove { url: String },
    /// Show or set subscribed operator relay groups.
    Groups {
        /// Replace subscribed groups (comma-separated or repeated).
        #[arg(long, value_delimiter = ',')]
        set: Option<Vec<String>>,
    },
    /// Manage relay passes.
    Pass(PassCmd),
}

#[derive(Debug, Args)]
pub struct PassCmd {
    #[command(subcommand)]
    pub sub: PassSub,
}

#[derive(Debug, Subcommand)]
pub enum PassSub {
    /// Sign a pass that lets <PEER> (or anyone with --common) use relays trusting you.
    Issue {
        /// Device id of the peer receiving the pass (omit with --common).
        peer: Option<PeerId>,
        /// Issue an fsrp2 common pass usable by any peer.
        #[arg(long)]
        common: bool,
        /// Restrict an fsrp2 pass to relays advertising this operator group.
        #[arg(long)]
        group: Option<String>,
        /// Validity in days.
        #[arg(long, default_value_t = 30)]
        days: u64,
        /// Only valid on the relay with this id (default: any relay trusting you).
        #[arg(long)]
        relay: Option<PeerId>,
        /// Bandwidth, e.g. 10MiB (per second).
        #[arg(long, value_parser = parse_size)]
        rate: Option<u64>,
        /// Relayed bytes per day, e.g. 5GiB. 0 = unlimited.
        #[arg(long, value_parser = parse_size)]
        daily: Option<u64>,
        /// Relayed bytes per calendar month.
        #[arg(long, value_parser = parse_size)]
        monthly: Option<u64>,
        /// Concurrent relay channels.
        #[arg(long)]
        channels: Option<u32>,
        /// Note shown to the relay owner, e.g. a group name.
        #[arg(long)]
        label: Option<String>,
    },
    /// Store a pass someone issued to this device and start using it.
    Add { pass: String },
    /// List stored passes.
    List,
    /// Remove a stored pass by its number in `fsh relay pass list`.
    Remove { index: usize },
}

/// Parse `1024`, `500K`, `10MiB`, `5GB`, `1.5G` (binary units).
pub fn parse_size(s: &str) -> Result<u64, String> {
    let t = s.trim();
    let split = t
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(t.len());
    let (num, unit) = t.split_at(split);
    let n: f64 = num.parse().map_err(|_| format!("invalid size {s:?}"))?;
    let mult: u64 = match unit.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kb" | "kib" => 1 << 10,
        "m" | "mb" | "mib" => 1 << 20,
        "g" | "gb" | "gib" => 1 << 30,
        "t" | "tb" | "tib" => 1 << 40,
        u => return Err(format!("unknown size unit {u:?}")),
    };
    if !n.is_finite() || n < 0.0 {
        return Err(format!("invalid size {s:?}"));
    }
    Ok((n * mult as f64).round() as u64)
}

fn print_json(v: &Value) -> Result<(), String> {
    println!(
        "{}",
        serde_json::to_string_pretty(v).map_err(|e| e.to_string())?
    );
    Ok(())
}

fn when(ts: u64) -> String {
    let now = now_secs();
    if ts <= now {
        return "expired".into();
    }
    let d = ts - now;
    match d {
        0..=3_599 => format!("in {} min", d.div_ceil(60)),
        3_600..=172_799 => format!("in {} h", d.div_ceil(3_600)),
        _ => format!("in {} days", d.div_ceil(86_400)),
    }
}

fn limit(v: &Value) -> Option<String> {
    v.as_u64().map(|n| {
        if n == 0 {
            "unlimited".into()
        } else {
            human_bytes(n)
        }
    })
}

fn pass_line(p: &Value) -> String {
    let mut s = format!(
        "#{}  issuer {}  expires {}",
        p["index"],
        p["issuer_fingerprint"].as_str().unwrap_or("?"),
        when(p["not_after"].as_u64().unwrap_or(0)),
    );
    if p["common"] == json!(true) {
        s += "  [common]";
    }
    if let Some(g) = p["group"].as_str() {
        s += &format!("  group:{g}");
    }
    if let Some(l) = p["label"].as_str() {
        s += &format!("  \"{l}\"");
    }
    if let Some(r) = p["relay"].as_str() {
        s += &format!("  relay {}", &r[..r.len().min(12)]);
    }
    for (k, name) in [
        ("bytes_per_sec", "rate"),
        ("daily_bytes", "daily"),
        ("monthly_bytes", "monthly"),
    ] {
        if let Some(v) = limit(&p[k]) {
            s += &format!(
                "  {name} {v}{}",
                if k == "bytes_per_sec" { "/s" } else { "" }
            );
        }
    }
    s
}

async fn call(b: &Arc<dyn Backend>, method: &str, params: Value) -> Result<Value, String> {
    b.call_ext(method, params).await.map_err(|e| e.to_string())
}

pub async fn handle_relay(b: Arc<dyn Backend>, cmd: RelayCmd, json: bool) -> Result<(), String> {
    match cmd.sub {
        RelaySub::Status => {
            let st = call(&b, "relay.status", json!({})).await?;
            if json {
                return print_json(&st);
            }
            println!("Device: {}", st["device"].as_str().unwrap_or("?"));
            let passes = st["passes"].as_array().cloned().unwrap_or_default();
            if passes.is_empty() {
                println!("Passes: none");
            } else {
                println!("Passes:");
                for p in &passes {
                    println!("  {}", pass_line(p));
                }
            }
            let sv = &st["serving"];
            if sv.is_object() {
                let mode = sv["mode"].as_str().unwrap_or("off");
                if mode == "off" {
                    println!("Serving as a relay: off");
                } else {
                    println!(
                        "Serving as a relay: {mode}, listening on {}",
                        sv["listening"].as_str().unwrap_or("-")
                    );
                    if let Some(e) = sv["error"].as_str() {
                        println!("  error: {e}");
                    }
                    match sv["reachable"].as_bool() {
                        Some(true) => println!("  reachable from the internet"),
                        Some(false) => println!("  not reachable from the rendezvous server (forward the port, or set relay.public_url)"),
                        None => println!("  reachability not checked yet"),
                    }
                    if let Some(u) = sv["share"].as_str() {
                        println!("  others use it with: relay.use_relays = [\"{u}\"]");
                    }
                    if sv["advertised"] == json!(true) {
                        println!("  listed in the public relay directory");
                    }
                }
                for u in sv["using"].as_array().cloned().unwrap_or_default() {
                    println!("Using directory relay: {}", u.as_str().unwrap_or("?"));
                }
            }
            for s in st["servers"].as_array().cloned().unwrap_or_default() {
                println!();
                println!(
                    "{}  ({})",
                    s["url"].as_str().unwrap_or("?"),
                    s["access"].as_str().unwrap_or("open")
                );
                if s["connected"] != json!(true) {
                    println!("  not connected");
                    continue;
                }
                if let Some(e) = s["error"].as_str() {
                    println!("  usage unavailable: {e}");
                    continue;
                }
                let u = &s["usage"];
                println!(
                    "  {}",
                    if u["authorized"] == json!(true) {
                        "authorized to relay"
                    } else {
                        "not authorized (reachable only through authorized peers)"
                    }
                );
                println!(
                    "  rate {}/s, {} channels",
                    human_bytes(u["bytes_per_sec"].as_u64().unwrap_or(0)),
                    u["max_channels"]
                );
                let used = |k: &str, l: &str| {
                    let n = human_bytes(u[k].as_u64().unwrap_or(0));
                    match u[l].as_u64() {
                        Some(l) => format!("{n} of {}", human_bytes(l)),
                        None => format!("{n} (no limit)"),
                    }
                };
                println!(
                    "  today {}, this month {}",
                    used("day_bytes", "day_limit"),
                    used("month_bytes", "month_limit")
                );
                if let Some(e) = u["pass_expires"].as_u64() {
                    println!("  pass expires {}", when(e));
                }
            }
            Ok(())
        }
        RelaySub::List => {
            let res = call(&b, "relay.list", json!({})).await?;
            if json {
                return print_json(&res);
            }
            let groups = res["groups"].as_array().cloned().unwrap_or_default();
            if !groups.is_empty() {
                let gstr: Vec<_> = groups.iter().filter_map(|v| v.as_str()).collect();
                println!("Subscribed groups: {}", gstr.join(", "));
            }
            let relays = res["relays"].as_array().cloned().unwrap_or_default();
            if relays.is_empty() {
                println!("No relays found.");
                return Ok(());
            }
            for r in relays {
                let star = if r["starred"] == json!(true) {
                    "★"
                } else {
                    " "
                };
                let state = if r["quarantined"] == json!(true) {
                    "quarantined"
                } else if r["connected"] == json!(true) {
                    "connected"
                } else {
                    "idle"
                };
                let rtt = r["ewma_rtt_ms"]
                    .as_u64()
                    .map(|ms| format!("{ms}ms"))
                    .unwrap_or_else(|| "—".into());
                let access = r["access"].as_str().unwrap_or("open");
                let source = r["source"].as_str().unwrap_or("?");
                let gs: Vec<_> = r["groups"]
                    .as_array()
                    .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect())
                    .unwrap_or_default();
                let group_str = if gs.is_empty() {
                    "".into()
                } else {
                    format!("  groups:[{}]", gs.join(","))
                };
                println!(
                    "{star} {}  {state}  rtt:{rtt}  access:{access}  src:{source}{group_str}",
                    r["url"].as_str().unwrap_or("?")
                );
            }
            Ok(())
        }
        RelaySub::Discover => {
            let res = call(&b, "relay.discover", json!({})).await?;
            if json {
                return print_json(&res);
            }
            let list = res["discovered"].as_array().cloned().unwrap_or_default();
            println!("Discovered {} relay(s):", list.len());
            for d in list {
                let gs: Vec<_> = d["groups"]
                    .as_array()
                    .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect())
                    .unwrap_or_default();
                println!(
                    "  {}  access:{}  src:{}{}",
                    d["url"].as_str().unwrap_or("?"),
                    d["access"].as_str().unwrap_or("?"),
                    d["source"].as_str().unwrap_or("?"),
                    if gs.is_empty() {
                        "".into()
                    } else {
                        format!("  groups:[{}]", gs.join(","))
                    }
                );
            }
            Ok(())
        }
        RelaySub::Star { url } => {
            let res = call(&b, "relay.star", json!({ "url": url, "starred": true })).await?;
            if json {
                return print_json(&res);
            }
            println!("Starred {}", res["url"].as_str().unwrap_or(&url));
            Ok(())
        }
        RelaySub::Unstar { url } => {
            let res = call(&b, "relay.star", json!({ "url": url, "starred": false })).await?;
            if json {
                return print_json(&res);
            }
            println!("Unstarred {}", res["url"].as_str().unwrap_or(&url));
            Ok(())
        }
        RelaySub::Add { spec } => {
            let res = call(&b, "relay.add", json!({ "spec": spec })).await?;
            if json {
                return print_json(&res);
            }
            println!("Added relay {}", res["spec"].as_str().unwrap_or(&spec));
            Ok(())
        }
        RelaySub::Remove { url } => {
            let res = call(&b, "relay.remove", json!({ "url": url })).await?;
            if json {
                return print_json(&res);
            }
            println!("Removed: {}", res["removed"].as_bool().unwrap_or(false));
            Ok(())
        }
        RelaySub::Groups { set } => {
            if let Some(groups) = set {
                let res = call(&b, "relay.groups.set", json!({ "groups": groups })).await?;
                if json {
                    return print_json(&res);
                }
                let gs: Vec<_> = res["groups"]
                    .as_array()
                    .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect())
                    .unwrap_or_default();
                println!(
                    "Subscribed relay groups: {}",
                    if gs.is_empty() {
                        "(none)".to_string()
                    } else {
                        gs.join(", ")
                    }
                );
                Ok(())
            } else {
                let res = call(&b, "relay.list", json!({})).await?;
                if json {
                    return print_json(&res["groups"]);
                }
                let gs: Vec<_> = res["groups"]
                    .as_array()
                    .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect())
                    .unwrap_or_default();
                println!(
                    "Subscribed relay groups: {}",
                    if gs.is_empty() {
                        "(none)".to_string()
                    } else {
                        gs.join(", ")
                    }
                );
                Ok(())
            }
        }
        RelaySub::Pass(PassCmd { sub }) => match sub {
            PassSub::Issue {
                peer,
                common,
                group,
                days,
                relay,
                rate,
                daily,
                monthly,
                channels,
                label,
            } => {
                if !common && peer.is_none() {
                    return Err("specify <PEER> or pass --common".into());
                }
                let r = call(
                    &b,
                    "relay.pass.issue",
                    json!({
                        "subject": if common { None } else { peer },
                        "common": common,
                        "group": group,
                        "days": days,
                        "relay": relay,
                        "bytes_per_sec": rate,
                        "daily_bytes": daily,
                        "monthly_bytes": monthly,
                        "max_channels": channels,
                        "label": label,
                    }),
                )
                .await?;
                if json {
                    return print_json(&r);
                }
                let pass = r["pass"].as_str().unwrap_or_default();
                match (common, peer, r["info"]["group"].as_str()) {
                    (true, _, Some(g)) => {
                        eprintln!("Common relay pass for group \"{g}\", valid {days} days.")
                    }
                    (true, _, None) => {
                        eprintln!("Common relay pass (any peer), valid {days} days.")
                    }
                    (false, Some(p), Some(g)) => {
                        eprintln!("Relay pass for {p} in group \"{g}\", valid {days} days.")
                    }
                    (false, Some(p), None) => eprintln!("Relay pass for {p}, valid {days} days."),
                    _ => {}
                }
                eprintln!("They add it with: fsh relay pass add <pass>");
                eprintln!("Relays accept it once their owner trusts this device as an issuer:");
                eprintln!(
                    "  trusted_issuers = [\"{}\"]",
                    r["info"]["issuer"].as_str().unwrap_or("?")
                );
                println!("{pass}");
                Ok(())
            }
            PassSub::Add { pass } => {
                let r = call(&b, "relay.pass.add", json!({ "pass": pass.trim() })).await?;
                if json {
                    return print_json(&r);
                }
                println!("Added: {}", pass_line(&r));
                Ok(())
            }
            PassSub::List => {
                let st = call(&b, "relay.status", json!({})).await?;
                if json {
                    return print_json(&st["passes"]);
                }
                let passes = st["passes"].as_array().cloned().unwrap_or_default();
                if passes.is_empty() {
                    println!("No relay passes.");
                }
                for p in &passes {
                    println!("{}", pass_line(p));
                }
                Ok(())
            }
            PassSub::Remove { index } => {
                let r = call(&b, "relay.pass.remove", json!({ "index": index })).await?;
                if json {
                    return print_json(&r);
                }
                println!("Removed: {}", pass_line(&r));
                Ok(())
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::parse_size;

    #[test]
    fn sizes() {
        assert_eq!(parse_size("1024"), Ok(1024));
        assert_eq!(parse_size("500K"), Ok(500 << 10));
        assert_eq!(parse_size("10MiB"), Ok(10 << 20));
        assert_eq!(parse_size("1.5g"), Ok(3 << 29));
        assert_eq!(parse_size("0"), Ok(0));
        assert!(parse_size("ten").is_err());
        assert!(parse_size("5 parsecs").is_err());
    }
}
