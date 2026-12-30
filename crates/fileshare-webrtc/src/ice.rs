use crate::Config;
use fileshare_rendezvous::proto::{Limits, TurnCredential};
use serde::Serialize;
use url::Url;

const MAX_SERVERS: usize = 16;

#[derive(Clone)]
pub struct TurnServer {
    /// A TURN URI or a UDP `host:port`.
    pub server: String,
    pub username: String,
    pub password: String,
}

/// As browsers take it.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct IceServer {
    pub urls: Vec<String>,
    pub username: String,
    pub credential: String,
}

pub(crate) fn servers(
    config: &Config,
    limits: Option<Limits>,
    issued: &[TurnCredential],
) -> Vec<IceServer> {
    let limits = limits.unwrap_or_default();
    let mut servers = Vec::new();
    for entry in config
        .stun_servers
        .iter()
        .chain(&limits.stun)
        .take(MAX_SERVERS)
    {
        let url = normalize(entry, "stun");
        if url.starts_with("stun:") || url.starts_with("stuns:") {
            add(
                &mut servers,
                IceServer {
                    urls: vec![url],
                    ..Default::default()
                },
            );
        }
    }
    for entry in config.turn_servers.iter().take(MAX_SERVERS) {
        let url = normalize(&entry.server, "turn");
        if url.starts_with("turn:") || url.starts_with("turns:") {
            add(
                &mut servers,
                IceServer {
                    urls: vec![url],
                    username: entry.username.clone(),
                    credential: entry.password.clone(),
                },
            );
        }
    }
    // Short-lived logins issued by the rendezvous server.
    for cred in issued.iter().take(MAX_SERVERS) {
        let urls: Vec<String> = cred
            .urls
            .iter()
            .map(|u| normalize(u, "turn"))
            .filter(|u| u.starts_with("turn:") || u.starts_with("turns:"))
            .collect();
        if !urls.is_empty() {
            add(
                &mut servers,
                IceServer {
                    urls,
                    username: cred.username.clone(),
                    credential: cred.password.clone(),
                },
            );
        }
    }
    for entry in limits.turn.iter().take(MAX_SERVERS) {
        if let Some(server) = advertised_turn(entry) {
            add(&mut servers, server);
        }
    }
    servers
}

pub(crate) fn add(servers: &mut Vec<IceServer>, server: IceServer) {
    if server.urls.iter().all(|url| url.len() <= 1024)
        && server.username.len() <= 256
        && server.credential.len() <= 256
        && !servers.contains(&server)
    {
        servers.push(server);
    }
}

fn normalize(entry: &str, scheme: &str) -> String {
    match entry.split_once(':') {
        Some((kind @ ("stun" | "stuns" | "turn" | "turns"), tail)) => {
            format!("{kind}:{}", tail.strip_prefix("//").unwrap_or(tail))
        }
        _ => format!("{scheme}:{entry}"),
    }
}

// Limits.turn currently carries strings. Encode credentials as percent-escaped URI userinfo.
fn advertised_turn(entry: &str) -> Option<IceServer> {
    let (scheme @ ("turn" | "turns"), tail) = entry.split_once(':')? else {
        return None;
    };
    if tail.len() > 1024 {
        return None;
    }
    let tail = tail.strip_prefix("//").unwrap_or(tail);
    let parsed = Url::parse(&format!("http://{tail}")).ok()?;
    let (_, address) = tail.rsplit_once('@')?;
    if parsed.path() != "/" || parsed.fragment().is_some() {
        return None;
    }
    let decode = |value: &str| {
        // URL userinfo escapes literal '+' independently of form encoding.
        let escaped = value.replace('+', "%2B");
        url::form_urlencoded::parse(escaped.as_bytes())
            .next()
            .map(|(value, _)| value.into_owned())
    };
    Some(IceServer {
        urls: vec![format!("{scheme}:{address}")],
        username: decode(parsed.username())?,
        credential: decode(parsed.password()?)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_config_and_limits_stun_and_turn() {
        let cfg = Config {
            stun_servers: vec![
                "stun.example.com:3478".into(),
                "stuns:stun2.example.com:5349".into(),
            ],
            turn_servers: vec![TurnServer {
                server: "turn.example.com:3478".into(),
                username: "alice".into(),
                password: "secret".into(),
            }],
            ..Config::default()
        };
        let limits = Limits {
            stun: vec![
                "stun:stun.example.com:3478".into(),
                "stun:lim.example.com:3478".into(),
            ],
            turn: vec![
                "turn:u%2B1:p%3A2@turn2.example.com:3478".into(),
                "turns://bob:pw@turn3.example.com:5349".into(),
                "turn:missing-creds.example.com:3478".into(),
                "http://bad.example.com".into(),
            ],
            ..Limits::default()
        };
        let out = servers(&cfg, Some(limits), &[]);
        assert_eq!(out.len(), 6);
        assert_eq!(out[0].urls, vec!["stun:stun.example.com:3478"]);
        assert_eq!(out[1].urls, vec!["stuns:stun2.example.com:5349"]);
        assert_eq!(out[2].urls, vec!["stun:lim.example.com:3478"]);
        assert_eq!(out[3].urls, vec!["turn:turn.example.com:3478"]);
        assert_eq!(out[3].username, "alice");
        assert_eq!(out[4].urls, vec!["turn:turn2.example.com:3478"]);
        assert_eq!(out[4].username, "u+1");
        assert_eq!(out[4].credential, "p:2");
        assert_eq!(out[5].urls, vec!["turns:turn3.example.com:5349"]);
        assert_eq!(out[5].username, "bob");
        assert_eq!(out[5].credential, "pw");
    }
}
