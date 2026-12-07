use crate::Config;
use fileshare_rendezvous::proto::Limits;
use url::Url;
use webrtc::peer_connection::RTCIceServer;

const MAX_SERVERS: usize = 16;

#[derive(Clone)]
pub struct TurnServer {
    /// A TURN URI or a UDP `host:port`.
    pub server: String,
    pub username: String,
    pub password: String,
}

pub(crate) fn servers(config: &Config, limits: Option<Limits>) -> Vec<RTCIceServer> {
    let limits = limits.unwrap_or_default();
    let mut servers = Vec::new();
    for entry in config.stun_servers.iter().chain(&limits.stun).take(MAX_SERVERS) {
        let url = normalize(entry, "stun");
        if url.starts_with("stun:") || url.starts_with("stuns:") {
            add(&mut servers, RTCIceServer { urls: vec![url], ..Default::default() });
        }
    }
    for entry in config.turn_servers.iter().take(MAX_SERVERS) {
        let url = normalize(&entry.server, "turn");
        if url.starts_with("turn:") || url.starts_with("turns:") {
            add(&mut servers, RTCIceServer {
                urls: vec![url],
                username: entry.username.clone(),
                credential: entry.password.clone(),
            });
        }
    }
    for entry in limits.turn.iter().take(MAX_SERVERS) {
        if let Some(server) = advertised_turn(entry) {
            add(&mut servers, server);
        }
    }
    servers
}

fn add(servers: &mut Vec<RTCIceServer>, server: RTCIceServer) {
    if server.urls.iter().all(|url| url.len() <= 1024)
        && server.username.len() <= 256
        && server.credential.len() <= 256
        && server.urls().is_ok()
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
fn advertised_turn(entry: &str) -> Option<RTCIceServer> {
    let (scheme @ ("turn" | "turns"), tail) = entry.split_once(':')? else { return None };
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
        url::form_urlencoded::parse(escaped.as_bytes()).next().map(|(value, _)| value.into_owned())
    };
    Some(RTCIceServer {
        urls: vec![format!("{scheme}:{address}")],
        username: decode(parsed.username())?,
        credential: decode(parsed.password()?)?,
    })
}
