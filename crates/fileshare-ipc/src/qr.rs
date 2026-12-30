//! QR URI encoding and parsing (`fileshare://peer/...` and `fileshare://code/...`).

use crate::error::{IpcError, Result};
use fileshare_core::{crypto::PakeCode, id::PeerId, transport::Address};
use url::Url;

/// Format `fileshare://peer/<peer_id>?a=<addr>&a=...&n=<name>`.
pub fn format_peer_qr(peer: &PeerId, addresses: &[Address], name: Option<&str>) -> String {
    let mut url =
        Url::parse(&format!("fileshare://peer/{peer}")).expect("peer id is valid URL path");
    {
        let mut pairs = url.query_pairs_mut();
        for addr in addresses {
            pairs.append_pair("a", addr.as_str());
        }
        if let Some(n) = name.filter(|s| !s.is_empty()) {
            pairs.append_pair("n", n);
        }
    }
    if url.query().is_some_and(str::is_empty) {
        url.set_query(None);
    }
    url.to_string()
}

/// Format `fileshare://code/<code>?a=<addr>&a=...`.
pub fn format_code_qr(code: &str, addresses: &[Address]) -> String {
    let mut url = Url::parse(&format!("fileshare://code/{code}")).expect("code is valid URL path");
    {
        let mut pairs = url.query_pairs_mut();
        for addr in addresses {
            pairs.append_pair("a", addr.as_str());
        }
    }
    if url.query().is_some_and(str::is_empty) {
        url.set_query(None);
    }
    url.to_string()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParsedQr {
    Peer {
        peer: PeerId,
        addresses: Vec<Address>,
        name: Option<String>,
    },
    Code {
        code: PakeCode,
        addresses: Vec<Address>,
    },
}

pub fn parse_qr_uri(uri: &str) -> Result<ParsedQr> {
    let url = Url::parse(uri.trim())
        .map_err(|e| IpcError::InvalidParams(format!("invalid QR URI: {e}")))?;
    if url.scheme() != "fileshare" {
        return Err(IpcError::InvalidParams(format!(
            "unsupported URI scheme {:?}",
            url.scheme()
        )));
    }
    let kind = url.host_str().unwrap_or("");
    let segment = url.path().trim_start_matches('/');
    if segment.is_empty() {
        return Err(IpcError::InvalidParams("QR URI missing identifier".into()));
    }

    let mut addresses = Vec::new();
    let mut name = None;
    for (k, v) in url.query_pairs() {
        match k.as_ref() {
            "a" if addresses.len() < fileshare_core::discovery::MAX_ADDRESSES => {
                let addr = Address::new(v.into_owned())?;
                if !addresses.contains(&addr) {
                    addresses.push(addr);
                }
            }
            "n" if !v.is_empty() => {
                name = Some(v.into_owned());
            }
            _ => {}
        }
    }

    match kind {
        "peer" => {
            let peer: PeerId = segment.parse()?;
            Ok(ParsedQr::Peer {
                peer,
                addresses,
                name,
            })
        }
        "code" => {
            let code = PakeCode::parse(segment)?;
            Ok(ParsedQr::Code { code, addresses })
        }
        other => Err(IpcError::InvalidParams(format!(
            "unsupported fileshare URI kind {other:?}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fileshare_core::Identity;

    #[test]
    fn peer_qr_roundtrip() {
        let peer = Identity::generate().peer_id();
        let addrs = vec![
            Address::new("tcp://127.0.0.1:7000").unwrap(),
            Address::new("quic://[::1]:4433").unwrap(),
        ];
        let uri = format_peer_qr(&peer, &addrs, Some("Alice's Laptop"));
        assert!(uri.starts_with(&format!("fileshare://peer/{peer}?")));
        match parse_qr_uri(&uri).unwrap() {
            ParsedQr::Peer {
                peer: p2,
                addresses,
                name,
            } => {
                assert_eq!(p2, peer);
                assert_eq!(addresses, addrs);
                assert_eq!(name.as_deref(), Some("Alice's Laptop"));
            }
            _ => panic!("expected peer QR"),
        }
    }

    /// Whatever a device is called and wherever it is, the code says it.
    #[test]
    fn a_code_says_what_it_was_made_of() {
        let peer = Identity::generate().peer_id();
        let odd = [
            "a b",
            " a ",
            "a+b&c=d",
            "#?/%",
            "%41",
            "&n=x",
            "?a=",
            "\"'<>\\",
            "家🏠é",
            "\u{7f}\n\t",
        ];
        for text in odd {
            let whole = Address::new(format!("tcp://[fe80::1%{text}]:1"));
            let addresses: Vec<_> = whole.into_iter().collect();
            assert!(addresses.len() == 1 || text.contains('\n'));
            let uri = format_peer_qr(&peer, &addresses, Some(text));
            let made_of = ParsedQr::Peer {
                peer,
                addresses,
                name: Some(text.into()),
            };
            assert_eq!(parse_qr_uri(&uri).unwrap(), made_of, "{uri}");
        }
    }

    #[test]
    fn code_qr_roundtrip() {
        let addrs = vec![Address::new("tcp://10.0.0.5:9000").unwrap()];
        let uri = format_code_qr("4721-violet-otter-tango", &addrs);
        match parse_qr_uri(&uri).unwrap() {
            ParsedQr::Code { code, addresses } => {
                assert_eq!(code.to_string(), "4721-violet-otter-tango");
                assert_eq!(addresses, addrs);
            }
            _ => panic!("expected code QR"),
        }
    }
}
