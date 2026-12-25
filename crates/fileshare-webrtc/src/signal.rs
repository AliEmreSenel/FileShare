use fileshare_core::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const PROTOCOL: &str = "fileshare-webrtc/1";
const MAX_SIGNAL: usize = 16 * 1024;
const MAX_SDP: usize = 14 * 1024;
pub(crate) const MAX_CANDIDATES: usize = 64;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    protocol: String,
    signal: Signal,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Signal {
    Offer(Description),
    Answer(Description),
    Candidate(Candidate),
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Description {
    pub id: String,
    pub sdp: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Candidate {
    pub id: String,
    pub ice: Ice,
}

/// A way to reach the other side, as browsers write it.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Ice {
    pub candidate: String,
    pub sdp_mid: Option<String>,
    #[serde(rename = "sdpMLineIndex")]
    pub sdp_mline_index: Option<u16>,
    pub username_fragment: Option<String>,
}

impl Signal {
    pub fn id(&self) -> &str {
        match self {
            Self::Offer(d) | Self::Answer(d) => &d.id,
            Self::Candidate(c) => &c.id,
        }
    }

    fn validate(&self) -> Result<()> {
        let id = self.id();
        if id.len() != 32
            || !id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(Error::malformed("invalid WebRTC connection id"));
        }
        match self {
            Self::Offer(d) | Self::Answer(d) => {
                let mut media = d.sdp.lines().filter(|line| line.starts_with("m="));
                if d.sdp.len() > MAX_SDP
                    || !d.sdp.starts_with("v=0\r\n")
                    || d.sdp.contains('\0')
                    || !media
                        .next()
                        .is_some_and(|line| line.starts_with("m=application "))
                    || media.next().is_some()
                    || d.sdp
                        .lines()
                        .filter(|line| line.starts_with("a=candidate:"))
                        .count()
                        > MAX_CANDIDATES
                {
                    return Err(Error::malformed("invalid WebRTC data-channel SDP"));
                }
            }
            Self::Candidate(c) => {
                if c.ice.candidate.len() > 1024
                    || !c.ice.candidate.starts_with("candidate:")
                    || c.ice.candidate.contains(['\r', '\n', '\0'])
                    || c.ice.sdp_mid.as_ref().is_some_and(|mid| mid.len() > 64)
                    || c.ice.sdp_mline_index.is_some_and(|index| index != 0)
                    || c.ice
                        .username_fragment
                        .as_ref()
                        .is_some_and(|part| part.len() > 256)
                {
                    return Err(Error::malformed("invalid WebRTC ICE candidate"));
                }
            }
        }
        Ok(())
    }

    pub fn decode(data: Value) -> Result<Option<Self>> {
        if data.get("protocol").and_then(Value::as_str) != Some(PROTOCOL) {
            return Ok(None);
        }
        if serde_json::to_vec(&data).map_err(json_error)?.len() > MAX_SIGNAL {
            return Err(Error::malformed("WebRTC signal is too large"));
        }
        let envelope: Envelope = serde_json::from_value(data).map_err(json_error)?;
        envelope.signal.validate()?;
        Ok(Some(envelope.signal))
    }

    pub fn encode(self) -> Result<Value> {
        self.validate()?;
        let envelope = Envelope {
            protocol: PROTOCOL.into(),
            signal: self,
        };
        if serde_json::to_vec(&envelope).map_err(json_error)?.len() > MAX_SIGNAL {
            return Err(Error::malformed("WebRTC signal is too large"));
        }
        serde_json::to_value(envelope).map_err(json_error)
    }
}

fn json_error(error: serde_json::Error) -> Error {
    Error::malformed(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rejects_invalid_and_oversized_signals() {
        let id = "0123456789abcdef0123456789abcdef";
        assert!(
            Signal::decode(json!({"protocol": "fileshare-ice/1", "signal": false}))
                .unwrap()
                .is_none()
        );
        for body in [
            json!({"offer": {"id": id, "sdp": "invalid"}}),
            json!({"offer": {"id": "bad", "sdp": "v=0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n"}}),
            json!({"offer": {"id": id, "sdp": "a".repeat(MAX_SIGNAL)}}),
            json!({"candidate": {"id": id, "ice": {"candidate": "invalid"}}}),
            json!({"offer": null, "answer": null}),
        ] {
            assert!(Signal::decode(json!({"protocol": PROTOCOL, "signal": body})).is_err());
        }
    }
}
