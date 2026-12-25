use std::{io, net::SocketAddr};

use fileshare_core::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    candidate::{ordinary_address, sort_dedup, Candidate, Kind},
    datagram::canonical,
    stun::{Mapping, NatBehaviour},
};

pub(super) const MAX_CANDIDATES: usize = 24;
const MAX_SIGNAL: usize = 16 * 1024;
const PROTOCOL: &str = "fileshare-ice/1";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Envelope {
    protocol: String,
    pub signal: Signal,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(super) enum Signal {
    Offer {
        id: [u8; 16],
        key: [u8; 32],
        description: Description,
    },
    Answer {
        id: [u8; 16],
        salt: [u8; 16],
        description: Description,
    },
}

impl Envelope {
    pub fn encode(signal: Signal) -> Result<Value> {
        serde_json::to_value(Self {
            protocol: PROTOCOL.into(),
            signal,
        })
        .map_err(|e| Error::protocol(format!("encoding ICE signal: {e}")))
    }

    pub fn decode(value: Value) -> Option<Signal> {
        if value.get("protocol")?.as_str()? != PROTOCOL {
            return None;
        }
        serde_json::to_writer(SizeLimit(MAX_SIGNAL), &value).ok()?;
        let decoded: Self = serde_json::from_value(value).ok()?;
        Some(decoded.signal)
    }
}

struct SizeLimit(usize);

impl io::Write for SizeLimit {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .checked_sub(data.len())
            .ok_or(io::ErrorKind::InvalidData)?;
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Description {
    pub candidates: Vec<Candidate>,
    pub prediction: Option<Prediction>,
    pub dependent_mapping: bool,
}

impl Description {
    pub fn local(mut candidates: Vec<Candidate>, nat: &NatBehaviour) -> Self {
        // Reserve room on signal for paths that don't depend on the LAN.
        let mut hosts = 0;
        candidates.retain(|candidate| match candidate.kind {
            Kind::Host => {
                hosts += 1;
                hosts <= MAX_CANDIDATES / 2
            }
            _ => true,
        });
        candidates.truncate(MAX_CANDIDATES - 1);
        let dependent_mapping = matches!(
            nat.mapping,
            Mapping::DestinationDependent
                | Mapping::AddressAndPortDependent
                | Mapping::AddressDependent
        );
        Self {
            candidates,
            prediction: dependent_mapping.then(|| Prediction::infer(nat)).flatten(),
            dependent_mapping,
        }
    }

    pub fn validate(mut self) -> Option<Self> {
        if self.candidates.len() > MAX_CANDIDATES {
            return None;
        }
        for candidate in &mut self.candidates {
            candidate.address = canonical(candidate.address);
        }
        self.candidates
            .retain(|candidate| ordinary_address(candidate.address));
        sort_dedup(&mut self.candidates);
        if let Some(prediction) = &mut self.prediction {
            prediction.observed = canonical(prediction.observed);
            if !self.dependent_mapping
                || prediction.step == 0
                || prediction.step.unsigned_abs() > 16
                || !self
                    .candidates
                    .iter()
                    .any(|c| c.kind == Kind::ServerReflexive && c.address == prediction.observed)
            {
                self.prediction = None;
            }
        }
        Some(self)
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prediction {
    pub observed: SocketAddr,
    pub step: i16,
}

impl Prediction {
    fn infer(nat: &NatBehaviour) -> Option<Self> {
        let v4: Vec<_> = nat
            .observations
            .iter()
            .rev()
            .filter(|b| b.mapped.is_ipv4())
            .take(3)
            .collect();
        let [last, prev, first] = v4.as_slice() else {
            return None;
        };
        let step = i32::from(last.mapped.port()) - i32::from(prev.mapped.port());
        if last.server == prev.server
            || last.server == first.server
            || prev.server == first.server
            || last.mapped.ip() != prev.mapped.ip()
            || last.mapped.ip() != first.mapped.ip()
            || step == 0
            || step.abs() > 16
            || step != i32::from(prev.mapped.port()) - i32::from(first.mapped.port())
        {
            return None;
        }
        Some(Self {
            observed: last.mapped,
            step: step as i16,
        })
    }

    pub fn following(self) -> impl Iterator<Item = SocketAddr> {
        (1..=16).filter_map(move |i| {
            let port = i32::from(self.observed.port()) + i32::from(self.step) * i;
            (1024..=65535)
                .contains(&port)
                .then(|| SocketAddr::new(self.observed.ip(), port as u16))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stun::Filtering;

    /// Older versions tell a VPN's addresses apart.
    #[test]
    fn a_tunnel_is_an_address_like_another() {
        let said = serde_json::json!({ "address": "10.8.0.2:7000", "kind": "tunnel" });
        let heard: Candidate = serde_json::from_value(said).unwrap();
        assert_eq!(heard.kind, Kind::Host);
    }

    /// However many addresses a device has, the other one takes what it says
    /// about them, all of it, and knows the most useful ones.
    #[test]
    fn what_is_said_is_understood() {
        let kinds = [
            Kind::Host,
            Kind::ServerReflexive,
            Kind::PortMapped,
            Kind::Relay,
        ];
        let nat = NatBehaviour {
            observations: Vec::new(),
            mapping: Mapping::Unknown,
            filtering: Filtering::Unknown,
        };
        for hosts in [0, 1, 11, 12, 13, 24, 200] {
            for others in [0, 1, 11, 12, 23, 24, 200] {
                let mut all = Vec::new();
                for i in 0..hosts + others {
                    let kind = kinds[if i < hosts { 0 } else { 1 + i % 3 }];
                    // As long as an address can be.
                    let ip = [
                        0x2001, 0xdb8, 0x1111, 0x2222, 0x3333, 0x4444, 0x5555, i as u16,
                    ];
                    let address = SocketAddr::new(ip.into(), 65535);
                    all.push(Candidate { address, kind });
                }
                let said = Description::local(all.clone(), &nat);
                let from_elsewhere = |c: &&Candidate| c.kind != Kind::Host;
                assert_eq!(
                    said.candidates.iter().filter(from_elsewhere).count(),
                    others.min(MAX_CANDIDATES - 1 - hosts.min(MAX_CANDIDATES / 2))
                );
                let offer = Signal::Offer {
                    id: [255; 16],
                    key: [255; 32],
                    description: said.clone(),
                };
                let heard = match Envelope::decode(Envelope::encode(offer).unwrap()) {
                    Some(Signal::Offer { description, .. }) => description.validate().unwrap(),
                    _ => panic!("not understood"),
                };
                let mut said = said.candidates;
                sort_dedup(&mut said);
                assert_eq!(heard.candidates, said);
            }
        }
    }
}
