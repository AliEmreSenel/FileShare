use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use fileshare_core::{Error, Result};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::Sha256;

pub const COOKIE: u32 = 0x2112_a442;
pub const HEADER: usize = 20;
/// The largest representable STUN datagram inside ordinary UDP.
pub const MAX_PACKET: usize = 65_507;
pub type TransactionId = [u8; 12];

pub const BINDING: u16 = 0x001;
pub const ALLOCATE: u16 = 0x003;
pub const REFRESH: u16 = 0x004;
pub const SEND: u16 = 0x006;
pub const DATA: u16 = 0x007;
pub const CREATE_PERMISSION: u16 = 0x008;
pub const CHANNEL_BIND: u16 = 0x009;

pub const MAPPED_ADDRESS: u16 = 0x0001;
pub const CHANGE_REQUEST: u16 = 0x0003;
pub const USERNAME: u16 = 0x0006;
pub const MESSAGE_INTEGRITY: u16 = 0x0008;
pub const ERROR_CODE: u16 = 0x0009;
pub const UNKNOWN_ATTRIBUTES: u16 = 0x000a;
pub const CHANNEL_NUMBER: u16 = 0x000c;
pub const LIFETIME: u16 = 0x000d;
pub const XOR_PEER_ADDRESS: u16 = 0x0012;
pub const DATA_ATTR: u16 = 0x0013;
pub const REALM: u16 = 0x0014;
pub const NONCE: u16 = 0x0015;
pub const XOR_RELAYED_ADDRESS: u16 = 0x0016;
pub const REQUESTED_ADDRESS_FAMILY: u16 = 0x0017;
pub const REQUESTED_TRANSPORT: u16 = 0x0019;
pub const MESSAGE_INTEGRITY_SHA256: u16 = 0x001c;
pub const XOR_MAPPED_ADDRESS: u16 = 0x0020;
pub const FINGERPRINT: u16 = 0x8028;
pub const RESPONSE_ORIGIN: u16 = 0x802b;
pub const OTHER_ADDRESS: u16 = 0x802c;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Class {
    Request,
    Indication,
    Success,
    Error,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Integrity {
    Sha1,
    Sha256,
}

impl Integrity {
    fn attribute(self) -> u16 {
        match self {
            Self::Sha1 => MESSAGE_INTEGRITY,
            Self::Sha256 => MESSAGE_INTEGRITY_SHA256,
        }
    }

    fn mac(self, key: &[u8], header: &[u8], body: &[u8]) -> Result<Vec<u8>> {
        macro_rules! calculate {
            ($digest:ty) => {{
                let mut mac = Hmac::<$digest>::new_from_slice(key)
                    .map_err(|_| Error::Auth("invalid STUN integrity key".into()))?;
                mac.update(header);
                mac.update(body);
                mac.finalize().into_bytes().to_vec()
            }};
        }
        Ok(match self {
            Self::Sha1 => calculate!(Sha1),
            Self::Sha256 => calculate!(Sha256),
        })
    }

    fn valid_len(self, len: usize) -> bool {
        match self {
            Self::Sha1 => len == 20,
            Self::Sha256 => (16..=32).contains(&len) && len.is_multiple_of(4),
        }
    }
}

pub fn transaction_id() -> Result<TransactionId> {
    random()
}

pub(crate) fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|e| Error::Other(format!("OS randomness: {e}")))?;
    Ok(bytes)
}

pub(crate) fn looks_like_stun(bytes: &[u8]) -> bool {
    bytes.len() >= HEADER && bytes[0] & 0xc0 == 0 && bytes[4..8] == COOKIE.to_be_bytes()
}

#[derive(Debug)]
pub struct Message<'a> {
    pub method: u16,
    pub class: Class,
    pub transaction: TransactionId,
    bytes: &'a [u8],
}

#[derive(Clone, Copy, Debug)]
pub struct Attribute<'a> {
    pub kind: u16,
    pub value: &'a [u8],
    offset: usize,
}

impl<'a> Message<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() > MAX_PACKET || !looks_like_stun(bytes) {
            return Err(Error::malformed("bad STUN header"));
        }
        let length = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
        if length % 4 != 0 || bytes.len() != HEADER + length {
            return Err(Error::malformed("bad STUN message length"));
        }
        let typ = u16::from_be_bytes([bytes[0], bytes[1]]);
        let method = (typ & 0x000f) | ((typ & 0x00e0) >> 1) | ((typ & 0x3e00) >> 2);
        let class = match ((typ >> 4) & 1, (typ >> 8) & 1) {
            (0, 0) => Class::Request,
            (1, 0) => Class::Indication,
            (0, 1) => Class::Success,
            _ => Class::Error,
        };
        let mut transaction = [0; 12];
        transaction.copy_from_slice(&bytes[8..HEADER]);

        let mut offset = HEADER;
        let mut seen_sha1 = false;
        let mut seen_sha256 = false;
        while offset < bytes.len() {
            let item = attribute_at(bytes, offset)
                .ok_or_else(|| Error::malformed("truncated STUN attribute"))?;
            offset += 4 + padded(item.value.len());
            match item.kind {
                MESSAGE_INTEGRITY if !seen_sha1 && !seen_sha256 && item.value.len() == 20 => {
                    seen_sha1 = true;
                }
                MESSAGE_INTEGRITY_SHA256
                    if !seen_sha256 && Integrity::Sha256.valid_len(item.value.len()) =>
                {
                    seen_sha256 = true;
                }
                MESSAGE_INTEGRITY | MESSAGE_INTEGRITY_SHA256 => {
                    return Err(Error::malformed("invalid STUN integrity attribute"));
                }
                FINGERPRINT => {
                    let expected = crc32fast::hash(&bytes[..item.offset]) ^ 0x5354_554e;
                    if offset != bytes.len() || item.value != expected.to_be_bytes() {
                        return Err(Error::malformed("bad STUN fingerprint"));
                    }
                }
                _ => {}
            }
        }
        Ok(Self {
            method,
            class,
            transaction,
            bytes,
        })
    }

    /// All attributes in wire order, including ones an application must ignore
    /// because they occur after MESSAGE-INTEGRITY.
    pub fn attributes(&self) -> impl Iterator<Item = Attribute<'a>> + '_ {
        let mut offset = HEADER;
        std::iter::from_fn(move || {
            let attr = attribute_at(self.bytes, offset)?;
            offset += 4 + padded(attr.value.len());
            Some(attr)
        })
    }

    /// Application attributes before the first integrity attribute.
    pub fn fields(&self) -> impl Iterator<Item = Attribute<'a>> + '_ {
        self.attributes().take_while(|item| {
            !matches!(
                item.kind,
                MESSAGE_INTEGRITY | MESSAGE_INTEGRITY_SHA256 | FINGERPRINT
            )
        })
    }

    pub fn field(&self, kind: u16) -> Option<&'a [u8]> {
        self.fields()
            .find(|attr| attr.kind == kind)
            .map(|a| a.value)
    }

    pub fn address(&self, kind: u16) -> Option<SocketAddr> {
        self.field(kind)
            .and_then(|value| decode_address(kind, value, self.transaction))
    }

    pub fn number(&self, kind: u16) -> Option<u32> {
        Some(u32::from_be_bytes(self.field(kind)?.try_into().ok()?))
    }

    pub fn error_code(&self) -> Option<u16> {
        let value = self.field(ERROR_CODE)?.get(..4)?;
        let class = value[2] & 7;
        (value[0] == 0 && value[1] == 0 && (3..=6).contains(&class) && value[3] < 100)
            .then(|| u16::from(class) * 100 + u16::from(value[3]))
    }

    pub fn verify(&self, algorithm: Integrity, key: &[u8]) -> Result<()> {
        use subtle::ConstantTimeEq;

        let attr = self
            .attributes()
            .find(|a| a.kind == algorithm.attribute())
            .ok_or_else(|| Error::Auth("missing STUN message integrity".into()))?;
        let mut header = [0; HEADER];
        header.copy_from_slice(&self.bytes[..HEADER]);
        let length = (attr.offset - HEADER + 4 + padded(attr.value.len())) as u16;
        header[2..4].copy_from_slice(&length.to_be_bytes());
        let digest = algorithm.mac(key, &header, &self.bytes[HEADER..attr.offset])?;
        if !bool::from(digest[..attr.value.len()].ct_eq(attr.value)) {
            return Err(Error::Auth("bad STUN message integrity".into()));
        }
        Ok(())
    }
}

fn padded(len: usize) -> usize {
    (len + 3) & !3
}

fn attribute_at(bytes: &[u8], offset: usize) -> Option<Attribute<'_>> {
    let header = bytes.get(offset..offset + 4)?;
    let len = usize::from(u16::from_be_bytes([header[2], header[3]]));
    let body = bytes.get(offset + 4..offset + 4 + padded(len))?;
    Some(Attribute {
        kind: u16::from_be_bytes([header[0], header[1]]),
        value: &body[..len],
        offset,
    })
}

pub struct Builder {
    bytes: Vec<u8>,
    transaction: TransactionId,
    integrity: Option<Integrity>,
}

impl Builder {
    pub fn new(class: Class, method: u16, transaction: TransactionId) -> Result<Self> {
        if method > 0xfff {
            return Err(Error::malformed("bad STUN method"));
        }
        let class = match class {
            Class::Request => 0,
            Class::Indication => 0x0010,
            Class::Success => 0x0100,
            Class::Error => 0x0110,
        };
        let typ = class | (method & 0x00f) | ((method & 0x070) << 1) | ((method & 0xf80) << 2);
        let mut bytes = Vec::from(typ.to_be_bytes());
        bytes.extend_from_slice(&[0, 0]);
        bytes.extend_from_slice(&COOKIE.to_be_bytes());
        bytes.extend_from_slice(&transaction);
        Ok(Self {
            bytes,
            transaction,
            integrity: None,
        })
    }

    pub fn field(&mut self, kind: u16, value: &[u8]) -> Result<&mut Self> {
        if self.integrity.is_some()
            || matches!(
                kind,
                MESSAGE_INTEGRITY | MESSAGE_INTEGRITY_SHA256 | FINGERPRINT
            )
        {
            return Err(Error::protocol(
                "STUN attribute must precede integrity and fingerprint",
            ));
        }
        self.append(kind, value)?;
        Ok(self)
    }

    pub fn number(&mut self, kind: u16, value: u32) -> Result<&mut Self> {
        self.field(kind, &value.to_be_bytes())
    }

    pub fn address(&mut self, kind: u16, address: SocketAddr) -> Result<&mut Self> {
        let (value, len) = encode_address(kind, address, self.transaction);
        self.field(kind, &value[..len])
    }

    pub fn error(&mut self, code: u16, reason: &str) -> Result<&mut Self> {
        if !(300..700).contains(&code) || reason.len() > 763 {
            return Err(Error::malformed("bad STUN error"));
        }
        let mut value = Vec::from([0, 0, (code / 100) as u8, (code % 100) as u8]);
        value.extend_from_slice(reason.as_bytes());
        self.field(ERROR_CODE, &value)
    }

    pub fn sign(&mut self, algorithm: Integrity, key: &[u8]) -> Result<&mut Self> {
        if self.integrity.is_some()
            && (self.integrity != Some(Integrity::Sha1) || algorithm != Integrity::Sha256)
        {
            return Err(Error::protocol("invalid STUN integrity attribute order"));
        }
        let mac_len = match algorithm {
            Integrity::Sha1 => 20,
            Integrity::Sha256 => 32,
        };
        self.set_length(4 + mac_len)?;
        let mac = algorithm.mac(key, &self.bytes[..HEADER], &self.bytes[HEADER..])?;
        self.append(algorithm.attribute(), &mac)?;
        self.integrity = Some(algorithm);
        Ok(self)
    }

    pub fn finish(mut self, fingerprint: bool) -> Result<Vec<u8>> {
        if fingerprint {
            self.set_length(8)?;
            let checksum = crc32fast::hash(&self.bytes) ^ 0x5354_554e;
            self.append(FINGERPRINT, &checksum.to_be_bytes())?;
        }
        Ok(self.bytes)
    }

    fn set_length(&mut self, extra: usize) -> Result<()> {
        let len = self.bytes.len() + extra;
        if len > MAX_PACKET {
            return Err(Error::malformed("oversized STUN message"));
        }
        self.bytes[2..4].copy_from_slice(&((len - HEADER) as u16).to_be_bytes());
        Ok(())
    }

    fn append(&mut self, kind: u16, value: &[u8]) -> Result<()> {
        if value.len() > MAX_PACKET {
            return Err(Error::malformed("oversized STUN attribute"));
        }
        self.set_length(4 + padded(value.len()))?;
        self.bytes.extend_from_slice(&kind.to_be_bytes());
        self.bytes
            .extend_from_slice(&(value.len() as u16).to_be_bytes());
        self.bytes.extend_from_slice(value);
        self.bytes
            .resize(self.bytes.len() + padded(value.len()) - value.len(), 0);
        Ok(())
    }
}

/// Of the 20 bytes, only as many are used.
fn encode_address(kind: u16, address: SocketAddr, transaction: TransactionId) -> ([u8; 20], usize) {
    let mut value = [0; 20];
    let len = match address.ip() {
        IpAddr::V4(ip) => {
            value[1] = 1;
            value[4..8].copy_from_slice(&ip.octets());
            8
        }
        IpAddr::V6(ip) => {
            value[1] = 2;
            value[4..20].copy_from_slice(&ip.octets());
            20
        }
    };
    value[2..4].copy_from_slice(&address.port().to_be_bytes());
    apply_xor(kind, &mut value[..len], transaction);
    (value, len)
}

pub(crate) fn decode_address(
    kind: u16,
    value: &[u8],
    transaction: TransactionId,
) -> Option<SocketAddr> {
    let mut addr = [0; 20];
    match (value.get(1)?, value.len()) {
        (1, 8) | (2, 20) => addr[..value.len()].copy_from_slice(value),
        _ => return None,
    }
    apply_xor(kind, &mut addr[..value.len()], transaction);
    let ip = match addr[1] {
        1 => IpAddr::V4(Ipv4Addr::new(addr[4], addr[5], addr[6], addr[7])),
        _ => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&addr[4..]).ok()?)),
    };
    Some(SocketAddr::new(ip, u16::from_be_bytes([addr[2], addr[3]])))
}

fn apply_xor(kind: u16, value: &mut [u8], transaction: TransactionId) {
    if !matches!(
        kind,
        XOR_MAPPED_ADDRESS | XOR_PEER_ADDRESS | XOR_RELAYED_ADDRESS
    ) {
        return;
    }
    let cookie = COOKIE.to_be_bytes();
    for (byte, key) in value[2..4].iter_mut().zip(cookie) {
        *byte ^= key;
    }
    for (byte, key) in value[4..]
        .iter_mut()
        .zip(cookie.into_iter().chain(transaction))
    {
        *byte ^= key;
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    fn any_sum(_: &[u8]) -> u32 {
        kani::any()
    }

    /// Whatever anyone sends: it's read without a crash, and nothing in it is more than it is.
    #[kani::proof]
    #[kani::unwind(9)]
    #[kani::stub(crc32fast::hash, any_sum)]
    fn anything_can_be_read() {
        let all: [u8; HEADER + 28] = kani::any();
        let some = &all[..kani::any_where(|n| *n <= all.len())];
        let Ok(message) = Message::parse(some) else {
            return;
        };
        assert!(message.attributes().all(|a| a.value.len() <= some.len()));
        let kind = kani::any();
        _ = (message.number(kind), message.error_code());
    }

    #[kani::proof]
    #[kani::unwind(22)]
    fn any_address_can_be_read() {
        let all: [u8; 24] = kani::any();
        let some = &all[..kani::any_where(|n| *n <= all.len())];
        _ = decode_address(kani::any(), some, kani::any());
    }

    /// The address that one side writes is the one that the other one reads.
    #[kani::proof]
    #[kani::unwind(22)]
    fn an_address_is_understood() {
        let ip = match kani::any() {
            true => IpAddr::from(kani::any::<[u8; 4]>()),
            false => IpAddr::from(kani::any::<[u8; 16]>()),
        };
        let (kind, id) = kani::any();
        let address = SocketAddr::new(ip, kani::any());
        let (value, len) = encode_address(kind, address, id);
        assert!(decode_address(kind, &value[..len], id) == Some(address));
    }
}
