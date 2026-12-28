//! OBEX Object Push: the client and server halves of Bluetooth file
//! transfer (OPP), over any reliable byte stream (an RFCOMM socket).
//!
//! Only what OPP uses: CONNECT, PUT, DISCONNECT and ABORT, with the Name,
//! Type, Length, Body and End-of-Body headers (IrOBEX 1.5, Bluetooth OPP 1.2).
//! A packet is an opcode, a 16-bit big-endian length covering the whole
//! packet, CONNECT's own fields, then headers.

use fileshare_core::manifest::shorten;
use std::fmt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const CONNECT: u8 = 0x80;
const DISCONNECT: u8 = 0x81;
const PUT: u8 = 0x02;
const PUT_FINAL: u8 = 0x82;
const ABORT: u8 = 0xFF;
const OBEX_VERSION: u8 = 0x10;

/// Response codes. Each carries the final bit.
pub mod code {
    pub const CONTINUE: u8 = 0x90;
    pub const SUCCESS: u8 = 0xA0;
    pub const BAD_REQUEST: u8 = 0xC0;
    pub const FORBIDDEN: u8 = 0xC3;
    pub const NOT_ACCEPTABLE: u8 = 0xC6;
    pub const ENTITY_TOO_LARGE: u8 = 0xCD;
    pub const UNSUPPORTED_MEDIA: u8 = 0xCF;
    pub const INTERNAL_ERROR: u8 = 0xD0;
    pub const NOT_IMPLEMENTED: u8 = 0xD1;
    pub const SERVICE_UNAVAILABLE: u8 = 0xD3;
}

const H_NAME: u8 = 0x01;
const H_TYPE: u8 = 0x42;
const H_LENGTH: u8 = 0xC3;
const H_BODY: u8 = 0x48;
const H_END_OF_BODY: u8 = 0x49;

/// The largest packet we accept, and offer when connecting.
pub const MAX_PACKET: usize = 0x8000;
/// Every peer must take packets this large.
const MIN_PACKET: usize = 255;

#[derive(Debug)]
pub enum ObexError {
    Io(std::io::Error),
    Malformed(&'static str),
    /// The other side answered with this response code.
    Refused(u8),
    /// The other side stopped the object half way.
    Aborted,
    /// The connection closed half way through an object.
    Disconnected,
    /// More data than the object's stated length, or than allowed.
    TooLarge,
    /// Not as much data as the object's stated length.
    Incomplete,
    /// The file being sent ended before its size said.
    SourceChanged,
}

impl ObexError {
    /// Whether the other side turned the object down (as opposed to failing).
    pub fn declined(&self) -> bool {
        matches!(
            self,
            Self::Refused(code::FORBIDDEN | code::NOT_ACCEPTABLE | code::UNSUPPORTED_MEDIA)
        )
    }
}

impl fmt::Display for ObexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::Malformed(what) => write!(f, "the other device sent a bad packet ({what})"),
            Self::Refused(code::FORBIDDEN | code::NOT_ACCEPTABLE) => {
                f.write_str("the other device declined it")
            }
            Self::Refused(code::UNSUPPORTED_MEDIA) => {
                f.write_str("the other device doesn't take this kind of file")
            }
            Self::Refused(code::ENTITY_TOO_LARGE) => f.write_str("too large for the other device"),
            Self::Refused(code::SERVICE_UNAVAILABLE) => f.write_str("the other device is busy"),
            Self::Refused(c) => write!(f, "the other device refused it (OBEX {c:#04x})"),
            Self::Aborted => f.write_str("the other device stopped sending"),
            Self::Disconnected => f.write_str("the connection closed"),
            Self::TooLarge => f.write_str("larger than allowed"),
            Self::Incomplete => f.write_str("the other device sent only a part of it"),
            Self::SourceChanged => f.write_str("the file changed while it was being sent"),
        }
    }
}

impl std::error::Error for ObexError {}

impl From<std::io::Error> for ObexError {
    fn from(e: std::io::Error) -> Self {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            Self::Disconnected
        } else {
            Self::Io(e)
        }
    }
}

pub type Result<T> = std::result::Result<T, ObexError>;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Header {
    Name(String),
    Type(String),
    Length(u32),
    Body(Vec<u8>),
    EndOfBody(Vec<u8>),
    Other,
}

#[derive(Debug, Default)]
struct Packet {
    code: u8,
    /// CONNECT's version, flags and maximum packet length.
    connect: Option<(u8, u8, u16)>,
    headers: Vec<Header>,
}

impl Packet {
    fn new(code: u8) -> Self {
        Self {
            code,
            ..Self::default()
        }
    }

    fn with(mut self, h: Header) -> Self {
        self.headers.push(h);
        self
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = vec![self.code, 0, 0];
        if let Some((version, flags, max)) = self.connect {
            out.extend([version, flags]);
            out.extend(max.to_be_bytes());
        }
        for h in &self.headers {
            match h {
                Header::Name(name) => {
                    // Null-terminated UTF-16BE; an empty name is just the prefix.
                    let mut text: Vec<u8> =
                        name.encode_utf16().flat_map(u16::to_be_bytes).collect();
                    if !name.is_empty() {
                        text.extend([0, 0]);
                    }
                    put_sequence(&mut out, H_NAME, &text);
                }
                Header::Type(mime) => {
                    let mut text = mime.as_bytes().to_vec();
                    text.push(0);
                    put_sequence(&mut out, H_TYPE, &text);
                }
                Header::Length(n) => {
                    out.push(H_LENGTH);
                    out.extend(n.to_be_bytes());
                }
                Header::Body(b) => put_sequence(&mut out, H_BODY, b),
                Header::EndOfBody(b) => put_sequence(&mut out, H_END_OF_BODY, b),
                Header::Other => {}
            }
        }
        let len = out.len() as u16;
        out[1..3].copy_from_slice(&len.to_be_bytes());
        out
    }

    fn name(&self) -> Option<&str> {
        self.headers.iter().find_map(|h| match h {
            Header::Name(n) => Some(n.as_str()),
            _ => None,
        })
    }

    fn body(&self) -> impl Iterator<Item = &[u8]> {
        self.headers.iter().filter_map(|h| match h {
            Header::Body(b) | Header::EndOfBody(b) => Some(b.as_slice()),
            _ => None,
        })
    }

    fn has_body(&self) -> bool {
        self.body().next().is_some()
    }
}

fn put_sequence(out: &mut Vec<u8>, id: u8, data: &[u8]) {
    out.push(id);
    out.extend(((data.len() + 3) as u16).to_be_bytes());
    out.extend_from_slice(data);
}

/// The first header: its id, its value, and what's behind it.
fn first_header(b: &[u8]) -> Result<Option<(u8, &[u8], &[u8])>> {
    let Some(&id) = b.first() else {
        return Ok(None);
    };
    let short = || ObexError::Malformed("short header");
    let (from, to) = match id & 0xC0 {
        0x00 | 0x40 => {
            let len = b.get(1..3).ok_or_else(short)?;
            (3, usize::from(u16::from_be_bytes([len[0], len[1]])))
        }
        0x80 => (1, 2),
        _ => (1, 5),
    };
    let value = b.get(from..to).ok_or_else(short)?;
    Ok(Some((id, value, &b[to..])))
}

fn parse_headers(mut b: &[u8]) -> Result<Vec<Header>> {
    let mut out = Vec::new();
    while let Some((id, value, rest)) = first_header(b)? {
        out.push(match id {
            H_NAME => {
                let (units, []) = value.as_chunks::<2>() else {
                    return Err(ObexError::Malformed("odd-length name"));
                };
                let units: Vec<u16> = units.iter().map(|c| u16::from_be_bytes(*c)).collect();
                let units = units.strip_suffix(&[0]).unwrap_or(&units);
                Header::Name(String::from_utf16_lossy(units))
            }
            H_TYPE => {
                let text = value.strip_suffix(&[0]).unwrap_or(value);
                Header::Type(String::from_utf8_lossy(text).into_owned())
            }
            H_LENGTH => Header::Length(u32::from_be_bytes(value.try_into().unwrap())),
            H_BODY => Header::Body(value.to_vec()),
            H_END_OF_BODY => Header::EndOfBody(value.to_vec()),
            _ => Header::Other,
        });
        b = rest;
    }
    Ok(out)
}

/// Read one packet. CONNECT requests carry their own fields, and so does
/// the reply to ours (`connect_reply`). `Ok(None)`: the stream ended
/// cleanly between packets.
async fn read_packet<S: AsyncRead + Unpin>(
    io: &mut S,
    connect_reply: bool,
) -> Result<Option<Packet>> {
    let mut head = [0u8; 3];
    let first = io.read(&mut head[..1]).await?;
    if first == 0 {
        return Ok(None);
    }
    io.read_exact(&mut head[1..]).await?;
    let len = u16::from_be_bytes([head[1], head[2]]) as usize;
    let connect = connect_reply || head[0] == CONNECT;
    let fields = if connect { 4 } else { 0 };
    if len < 3 + fields || len > MAX_PACKET {
        return Err(ObexError::Malformed("packet length"));
    }
    let mut rest = vec![0u8; len - 3];
    io.read_exact(&mut rest).await?;
    let mut p = Packet::new(head[0]);
    if connect {
        p.connect = Some((rest[0], rest[1], u16::from_be_bytes([rest[2], rest[3]])));
    }
    p.headers = parse_headers(&rest[fields..])?;
    Ok(Some(p))
}

async fn write_packet<S: AsyncWrite + Unpin>(io: &mut S, p: &Packet) -> Result<()> {
    io.write_all(&p.encode()).await?;
    io.flush().await?;
    Ok(())
}

/// The sending side of an Object Push connection.
pub struct Client<S> {
    io: S,
    /// The largest packet the other side takes.
    max: usize,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Client<S> {
    pub async fn connect(mut io: S) -> Result<Self> {
        let mut hello = Packet::new(CONNECT);
        hello.connect = Some((OBEX_VERSION, 0, MAX_PACKET as u16));
        write_packet(&mut io, &hello).await?;
        let reply = read_packet(&mut io, true)
            .await?
            .ok_or(ObexError::Disconnected)?;
        if reply.code != code::SUCCESS {
            return Err(ObexError::Refused(reply.code));
        }
        let theirs = reply.connect.map_or(MIN_PACKET, |(_, _, m)| m as usize);
        Ok(Self {
            io,
            max: theirs.clamp(MIN_PACKET, MAX_PACKET),
        })
    }

    async fn exchange(&mut self, p: &Packet) -> Result<u8> {
        write_packet(&mut self.io, p).await?;
        let reply = read_packet(&mut self.io, false)
            .await?
            .ok_or(ObexError::Disconnected)?;
        Ok(reply.code)
    }

    /// Push one object of exactly `len` bytes read from `body`. A name too
    /// long for the other side is shortened.
    /// `progress` gets the bytes sent so far, first with 0 once the other
    /// side has taken the object (that is, accepted it).
    pub async fn put<R: AsyncRead + Unpin>(
        &mut self,
        name: &str,
        mime: Option<&str>,
        len: u64,
        mut body: R,
        mut progress: impl FnMut(u64),
    ) -> Result<()> {
        let mut first = Packet::new(PUT);
        if let Some(m) = mime {
            first = first.with(Header::Type(m.to_string()));
        }
        if let Ok(n) = u32::try_from(len) {
            first = first.with(Header::Length(n));
        }
        if len == 0 {
            first.code = PUT_FINAL;
            first = first.with(Header::EndOfBody(Vec::new()));
        }
        // What's left for the name after its own five bytes, two for each
        // UTF-16 unit. A string has no more of those than of bytes.
        let room = (self.max - first.encode().len()).saturating_sub(5) / 2;
        let name = match name.encode_utf16().count() {
            units if units <= room => name.to_string(),
            _ => shorten(name, "", room),
        };
        first.headers.insert(0, Header::Name(name));
        if len == 0 {
            return match self.exchange(&first).await? {
                code::SUCCESS => {
                    progress(0);
                    Ok(())
                }
                c => Err(ObexError::Refused(c)),
            };
        }
        match self.exchange(&first).await? {
            code::CONTINUE => progress(0),
            c => return Err(ObexError::Refused(c)),
        }
        // The packet header and the body header take three bytes each.
        let chunk = self.max - 6;
        let mut buf = vec![0u8; chunk];
        let mut goes = Goes { len, sent: 0 };
        while let Some((want, last)) = goes.next(chunk) {
            let mut got = 0;
            while got < want {
                match body.read(&mut buf[got..want]).await? {
                    0 => return Err(ObexError::SourceChanged),
                    n => got += n,
                }
            }
            let data = buf[..got].to_vec();
            let packet = if last {
                Packet::new(PUT_FINAL).with(Header::EndOfBody(data))
            } else {
                Packet::new(PUT).with(Header::Body(data))
            };
            let code = self.exchange(&packet).await?;
            if !goes.is_taken((want, last), code) {
                return Err(ObexError::Refused(code));
            }
            progress(goes.sent);
        }
        Ok(())
    }

    /// End the session politely.
    pub async fn disconnect(mut self) {
        let _ = self.exchange(&Packet::new(DISCONNECT)).await;
        let _ = self.io.shutdown().await;
    }
}

/// An object on its way to the other side.
#[derive(Clone, Copy)]
struct Goes {
    len: u64,
    /// Which they said they have.
    sent: u64,
}

impl Goes {
    /// How much of it is next, and whether that's the last of it.
    fn next(&self, most: usize) -> Option<(usize, bool)> {
        let left = self.len - self.sent;
        let next = left.min(most as u64);
        (left > 0).then_some((next as usize, next == left))
    }

    /// They answered that.
    fn is_taken(&mut self, (next, last): (usize, bool), answer: u8) -> bool {
        self.sent += next as u64;
        answer == if last { code::SUCCESS } else { code::CONTINUE }
    }
}

/// An object on its way from the other side.
#[derive(Clone, Copy, Default)]
struct Comes {
    /// How long the sender says it is.
    length: Option<u64>,
    /// So much of it came.
    total: u64,
    /// That was the last of it.
    ended: bool,
}

impl Comes {
    /// This many more bytes of it: whether they may be kept.
    fn may_keep(&mut self, more: usize, limit: u64) -> bool {
        self.total = self.total.saturating_add(more as u64);
        self.total <= self.length.unwrap_or(limit).min(limit)
    }

    fn is_whole(&self) -> bool {
        self.ended && self.length.is_none_or(|n| n == self.total)
    }
}

/// An object the other side wants to push.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    /// As the sender named it: untrusted, may be empty or contain paths.
    pub name: String,
    pub mime: Option<String>,
    pub length: Option<u64>,
}

/// The receiving side of an Object Push connection: [`Server::next`] waits
/// for an object, then either [`Server::refuse`] it or [`Server::receive`]
/// and [`Server::finish`] it.
pub struct Server<S> {
    io: S,
    /// Body bytes that came with the packets [`Server::next`] read.
    pending: Vec<u8>,
    comes: Comes,
    /// Whether they said that they're done, and not just went away.
    pub said_bye: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Server<S> {
    pub fn new(io: S) -> Self {
        Self {
            io,
            pending: Vec::new(),
            comes: Comes::default(),
            said_bye: false,
        }
    }

    async fn respond(&mut self, code: u8) -> Result<()> {
        write_packet(&mut self.io, &Packet::new(code)).await
    }

    /// Wait for the next object, answering everything else on the way.
    /// `None` once the other side is done, or gone. The object's PUT is left
    /// unanswered: the sender waits until it is accepted or refused.
    pub async fn next(&mut self) -> Result<Option<Offer>> {
        self.pending.clear();
        self.comes = Comes::default();
        loop {
            let Some(p) = read_packet(&mut self.io, false).await? else {
                return Ok(None);
            };
            match p.code {
                CONNECT => {
                    let mut reply = Packet::new(code::SUCCESS);
                    reply.connect = Some((OBEX_VERSION, 0, MAX_PACKET as u16));
                    write_packet(&mut self.io, &reply).await?;
                }
                DISCONNECT => {
                    self.said_bye = true;
                    // They needn't wait for it.
                    let _ = self.respond(code::SUCCESS).await;
                    return Ok(None);
                }
                ABORT => self.respond(code::SUCCESS).await?,
                PUT | PUT_FINAL => return self.offer(p).await.map(Some),
                _ => self.respond(code::NOT_IMPLEMENTED).await?,
            }
        }
    }

    /// Gather an object's headers. They may be spread over several packets;
    /// the first one with a name, body or the final bit is left unanswered.
    async fn offer(&mut self, mut p: Packet) -> Result<Offer> {
        let mut offer = Offer {
            name: String::new(),
            mime: None,
            length: None,
        };
        loop {
            self.note(&p);
            offer.length = self.comes.length;
            for h in &p.headers {
                match h {
                    Header::Name(n) => offer.name = n.clone(),
                    Header::Type(t) => offer.mime = Some(t.clone()),
                    _ => {}
                }
            }
            for b in p.body() {
                self.pending.extend_from_slice(b);
            }
            if p.name().is_some() || p.has_body() || self.comes.ended {
                return Ok(offer);
            }
            self.respond(code::CONTINUE).await?;
            p = match read_packet(&mut self.io, false).await? {
                Some(p) if p.code == PUT || p.code == PUT_FINAL => p,
                Some(p) if p.code == ABORT => {
                    self.respond(code::SUCCESS).await?;
                    return Err(ObexError::Aborted);
                }
                Some(_) => {
                    self.respond(code::BAD_REQUEST).await?;
                    return Err(ObexError::Malformed("expected PUT"));
                }
                None => return Err(ObexError::Disconnected),
            };
        }
    }

    fn note(&mut self, p: &Packet) {
        self.comes.ended = p.code == PUT_FINAL;
        for h in &p.headers {
            if let Header::Length(n) = h {
                self.comes.length = Some(u64::from(*n));
            }
        }
    }

    /// Resolves once the sender takes the pending object back or goes away:
    /// it has nothing else to say until it's answered.
    pub async fn withdrawn(&mut self) {
        let _ = self.io.read(&mut [0]).await;
    }

    /// Turn the pending object down with `code` (say [`code::FORBIDDEN`]).
    pub async fn refuse(&mut self, code: u8) -> Result<()> {
        self.pending.clear();
        self.respond(code).await
    }

    /// Take the pending object into `out`, at most `limit` bytes, and as many
    /// as the sender said if it did. Returns its size once its last packet is
    /// in; answer it with [`Server::finish`] after saving it.
    pub async fn receive<W: AsyncWrite + Unpin>(
        &mut self,
        out: &mut W,
        limit: u64,
        mut progress: impl FnMut(u64),
    ) -> Result<u64> {
        let first = std::mem::take(&mut self.pending);
        self.keep(&first, out, limit).await?;
        progress(self.comes.total);
        while !self.comes.ended {
            self.respond(code::CONTINUE).await?;
            let p = read_packet(&mut self.io, false)
                .await?
                .ok_or(ObexError::Disconnected)?;
            match p.code {
                PUT | PUT_FINAL => {
                    self.note(&p);
                    for b in p.body() {
                        self.keep(b, out, limit).await?;
                    }
                    progress(self.comes.total);
                }
                ABORT => {
                    self.respond(code::SUCCESS).await?;
                    return Err(ObexError::Aborted);
                }
                DISCONNECT => {
                    self.respond(code::SUCCESS).await?;
                    return Err(ObexError::Disconnected);
                }
                _ => {
                    self.respond(code::BAD_REQUEST).await?;
                    return Err(ObexError::Malformed("expected PUT"));
                }
            }
        }
        if !self.comes.is_whole() {
            self.respond(code::BAD_REQUEST).await?;
            return Err(ObexError::Incomplete);
        }
        out.flush().await?;
        Ok(self.comes.total)
    }

    async fn keep<W: AsyncWrite + Unpin>(
        &mut self,
        data: &[u8],
        out: &mut W,
        limit: u64,
    ) -> Result<()> {
        if !self.comes.may_keep(data.len(), limit) {
            self.respond(code::ENTITY_TOO_LARGE).await?;
            return Err(ObexError::TooLarge);
        }
        out.write_all(data).await?;
        Ok(())
    }

    /// Answer the object [`Server::receive`] took: saved, or not.
    pub async fn finish(&mut self, saved: bool) -> Result<()> {
        self.respond(if saved {
            code::SUCCESS
        } else {
            code::INTERNAL_ERROR
        })
        .await
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Whatever is in a packet: it's read without a crash, each header after the other, and
    /// nothing in it is more than it is.
    #[kani::proof]
    fn any_header_can_be_read() {
        let all: [u8; 12] = kani::any();
        let some = &all[..kani::any_where(|n| *n <= all.len())];
        let Ok(Some((id, value, rest))) = first_header(some) else {
            return;
        };
        assert!(value.len() + rest.len() < some.len());
        assert!(id != H_LENGTH || value.len() == 4);
    }

    /// Someone sends any object to someone else, from whatever point both have got to.
    fn any(limit: u64) -> (Goes, Comes) {
        let goes = Goes {
            len: kani::any(),
            sent: kani::any(),
        };
        let comes = Comes {
            length: kani::any(),
            total: goes.sent,
            ended: false,
        };
        kani::assume(is_sound(&goes, &comes, limit));
        (goes, comes)
    }

    /// Both know the same of it.
    fn is_sound(goes: &Goes, comes: &Comes, limit: u64) -> bool {
        let same = comes.total == goes.sent && comes.length.is_none_or(|n| n == goes.len);
        same && goes.sent <= goes.len && (goes.sent == 0 || goes.sent <= limit)
    }

    /// With each packet, both know the same again, or it's over for both. The sender says that it's
    /// done only if the other one has every byte, and that one only takes a whole one.
    #[kani::proof]
    fn it_arrives_whole_or_not_at_all() {
        let (limit, most) = (kani::any(), kani::any_where(|n| *n > 0));
        let (mut goes, mut comes) = any(limit);
        let Some((next, last)) = goes.next(most) else {
            return assert!(goes.sent == goes.len);
        };
        assert!(next > 0 && next <= most);
        comes.ended = last;
        let answer = match comes.may_keep(next, limit) {
            false => code::ENTITY_TOO_LARGE,
            true if !last => code::CONTINUE,
            true if comes.is_whole() && kani::any() => code::SUCCESS,
            // Or it couldn't be saved.
            true => code::INTERNAL_ERROR,
        };
        if goes.is_taken((next, last), answer) {
            assert!(is_sound(&goes, &comes, limit) && last == (goes.sent == goes.len));
            assert!(!last || comes.is_whole() && comes.total == goes.len);
        } else {
            assert!(answer != code::SUCCESS);
        }
    }

    /// Whatever someone else sends: no more than allowed is kept, nor than they said.
    #[kani::proof]
    fn no_more_is_kept_than_may_be() {
        let limit = kani::any();
        let mut comes = Comes {
            length: kani::any(),
            total: kani::any(),
            ended: kani::any(),
        };
        let before = comes.total;
        if comes.may_keep(kani::any(), limit) {
            assert!(before <= comes.total && comes.total <= limit);
            assert!(comes.length.is_none_or(|n| comes.total <= n));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_round_trip() {
        let p = Packet::new(PUT)
            .with(Header::Name("Ünïcödé 📷.jpg".into()))
            .with(Header::Type("image/jpeg".into()))
            .with(Header::Length(123_456))
            .with(Header::Body(vec![1, 2, 3]));
        let bytes = p.encode();
        assert_eq!(
            u16::from_be_bytes([bytes[1], bytes[2]]) as usize,
            bytes.len()
        );
        let back = parse_headers(&bytes[3..]).unwrap();
        assert_eq!(back, p.headers);
        // An empty name is the bare prefix, and reads back empty.
        let empty = Packet::new(PUT).with(Header::Name(String::new())).encode();
        assert_eq!(&empty[3..], &[H_NAME, 0, 3]);
        assert_eq!(
            parse_headers(&empty[3..]).unwrap(),
            vec![Header::Name(String::new())]
        );
    }

    #[test]
    fn bad_headers_are_refused() {
        // A sequence header claiming more bytes than there are.
        assert!(parse_headers(&[H_BODY, 0, 9, 1]).is_err());
        assert!(parse_headers(&[H_BODY, 0, 2]).is_err());
        assert!(parse_headers(&[H_LENGTH, 0, 0]).is_err());
        assert!(parse_headers(&[H_NAME, 0, 4, 0]).is_err());
    }

    async fn serve_all(
        io: tokio::io::DuplexStream,
        accept: bool,
        limit: u64,
    ) -> Vec<(Offer, Result<Vec<u8>>)> {
        let mut server = Server::new(io);
        let mut got = Vec::new();
        while let Some(offer) = server.next().await.unwrap() {
            if !accept {
                server.refuse(code::FORBIDDEN).await.unwrap();
                got.push((offer, Err(ObexError::Refused(code::FORBIDDEN))));
                continue;
            }
            let mut data = Vec::new();
            match server.receive(&mut data, limit, |_| {}).await {
                Ok(n) => {
                    assert_eq!(n as usize, data.len());
                    server.finish(true).await.unwrap();
                    got.push((offer, Ok(data)));
                }
                Err(e) => {
                    got.push((offer, Err(e)));
                    break;
                }
            }
        }
        got
    }

    #[tokio::test]
    async fn pushes_files_of_every_size() {
        let (a, b) = tokio::io::duplex(4096);
        let server = tokio::spawn(serve_all(b, true, u64::MAX));
        let big: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let mut client = Client::connect(a).await.unwrap();
        let mut seen = Vec::new();
        client
            .put("empty.txt", None, 0, &[][..], |n| seen.push(n))
            .await
            .unwrap();
        client
            .put(
                "one.bin",
                Some("application/octet-stream"),
                1,
                &[7u8][..],
                |_| {},
            )
            .await
            .unwrap();
        client
            .put("big.bin", None, big.len() as u64, &big[..], |n| {
                seen.push(n)
            })
            .await
            .unwrap();
        client.disconnect().await;
        let got = server.await.unwrap();
        assert_eq!(got.len(), 3);
        assert_eq!(got[0].0.name, "empty.txt");
        assert_eq!(got[0].1.as_ref().unwrap(), &Vec::<u8>::new());
        assert_eq!(got[1].0.mime.as_deref(), Some("application/octet-stream"));
        assert_eq!(got[1].0.length, Some(1));
        assert_eq!(got[1].1.as_ref().unwrap(), &vec![7u8]);
        assert_eq!(got[2].0.length, Some(big.len() as u64));
        assert_eq!(got[2].1.as_ref().unwrap(), &big);
        // Accepted (0), then progress up to the whole file.
        assert_eq!(seen.first(), Some(&0));
        assert_eq!(seen.last(), Some(&(big.len() as u64)));
    }

    #[tokio::test]
    async fn a_refusal_reaches_the_sender() {
        let (a, b) = tokio::io::duplex(4096);
        let server = tokio::spawn(serve_all(b, false, u64::MAX));
        let mut client = Client::connect(a).await.unwrap();
        let err = client
            .put("no.txt", None, 5, &b"hello"[..], |_| {})
            .await
            .unwrap_err();
        assert!(err.declined(), "{err}");
        client.disconnect().await;
        assert_eq!(server.await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn the_limit_stops_a_large_object() {
        let (a, b) = tokio::io::duplex(4096);
        let server = tokio::spawn(serve_all(b, true, 1000));
        let mut client = Client::connect(a).await.unwrap();
        let data = vec![1u8; 50_000];
        let err = client
            .put("big", None, data.len() as u64, &data[..], |_| {})
            .await
            .unwrap_err();
        assert!(
            matches!(err, ObexError::Refused(code::ENTITY_TOO_LARGE)),
            "{err}"
        );
        let got = server.await.unwrap();
        assert!(matches!(got[0].1, Err(ObexError::TooLarge)));
    }

    /// The other side gets no packet larger than it takes, whatever the file
    /// is called, and as much of the name as fits.
    #[tokio::test]
    async fn packets_fit_the_other_side() {
        for name in [
            "a.txt".to_string(),
            "x".repeat(251) + ".txt",
            "\u{e7}".repeat(127),
        ] {
            for data in [&b""[..], &[1; 1000]] {
                let (a, mut b) = tokio::io::duplex(4096);
                let sent = tokio::spawn({
                    let name = name.clone();
                    async move {
                        let mut client = Client::connect(a).await.unwrap();
                        let len = data.len() as u64;
                        client
                            .put(&name, Some("text/plain"), len, data, |_| {})
                            .await
                    }
                });
                let (mut got, mut called) = (Vec::new(), String::new());
                loop {
                    let p = read_packet(&mut b, false).await.unwrap().unwrap();
                    assert!(p.encode().len() <= MIN_PACKET, "{}", p.encode().len());
                    called.extend(p.name());
                    p.body().for_each(|b| got.extend_from_slice(b));
                    let mut reply = Packet::new(code::CONTINUE);
                    if p.code == CONNECT {
                        reply.connect = Some((OBEX_VERSION, 0, MIN_PACKET as u16));
                    }
                    if p.code != PUT {
                        reply.code = code::SUCCESS;
                    }
                    write_packet(&mut b, &reply).await.unwrap();
                    if p.code == PUT_FINAL {
                        break;
                    }
                }
                sent.await.unwrap().unwrap();
                assert_eq!(got, data);
                assert_eq!(called.rsplit_once('.'), {
                    let ext = name.rsplit_once('.').map(|(_, ext)| ext);
                    ext.map(|ext| (&called[..called.len() - ext.len() - 1], ext))
                });
                assert!(called == name || called.len() > 80, "{called}");
            }
        }
    }

    #[tokio::test]
    async fn a_short_source_is_caught() {
        let (a, b) = tokio::io::duplex(4096);
        tokio::spawn(serve_all(b, true, u64::MAX));
        let mut client = Client::connect(a).await.unwrap();
        let err = client
            .put("short", None, 10, &b"abc"[..], |_| {})
            .await
            .unwrap_err();
        assert!(matches!(err, ObexError::SourceChanged));
    }

    #[tokio::test]
    async fn headers_spread_over_packets_are_gathered() {
        // Some senders put the length first and the name in a later packet.
        let (mut a, b) = tokio::io::duplex(4096);
        let server = tokio::spawn(serve_all(b, true, u64::MAX));
        let mut hello = Packet::new(CONNECT);
        hello.connect = Some((OBEX_VERSION, 0, 1024));
        write_packet(&mut a, &hello).await.unwrap();
        assert_eq!(
            read_packet(&mut a, true).await.unwrap().unwrap().code,
            code::SUCCESS
        );
        write_packet(&mut a, &Packet::new(PUT).with(Header::Length(2)))
            .await
            .unwrap();
        assert_eq!(
            read_packet(&mut a, false).await.unwrap().unwrap().code,
            code::CONTINUE
        );
        let last = Packet::new(PUT_FINAL)
            .with(Header::Name("late.txt".into()))
            .with(Header::EndOfBody(b"hi".to_vec()));
        write_packet(&mut a, &last).await.unwrap();
        assert_eq!(
            read_packet(&mut a, false).await.unwrap().unwrap().code,
            code::SUCCESS
        );
        write_packet(&mut a, &Packet::new(DISCONNECT))
            .await
            .unwrap();
        let got = server.await.unwrap();
        assert_eq!(got[0].0.name, "late.txt");
        assert_eq!(got[0].0.length, Some(2));
        assert_eq!(got[0].1.as_ref().unwrap(), b"hi");
    }

    #[tokio::test]
    async fn an_oversized_packet_is_rejected() {
        let (mut a, b) = tokio::io::duplex(64);
        let server = tokio::spawn(async move { Server::new(b).next().await });
        a.write_all(&[PUT, 0xFF, 0xFF]).await.unwrap();
        assert!(matches!(
            server.await.unwrap(),
            Err(ObexError::Malformed("packet length"))
        ));
    }
}
