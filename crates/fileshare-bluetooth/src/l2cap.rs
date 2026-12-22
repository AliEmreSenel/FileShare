//! L2CAP channels over Bluetooth LE, from the kernel: BlueZ has no D-Bus
//! API for them. Each send is one packet of at most the peer's MTU, each
//! receive takes one whole; [`Channel`] makes a byte stream of that.

use std::{
    io,
    mem::size_of,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    pin::Pin,
    task::{ready, Context, Poll},
};
use tokio::io::{unix::AsyncFd, AsyncRead, AsyncWrite, Interest, ReadBuf};

const BTPROTO_L2CAP: libc::c_int = 0;
const SOL_BLUETOOTH: libc::c_int = 274;
const BT_SNDMTU: libc::c_int = 12;
const BT_RCVMTU: libc::c_int = 13;
const LE_PUBLIC: u8 = 1;
const LE_RANDOM: u8 = 2;
/// Ports for services without an assigned number.
const DYNAMIC: std::ops::RangeInclusive<u16> = 0x80..=0xff;
/// The largest packet we take.
const MTU: u16 = 8192;
/// Bytes on their way out. Few, or what matters now waits behind them for
/// seconds.
const SEND_BUFFER: libc::c_int = 32 * 1024;

/// `struct sockaddr_l2`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SockAddr {
    family: libc::sa_family_t,
    /// Little endian.
    psm: u16,
    /// Last byte first.
    address: [u8; 6],
    cid: u16,
    kind: u8,
}

const LEN: libc::socklen_t = size_of::<SockAddr>() as libc::socklen_t;

impl SockAddr {
    fn new(address: [u8; 6], kind: u8, psm: u16) -> Self {
        Self {
            family: libc::AF_BLUETOOTH as _,
            psm: psm.to_le(),
            address,
            cid: 0,
            kind,
        }
    }
}

/// `AA:BB:CC:DD:EE:FF`, last byte first.
fn parse(address: &str) -> io::Result<[u8; 6]> {
    let bytes: Option<Vec<u8>> = address
        .split(':')
        .rev()
        .map(|b| u8::from_str_radix(b, 16).ok())
        .collect();
    bytes
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| io::Error::other(format!("bad Bluetooth address {address:?}")))
}

fn format(mut address: [u8; 6]) -> String {
    address.reverse();
    address.map(|b| format!("{b:02X}")).join(":")
}

fn check(result: libc::c_int) -> io::Result<libc::c_int> {
    match result {
        -1 => Err(io::Error::last_os_error()),
        n => Ok(n),
    }
}

fn set<T>(fd: &OwnedFd, level: libc::c_int, name: libc::c_int, value: T) -> io::Result<()> {
    let len = size_of::<T>() as libc::socklen_t;
    // SAFETY: reads a `T` of that size.
    let r =
        unsafe { libc::setsockopt(fd.as_raw_fd(), level, name, (&raw const value).cast(), len) };
    check(r).map(|_| ())
}

fn get<T: Default>(fd: &OwnedFd, level: libc::c_int, name: libc::c_int) -> io::Result<T> {
    let mut value = T::default();
    let mut len = size_of::<T>() as libc::socklen_t;
    // SAFETY: writes at most a `T` of that size, all of them integers.
    check(unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            level,
            name,
            (&raw mut value).cast(),
            &mut len,
        )
    })?;
    Ok(value)
}

/// A socket bound to the adapter's LE side, at `psm` (0: any).
fn socket(psm: u16) -> io::Result<OwnedFd> {
    let kind = libc::SOCK_SEQPACKET | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
    let local = SockAddr::new([0; 6], LE_PUBLIC, psm);
    // SAFETY: the descriptor is new, and ours.
    let fd = unsafe {
        OwnedFd::from_raw_fd(check(libc::socket(
            libc::AF_BLUETOOTH,
            kind,
            BTPROTO_L2CAP,
        ))?)
    };
    // SAFETY: a valid address of the size given.
    check(unsafe { libc::bind(fd.as_raw_fd(), (&raw const local).cast(), LEN) })?;
    set(&fd, SOL_BLUETOOTH, BT_RCVMTU, MTU)?;
    set(&fd, libc::SOL_SOCKET, libc::SO_SNDBUF, SEND_BUFFER)?;
    Ok(fd)
}

fn register(fd: OwnedFd) -> io::Result<AsyncFd<OwnedFd>> {
    // SAFETY: an `OwnedFd` stays open, and the same descriptor, for as long
    // as the `AsyncFd` owns it.
    Ok(unsafe { AsyncFd::register(fd) }?)
}

/// Open a channel to a device that takes them at `psm`, connecting to it
/// first if need be.
pub async fn connect(address: &str, random: bool, psm: u16) -> io::Result<Channel> {
    let kind = if random { LE_RANDOM } else { LE_PUBLIC };
    let to = SockAddr::new(parse(address)?, kind, psm);
    let fd = socket(0)?;
    // SAFETY: a valid address of the size given.
    let r = check(unsafe { libc::connect(fd.as_raw_fd(), (&raw const to).cast(), LEN) });
    match r {
        Err(e) if e.raw_os_error() != Some(libc::EINPROGRESS) => return Err(e),
        _ => {}
    }
    let fd = register(fd)?;
    let _ = fd.writable().await?;
    let error: libc::c_int = get(fd.get_ref(), libc::SOL_SOCKET, libc::SO_ERROR)?;
    match error {
        0 => Channel::new(fd),
        e => Err(io::Error::from_raw_os_error(e)),
    }
}

pub struct Listener {
    fd: AsyncFd<OwnedFd>,
    pub psm: u16,
}

impl Listener {
    /// Take channels at the first free port. Naming one also puts the
    /// socket in the mode LE channels need.
    pub fn bind() -> io::Result<Self> {
        let mut last = io::ErrorKind::AddrInUse.into();
        for psm in DYNAMIC {
            match socket(psm) {
                Ok(fd) => {
                    // SAFETY: a valid descriptor.
                    check(unsafe { libc::listen(fd.as_raw_fd(), 4) })?;
                    let fd = register(fd)?;
                    return Ok(Self { fd, psm });
                }
                Err(e) if e.kind() == io::ErrorKind::AddrInUse => last = e,
                Err(e) => return Err(e),
            }
        }
        Err(last)
    }

    /// The next channel, and the address of the device that opened it.
    pub async fn accept(&self) -> io::Result<(String, Channel)> {
        let mut from = SockAddr::default();
        let mut len = LEN;
        let accept = |fd: &OwnedFd| {
            // SAFETY: `from` has room for `len` bytes of address.
            check(unsafe {
                libc::accept4(
                    fd.as_raw_fd(),
                    (&raw mut from).cast(),
                    &mut len,
                    libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                )
            })
        };
        let fd = self.fd.async_io(Interest::READABLE, accept).await?;
        // SAFETY: a new descriptor, ours.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        Ok((format(from.address), Channel::new(register(fd)?)?))
    }
}

/// An open channel as a byte stream.
pub struct Channel {
    fd: AsyncFd<OwnedFd>,
    /// The largest packet the other side takes.
    send_mtu: usize,
    /// What's left of the last packet.
    packet: Vec<u8>,
    read: usize,
}

impl Channel {
    fn new(fd: AsyncFd<OwnedFd>) -> io::Result<Self> {
        let mtu: u16 = get(fd.get_ref(), SOL_BLUETOOTH, BT_SNDMTU)?;
        Ok(Self {
            fd,
            send_mtu: mtu.max(23).into(),
            packet: Vec::new(),
            read: 0,
        })
    }
}

impl AsyncRead for Channel {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        while me.read == me.packet.len() {
            let mut guard = ready!(me.fd.poll_read_ready(cx))?;
            me.read = 0;
            me.packet.resize(MTU.into(), 0);
            let packet = &mut me.packet;
            let got = guard.try_io(|fd| {
                // SAFETY: receives into a buffer of the length given.
                let n = unsafe {
                    libc::recv(fd.as_raw_fd(), packet.as_mut_ptr().cast(), packet.len(), 0)
                };
                usize::try_from(n).map_err(|_| io::Error::last_os_error())
            });
            me.packet
                .truncate(got.as_ref().map_or(0, |r| *r.as_ref().unwrap_or(&0)));
            match got {
                Ok(Ok(0)) => return Poll::Ready(Ok(())),
                Ok(Ok(_)) => {}
                Ok(Err(e)) => return Poll::Ready(Err(e)),
                Err(_would_block) => {}
            }
        }
        let n = buf.remaining().min(me.packet.len() - me.read);
        buf.put_slice(&me.packet[me.read..me.read + n]);
        me.read += n;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Channel {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let data = &data[..data.len().min(self.send_mtu)];
        loop {
            let mut guard = ready!(self.fd.poll_write_ready(cx))?;
            let sent = guard.try_io(|fd| {
                // SAFETY: sends from a buffer of the length given.
                let n = unsafe {
                    libc::send(
                        fd.as_raw_fd(),
                        data.as_ptr().cast(),
                        data.len(),
                        libc::MSG_NOSIGNAL,
                    )
                };
                usize::try_from(n).map_err(|_| io::Error::last_os_error())
            });
            if let Ok(r) = sent {
                return Poll::Ready(r);
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        // SAFETY: a valid socket; shutting down twice is harmless.
        unsafe { libc::shutdown(self.fd.as_raw_fd(), libc::SHUT_WR) };
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_last_byte_first() {
        let a = parse("AA:BB:CC:DD:EE:0F").unwrap();
        assert_eq!(a, [0x0f, 0xee, 0xdd, 0xcc, 0xbb, 0xaa]);
        assert_eq!(format(a), "AA:BB:CC:DD:EE:0F");
        assert!(parse("AA:BB").is_err() && parse("").is_err());
        assert_eq!(size_of::<SockAddr>(), 14);
    }
}
