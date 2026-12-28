//! An injectable, unconnected UDP socket shared by QUIC and traversal protocols.

use std::{
    collections::HashMap,
    io::{self, IoSliceMut},
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};

use async_trait::async_trait;
use quinn::{
    udp::{EcnCodepoint, RecvMeta, Transmit, UdpSocketState},
    AsyncUdpSocket, UdpPoller,
};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::{
    io::Interest,
    net::UdpSocket,
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::{sleep, timeout},
};
use tokio_util::sync::PollSender;

use crate::stun::codec::{looks_like_stun, Class, Message, TransactionId, DATA, HEADER};

const QUEUE_SIZE: usize = 256;
/// Packets come in bursts, and one without room is lost: QUIC then slows down,
/// as if the network couldn't take more.
const BURST: usize = 2048;
const MAX_TRANSACTIONS: usize = 256;
const SEND_TIMEOUT: Duration = Duration::from_secs(1);

/// Transport information carried alongside one UDP payload.
#[derive(Clone, Copy, Debug)]
pub struct Received {
    pub source: SocketAddr,
    pub destination_ip: Option<IpAddr>,
    pub len: usize,
    pub ecn: Option<EcnCodepoint>,
}

/// One logical local UDP socket. A simulator can preserve the local address
/// while changing the source and destination mappings of individual packets.
/// Only one receive call is in flight. All methods must be cancellation-safe.
#[async_trait]
pub trait DatagramSocket: Send + Sync + 'static {
    fn local_addr(&self) -> io::Result<SocketAddr>;

    /// Whether this socket can also send to IPv4 addresses.
    fn dual_stack(&self) -> bool {
        false
    }

    /// The receiver supplies space for a full UDP datagram.
    async fn recv_from(&self, buffer: &mut [u8]) -> io::Result<Received>;

    /// Send one datagram. The source IP and ECN hints are optional.
    async fn send_to(
        &self,
        data: &[u8],
        target: SocketAddr,
        source_ip: Option<IpAddr>,
        ecn: Option<EcnCodepoint>,
    ) -> io::Result<()>;

    fn may_fragment(&self) -> bool {
        true
    }
}

/// A native UDP socket with packet information and optional IPv4/IPv6 support
/// on an IPv6 wildcard bind.
pub struct NativeSocket {
    socket: UdpSocket,
    state: UdpSocketState,
    dual_stack: bool,
    // Quinn's UDP support enables receive offload on platforms that offer it.
    // Save remaining segments here when one kernel receive yields several.
    gro: tokio::sync::Mutex<ReceiveBuffer>,
}

struct ReceiveBuffer {
    data: Box<[u8]>,
    offset: usize,
    meta: RecvMeta,
}

impl NativeSocket {
    pub fn bind(addr: SocketAddr) -> io::Result<Self> {
        let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
        let dual_stack = addr.is_ipv6() && addr.ip().is_unspecified();
        if addr.is_ipv6() {
            socket.set_only_v6(!dual_stack)?;
        }
        socket.set_nonblocking(true)?;
        // As much of it as the system allows.
        let _ = socket.set_recv_buffer_size(BURST * 2048);
        let _ = socket.set_send_buffer_size(BURST * 2048);
        socket.bind(&addr.into())?;
        Self::new(socket, dual_stack)
    }

    /// Use a bound, non-blocking UDP socket.
    pub fn new(socket: Socket, dual_stack: bool) -> io::Result<Self> {
        let socket: std::net::UdpSocket = socket.into();
        let state = UdpSocketState::new((&socket).into())?;
        Ok(Self {
            state,
            socket: UdpSocket::from_std(socket)?,
            dual_stack,
            gro: tokio::sync::Mutex::new(ReceiveBuffer {
                data: vec![0; 65_535].into_boxed_slice(),
                offset: 0,
                meta: RecvMeta::default(),
            }),
        })
    }
}

#[async_trait]
impl DatagramSocket for NativeSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    fn dual_stack(&self) -> bool {
        self.dual_stack
    }

    async fn recv_from(&self, buffer: &mut [u8]) -> io::Result<Received> {
        let mut gro = self.gro.lock().await;
        if gro.offset == gro.meta.len {
            let mut meta = [RecvMeta::default(); 1];
            self.socket
                .async_io(Interest::READABLE, || {
                    self.state.recv(
                        (&self.socket).into(),
                        &mut [IoSliceMut::new(&mut gro.data)],
                        &mut meta,
                    )
                })
                .await?;
            gro.offset = 0;
            gro.meta = meta[0];
        }
        let len = gro.meta.stride.min(gro.meta.len - gro.offset);
        // Consume an oversized datagram even when the caller supplied a short buffer.
        let start = gro.offset;
        gro.offset += len;
        buffer
            .get_mut(..len)
            .ok_or_else(|| io::Error::other("short datagram buffer"))?
            .copy_from_slice(&gro.data[start..start + len]);
        Ok(Received {
            source: canonical(gro.meta.addr),
            destination_ip: gro.meta.dst_ip.map(|ip| ip.to_canonical()),
            len,
            ecn: gro.meta.ecn,
        })
    }

    async fn send_to(
        &self,
        data: &[u8],
        target: SocketAddr,
        source_ip: Option<IpAddr>,
        ecn: Option<EcnCodepoint>,
    ) -> io::Result<()> {
        let destination = if self.dual_stack {
            mapped(target)
        } else {
            target
        };
        let transmit = Transmit {
            destination,
            contents: data,
            src_ip: source_ip,
            ecn,
            segment_size: None,
        };
        self.socket
            .async_io(Interest::WRITABLE, || {
                self.state.try_send((&self.socket).into(), &transmit)
            })
            .await
    }

    fn may_fragment(&self) -> bool {
        self.state.may_fragment()
    }
}

pub(crate) fn canonical(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => v6
            .ip()
            .to_ipv4_mapped()
            .map_or(addr, |ip| SocketAddr::new(ip.into(), addr.port())),
        _ => addr,
    }
}

fn mapped(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(v4) => SocketAddr::new(v4.ip().to_ipv6_mapped().into(), v4.port()),
        _ => addr,
    }
}

pub(crate) const PUNCH_MAGIC: &[u8; 8] = b"\0FSPNCH\x02";
pub(crate) const PUNCH_LEN: usize = PUNCH_MAGIC.len() + 16 + 1 + 16;

/// Who a packet is for, of all those that share a socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Stun(TransactionId),
    Punch([u8; 16]),
    Quic,
    Nobody,
}

fn kind(data: &[u8]) -> Kind {
    if looks_like_stun(data) {
        let mut id = [0; 12];
        id.copy_from_slice(&data[8..HEADER]);
        Kind::Stun(id)
    } else if data.starts_with(PUNCH_MAGIC) {
        let id = data.get(PUNCH_MAGIC.len()..PUNCH_MAGIC.len() + 16);
        match id.and_then(|id| id.try_into().ok()) {
            Some(id) if data.len() == PUNCH_LEN => Kind::Punch(id),
            _ => Kind::Nobody,
        }
    } else if data.is_empty() {
        Kind::Nobody
    } else {
        Kind::Quic
    }
}

#[derive(Debug)]
pub(crate) struct Packet {
    pub meta: Received,
    pub data: Vec<u8>,
}

struct PendingResponse {
    server: SocketAddr,
    expected: SocketAddr,
    sender: Option<oneshot::Sender<Packet>>,
}

type Pending = HashMap<TransactionId, PendingResponse>;
type Punches = HashMap<[u8; 16], mpsc::Sender<Packet>>;
type Relays = HashMap<SocketAddr, mpsc::Sender<Packet>>;

#[derive(Default)]
struct Routing {
    stun: Arc<Mutex<Pending>>,
    punch: Arc<Mutex<Punches>>,
    turn: Arc<Mutex<Relays>>,
}

pub(crate) struct Registration<K: Eq + std::hash::Hash, V> {
    key: K,
    map: Arc<Mutex<HashMap<K, V>>>,
}

impl<K: Eq + std::hash::Hash, V> Drop for Registration<K, V> {
    fn drop(&mut self) {
        self.map
            .lock()
            .expect("datagram routing lock")
            .remove(&self.key);
    }
}

fn register<K: Copy + Eq + std::hash::Hash, V>(
    map: &Arc<Mutex<HashMap<K, V>>>,
    key: K,
    value: V,
    limit: usize,
) -> io::Result<Registration<K, V>> {
    let mut entries = map.lock().expect("datagram routing lock");
    if entries.len() >= limit || entries.contains_key(&key) {
        return Err(io::Error::other("datagram registration limit or duplicate"));
    }
    entries.insert(key, value);
    Ok(Registration {
        key,
        map: map.clone(),
    })
}

pub(crate) type PunchRegistration = Registration<[u8; 16], mpsc::Sender<Packet>>;
pub(crate) type TurnRegistration = Registration<SocketAddr, mpsc::Sender<Packet>>;

pub(crate) struct Hub {
    socket: Arc<dyn DatagramSocket>,
    routing: Arc<Routing>,
    recv_task: JoinHandle<()>,
}

impl Drop for Hub {
    fn drop(&mut self) {
        self.recv_task.abort();
    }
}

impl Hub {
    pub fn new(socket: Arc<dyn DatagramSocket>) -> (Arc<Self>, mpsc::Receiver<Packet>) {
        let routing = Arc::<Routing>::default();
        let (quic, receiver) = mpsc::channel(BURST);
        let recv_task = tokio::spawn(receive(socket.clone(), routing.clone(), quic));
        (
            Arc::new(Self {
                socket,
                routing,
                recv_task,
            }),
            receiver,
        )
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub fn dual_stack(&self) -> bool {
        self.socket.dual_stack()
    }

    pub async fn send(
        &self,
        data: &[u8],
        target: SocketAddr,
        ip: Option<IpAddr>,
    ) -> io::Result<()> {
        send(&*self.socket, data, target, ip, None).await
    }

    pub async fn transaction(
        &self,
        id: TransactionId,
        request: &[u8],
        server: SocketAddr,
        expected: SocketAddr,
    ) -> fileshare_core::Result<Packet> {
        let (tx, mut rx) = oneshot::channel();
        let _registration = register(
            &self.routing.stun,
            id,
            PendingResponse {
                server: canonical(server),
                expected: canonical(expected),
                sender: Some(tx),
            },
            MAX_TRANSACTIONS,
        )?;
        // A short traversal budget with exponential backoff on UDP loss.
        for delay in [200, 400, 800] {
            self.send(request, server, None).await?;
            if let Ok(received) = timeout(Duration::from_millis(delay), &mut rx).await {
                return received.map_err(|_| fileshare_core::Error::Closed);
            }
        }
        Err(fileshare_core::Error::Timeout)
    }

    pub fn punch(&self, id: [u8; 16]) -> io::Result<(PunchRegistration, mpsc::Receiver<Packet>)> {
        let (tx, rx) = mpsc::channel(64);
        Ok((register(&self.routing.punch, id, tx, 64)?, rx))
    }

    pub fn relay(
        &self,
        server: SocketAddr,
    ) -> io::Result<(TurnRegistration, mpsc::Receiver<Packet>)> {
        let (tx, rx) = mpsc::channel(QUEUE_SIZE);
        Ok((register(&self.routing.turn, canonical(server), tx, 8)?, rx))
    }
}

async fn send(
    socket: &dyn DatagramSocket,
    data: &[u8],
    target: SocketAddr,
    source_ip: Option<IpAddr>,
    ecn: Option<EcnCodepoint>,
) -> io::Result<()> {
    timeout(
        SEND_TIMEOUT,
        socket.send_to(data, canonical(target), source_ip, ecn),
    )
    .await
    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

async fn receive(
    socket: Arc<dyn DatagramSocket>,
    routing: Arc<Routing>,
    quic: mpsc::Sender<Packet>,
) {
    let mut buffer = vec![0; 65_535];
    loop {
        let mut meta = match socket.recv_from(&mut buffer).await {
            Ok(meta) => meta,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::BrokenPipe | io::ErrorKind::NotConnected
                ) =>
            {
                return;
            }
            Err(_) => {
                sleep(Duration::from_millis(5)).await;
                continue;
            }
        };
        let Some(data) = buffer.get(..meta.len) else {
            continue;
        };
        meta.source = canonical(meta.source);
        match kind(data) {
            Kind::Stun(id) => {
                let mut pending = routing.stun.lock().expect("STUN routing lock");
                // Changed-origin tests still receive error responses from the
                // original server. A success must come from the requested origin.
                if let Some(transaction) = pending.get_mut(&id) {
                    if (meta.source == transaction.expected || meta.source == transaction.server)
                        && Message::parse(data).is_ok_and(|msg| match msg.class {
                            Class::Success => meta.source == transaction.expected,
                            Class::Error => meta.source == transaction.server,
                            _ => false,
                        })
                    {
                        if let Some(tx) = transaction.sender.take() {
                            let _ = tx.send(Packet {
                                meta,
                                data: data.to_vec(),
                            });
                        }
                        continue;
                    }
                }
                drop(pending);
                if data[0..2] == (DATA | 0x0010).to_be_bytes() {
                    let relays = routing.turn.lock().expect("TURN routing lock");
                    if let Some(relay) = relays.get(&meta.source) {
                        enqueue(relay, meta, data);
                    }
                }
            }
            Kind::Punch(id) => {
                if let Some(tx) = routing.punch.lock().expect("punch routing lock").get(&id) {
                    enqueue(tx, meta, data);
                }
            }
            Kind::Quic => enqueue(&quic, meta, data),
            Kind::Nobody => {}
        }
    }
}

fn enqueue(to: &mpsc::Sender<Packet>, meta: Received, bytes: &[u8]) {
    if let Ok(permit) = to.try_reserve() {
        permit.send(Packet {
            meta,
            data: bytes.to_vec(),
        });
    }
}

type Sources = Arc<Mutex<HashMap<SocketAddr, (IpAddr, usize)>>>;

pub(crate) struct SourceHint {
    hints: Sources,
    target: SocketAddr,
}

impl Drop for SourceHint {
    fn drop(&mut self) {
        let mut hints = self.hints.lock().expect("QUIC source hints lock");
        if let Some((_, references)) = hints.get_mut(&self.target) {
            *references -= 1;
            if *references == 0 {
                hints.remove(&self.target);
            }
        }
    }
}

#[derive(Debug)]
struct Outgoing {
    target: SocketAddr,
    source_ip: Option<IpAddr>,
    hinted: bool,
    ecn: Option<EcnCodepoint>,
    data: Vec<u8>,
}

pub(crate) struct QuinnSocket {
    hub: Arc<Hub>,
    incoming: Mutex<mpsc::Receiver<Packet>>,
    outgoing: mpsc::Sender<Outgoing>,
    hints: Sources,
    send_task: JoinHandle<()>,
}

impl std::fmt::Debug for QuinnSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuinnSocket")
            .field("address", &self.hub.local_addr())
            .finish()
    }
}

impl QuinnSocket {
    pub fn new(hub: Arc<Hub>, incoming: mpsc::Receiver<Packet>) -> Arc<Self> {
        let (outgoing, mut rx) = mpsc::channel::<Outgoing>(QUEUE_SIZE);
        let socket = hub.socket.clone();
        let send_task = tokio::spawn(async move {
            while let Some(packet) = rx.recv().await {
                // QUIC handles UDP loss and retransmission. An interface
                // address can disappear while a connection is active.
                let sent = send(
                    &*socket,
                    &packet.data,
                    packet.target,
                    packet.source_ip,
                    packet.ecn,
                )
                .await;
                if packet.hinted && sent.is_err() {
                    let _ = send(&*socket, &packet.data, packet.target, None, packet.ecn).await;
                }
            }
        });
        Arc::new(Self {
            hub,
            incoming: Mutex::new(incoming),
            outgoing,
            hints: Sources::default(),
            send_task,
        })
    }

    /// Quinn selects a source for replies; dialed connections use the route
    /// chosen by the system unless an ICE check identified a local interface.
    pub fn prefer_source(&self, target: SocketAddr, ip: Option<IpAddr>) -> Option<SourceHint> {
        let target = canonical(target);
        let ip = ip.filter(|ip| !ip.is_unspecified() && ip.is_ipv4() == target.is_ipv4())?;
        let mut hints = self.hints.lock().expect("QUIC source hints lock");
        if hints.len() >= 128 && !hints.contains_key(&target) {
            return None;
        }
        let entry = hints.entry(target).or_insert((ip, 0));
        entry.1 += 1;
        Some(SourceHint {
            hints: self.hints.clone(),
            target,
        })
    }
}

impl Drop for QuinnSocket {
    fn drop(&mut self) {
        self.send_task.abort();
    }
}

struct QueuePoller(Mutex<PollSender<Outgoing>>);

impl std::fmt::Debug for QueuePoller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("QueuePoller")
    }
}

impl UdpPoller for QueuePoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut sender = self.0.lock().expect("QUIC writer lock");
        match sender.poll_reserve(cx) {
            Poll::Ready(Ok(())) => {
                sender.abort_send();
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(_)) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncUdpSocket for QuinnSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(QueuePoller(Mutex::new(PollSender::new(
            self.outgoing.clone(),
        ))))
    }

    fn try_send(&self, packet: &Transmit<'_>) -> io::Result<()> {
        let permit = self.outgoing.try_reserve().map_err(|err| match err {
            mpsc::error::TrySendError::Full(_) => io::ErrorKind::WouldBlock,
            mpsc::error::TrySendError::Closed(_) => io::ErrorKind::BrokenPipe,
        })?;
        let target = canonical(packet.destination);
        let preferred = if packet.src_ip.is_none() {
            self.hints
                .lock()
                .expect("QUIC source hints lock")
                .get(&target)
                .map(|entry| entry.0)
        } else {
            None
        };
        permit.send(Outgoing {
            target,
            source_ip: packet.src_ip.map(|ip| ip.to_canonical()).or(preferred),
            hinted: preferred.is_some(),
            ecn: packet.ecn,
            data: packet.contents.to_vec(),
        });
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut incoming = self.incoming.lock().expect("QUIC reader lock");
        let v6 = self.local_addr()?.is_ipv6();
        let mut count = 0;
        for (buf, info) in bufs.iter_mut().zip(meta.iter_mut()) {
            let packet = match incoming.poll_recv(cx) {
                Poll::Ready(Some(packet)) => packet,
                Poll::Ready(None) if count == 0 => {
                    return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
                }
                Poll::Pending if count == 0 => return Poll::Pending,
                _ => break,
            };
            let Some(dest) = buf.get_mut(..packet.data.len()) else {
                continue;
            };
            dest.copy_from_slice(&packet.data);
            *info = RecvMeta {
                addr: if v6 {
                    mapped(packet.meta.source)
                } else {
                    packet.meta.source
                },
                len: packet.data.len(),
                stride: packet.data.len(),
                ecn: packet.meta.ecn,
                dst_ip: packet.meta.destination_ip,
            };
            count += 1;
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.hub.local_addr()
    }

    fn may_fragment(&self) -> bool {
        self.hub.socket.may_fragment()
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;
    use crate::stun::codec::Builder;

    /// Each packet gets to the one it's for, whatever is in it. Those of QUIC say so in their first
    /// byte (RFC 9000, 17.2 and 17.3).
    #[kani::proof]
    #[kani::unwind(18)]
    fn what_is_sent_gets_to_the_right_one() {
        let all: [u8; PUNCH_LEN + 1] = kani::any();
        let some = &all[..kani::any_where(|n| *n <= all.len())];
        let is = kind(some);
        if some.first().is_some_and(|first| first & 0xc0 != 0) {
            assert!(is == Kind::Quic);
        }
        if some.starts_with(PUNCH_MAGIC) {
            assert!(!matches!(is, Kind::Quic | Kind::Stun(_)));
        }
    }
}
