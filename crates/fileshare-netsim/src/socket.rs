//! Simulated UDP socket (`quinn::AsyncUdpSocket`), Quinn runtime (`quinn::Runtime`),
//! and simulated reliable TCP-like stream (`SimTcpListener` / `SimTcpStream`) over `SimNet`.

use crate::{
    nat::PacketProto,
    net::{HostId, InboundPacket, SimNet, SocketId},
};
use bytes::{BufMut, Bytes, BytesMut};
use quinn::{
    udp::{RecvMeta, Transmit},
    AsyncTimer, AsyncUdpSocket, Runtime, UdpPoller,
};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    future::Future,
    io::{self, IoSliceMut},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{mpsc, Notify},
    time::{sleep_until, Instant},
};

// ============================================================================
// Simulated UDP Socket for Quinn 0.11
// ============================================================================

/// Simulated UDP socket backed by [`SimNet`], implementing [`quinn::AsyncUdpSocket`].
#[derive(Debug)]
pub struct SimUdpSocket {
    net: SimNet,
    id: SocketId,
    may_fragment: bool,
}

impl SimUdpSocket {
    /// Bind a new simulated UDP socket on `host` at `bind_addr`.
    pub fn bind(net: SimNet, host: HostId, bind_addr: SocketAddr) -> io::Result<Arc<Self>> {
        let (id, _) = net.bind_socket(host, PacketProto::Udp, bind_addr)?;
        Ok(Arc::new(Self {
            net,
            id,
            may_fragment: false,
        }))
    }

    /// Control what `may_fragment()` reports to Quinn.
    pub fn with_may_fragment(mut self, may_fragment: bool) -> Self {
        self.may_fragment = may_fragment;
        self
    }

    pub fn net(&self) -> &SimNet {
        &self.net
    }

    pub fn socket_id(&self) -> SocketId {
        self.id
    }
}

impl Drop for SimUdpSocket {
    fn drop(&mut self) {
        self.net.close_socket(self.id);
    }
}

#[derive(Debug)]
struct SimUdpPoller;

impl UdpPoller for SimUdpPoller {
    fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncUdpSocket for SimUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(SimUdpPoller)
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        if let Some(seg) = transmit.segment_size {
            for chunk in transmit.contents.chunks(seg.max(1)) {
                self.net
                    .send_packet(self.id, transmit.destination, Bytes::copy_from_slice(chunk))?;
            }
        } else {
            self.net.send_packet(
                self.id,
                transmit.destination,
                Bytes::copy_from_slice(transmit.contents),
            )?;
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let max = bufs.len().min(meta.len());
        let mut count = 0;
        while count < max {
            match self.net.poll_recv_packet(self.id, cx.waker()) {
                Poll::Ready(Ok(pkt)) => {
                    let dst_buf = &mut bufs[count];
                    let n = pkt.payload.len().min(dst_buf.len());
                    dst_buf[..n].copy_from_slice(&pkt.payload[..n]);
                    meta[count] = RecvMeta {
                        addr: pkt.src,
                        len: n,
                        stride: n,
                        ecn: None,
                        dst_ip: Some(pkt.dst_ip),
                    };
                    count += 1;
                }
                Poll::Ready(Err(e)) => {
                    if count > 0 {
                        return Poll::Ready(Ok(count));
                    }
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => {
                    if count > 0 {
                        return Poll::Ready(Ok(count));
                    }
                    return Poll::Pending;
                }
            }
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.net.socket_local_addr(self.id)
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        self.may_fragment
    }
}

/// Quinn [`Runtime`] backed by Tokio's paused-compatible clock and timers.
#[derive(Debug, Default, Clone)]
pub struct SimQuicRuntime;

impl Runtime for SimQuicRuntime {
    fn new_timer(&self, i: std::time::Instant) -> Pin<Box<dyn AsyncTimer>> {
        Box::pin(sleep_until(i.into()))
    }

    fn spawn(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) {
        tokio::spawn(future);
    }

    fn wrap_udp_socket(&self, _t: std::net::UdpSocket) -> io::Result<Arc<dyn AsyncUdpSocket>> {
        Err(io::Error::other(
            "SimQuicRuntime requires Endpoint::new_with_abstract_socket with SimUdpSocket",
        ))
    }

    fn now(&self) -> std::time::Instant {
        Instant::now().into_std()
    }
}

// ============================================================================
// Simulated Reliable TCP-like Stream over SimNet (PacketProto::Tcp)
// ============================================================================

const FLAG_SYN: u8 = 0x01;
const FLAG_ACK: u8 = 0x02;
const FLAG_FIN: u8 = 0x04;
const FLAG_RST: u8 = 0x08;
const FLAG_DATA: u8 = 0x10;

/// Header size: conn_id(8) + seq(4) + ack(4) + flags(1) + payload_len(2) + tag(4) = 23 bytes.
const TCP_HDR_LEN: usize = 23;
const DEFAULT_MSS: usize = 1024;
const INITIAL_RTO: Duration = Duration::from_millis(80);
const MAX_RTO: Duration = Duration::from_secs(2);
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(25);
const TCP_WINDOW_SEGS: usize = 32;

/// Tuning parameters for [`SimTcpStream`] / [`SimTcpListener`].
#[derive(Clone, Debug)]
pub struct SimTcpConfig {
    pub mss: usize,
    pub initial_rto: Duration,
    pub max_rto: Duration,
    pub idle_timeout: Duration,
}

impl Default for SimTcpConfig {
    fn default() -> Self {
        Self {
            mss: DEFAULT_MSS,
            initial_rto: INITIAL_RTO,
            max_rto: MAX_RTO,
            idle_timeout: TCP_IDLE_TIMEOUT,
        }
    }
}

#[derive(Clone, Debug)]
struct TcpSeg {
    conn_id: u64,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: Bytes,
}

impl TcpSeg {
    fn encode(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(TCP_HDR_LEN + self.payload.len());
        buf.put_u64(self.conn_id);
        buf.put_u32(self.seq);
        buf.put_u32(self.ack);
        buf.put_u8(self.flags);
        buf.put_u16(self.payload.len() as u16);
        buf.put_slice(&[0u8; 4]); // placeholder for tag
        buf.put_slice(&self.payload);
        let tag = compute_tag(&buf);
        buf[19..23].copy_from_slice(&tag);
        buf.freeze()
    }

    fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < TCP_HDR_LEN {
            return None;
        }
        let payload_len = u16::from_be_bytes([raw[17], raw[18]]) as usize;
        if raw.len() != TCP_HDR_LEN + payload_len {
            return None;
        }
        let mut check = raw.to_vec();
        let recv_tag = [raw[19], raw[20], raw[21], raw[22]];
        check[19..23].copy_from_slice(&[0u8; 4]);
        if compute_tag(&check) != recv_tag {
            return None;
        }
        let conn_id = u64::from_be_bytes(raw[0..8].try_into().ok()?);
        let seq = u32::from_be_bytes(raw[8..12].try_into().ok()?);
        let ack = u32::from_be_bytes(raw[12..16].try_into().ok()?);
        let flags = raw[16];
        let payload = Bytes::copy_from_slice(&raw[TCP_HDR_LEN..]);
        Some(Self {
            conn_id,
            seq,
            ack,
            flags,
            payload,
        })
    }
}

fn compute_tag(buf: &[u8]) -> [u8; 4] {
    let h = blake3::hash(buf);
    let b = h.as_bytes();
    [b[0], b[1], b[2], b[3]]
}

#[derive(Debug)]
struct TcpConnShared {
    recv_buf: VecDeque<u8>,
    send_buf: VecDeque<u8>,
    peer_fin: bool,
    local_fin: bool,
    closed: bool,
    err: Option<io::ErrorKind>,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
    send_capacity: usize,
}

impl TcpConnShared {
    fn new() -> Self {
        Self {
            recv_buf: VecDeque::new(),
            send_buf: VecDeque::new(),
            peer_fin: false,
            local_fin: false,
            closed: false,
            err: None,
            read_waker: None,
            write_waker: None,
            send_capacity: 256 * 1024,
        }
    }

    fn wake_all(&mut self) {
        if let Some(w) = self.read_waker.take() {
            w.wake();
        }
        if let Some(w) = self.write_waker.take() {
            w.wake();
        }
    }
}

/// Reliable ordered byte stream over [`SimNet`] `PacketProto::Tcp`.
pub struct SimTcpStream {
    shared: Arc<Mutex<TcpConnShared>>,
    tx_notify: Arc<Notify>,
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
}

impl std::fmt::Debug for SimTcpStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SimTcpStream")
            .field("local", &self.local_addr)
            .field("remote", &self.remote_addr)
            .finish()
    }
}

impl SimTcpStream {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn remote_addr(&self) -> SocketAddr {
        self.remote_addr
    }

    /// Connect to `remote` from `host` using `mss` max segment payload size.
    pub async fn connect_with_mss(
        net: SimNet,
        host: HostId,
        remote: SocketAddr,
        mss: usize,
    ) -> io::Result<Self> {
        Self::connect_with_config(
            net,
            host,
            remote,
            SimTcpConfig {
                mss,
                ..Default::default()
            },
        )
        .await
    }

    /// Connect to `remote` from `host` with custom [`SimTcpConfig`].
    pub async fn connect_with_config(
        net: SimNet,
        host: HostId,
        remote: SocketAddr,
        mut cfg: SimTcpConfig,
    ) -> io::Result<Self> {
        cfg.mss = cfg.mss.max(64);
        let bind_ip = if remote.is_ipv4() {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
        };
        let (sock_id, local_addr) = net.bind_socket(host, PacketProto::Tcp, SocketAddr::new(bind_ip, 0))?;
        let conn_id = net.fork_rng().next_u64().max(1);
        let shared = Arc::new(Mutex::new(TcpConnShared::new()));
        let tx_notify = Arc::new(Notify::new());
        let (rx_tx, rx_rx) = mpsc::unbounded_channel();
        let (est_tx, est_rx) = tokio::sync::oneshot::channel();

        // Socket reader forwarding valid segments for `conn_id`.
        let net_r = net.clone();
        tokio::spawn(async move {
            loop {
                match recv_socket_packet(&net_r, sock_id).await {
                    Ok(pkt) => {
                        if let Some(seg) = TcpSeg::decode(&pkt.payload) {
                            if seg.conn_id == conn_id && rx_tx.send((pkt.src, seg)).is_err() {
                                break;
                            }
                        }
                    }
                    Err(_) => break,
                }
            }
        });

        let shared_c = shared.clone();
        let notify_c = tx_notify.clone();
        tokio::spawn(async move {
            run_tcp_connection(
                TcpRole::Client { est_tx: Some(est_tx) },
                net,
                sock_id,
                true,
                conn_id,
                remote,
                cfg,
                rx_rx,
                shared_c,
                notify_c,
            )
            .await;
        });

        est_rx
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::ConnectionReset))??;

        Ok(Self {
            shared,
            tx_notify,
            local_addr,
            remote_addr: remote,
        })
    }

    /// Connect with default MSS (1024 bytes).
    pub async fn connect(net: SimNet, host: HostId, remote: SocketAddr) -> io::Result<Self> {
        Self::connect_with_mss(net, host, remote, DEFAULT_MSS).await
    }
}

impl Drop for SimTcpStream {
    fn drop(&mut self) {
        {
            let mut g = self.shared.lock().unwrap();
            g.local_fin = true;
            g.closed = true;
        }
        self.tx_notify.notify_one();
    }
}

impl AsyncRead for SimTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut g = self.shared.lock().unwrap();
        if !g.recv_buf.is_empty() {
            let n = buf.remaining().min(g.recv_buf.len());
            let mut tmp = vec![0u8; n];
            for b in &mut tmp {
                *b = g.recv_buf.pop_front().unwrap();
            }
            buf.put_slice(&tmp);
            return Poll::Ready(Ok(()));
        }
        if g.peer_fin {
            return Poll::Ready(Ok(()));
        }
        if let Some(err) = g.err {
            return Poll::Ready(Err(io::Error::from(err)));
        }
        if g.closed {
            return Poll::Ready(Ok(()));
        }
        g.read_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for SimTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut g = self.shared.lock().unwrap();
        if let Some(err) = g.err {
            return Poll::Ready(Err(io::Error::from(err)));
        }
        if g.closed || g.local_fin {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        let avail = g.send_capacity.saturating_sub(g.send_buf.len());
        if avail == 0 {
            g.write_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = avail.min(data.len());
        g.send_buf.extend(&data[..n]);
        drop(g);
        self.tx_notify.notify_one();
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        {
            let mut g = self.shared.lock().unwrap();
            g.local_fin = true;
        }
        self.tx_notify.notify_one();
        Poll::Ready(Ok(()))
    }
}

/// Listener accepting [`SimTcpStream`] connections on [`SimNet`].
pub struct SimTcpListener {
    net: SimNet,
    sock_id: SocketId,
    local_addr: SocketAddr,
    accept_rx: mpsc::UnboundedReceiver<SimTcpStream>,
    close_tx: tokio::sync::watch::Sender<bool>,
}

impl SimTcpListener {
    pub fn bind(net: SimNet, host: HostId, addr: SocketAddr) -> io::Result<Self> {
        Self::bind_with_mss(net, host, addr, DEFAULT_MSS)
    }

    pub fn bind_with_mss(
        net: SimNet,
        host: HostId,
        addr: SocketAddr,
        mss: usize,
    ) -> io::Result<Self> {
        Self::bind_with_config(
            net,
            host,
            addr,
            SimTcpConfig {
                mss,
                ..Default::default()
            },
        )
    }

    pub fn bind_with_config(
        net: SimNet,
        host: HostId,
        addr: SocketAddr,
        mut cfg: SimTcpConfig,
    ) -> io::Result<Self> {
        cfg.mss = cfg.mss.max(64);
        let (sock_id, local_addr) = net.bind_socket(host, PacketProto::Tcp, addr)?;
        let (accept_tx, accept_rx) = mpsc::unbounded_channel();
        let (close_tx, mut close_rx) = tokio::sync::watch::channel(false);

        let net_d = net.clone();
        tokio::spawn(async move {
            let mut conns: HashMap<u64, mpsc::UnboundedSender<(SocketAddr, TcpSeg)>> = HashMap::new();
            loop {
                let pkt = tokio::select! {
                    _ = close_rx.changed() => break,
                    r = recv_socket_packet(&net_d, sock_id) => match r {
                        Ok(p) => p,
                        Err(_) => break,
                    }
                };
                let Some(seg) = TcpSeg::decode(&pkt.payload) else {
                    continue;
                };
                if let Some(tx) = conns.get(&seg.conn_id) {
                    if tx.send((pkt.src, seg.clone())).is_err() {
                        conns.remove(&seg.conn_id);
                    } else {
                        continue;
                    }
                }
                if (seg.flags & FLAG_SYN) != 0 && (seg.flags & FLAG_ACK) == 0 {
                    let (rx_tx, rx_rx) = mpsc::unbounded_channel();
                    let _ = rx_tx.send((pkt.src, seg.clone()));
                    conns.insert(seg.conn_id, rx_tx);
                    let shared = Arc::new(Mutex::new(TcpConnShared::new()));
                    let tx_notify = Arc::new(Notify::new());
                    let stream = SimTcpStream {
                        shared: shared.clone(),
                        tx_notify: tx_notify.clone(),
                        local_addr,
                        remote_addr: pkt.src,
                    };
                    let _ = accept_tx.send(stream);
                    let net_c = net_d.clone();
                    let cfg_c = cfg.clone();
                    tokio::spawn(async move {
                        run_tcp_connection(
                            TcpRole::Server,
                            net_c,
                            sock_id,
                            false,
                            seg.conn_id,
                            pkt.src,
                            cfg_c,
                            rx_rx,
                            shared,
                            tx_notify,
                        )
                        .await;
                    });
                }
            }
        });

        Ok(Self {
            net,
            sock_id,
            local_addr,
            accept_rx,
            close_tx,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn accept(&mut self) -> io::Result<SimTcpStream> {
        self.accept_rx
            .recv()
            .await
            .ok_or_else(|| io::Error::from(io::ErrorKind::BrokenPipe))
    }
}

impl Drop for SimTcpListener {
    fn drop(&mut self) {
        let _ = self.close_tx.send(true);
        self.net.close_socket(self.sock_id);
    }
}

async fn recv_socket_packet(net: &SimNet, sock_id: SocketId) -> io::Result<InboundPacket> {
    std::future::poll_fn(|cx| net.poll_recv_packet(sock_id, cx.waker())).await
}

enum TcpRole {
    Client {
        est_tx: Option<tokio::sync::oneshot::Sender<io::Result<()>>>,
    },
    Server,
}

#[derive(Clone, Debug)]
struct UnackedSeg {
    seg: TcpSeg,
    #[allow(dead_code)]
    sent_at: Instant,
    next_rto: Instant,
    rto: Duration,
}

#[allow(clippy::too_many_arguments)]
async fn run_tcp_connection(
    mut role: TcpRole,
    net: SimNet,
    sock_id: SocketId,
    owns_socket: bool,
    conn_id: u64,
    mut remote: SocketAddr,
    cfg: SimTcpConfig,
    mut rx: mpsc::UnboundedReceiver<(SocketAddr, TcpSeg)>,
    shared: Arc<Mutex<TcpConnShared>>,
    tx_notify: Arc<Notify>,
) {
    let mss = cfg.mss;
    let initial_rto = cfg.initial_rto;
    let max_rto = cfg.max_rto;
    let idle_timeout = cfg.idle_timeout;
    let mut established = false;
    let mut send_next: u32 = 1;
    let mut send_unacked: u32 = 1;
    let mut recv_next: u32 = 0;
    let mut unacked: BTreeMap<u32, UnackedSeg> = BTreeMap::new();
    let mut ooo_recv: BTreeMap<u32, Bytes> = BTreeMap::new();
    let mut fin_seq: Option<u32> = None;
    let mut peer_fin_seq: Option<u32> = None;
    let mut last_progress = Instant::now();

    // Send initial SYN if client.
    if matches!(role, TcpRole::Client { .. }) {
        let syn = TcpSeg {
            conn_id,
            seq: 0,
            ack: 0,
            flags: FLAG_SYN,
            payload: Bytes::new(),
        };
        let _ = net.send_packet(sock_id, remote, syn.encode());
        let now = Instant::now();
        unacked.insert(
            0,
            UnackedSeg {
                seg: syn,
                sent_at: now,
                next_rto: now + initial_rto,
                rto: initial_rto,
            },
        );
        send_unacked = 0;
        send_next = 1;
    }

    loop {
        let now = Instant::now();
        if now.saturating_duration_since(last_progress) >= idle_timeout {
            if let TcpRole::Client { est_tx } = &mut role {
                if let Some(tx) = est_tx.take() {
                    let _ = tx.send(Err(io::Error::from(io::ErrorKind::TimedOut)));
                }
            }
            let mut g = shared.lock().unwrap();
            g.err = Some(io::ErrorKind::TimedOut);
            g.wake_all();
            break;
        }

        // Pull pending outbound data if established and window allows.
        if established {
            let (chunks, want_fin, is_closed) = {
                let mut g = shared.lock().unwrap();
                let mut chunks = Vec::new();
                while unacked.len() + chunks.len() < TCP_WINDOW_SEGS && !g.send_buf.is_empty() {
                    let n = g.send_buf.len().min(mss);
                    let mut v = Vec::with_capacity(n);
                    for _ in 0..n {
                        v.push(g.send_buf.pop_front().unwrap());
                    }
                    chunks.push(Bytes::from(v));
                }
                if !chunks.is_empty() {
                    if let Some(w) = g.write_waker.take() {
                        w.wake();
                    }
                }
                (chunks, g.local_fin && g.send_buf.is_empty(), g.closed)
            };

            for chunk in chunks {
                let seq = send_next;
                send_next = send_next.wrapping_add(chunk.len() as u32);
                let seg = TcpSeg {
                    conn_id,
                    seq,
                    ack: recv_next,
                    flags: FLAG_DATA | FLAG_ACK,
                    payload: chunk,
                };
                let _ = net.send_packet(sock_id, remote, seg.encode());
                unacked.insert(
                    seq,
                    UnackedSeg {
                        seg,
                        sent_at: now,
                        next_rto: now + initial_rto,
                        rto: initial_rto,
                    },
                );
            }

            if want_fin && fin_seq.is_none() {
                let seq = send_next;
                send_next = send_next.wrapping_add(1);
                fin_seq = Some(seq);
                let seg = TcpSeg {
                    conn_id,
                    seq,
                    ack: recv_next,
                    flags: FLAG_FIN | FLAG_ACK,
                    payload: Bytes::new(),
                };
                let _ = net.send_packet(sock_id, remote, seg.encode());
                unacked.insert(
                    seq,
                    UnackedSeg {
                        seg,
                        sent_at: now,
                        next_rto: now + initial_rto,
                        rto: initial_rto,
                    },
                );
            }

            if is_closed && fin_seq.is_some() && unacked.is_empty() && peer_fin_seq.is_some() {
                break;
            }
        }

        // Retransmit any expired unacked segments.
        for item in unacked.values_mut() {
            if item.next_rto <= now {
                item.seg.ack = recv_next;
                let _ = net.send_packet(sock_id, remote, item.seg.encode());
                item.rto = (item.rto * 2).min(max_rto);
                item.next_rto = now + item.rto;
            }
        }

        // Compute next wake time (earliest RTO or idle deadline).
        let next_rto = unacked.values().map(|u| u.next_rto).min();
        let idle_at = last_progress + idle_timeout;
        let wake_at = next_rto.map_or(idle_at, |t| t.min(idle_at));

        tokio::select! {
            _ = sleep_until(wake_at) => {}
            _ = tx_notify.notified() => {}
            pkt = rx.recv() => {
                let Some((src, seg)) = pkt else {
                    let mut g = shared.lock().unwrap();
                    g.err = Some(io::ErrorKind::ConnectionReset);
                    g.wake_all();
                    break;
                };
                remote = src;
                last_progress = Instant::now();

                if (seg.flags & FLAG_RST) != 0 {
                    if let TcpRole::Client { est_tx } = &mut role {
                        if let Some(tx) = est_tx.take() {
                            let _ = tx.send(Err(io::Error::from(io::ErrorKind::ConnectionReset)));
                        }
                    }
                    let mut g = shared.lock().unwrap();
                    g.err = Some(io::ErrorKind::ConnectionReset);
                    g.wake_all();
                    break;
                }

                // Server handshake: SYN -> SYN-ACK.
                if (seg.flags & FLAG_SYN) != 0 && (seg.flags & FLAG_ACK) == 0 {
                    if !established {
                        recv_next = seg.seq.wrapping_add(1);
                        let synack = TcpSeg {
                            conn_id,
                            seq: 0,
                            ack: recv_next,
                            flags: FLAG_SYN | FLAG_ACK,
                            payload: Bytes::new(),
                        };
                        let _ = net.send_packet(sock_id, remote, synack.encode());
                        unacked.insert(0, UnackedSeg {
                            seg: synack,
                            sent_at: last_progress,
                            next_rto: last_progress + initial_rto,
                            rto: initial_rto,
                        });
                        send_unacked = 0;
                        send_next = 1;
                    } else {
                        let ack_pkt = TcpSeg {
                            conn_id,
                            seq: send_next,
                            ack: recv_next,
                            flags: FLAG_SYN | FLAG_ACK,
                            payload: Bytes::new(),
                        };
                        let _ = net.send_packet(sock_id, remote, ack_pkt.encode());
                    }
                    continue;
                }

                // Client handshake: SYN-ACK -> ACK.
                if (seg.flags & (FLAG_SYN | FLAG_ACK)) == (FLAG_SYN | FLAG_ACK) {
                    if !established {
                        established = true;
                        recv_next = seg.seq.wrapping_add(1);
                        unacked.remove(&0);
                        send_unacked = 1;
                        if let TcpRole::Client { est_tx } = &mut role {
                            if let Some(tx) = est_tx.take() {
                                let _ = tx.send(Ok(()));
                            }
                        }
                    }
                    let ack = TcpSeg {
                        conn_id,
                        seq: send_next,
                        ack: recv_next,
                        flags: FLAG_ACK,
                        payload: Bytes::new(),
                    };
                    let _ = net.send_packet(sock_id, remote, ack.encode());
                    continue;
                }

                // Process cumulative ACK.
                if (seg.flags & FLAG_ACK) != 0 {
                    if !established && matches!(role, TcpRole::Server) && seq_gt(seg.ack, 0) {
                        established = true;
                    }
                    if seq_gt(seg.ack, send_unacked) {
                        send_unacked = seg.ack;
                        let acked_keys: Vec<u32> = unacked
                            .iter()
                            .filter(|(_, u)| {
                                let end = u.seg.seq.wrapping_add(seg_seq_len(&u.seg));
                                !seq_gt(end, seg.ack)
                            })
                            .map(|(k, _)| *k)
                            .collect();
                        for k in acked_keys {
                            unacked.remove(&k);
                        }
                    }
                }

                // Process incoming data.
                let mut need_ack = false;
                if (seg.flags & FLAG_DATA) != 0 && !seg.payload.is_empty() {
                    need_ack = true;
                    if !seq_lt(seg.seq, recv_next) {
                        ooo_recv.entry(seg.seq).or_insert(seg.payload.clone());
                        let mut delivered = false;
                        while let Some(chunk) = ooo_recv.remove(&recv_next) {
                            recv_next = recv_next.wrapping_add(chunk.len() as u32);
                            let mut g = shared.lock().unwrap();
                            g.recv_buf.extend(chunk.iter());
                            delivered = true;
                        }
                        if delivered {
                            let mut g = shared.lock().unwrap();
                            if let Some(w) = g.read_waker.take() {
                                w.wake();
                            }
                        }
                    }
                }

                // Process FIN.
                if (seg.flags & FLAG_FIN) != 0 {
                    need_ack = true;
                    let fseq = seg.seq.wrapping_add(seg.payload.len() as u32);
                    peer_fin_seq = Some(fseq);
                }
                if let Some(fseq) = peer_fin_seq {
                    if recv_next == fseq {
                        recv_next = recv_next.wrapping_add(1);
                        let mut g = shared.lock().unwrap();
                        g.peer_fin = true;
                        g.wake_all();
                        need_ack = true;
                    }
                }

                if need_ack {
                    let ack = TcpSeg {
                        conn_id,
                        seq: send_next,
                        ack: recv_next,
                        flags: FLAG_ACK,
                        payload: Bytes::new(),
                    };
                    let _ = net.send_packet(sock_id, remote, ack.encode());
                }
            }
        }
    }

    if owns_socket {
        net.close_socket(sock_id);
    }
}

fn seg_seq_len(seg: &TcpSeg) -> u32 {
    let mut n = seg.payload.len() as u32;
    if (seg.flags & (FLAG_SYN | FLAG_FIN)) != 0 {
        n += 1;
    }
    n
}

fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

fn seq_gt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}
