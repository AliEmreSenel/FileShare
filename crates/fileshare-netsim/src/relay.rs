//! Simulated reliable relay server and client `Transport` over [`SimNet`]
//! (`PacketProto::Tcp`).
//!
//! Because relay traffic runs over [`SimTcpStream`] (`PacketProto::Tcp`), it
//! traverses all NAT types, bypasses UDP-blocking firewalls, and experiences
//! every `SimNet` packet impairment (loss, reordering, MTU, corruption,
//! partitions, bandwidth caps) as well as relay server crash/restart.

use crate::{
    net::{HostId, SimNet},
    socket::{SimTcpConfig, SimTcpListener, SimTcpStream},
};
use async_trait::async_trait;
use fileshare_core::{
    transport::{Address, Link, LinkInfo, Listener, Transport},
    Error, Result,
};
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{mpsc, watch},
};

const CMD_REGISTER: u8 = 0x01;
const CMD_DIAL: u8 = 0x02;
const CMD_INCOMING: u8 = 0x03;
const CMD_ACCEPT: u8 = 0x04;
const CMD_OK: u8 = 0x05;
const CMD_ERR: u8 = 0x06;
const CMD_PING: u8 = 0x07;

struct RelayInner {
    net: SimNet,
    host: HostId,
    bind_addr: SocketAddr,
    tcp_cfg: SimTcpConfig,
    peers: HashMap<String, mpsc::UnboundedSender<(u64, String)>>,
    pending_dials: HashMap<u64, tokio::sync::oneshot::Sender<SimTcpStream>>,
    next_token: AtomicU64,
    shutdown: Option<watch::Sender<bool>>,
    active_conns: Vec<tokio::task::AbortHandle>,
}

/// Simulated reliable relay server running inside [`SimNet`].
#[derive(Clone)]
pub struct SimRelayServer {
    inner: Arc<Mutex<RelayInner>>,
}

impl std::fmt::Debug for SimRelayServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let g = self.inner.lock().unwrap();
        f.debug_struct("SimRelayServer")
            .field("host", &g.host)
            .field("bind_addr", &g.bind_addr)
            .finish()
    }
}

impl SimRelayServer {
    /// Start a new relay server on `host` bound to `bind_addr`.
    pub fn start(net: SimNet, host: HostId, bind_addr: SocketAddr) -> io::Result<Self> {
        Self::start_with_mss(net, host, bind_addr, 1024)
    }

    pub fn start_with_mss(
        net: SimNet,
        host: HostId,
        bind_addr: SocketAddr,
        mss: usize,
    ) -> io::Result<Self> {
        Self::start_with_tcp_config(
            net,
            host,
            bind_addr,
            SimTcpConfig {
                mss,
                ..Default::default()
            },
        )
    }

    pub fn start_with_tcp_config(
        net: SimNet,
        host: HostId,
        bind_addr: SocketAddr,
        tcp_cfg: SimTcpConfig,
    ) -> io::Result<Self> {
        let srv = Self {
            inner: Arc::new(Mutex::new(RelayInner {
                net,
                host,
                bind_addr,
                tcp_cfg,
                peers: HashMap::new(),
                pending_dials: HashMap::new(),
                next_token: AtomicU64::new(1),
                shutdown: None,
                active_conns: Vec::new(),
            })),
        };
        srv.restart()?;
        Ok(srv)
    }

    pub fn addr(&self) -> SocketAddr {
        self.inner.lock().unwrap().bind_addr
    }

    /// Abruptly crash the relay server: stops accepting, tears down all
    /// registered peer control channels and active relayed streams.
    pub fn crash(&self) {
        let mut g = self.inner.lock().unwrap();
        if let Some(tx) = g.shutdown.take() {
            let _ = tx.send(true);
        }
        for h in g.active_conns.drain(..) {
            h.abort();
        }
        g.peers.clear();
        g.pending_dials.clear();
    }

    /// Restart the relay server on its configured address after a crash.
    pub fn restart(&self) -> io::Result<()> {
        let (net, host, bind_addr, tcp_cfg, mut close_rx) = {
            let mut g = self.inner.lock().unwrap();
            if g.shutdown.is_some() {
                return Ok(());
            }
            let (tx, rx) = watch::channel(false);
            g.shutdown = Some(tx);
            (g.net.clone(), g.host, g.bind_addr, g.tcp_cfg.clone(), rx)
        };

        let mut listener = SimTcpListener::bind_with_config(net, host, bind_addr, tcp_cfg)?;
        let srv = self.clone();
        let handle = tokio::spawn(async move {
            loop {
                let stream = tokio::select! {
                    _ = close_rx.changed() => break,
                    r = listener.accept() => match r {
                        Ok(s) => s,
                        Err(_) => break,
                    }
                };
                let srv_c = srv.clone();
                let mut crx = close_rx.clone();
                let h = tokio::spawn(async move {
                    tokio::select! {
                        _ = crx.changed() => {}
                        _ = handle_relay_client(srv_c, stream) => {}
                    }
                });
                srv.inner
                    .lock()
                    .unwrap()
                    .active_conns
                    .push(h.abort_handle());
            }
        });
        self.inner
            .lock()
            .unwrap()
            .active_conns
            .push(handle.abort_handle());
        Ok(())
    }
}

async fn handle_relay_client(srv: SimRelayServer, mut stream: SimTcpStream) {
    let Ok(cmd) = stream.read_u8().await else {
        return;
    };
    match cmd {
        CMD_REGISTER => {
            let Ok(name) = read_short_str(&mut stream).await else {
                return;
            };
            let (tx, mut rx) = mpsc::unbounded_channel::<(u64, String)>();
            {
                let mut g = srv.inner.lock().unwrap();
                g.peers.insert(name.clone(), tx);
            }
            if stream.write_u8(CMD_OK).await.is_err() {
                return;
            }
            // Forward incoming dial notifications and periodic keepalives.
            let ping_every =
                (srv.inner.lock().unwrap().tcp_cfg.idle_timeout / 4).max(Duration::from_secs(2));
            let mut ping = tokio::time::interval(ping_every);
            ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = ping.tick() => {
                        if stream.write_u8(CMD_PING).await.is_err() {
                            break;
                        }
                    }
                    msg = rx.recv() => match msg {
                        Some((token, from)) => {
                            if stream.write_u8(CMD_INCOMING).await.is_err()
                                || stream.write_u64(token).await.is_err()
                                || write_short_str(&mut stream, &from).await.is_err()
                            {
                                break;
                            }
                        }
                        None => break,
                    }
                }
            }
            let mut g = srv.inner.lock().unwrap();
            g.peers.remove(&name);
        }
        CMD_DIAL => {
            let Ok(target) = read_short_str(&mut stream).await else {
                return;
            };
            let Ok(from) = read_short_str(&mut stream).await else {
                return;
            };
            let dialed = {
                let mut g = srv.inner.lock().unwrap();
                if let Some(peer_tx) = g.peers.get(&target).cloned() {
                    let token = g.next_token.fetch_add(1, Ordering::Relaxed);
                    let (atx, arx) = tokio::sync::oneshot::channel();
                    g.pending_dials.insert(token, atx);
                    Some((token, peer_tx, arx))
                } else {
                    None
                }
            };
            let Some((token, peer_tx, accept_rx)) = dialed else {
                let _ = stream.write_u8(CMD_ERR).await;
                return;
            };

            if peer_tx.send((token, from)).is_err() {
                srv.inner.lock().unwrap().pending_dials.remove(&token);
                let _ = stream.write_u8(CMD_ERR).await;
                return;
            }

            let accept_timeout = srv.inner.lock().unwrap().tcp_cfg.idle_timeout;
            let Some(mut target_stream) = tokio::time::timeout(accept_timeout, accept_rx)
                .await
                .ok()
                .and_then(|r| r.ok())
            else {
                srv.inner.lock().unwrap().pending_dials.remove(&token);
                let _ = stream.write_u8(CMD_ERR).await;
                return;
            };

            if stream.write_u8(CMD_OK).await.is_err() {
                return;
            }
            if target_stream.write_u8(CMD_OK).await.is_err() {
                return;
            }
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut target_stream).await;
        }
        CMD_ACCEPT => {
            let Ok(token) = stream.read_u64().await else {
                return;
            };
            let tx = srv.inner.lock().unwrap().pending_dials.remove(&token);
            if let Some(tx) = tx {
                let _ = tx.send(stream);
            }
        }
        _ => {}
    }
}

/// Client `Transport` implementing `relay://<name>` over [`SimRelayServer`].
#[derive(Clone, Debug)]
pub struct SimRelayTransport {
    net: SimNet,
    host: HostId,
    my_name: String,
    relay_addr: SocketAddr,
    tcp_cfg: SimTcpConfig,
}

impl SimRelayTransport {
    pub fn new(
        net: SimNet,
        host: HostId,
        my_name: impl Into<String>,
        relay_addr: SocketAddr,
    ) -> Arc<Self> {
        Self::with_tcp_config(net, host, my_name, relay_addr, SimTcpConfig::default())
    }

    pub fn with_mss(
        net: SimNet,
        host: HostId,
        my_name: impl Into<String>,
        relay_addr: SocketAddr,
        mss: usize,
    ) -> Arc<Self> {
        Self::with_tcp_config(
            net,
            host,
            my_name,
            relay_addr,
            SimTcpConfig {
                mss,
                ..Default::default()
            },
        )
    }

    pub fn with_tcp_config(
        net: SimNet,
        host: HostId,
        my_name: impl Into<String>,
        relay_addr: SocketAddr,
        tcp_cfg: SimTcpConfig,
    ) -> Arc<Self> {
        Arc::new(Self {
            net,
            host,
            my_name: my_name.into(),
            relay_addr,
            tcp_cfg,
        })
    }

    pub fn address(&self) -> Address {
        Address::new(format!("relay://{}", self.my_name)).expect("valid relay address")
    }
}

#[async_trait]
impl Transport for SimRelayTransport {
    fn name(&self) -> &'static str {
        "relay"
    }

    fn schemes(&self) -> Vec<&'static str> {
        vec!["relay"]
    }

    async fn dial(&self, addr: &Address) -> Result<Link> {
        let target = addr.rest();
        let mut s = SimTcpStream::connect_with_config(
            self.net.clone(),
            self.host,
            self.relay_addr,
            self.tcp_cfg.clone(),
        )
        .await?;
        s.write_u8(CMD_DIAL).await?;
        write_short_str(&mut s, target).await?;
        write_short_str(&mut s, &self.my_name).await?;
        let status = s.read_u8().await.map_err(|_| Error::Closed)?;
        if status != CMD_OK {
            return Err(Error::Io(io::Error::from(io::ErrorKind::ConnectionRefused)));
        }
        Ok(Link {
            io: Box::new(s),
            info: LinkInfo {
                transport: "relay".into(),
                remote: addr.to_string(),
                relayed: true,
                via: None,
            },
        })
    }

    async fn listen(&self) -> Result<Box<dyn Listener>> {
        let (accept_tx, accept_rx) = mpsc::unbounded_channel();
        let (close_tx, mut close_rx) = watch::channel(false);
        let addr = self.address();

        let net = self.net.clone();
        let host = self.host;
        let my_name = self.my_name.clone();
        let relay_addr = self.relay_addr;
        let tcp_cfg = self.tcp_cfg.clone();

        tokio::spawn(async move {
            loop {
                if *close_rx.borrow() {
                    break;
                }
                let Ok(mut ctl) = SimTcpStream::connect_with_config(
                    net.clone(),
                    host,
                    relay_addr,
                    tcp_cfg.clone(),
                )
                .await
                else {
                    tokio::select! {
                        _ = close_rx.changed() => break,
                        _ = tokio::time::sleep(Duration::from_millis(200)) => continue,
                    }
                };
                if ctl.write_u8(CMD_REGISTER).await.is_err()
                    || write_short_str(&mut ctl, &my_name).await.is_err()
                {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                }
                if ctl.read_u8().await.ok() != Some(CMD_OK) {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                }

                let ctl_read_timeout = (tcp_cfg.idle_timeout / 2).max(Duration::from_secs(6));
                loop {
                    let cmd = tokio::select! {
                        _ = close_rx.changed() => return,
                        r = tokio::time::timeout(ctl_read_timeout, ctl.read_u8()) => match r {
                            Ok(Ok(c)) => c,
                            _ => break,
                        }
                    };
                    if cmd == CMD_PING {
                        continue;
                    }
                    if cmd != CMD_INCOMING {
                        break;
                    }
                    let Ok(token) = ctl.read_u64().await else {
                        break;
                    };
                    let Ok(from) = read_short_str(&mut ctl).await else {
                        break;
                    };
                    let net_c = net.clone();
                    let tx_c = accept_tx.clone();
                    let tcp_cfg_c = tcp_cfg.clone();
                    tokio::spawn(async move {
                        let Ok(mut data) =
                            SimTcpStream::connect_with_config(net_c, host, relay_addr, tcp_cfg_c)
                                .await
                        else {
                            return;
                        };
                        if data.write_u8(CMD_ACCEPT).await.is_err()
                            || data.write_u64(token).await.is_err()
                        {
                            return;
                        }
                        if data.read_u8().await.ok() != Some(CMD_OK) {
                            return;
                        }
                        let _ = tx_c.send(Link {
                            io: Box::new(data),
                            info: LinkInfo {
                                transport: "relay".into(),
                                remote: format!("relay://{from}"),
                                relayed: true,
                                via: None,
                            },
                        });
                    });
                }

                tokio::select! {
                    _ = close_rx.changed() => break,
                    _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                }
            }
        });

        Ok(Box::new(SimRelayListener {
            rx: accept_rx,
            addrs: vec![addr],
            _close: close_tx,
        }))
    }
}

struct SimRelayListener {
    rx: mpsc::UnboundedReceiver<Link>,
    addrs: Vec<Address>,
    _close: watch::Sender<bool>,
}

#[async_trait]
impl Listener for SimRelayListener {
    async fn accept(&mut self) -> Result<Link> {
        self.rx.recv().await.ok_or(Error::Closed)
    }

    fn addresses(&self) -> Vec<Address> {
        self.addrs.clone()
    }
}

async fn write_short_str(w: &mut SimTcpStream, s: &str) -> io::Result<()> {
    let b = &s.as_bytes()[..s.len().min(u16::MAX as usize)];
    w.write_u16(b.len() as u16).await?;
    w.write_all(b).await?;
    Ok(())
}

async fn read_short_str(r: &mut SimTcpStream) -> io::Result<String> {
    let n = r.read_u16().await? as usize;
    if n > 2048 {
        return Err(io::Error::from(io::ErrorKind::InvalidData));
    }
    let mut b = vec![0u8; n];
    r.read_exact(&mut b).await?;
    String::from_utf8(b).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))
}
