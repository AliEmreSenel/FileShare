//! FileShare over a plugin: what the plugin of `plugin://<id>/...` connects,
//! FileShare runs its own session over, as over any other transport.

use super::Plugins;
use async_trait::async_trait;
use fileshare_core::{
    manifest::TransferId,
    transport::{Address, Link, LinkInfo, Transport, LAST_RESORT},
    Error, Result,
};
use fileshare_ipc::plugin::{self, Door};
use std::{
    collections::HashMap,
    net::Ipv4Addr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};

pub const SCHEME: &str = "plugin";
/// From being told of the door to being there.
const COME_WITHIN: Duration = Duration::from_secs(10);
/// How long a connection may keep us waiting for its token.
const SPEAK_WITHIN: Duration = Duration::from_secs(2);
const TOKEN: usize = 32;

type Expected = Arc<Mutex<HashMap<String, oneshot::Sender<TcpStream>>>>;

/// Where plugins bring their connections: a port only this machine reaches,
/// and a token for each.
#[derive(Default)]
pub struct Hall {
    port: tokio::sync::OnceCell<u16>,
    expected: Expected,
}

/// A connection on its way.
pub struct Guest {
    pub door: Door,
    arrives: oneshot::Receiver<TcpStream>,
}

impl Hall {
    pub async fn expect(&self) -> Result<Guest> {
        let port = *self.port.get_or_try_init(|| self.open()).await?;
        let token = TransferId::random().to_string();
        debug_assert_eq!(token.len(), TOKEN);
        let (tx, arrives) = oneshot::channel();
        let mut expected = self.expected.lock().unwrap();
        expected.retain(|_, tx| !tx.is_closed());
        expected.insert(token.clone(), tx);
        let door = Door { port, token };
        Ok(Guest { door, arrives })
    }

    async fn open(&self) -> Result<u16> {
        let hall = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = hall.local_addr()?.port();
        let expected = self.expected.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = hall.accept().await else {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                };
                let expected = expected.clone();
                tokio::spawn(async move {
                    let mut token = [0; TOKEN];
                    let said = timeout(SPEAK_WITHIN, stream.read_exact(&mut token)).await;
                    if !matches!(said, Ok(Ok(_))) {
                        return;
                    }
                    let token = String::from_utf8_lossy(&token);
                    let who = expected.lock().unwrap().remove(&*token);
                    if let Some(who) = who {
                        let _ = stream.set_nodelay(true);
                        let _ = who.send(stream);
                    }
                });
            }
        });
        Ok(port)
    }
}

impl Guest {
    pub async fn arrive(self) -> Result<TcpStream> {
        match timeout(COME_WITHIN, self.arrives).await {
            Ok(Ok(stream)) => Ok(stream),
            _ => Err(Error::Timeout),
        }
    }
}

pub fn link(plugin: &str, to: &str, relayed: bool, stream: TcpStream) -> Link {
    Link {
        io: Box::new(stream),
        info: LinkInfo {
            transport: plugin.to_string(),
            remote: format!("{SCHEME}://{plugin}/{to}"),
            relayed,
            via: None,
        },
    }
}

/// Dials through whichever plugins there are.
pub struct ThroughPlugins(pub Arc<Plugins>);

#[async_trait]
impl Transport for ThroughPlugins {
    fn name(&self) -> &'static str {
        SCHEME
    }
    fn schemes(&self) -> Vec<&'static str> {
        vec![SCHEME]
    }
    fn address_priority(&self, _: &Address) -> i32 {
        LAST_RESORT
    }
    async fn dial(&self, addr: &Address) -> Result<Link> {
        let no = |e: &dyn std::fmt::Display| Error::Other(format!("{addr}: {e}"));
        let (id, to) = (addr.rest().split_once('/')).ok_or_else(|| no(&"not an address"))?;
        let plugin = self.0.link(id).map_err(|e| no(&e))?;
        let guest = self.0.hall.expect().await?;
        let dial = plugin::Dial {
            to: to.to_string(),
            door: guest.door.clone(),
        };
        let dialed = plugin.call(plugin::DIAL, dial);
        let dialed: plugin::Dialed = dialed.await.map_err(|e| no(&e))?;
        Ok(link(id, to, dialed.relayed, guest.arrive().await?))
    }
}
