//! The two built-in outbounds: straight to the destination, or nowhere.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use async_trait::async_trait;
use bytes::Bytes;
use ferry_common::net::bind_udp;
use ferry_common::{BoxDatagram, BoxStream, Dialer, Host, Outbound, OutboundDatagram, Target};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::AbortHandle;

pub struct Direct {
    name: String,
    dialer: Dialer,
}

impl Direct {
    pub fn new(dialer: Dialer) -> Self {
        Self::named("DIRECT", dialer)
    }

    /// A direct outbound under another name (a `type: direct` proxy entry).
    pub fn named(name: impl Into<String>, dialer: Dialer) -> Self {
        Self { name: name.into(), dialer }
    }
}

#[async_trait]
impl Outbound for Direct {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "Direct"
    }

    fn supports_udp(&self) -> bool {
        true
    }

    async fn connect_tcp(&self, target: &Target) -> io::Result<BoxStream> {
        Ok(Box::new(self.dialer.tcp(target).await?))
    }

    async fn connect_udp(&self) -> io::Result<BoxDatagram> {
        let (replies, inbox) = mpsc::channel(APART_QUEUE);
        Ok(Box::new(DirectDatagram {
            dialer: self.dialer.clone(),
            v4: bind_udp(false)?,
            // No IPv6 on this machine is not an error; v6 destinations just fail.
            v6: bind_udp(true).ok(),
            names: Mutex::new(Names::default()),
            replies,
            inbox: Mutex::new(inbox),
        }))
    }
}

/// Remembers which destination each remote address stands for, so replies
/// can be reported under the name (or address) the application used.
#[derive(Default)]
struct Names {
    forward: HashMap<Target, SocketAddr>,
    /// The destination each remote address answers for on the shared
    /// sockets: the first one sent there. Replies on one socket can only be
    /// told apart by the address they come from, so another destination
    /// with the same address (two names a DNS server answers with the same
    /// address, or a name and that address itself) gets a socket of its own
    /// in `apart`.
    owner: HashMap<SocketAddr, Target>,
    apart: HashMap<Target, Apart>,
}

const MAX_NAMES: usize = 256;
const MAX_OWNERS: usize = 1024;
/// Most destinations of one DIRECT socket that have a socket of their own;
/// past that, the one idle longest loses its socket (and replies still on
/// the way to it).
const MAX_APART: usize = 64;
const APART_QUEUE: usize = 128;

/// The socket of a destination that shares its address with another one.
struct Apart {
    socket: Arc<UdpSocket>,
    addr: SocketAddr,
    last: Instant,
    reader: AbortHandle,
}

impl Drop for Apart {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

struct DirectDatagram {
    dialer: Dialer,
    v4: UdpSocket,
    v6: Option<UdpSocket>,
    names: Mutex<Names>,
    /// Replies that came in on the sockets in `Names::apart`, already
    /// labelled with their destination.
    replies: mpsc::Sender<(Bytes, Target)>,
    inbox: Mutex<mpsc::Receiver<(Bytes, Target)>>,
}

impl DirectDatagram {
    async fn address_of(&self, target: &Target) -> io::Result<SocketAddr> {
        if let Host::Ip(ip) = &target.host {
            return Ok(SocketAddr::new(*ip, target.port));
        }
        if let Some(addr) = self.names.lock().unwrap().forward.get(target) {
            return Ok(*addr);
        }
        let addrs = self.dialer.resolve(target).await?;
        // Prefer a family we have a socket for.
        let addr = addrs
            .iter()
            .copied()
            .find(|a| a.is_ipv4() || self.v6.is_some())
            .unwrap_or(addrs[0]);
        let mut names = self.names.lock().unwrap();
        if names.forward.len() >= MAX_NAMES {
            names.forward.clear();
        }
        names.forward.insert(target.clone(), addr);
        Ok(addr)
    }

    /// The socket of its own that `target`, sent to `addr`, goes through,
    /// or `None` for the shared sockets (see [`Names::owner`]).
    fn apart_socket(&self, target: &Target, addr: SocketAddr) -> io::Result<Option<Arc<UdpSocket>>> {
        let mut names = self.names.lock().unwrap();
        if let Some(apart) = names.apart.get_mut(target) {
            if apart.addr == addr {
                apart.last = Instant::now();
                return Ok(Some(apart.socket.clone()));
            }
            // The name was resolved anew to another address: decide again.
            names.apart.remove(target);
        }
        match names.owner.get(&addr) {
            Some(owner) if owner == target => return Ok(None),
            Some(_) => {}
            None => {
                if names.owner.len() >= MAX_OWNERS {
                    names.owner.clear();
                }
                names.owner.insert(addr, target.clone());
                return Ok(None);
            }
        }
        if names.apart.len() >= MAX_APART {
            if let Some(idlest) = names.apart.iter().min_by_key(|(_, a)| a.last).map(|(t, _)| t.clone()) {
                names.apart.remove(&idlest);
            }
        }
        let socket = Arc::new(bind_udp(addr.is_ipv6())?);
        let reader = tokio::spawn(read_apart(socket.clone(), addr, target.clone(), self.replies.clone())).abort_handle();
        names.apart.insert(target.clone(), Apart { socket: socket.clone(), addr, last: Instant::now(), reader });
        Ok(Some(socket))
    }

    fn name_of(&self, addr: SocketAddr) -> Target {
        self.names.lock().unwrap().owner.get(&addr).cloned().unwrap_or_else(|| addr.into())
    }
}

/// Passes on the replies to one destination's own socket, labelled with it.
async fn read_apart(socket: Arc<UdpSocket>, addr: SocketAddr, target: Target, replies: mpsc::Sender<(Bytes, Target)>) {
    let mut buf = vec![0u8; 65_536];
    while let Ok((n, from)) = socket.recv_from(&mut buf).await {
        let from = if from == addr { target.clone() } else { Target::from(from) };
        if replies.send((Bytes::copy_from_slice(&buf[..n]), from)).await.is_err() {
            return;
        }
    }
}

fn try_recv(socket: &UdpSocket, buf: &mut [u8]) -> Option<io::Result<(usize, SocketAddr)>> {
    match socket.try_recv_from(buf) {
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => None,
        other => Some(other),
    }
}

async fn readable(socket: Option<&UdpSocket>) -> io::Result<()> {
    match socket {
        Some(socket) => socket.readable().await,
        None => std::future::pending().await,
    }
}

#[async_trait]
impl OutboundDatagram for DirectDatagram {
    async fn send_to(&self, data: &[u8], target: &Target) -> io::Result<()> {
        let addr = self.address_of(target).await?;
        if let Some(socket) = self.apart_socket(target, addr)? {
            socket.send_to(data, addr).await?;
            return Ok(());
        }
        let socket = if addr.is_ipv6() {
            self.v6
                .as_ref()
                .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "IPv6 is not available"))?
        } else {
            &self.v4
        };
        socket.send_to(data, addr).await?;
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Target)> {
        loop {
            // The inbox is locked only while it is polled, never across a wait.
            let apart = std::future::poll_fn(|cx| self.inbox.lock().unwrap().poll_recv(cx));
            let received = tokio::select! {
                ready = self.v4.readable() => { ready?; try_recv(&self.v4, buf) }
                ready = readable(self.v6.as_ref()) => { ready?; try_recv(self.v6.as_ref().unwrap(), buf) }
                // `self` holds a sender, so this never ends.
                Some((data, from)) = apart => {
                    let n = data.len().min(buf.len());
                    buf[..n].copy_from_slice(&data[..n]);
                    return Ok((n, from));
                }
            };
            if let Some(result) = received {
                let (n, from) = result?;
                return Ok((n, self.name_of(from)));
            }
        }
    }
}

pub struct Reject;

impl Reject {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Reject
    }
}

#[async_trait]
impl Outbound for Reject {
    fn name(&self) -> &str {
        "REJECT"
    }

    fn kind(&self) -> &'static str {
        "Reject"
    }

    async fn connect_tcp(&self, target: &Target) -> io::Result<BoxStream> {
        Err(io::Error::new(io::ErrorKind::ConnectionRefused, format!("{target} rejected by rule")))
    }
}
