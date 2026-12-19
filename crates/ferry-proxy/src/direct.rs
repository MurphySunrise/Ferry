//! The two built-in outbounds: straight to the destination, or nowhere.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Mutex;

use async_trait::async_trait;
use ferry_common::net::bind_udp;
use ferry_common::{BoxDatagram, BoxStream, Dialer, Host, Outbound, OutboundDatagram, Target};
use tokio::net::UdpSocket;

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
        Ok(Box::new(DirectDatagram {
            dialer: self.dialer.clone(),
            v4: bind_udp(false)?,
            // No IPv6 on this machine is not an error; v6 destinations just fail.
            v6: bind_udp(true).ok(),
            names: Mutex::new(Names::default()),
        }))
    }
}

/// Remembers which domain each resolved address stands for, so replies can be
/// reported under the name the application used.
#[derive(Default)]
struct Names {
    forward: HashMap<Target, SocketAddr>,
    reverse: HashMap<SocketAddr, Target>,
}

const MAX_NAMES: usize = 256;

struct DirectDatagram {
    dialer: Dialer,
    v4: UdpSocket,
    v6: Option<UdpSocket>,
    names: Mutex<Names>,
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
            names.reverse.clear();
        }
        names.forward.insert(target.clone(), addr);
        names.reverse.insert(addr, target.clone());
        Ok(addr)
    }

    fn name_of(&self, addr: SocketAddr) -> Target {
        self.names.lock().unwrap().reverse.get(&addr).cloned().unwrap_or_else(|| addr.into())
    }
}

fn try_recv(socket: &UdpSocket, buf: &mut [u8]) -> Option<io::Result<(usize, SocketAddr)>> {
    match socket.try_recv_from(buf) {
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => None,
        other => Some(other),
    }
}

#[async_trait]
impl OutboundDatagram for DirectDatagram {
    async fn send_to(&self, data: &[u8], target: &Target) -> io::Result<()> {
        let addr = self.address_of(target).await?;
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
            let received = match &self.v6 {
                Some(v6) => tokio::select! {
                    ready = self.v4.readable() => { ready?; try_recv(&self.v4, buf) }
                    ready = v6.readable() => { ready?; try_recv(v6, buf) }
                },
                None => {
                    self.v4.readable().await?;
                    try_recv(&self.v4, buf)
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
