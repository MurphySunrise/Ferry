//! Plain upstream proxies: HTTP CONNECT (TCP only) and SOCKS5 (TCP, and UDP
//! through UDP ASSOCIATE).

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine;
use bytes::{BufMut, BytesMut};
use ferry_common::net::bind_udp_for;
use ferry_common::{BoxDatagram, BoxStream, Dialer, Host, Outbound, OutboundDatagram, ProxyConfig, Target};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::AbortHandle;

use crate::transport::{check_target, lenient_bool, options, Transport};
use crate::udp::{NamesApart, OpenDatagram};

/// Longest response header an HTTP proxy may send to a CONNECT.
const MAX_HTTP_HEAD: usize = 16 * 1024;

#[derive(Deserialize, Default)]
#[serde(rename_all = "kebab-case", default)]
struct Options {
    username: Option<String>,
    password: Option<String>,
    #[serde(deserialize_with = "lenient_bool")]
    tls: bool,
    sni: Option<String>,
    #[serde(deserialize_with = "lenient_bool")]
    skip_cert_verify: bool,
}

fn credentials(opts: &Options) -> Option<(String, String)> {
    let username = opts.username.clone().filter(|u| !u.is_empty())?;
    Some((username, opts.password.clone().unwrap_or_default()))
}

fn refused(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionRefused, msg)
}

// ---- HTTP CONNECT ----

pub struct Http {
    name: String,
    transport: Transport,
    /// Value of `Proxy-Authorization`, if the node has credentials.
    authorization: Option<String>,
}

pub fn build_http(cfg: &ProxyConfig, dialer: Dialer) -> io::Result<Arc<dyn Outbound>> {
    let opts: Options = options(cfg)?;
    let authorization = credentials(&opts).map(|(user, pass)| {
        format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}")))
    });
    let transport = Transport::with_tls(cfg, dialer, opts.tls, opts.sni.as_deref(), opts.skip_cert_verify)?;
    Ok(Arc::new(Http { name: cfg.name.clone(), transport, authorization }))
}

fn connect_request(target: &Target, authorization: Option<&str>) -> String {
    let mut request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Connection: Keep-Alive\r\n");
    if let Some(value) = authorization {
        request.push_str(&format!("Proxy-Authorization: {value}\r\n"));
    }
    request.push_str("\r\n");
    request
}

#[async_trait]
impl Outbound for Http {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "Http"
    }

    async fn connect_tcp(&self, target: &Target) -> io::Result<BoxStream> {
        let mut stream = self.transport.connect().await?;
        stream.write_all(connect_request(target, self.authorization.as_deref()).as_bytes()).await?;
        stream.flush().await?;
        // Read byte by byte so nothing past the header is consumed.
        let mut head = Vec::with_capacity(128);
        while !head.ends_with(b"\r\n\r\n") {
            if head.len() >= MAX_HTTP_HEAD {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "HTTP proxy response header too large"));
            }
            head.push(stream.read_u8().await?);
        }
        let status_line = head.split(|b| *b == b'\r').next().unwrap_or_default();
        let status_line = String::from_utf8_lossy(status_line);
        match status_line.split_whitespace().nth(1) {
            Some(code) if code.starts_with('2') => Ok(stream),
            _ => Err(refused(format!("HTTP proxy {} answered {:?}", self.name, status_line))),
        }
    }
}

// ---- SOCKS5 ----

const CMD_CONNECT: u8 = 1;
const CMD_UDP_ASSOCIATE: u8 = 3;
/// Largest payload of one UDP datagram over IPv4, SOCKS5 header included.
const MAX_DATAGRAM: usize = 65_507;

#[derive(Clone)]
pub struct Socks5 {
    name: String,
    transport: Transport,
    credentials: Option<(String, String)>,
    udp: bool,
}

pub fn build_socks5(cfg: &ProxyConfig, dialer: Dialer) -> io::Result<Arc<dyn Outbound>> {
    let opts: Options = options(cfg)?;
    let credentials = credentials(&opts);
    if let Some((user, pass)) = &credentials {
        if user.len() > 255 || pass.len() > 255 {
            return Err(crate::transport::invalid(cfg, "`username` and `password` must be at most 255 bytes"));
        }
    }
    let transport = Transport::with_tls(cfg, dialer, opts.tls, opts.sni.as_deref(), opts.skip_cert_verify)?;
    Ok(Arc::new(Socks5 { name: cfg.name.clone(), transport, credentials, udp: cfg.udp }))
}

impl Socks5 {
    /// Connects to the proxy and gets through method negotiation and login.
    /// Also returns the address of the proxy the connection landed on.
    async fn open(&self) -> io::Result<(BoxStream, SocketAddr)> {
        let (mut stream, peer) = self.transport.connect_with_peer().await?;

        // Method negotiation: 0 = none, 2 = username/password.
        let greeting: &[u8] = if self.credentials.is_some() { &[5, 2, 0, 2] } else { &[5, 1, 0] };
        stream.write_all(greeting).await?;
        stream.flush().await?;
        let mut choice = [0u8; 2];
        stream.read_exact(&mut choice).await?;
        if choice[0] != 5 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, format!("{} is not a SOCKS5 server", self.name)));
        }
        match (choice[1], &self.credentials) {
            (0, _) => {}
            (2, Some((user, pass))) => {
                let mut auth = Vec::with_capacity(3 + user.len() + pass.len());
                auth.push(1);
                auth.push(user.len() as u8);
                auth.extend_from_slice(user.as_bytes());
                auth.push(pass.len() as u8);
                auth.extend_from_slice(pass.as_bytes());
                stream.write_all(&auth).await?;
                stream.flush().await?;
                let mut status = [0u8; 2];
                stream.read_exact(&mut status).await?;
                if status[1] != 0 {
                    return Err(refused(format!("SOCKS5 proxy {} rejected the username or password", self.name)));
                }
            }
            _ => return Err(refused(format!("SOCKS5 proxy {} offers no usable authentication method", self.name))),
        }
        Ok((stream, peer))
    }

    /// Sends one request and returns the address in the reply (BND.ADDR).
    async fn request(&self, stream: &mut BoxStream, cmd: u8, target: &Target) -> io::Result<Target> {
        let mut request = BytesMut::with_capacity(3 + target.socks_len());
        request.extend_from_slice(&[5, cmd, 0]);
        target.write_socks(&mut request);
        stream.write_all(&request).await?;
        stream.flush().await?;
        let mut reply = [0u8; 3];
        stream.read_exact(&mut reply).await?;
        if reply[1] != 0 {
            let what = if cmd == CMD_UDP_ASSOCIATE { "the UDP association" } else { "the connection" };
            return Err(refused(format!("SOCKS5 proxy {} refused {what} (code {})", self.name, reply[1])));
        }
        Target::read_socks(stream).await
    }
}

#[async_trait]
impl Outbound for Socks5 {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "Socks5"
    }

    fn supports_udp(&self) -> bool {
        self.udp
    }

    async fn connect_tcp(&self, target: &Target) -> io::Result<BoxStream> {
        check_target(target)?;
        let (mut stream, _) = self.open().await?;
        // The bound address is of no use to us, but it has to be read.
        self.request(&mut stream, CMD_CONNECT, target).await?;
        Ok(stream)
    }

    /// UDP ASSOCIATE; a destination name gets an association of its own
    /// (see [`NamesApart`]).
    async fn connect_udp(&self) -> io::Result<BoxDatagram> {
        if !self.udp {
            return Err(io::Error::new(io::ErrorKind::Unsupported, format!("{} does not support UDP", self.name)));
        }
        let shared = self.associate().await?;
        let this = self.clone();
        let open: OpenDatagram = Arc::new(move || {
            let this = this.clone();
            Box::pin(async move { this.associate().await })
        });
        Ok(Box::new(NamesApart::new(shared, open)))
    }
}

impl Socks5 {
    /// UDP ASSOCIATE (RFC 1928 section 7). The proxy names a UDP relay; the
    /// association lasts as long as the TCP connection that asked for it.
    async fn associate(&self) -> io::Result<BoxDatagram> {
        let (mut control, server) = self.open().await?;
        // We do not know yet which address we will send from: all zeros.
        let unknown = Target::ip(Ipv4Addr::UNSPECIFIED.into(), 0);
        let bound = self.request(&mut control, CMD_UDP_ASSOCIATE, &unknown).await?;
        if bound.port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("SOCKS5 proxy {} named a UDP relay with port 0", self.name),
            ));
        }
        let relay = match &bound.host {
            // "Wherever you reached me": the address of the control connection.
            Host::Ip(ip) if ip.is_unspecified() => SocketAddr::new(server.ip(), bound.port),
            Host::Ip(ip) => SocketAddr::new(*ip, bound.port),
            Host::Domain(_) => self.transport.dialer().resolve(&bound).await?[0],
        };
        let socket = bind_udp_for(relay)?;

        let (ended, closed) = watch::channel(false);
        let control = tokio::spawn(async move {
            // Nothing is expected on this connection any more; its end is the
            // end of the association.
            let mut sink = [0u8; 64];
            while matches!(control.read(&mut sink).await, Ok(n) if n > 0) {}
            let _ = ended.send(true);
        })
        .abort_handle();
        Ok(Box::new(Socks5Datagram {
            socket,
            relay,
            closed,
            control,
            scratch: tokio::sync::Mutex::new(vec![0u8; 65_536]),
        }))
    }
}

/// Appends the header every datagram to or from the relay starts with:
/// `RSV(2) FRAG(1) ATYP ADDR PORT`. Fragments are never sent.
fn udp_header(target: &Target, dst: &mut BytesMut) {
    dst.put_slice(&[0, 0, 0]);
    target.write_socks(dst);
}

/// Splits a datagram from the relay into the remote address and the payload.
/// `None` for a fragment (reassembly is optional and not done here) and for
/// anything malformed.
fn parse_udp_packet(packet: &[u8]) -> Option<(Target, &[u8])> {
    if *packet.get(2)? != 0 {
        return None;
    }
    let (from, used) = Target::parse_socks(&packet[3..])?;
    Some((from, &packet[3 + used..]))
}

fn association_closed() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "the SOCKS5 proxy closed the UDP association")
}

struct Socks5Datagram {
    socket: UdpSocket,
    relay: SocketAddr,
    /// Turns true when the control connection ends.
    closed: watch::Receiver<bool>,
    /// The task holding the control connection; stopping it closes the connection.
    control: AbortHandle,
    /// Where a datagram is received before its header is taken off.
    scratch: tokio::sync::Mutex<Vec<u8>>,
}

impl Drop for Socks5Datagram {
    fn drop(&mut self) {
        self.control.abort();
    }
}

#[async_trait]
impl OutboundDatagram for Socks5Datagram {
    async fn send_to(&self, data: &[u8], target: &Target) -> io::Result<()> {
        check_target(target)?;
        if 3 + target.socks_len() + data.len() > MAX_DATAGRAM {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "UDP packet too large"));
        }
        if *self.closed.borrow() {
            return Err(association_closed());
        }
        let mut packet = BytesMut::with_capacity(3 + target.socks_len() + data.len());
        udp_header(target, &mut packet);
        packet.put_slice(data);
        self.socket.send_to(&packet, self.relay).await?;
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Target)> {
        let mut closed = self.closed.clone();
        let mut scratch = self.scratch.lock().await;
        loop {
            let (len, sender) = tokio::select! {
                received = self.socket.recv_from(&mut scratch[..]) => received?,
                // Also ends when the task is gone without having said so.
                _ = closed.wait_for(|ended| *ended) => return Err(association_closed()),
            };
            // Only the relay may speak for the remote side.
            if sender != self.relay {
                continue;
            }
            let Some((from, payload)) = parse_udp_packet(&scratch[..len]) else {
                continue;
            };
            let n = payload.len().min(buf.len());
            buf[..n].copy_from_slice(&payload[..n]);
            return Ok((n, from));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_request_format() {
        assert_eq!(
            connect_request(&Target::domain("example.com", 443), Some("Basic dTpw")),
            "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Connection: Keep-Alive\r\nProxy-Authorization: Basic dTpw\r\n\r\n"
        );
        assert!(connect_request(&Target::from_host_port("::1", 80), None).starts_with("CONNECT [::1]:80 HTTP/1.1\r\n"));
    }

    #[test]
    fn socks5_udp_header_and_parsing() {
        let mut packet = BytesMut::new();
        udp_header(&Target::from_host_port("8.8.8.8", 53), &mut packet);
        assert_eq!(&packet[..], &[0, 0, 0, 1, 8, 8, 8, 8, 0, 53]);
        packet.put_slice(b"query");
        let (from, payload) = parse_udp_packet(&packet).unwrap();
        assert_eq!((from, payload), (Target::from_host_port("8.8.8.8", 53), &b"query"[..]));

        // Domains travel as domains.
        let mut packet = BytesMut::new();
        udp_header(&Target::domain("example.com", 443), &mut packet);
        assert_eq!(&packet[..5], &[0, 0, 0, 3, 11]);
        assert_eq!(&packet[5..16], b"example.com");
        let (from, payload) = parse_udp_packet(&packet).unwrap();
        assert_eq!((from, payload.len()), (Target::domain("example.com", 443), 0));

        // A fragment, a cut-off header and an unknown address type are dropped.
        assert!(parse_udp_packet(&[0, 0, 1, 1, 8, 8, 8, 8, 0, 53, b'x']).is_none());
        assert!(parse_udp_packet(&[0, 0, 0, 1, 8, 8, 8]).is_none());
        assert!(parse_udp_packet(&[0, 0, 0, 9, 8, 8, 8, 8, 0, 53]).is_none());
        assert!(parse_udp_packet(&[0, 0]).is_none());
    }
}
