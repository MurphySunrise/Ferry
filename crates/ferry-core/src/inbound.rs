//! The mixed port: HTTP proxy and SOCKS5 on one listener, told apart by the
//! first byte of each connection. The same code serves the profile's
//! `listeners:` ([`crate::listeners`]), each with its own [`InboundOptions`]:
//! which protocols, which users, whether UDP, and the proxy it sends
//! everything to.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use bytes::{Buf, Bytes, BytesMut};
use ferry_common::{InboundHandler, InboundKind, Network, Session, Target, UdpAssociation};
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_HEAD: usize = 32 * 1024;
const UDP_IDLE: Duration = Duration::from_secs(120);

/// One user name and password a listener accepts.
#[derive(Clone, PartialEq, Eq)]
pub struct Credential {
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Credential({}, ***)", self.username)
    }
}

/// What one listener accepts, and how it labels what it accepts. Read for
/// each new connection, so a change applies to the next one without the
/// port being closed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InboundOptions {
    /// The listener's name; `None` for the mixed port.
    pub name: Option<String>,
    pub http: bool,
    pub socks: bool,
    /// SOCKS5 UDP ASSOCIATE.
    pub udp: bool,
    /// Empty: no authentication.
    pub users: Vec<Credential>,
    /// Everything goes to this proxy or group, bypassing the rules.
    pub proxy: Option<String>,
}

impl InboundOptions {
    /// The mixed port: both protocols, UDP, no users, routed by the rules.
    pub fn mixed() -> InboundOptions {
        InboundOptions { name: None, http: true, socks: true, udp: true, users: Vec::new(), proxy: None }
    }

    fn session(&self, network: Network, kind: InboundKind, peer: SocketAddr, local: Option<SocketAddr>, target: Target) -> Session {
        let mut session = Session::new(network, kind, peer, target);
        session.inbound_addr = local;
        session.inbound_name = self.name.clone();
        session.special_proxy = self.proxy.clone();
        session
    }

    /// Whether `user` and `password` are one of the accepted pairs. Every
    /// pair is compared in full, in time that does not depend on where the
    /// first difference is.
    pub fn accepts(&self, user: &[u8], password: &[u8]) -> bool {
        let mut ok = 0u8;
        for c in &self.users {
            ok |= ct_eq(c.username.as_bytes(), user) & ct_eq(c.password.as_bytes(), password);
        }
        ok == 1
    }
}

/// 1 when equal, 0 when not, without stopping at the first difference.
fn ct_eq(a: &[u8], b: &[u8]) -> u8 {
    let n = a.len().max(b.len());
    let mut diff = (a.len() != b.len()) as u8;
    for i in 0..n {
        diff |= a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0);
    }
    std::hint::black_box(diff == 0) as u8
}

pub struct MixedListener {
    pub addr: SocketAddr,
    task: Option<JoinHandle<()>>,
}

impl MixedListener {
    /// Stops accepting and returns once the port is released. Connections
    /// already accepted are not affected.
    pub async fn stop(mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
    }
}

impl Drop for MixedListener {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

pub async fn start(addr: SocketAddr, handler: Arc<dyn InboundHandler>) -> io::Result<MixedListener> {
    start_with(addr, handler, Arc::new(ArcSwap::from_pointee(InboundOptions::mixed()))).await
}

/// A listener with its own options; see [`InboundOptions`].
pub async fn start_with(
    addr: SocketAddr,
    handler: Arc<dyn InboundHandler>,
    options: Arc<ArcSwap<InboundOptions>>,
) -> io::Result<MixedListener> {
    let listener = TcpListener::bind(addr).await?;
    let addr = listener.local_addr()?;
    Ok(accept_loop(listener, addr, handler, options))
}

pub(crate) fn serve_bound(listener: TcpListener, addr: SocketAddr, handler: Arc<dyn InboundHandler>) -> MixedListener {
    accept_loop(listener, addr, handler, Arc::new(ArcSwap::from_pointee(InboundOptions::mixed())))
}

fn accept_loop(
    listener: TcpListener,
    addr: SocketAddr,
    handler: Arc<dyn InboundHandler>,
    options: Arc<ArcSwap<InboundOptions>>,
) -> MixedListener {
    let task = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, peer)) => {
                    let handler = handler.clone();
                    let options = options.load_full();
                    tokio::spawn(async move {
                        let _ = stream.set_nodelay(true);
                        keep_alive(&stream);
                        tokio::select! {
                            biased;
                            _ = handler.stopped() => {},
                            result = serve(stream, peer, handler.clone(), options) => {
                                if let Err(e) = result { debug!("入站连接 {peer} 握手失败：{e}"); }
                            }
                        }
                    });
                }
                Err(e) => {
                    // Usually "too many open files"; back off instead of spinning.
                    warn!("接受连接失败：{e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    });
    MixedListener { addr, task: Some(task) }
}

/// Probes an idle client connection so that one whose client vanished (a
/// LAN device that left, a machine that went to sleep) is noticed and its
/// resources released, instead of lasting until the far end of the relay
/// gives up: after 60 s without traffic, every 15 s, closed after 4
/// unanswered probes. A client that is merely quiet answers the probes from
/// its kernel and is kept as long as it likes.
fn keep_alive(stream: &TcpStream) {
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        let fd = stream.as_raw_fd();
        let set = |level: libc::c_int, name: libc::c_int, value: libc::c_int| {
            // SAFETY: setsockopt on a socket this function borrows, with an
            // int option value of the right size.
            unsafe {
                libc::setsockopt(
                    fd,
                    level,
                    name,
                    (&value as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        };
        set(libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1);
        set(libc::IPPROTO_TCP, libc::TCP_KEEPALIVE, 60);
        set(libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, 15);
        set(libc::IPPROTO_TCP, libc::TCP_KEEPCNT, 4);
    }
    #[cfg(not(target_os = "macos"))]
    let _ = stream;
}

async fn serve(stream: TcpStream, peer: SocketAddr, handler: Arc<dyn InboundHandler>, options: Arc<InboundOptions>) -> io::Result<()> {
    let mut first = [0u8; 1];
    let n = tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.peek(&mut first))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "等待首个字节超时"))??;
    if n == 0 {
        return Ok(());
    }
    if first[0] == 5 {
        if !options.socks {
            return Err(invalid("这个端口不接受 SOCKS5"));
        }
        socks5(stream, peer, handler, options).await
    } else {
        if !options.http {
            return Err(invalid("这个端口只接受 SOCKS5"));
        }
        http(stream, peer, handler, options).await
    }
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

fn denied(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, msg.to_string())
}

// ---------------------------------------------------------------- SOCKS5

async fn socks5(mut stream: TcpStream, peer: SocketAddr, handler: Arc<dyn InboundHandler>, options: Arc<InboundOptions>) -> io::Result<()> {
    let need_auth = !options.users.is_empty();
    let request = async {
        let mut head = [0u8; 2];
        stream.read_exact(&mut head).await?;
        let mut methods = vec![0u8; head[1] as usize];
        stream.read_exact(&mut methods).await?;
        if need_auth {
            if !methods.contains(&2) {
                stream.write_all(&[5, 0xFF]).await?;
                return Err(denied("这个端口要求用户名和密码，客户端没有提供"));
            }
            stream.write_all(&[5, 2]).await?;
            // RFC 1929: VER ULEN UNAME PLEN PASSWD
            let mut ver = [0u8; 2];
            stream.read_exact(&mut ver).await?;
            let mut user = vec![0u8; ver[1] as usize];
            stream.read_exact(&mut user).await?;
            let mut plen = [0u8; 1];
            stream.read_exact(&mut plen).await?;
            let mut password = vec![0u8; plen[0] as usize];
            stream.read_exact(&mut password).await?;
            if ver[0] != 1 || !options.accepts(&user, &password) {
                stream.write_all(&[1, 1]).await?;
                return Err(denied("SOCKS5 用户名或密码不对"));
            }
            stream.write_all(&[1, 0]).await?;
        } else {
            if !methods.contains(&0) {
                stream.write_all(&[5, 0xFF]).await?;
                return Err(invalid("客户端要求认证，本端口不设认证"));
            }
            stream.write_all(&[5, 0]).await?;
        }

        let mut req = [0u8; 3];
        stream.read_exact(&mut req).await?;
        if req[0] != 5 {
            return Err(invalid("不是 SOCKS5 请求"));
        }
        let target = Target::read_socks(&mut stream).await?;
        Ok::<_, io::Error>((req[1], target))
    };
    let (command, target) = tokio::time::timeout(HANDSHAKE_TIMEOUT, request)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 握手超时"))??;
    let local = stream.local_addr().ok();

    match command {
        1 => {
            stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            let session = options.session(Network::Tcp, InboundKind::Socks5, peer, local, target);
            handler.handle_tcp(Box::new(stream), session).await;
            Ok(())
        }
        3 if options.udp => {
            let local_ip = stream.local_addr()?.ip();
            let socket = UdpSocket::bind(SocketAddr::new(local_ip, 0)).await?;
            let bound = socket.local_addr()?;
            let mut reply = BytesMut::from(&[5u8, 0, 0][..]);
            Target::from(bound).write_socks(&mut reply);
            stream.write_all(&reply).await?;

            // The request names the port the client will send from, when it
            // knows it already (RFC 1928 lets the relay hold it to that).
            let expect_port = (target.port != 0).then_some(target.port);
            let assoc = SocksUdp {
                socket,
                client_ip: peer.ip(),
                expect_port,
                client: Mutex::new(None),
                first: Mutex::new(None),
                inner: tokio::sync::Mutex::new(SocksUdpInner { control: stream, buf: vec![0u8; 65_535] }),
            };
            // The session needs a destination, so wait for the first packet.
            let (data, target) = assoc.recv().await?;
            *assoc.first.lock() = Some((data, target.clone()));
            let source = assoc.client.lock().unwrap_or(peer);
            let mut session = options.session(Network::Udp, InboundKind::Socks5, source, local, target);
            session.control_source = Some(peer);
            handler.handle_udp(Box::new(assoc), session).await;
            Ok(())
        }
        _ => {
            stream.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            Err(invalid(if command == 3 { "这个端口不接受 UDP" } else { "不支持的 SOCKS5 命令" }))
        }
    }
}

struct SocksUdpInner {
    /// The association lives as long as this TCP connection stays open.
    control: TcpStream,
    buf: Vec<u8>,
}

struct SocksUdp {
    socket: UdpSocket,
    client_ip: IpAddr,
    expect_port: Option<u16>,
    client: Mutex<Option<SocketAddr>>,
    first: Mutex<Option<(Bytes, Target)>>,
    inner: tokio::sync::Mutex<SocksUdpInner>,
}

#[async_trait]
impl UdpAssociation for SocksUdp {
    async fn recv(&self) -> io::Result<(Bytes, Target)> {
        if let Some(packet) = self.first.lock().take() {
            return Ok(packet);
        }
        let mut inner = self.inner.lock().await;
        let SocksUdpInner { control, buf } = &mut *inner;
        let mut probe = [0u8; 64];
        loop {
            tokio::select! {
                r = self.socket.recv_from(buf) => {
                    let (n, from) = r?;
                    if from.ip() != self.client_ip || self.expect_port.is_some_and(|p| p != from.port()) || n < 4 || buf[2] != 0 {
                        continue; // foreign sender, runt, or a fragment (not supported)
                    }
                    let Some((target, used)) = Target::parse_socks(&buf[3..n]) else { continue };
                    *self.client.lock() = Some(from);
                    return Ok((Bytes::copy_from_slice(&buf[3 + used..n]), target));
                }
                r = control.read(&mut probe) => {
                    if matches!(r, Ok(0) | Err(_)) {
                        return Err(io::ErrorKind::ConnectionAborted.into());
                    }
                }
                _ = tokio::time::sleep(UDP_IDLE) => return Err(io::ErrorKind::TimedOut.into()),
            }
        }
    }

    async fn send(&self, data: &[u8], from: &Target) -> io::Result<()> {
        let Some(client) = *self.client.lock() else { return Ok(()) };
        let mut packet = BytesMut::with_capacity(3 + from.socks_len() + data.len());
        packet.extend_from_slice(&[0, 0, 0]);
        from.write_socks(&mut packet);
        packet.extend_from_slice(data);
        self.socket.send_to(&packet, client).await.map(|_| ())
    }

    /// The client may send from a new socket on the same association; the
    /// dispatcher then looks up who owns that one.
    fn source(&self) -> Option<SocketAddr> {
        *self.client.lock()
    }
}

// ---------------------------------------------------------------- HTTP

const PROXY_AUTH_REQUIRED: &[u8] = b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Ferry\"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";

async fn http(mut stream: TcpStream, peer: SocketAddr, handler: Arc<dyn InboundHandler>, options: Arc<InboundOptions>) -> io::Result<()> {
    let mut buf = BytesMut::with_capacity(2048);
    let head_len = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        loop {
            if let Some(pos) = find_head_end(&buf) {
                return Ok(pos);
            }
            if buf.len() > MAX_HEAD {
                return Err(invalid("HTTP 请求头过长"));
            }
            if stream.read_buf(&mut buf).await? == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "请求头没发完连接就断了"));
            }
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "等待 HTTP 请求头超时"))??;

    if !options.users.is_empty() {
        let ok = proxy_credentials(&buf[..head_len]).is_some_and(|(user, password)| options.accepts(&user, &password));
        if !ok {
            let _ = stream.write_all(PROXY_AUTH_REQUIRED).await;
            return Err(denied("HTTP 代理认证没有通过"));
        }
    }

    let parsed = match parse_request(&buf[..head_len]) {
        Ok(p) => p,
        Err(e) => {
            let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").await;
            return Err(e);
        }
    };
    buf.advance(head_len);
    let local = stream.local_addr().ok();

    match parsed {
        Request::Connect(target) => {
            stream.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await?;
            let session = options.session(Network::Tcp, InboundKind::Http, peer, local, target);
            handler.handle_tcp(Box::new(Prefixed { prefix: buf.freeze(), inner: stream }), session).await;
        }
        Request::Forward { target, head } => {
            let mut prefix = BytesMut::from(&head[..]);
            prefix.extend_from_slice(&buf);
            let session = options.session(Network::Tcp, InboundKind::Http, peer, local, target);
            handler.handle_tcp(Box::new(Prefixed { prefix: prefix.freeze(), inner: stream }), session).await;
        }
    }
    Ok(())
}

/// The user name and password of a `Proxy-Authorization: Basic …` header.
fn proxy_credentials(head: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut headers = [httparse::EMPTY_HEADER; 96];
    let mut req = httparse::Request::new(&mut headers);
    req.parse(head).ok()?;
    let value = req.headers.iter().find(|h| h.name.eq_ignore_ascii_case("proxy-authorization"))?.value;
    let value = std::str::from_utf8(value).ok()?.trim();
    let (scheme, encoded) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = base64_decode(encoded.trim())?;
    let colon = decoded.iter().position(|&b| b == b':')?;
    Some((decoded[..colon].to_vec(), decoded[colon + 1..].to_vec()))
}

/// Standard base64, padding optional.
fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let value = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let bytes = text.trim_end_matches('=').as_bytes();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        if chunk.len() == 1 {
            return None;
        }
        let mut acc = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            acc |= value(c)? << (18 - 6 * i);
        }
        out.push((acc >> 16) as u8);
        if chunk.len() > 2 {
            out.push((acc >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(acc as u8);
        }
    }
    Some(out)
}

fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

#[derive(Debug)]
enum Request {
    Connect(Target),
    /// A plain `GET http://host/path` request, with the head rewritten for the
    /// origin server.
    Forward { target: Target, head: Vec<u8> },
}

fn split_host_port(authority: &str, default_port: u16) -> io::Result<Target> {
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or_else(|| invalid("IPv6 地址缺少右括号"))?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().map_err(|_| invalid("端口无效"))?,
            None => default_port,
        };
        (host, port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h, p.parse().map_err(|_| invalid("端口无效"))?),
            None => (authority, default_port),
        }
    };
    if host.is_empty() {
        return Err(invalid("请求里没有主机名"));
    }
    // DNS names are at most 253 bytes, and the proxy protocols carry the
    // length in one byte; a longer "name" cannot be a real destination.
    if host.len() > 253 {
        return Err(invalid("主机名过长"));
    }
    Ok(Target::from_host_port(host, port))
}

fn parse_request(head: &[u8]) -> io::Result<Request> {
    let mut headers = [httparse::EMPTY_HEADER; 96];
    let mut req = httparse::Request::new(&mut headers);
    match req.parse(head) {
        Ok(httparse::Status::Complete(_)) => {}
        _ => return Err(invalid("无法解析 HTTP 请求")),
    }
    let method = req.method.ok_or_else(|| invalid("缺少请求方法"))?;
    let path = req.path.ok_or_else(|| invalid("缺少请求地址"))?;

    if method.eq_ignore_ascii_case("CONNECT") {
        return Ok(Request::Connect(split_host_port(path, 443)?));
    }

    let rest = path
        .strip_prefix("http://")
        .or_else(|| path.strip_prefix("HTTP://"))
        .ok_or_else(|| invalid("不是发给代理的请求（地址不是 http:// 开头）"))?;
    let (authority, origin_path) = match rest.find(['/', '?']) {
        Some(i) if rest.as_bytes()[i] == b'/' => (&rest[..i], rest[i..].to_string()),
        Some(i) => (&rest[..i], format!("/{}", &rest[i..])),
        None => (rest, "/".to_string()),
    };
    let target = split_host_port(authority, 80)?;

    // A WebSocket (or other) upgrade needs its Connection header untouched.
    let upgrade = req.headers.iter().any(|h| h.name.eq_ignore_ascii_case("upgrade"));
    let mut out = Vec::with_capacity(head.len() + 32);
    out.extend_from_slice(format!("{method} {origin_path} HTTP/1.1\r\n").as_bytes());
    for h in req.headers.iter() {
        let name = h.name.to_ascii_lowercase();
        let drop = match name.as_str() {
            "proxy-connection" | "proxy-authorization" | "proxy-authenticate" => true,
            "connection" | "keep-alive" => !upgrade,
            _ => false,
        };
        if !drop {
            out.extend_from_slice(h.name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(h.value);
            out.extend_from_slice(b"\r\n");
        }
    }
    if !upgrade {
        // One request per connection: the next request may be for another
        // host, and this path does not parse responses to find where it starts.
        out.extend_from_slice(b"Connection: close\r\n");
    }
    out.extend_from_slice(b"\r\n");
    Ok(Request::Forward { target, head: out })
}

/// A stream that first yields bytes that were already read from it.
pub(crate) struct Prefixed<S> {
    pub(crate) prefix: Bytes,
    pub(crate) inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = self.prefix.len().min(buf.remaining());
            buf.put_slice(&self.prefix[..n]);
            self.prefix.advance(n);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferry_common::BoxStream;

    #[test]
    fn parses_connect_and_rewrites_plain_requests() {
        match parse_request(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n").unwrap() {
            Request::Connect(t) => assert_eq!(t, Target::domain("example.com", 443)),
            other => panic!("{other:?}"),
        }
        match parse_request(b"CONNECT [2001:db8::1]:8443 HTTP/1.1\r\n\r\n").unwrap() {
            Request::Connect(t) => assert_eq!(t.to_string(), "[2001:db8::1]:8443"),
            other => panic!("{other:?}"),
        }
        let raw = b"GET http://Example.com:8080/a/b?c=1 HTTP/1.1\r\nHost: example.com:8080\r\nProxy-Connection: keep-alive\r\nAccept: */*\r\n\r\n";
        match parse_request(raw).unwrap() {
            Request::Forward { target, head } => {
                assert_eq!(target, Target::domain("example.com", 8080));
                assert_eq!(
                    String::from_utf8(head).unwrap(),
                    "GET /a/b?c=1 HTTP/1.1\r\nHost: example.com:8080\r\nAccept: */*\r\nConnection: close\r\n\r\n"
                );
            }
            other => panic!("{other:?}"),
        }
        let ws = b"GET http://h.test/ws HTTP/1.1\r\nHost: h.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
        match parse_request(ws).unwrap() {
            Request::Forward { head, .. } => {
                let s = String::from_utf8(head).unwrap();
                assert!(s.contains("Connection: Upgrade\r\n") && !s.contains("close"));
            }
            other => panic!("{other:?}"),
        }
        assert!(parse_request(b"GET /not-a-proxy-request HTTP/1.1\r\n\r\n").is_err());
        let long = format!("CONNECT {}:443 HTTP/1.1\r\n\r\n", "a".repeat(254));
        assert!(parse_request(long.as_bytes()).is_err());
        let ok = format!("CONNECT {}:443 HTTP/1.1\r\n\r\n", "a".repeat(253));
        assert!(parse_request(ok.as_bytes()).is_ok());
        assert!(parse_request(b"garbage\r\n\r\n").is_err());
    }

    /// Records each session and echoes the stream back.
    struct Recorder(Mutex<Vec<Session>>);

    #[async_trait]
    impl InboundHandler for Recorder {
        async fn handle_tcp(&self, mut stream: BoxStream, session: Session) {
            self.0.lock().push(session);
            let mut buf = [0u8; 1024];
            while let Ok(n) = stream.read(&mut buf).await {
                if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        }
        async fn handle_udp(&self, assoc: Box<dyn UdpAssociation>, session: Session) {
            self.0.lock().push(session);
            while let Ok((data, target)) = assoc.recv().await {
                let _ = assoc.send(&data, &target).await;
            }
        }
    }

    #[tokio::test]
    async fn mixed_port_speaks_http_and_socks5() {
        let recorder = Arc::new(Recorder(Mutex::new(Vec::new())));
        let listener = start("127.0.0.1:0".parse().unwrap(), recorder.clone()).await.unwrap();

        // HTTP CONNECT
        let mut c = TcpStream::connect(listener.addr).await.unwrap();
        c.write_all(b"CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n\r\n").await.unwrap();
        let mut reply = [0u8; 39];
        c.read_exact(&mut reply).await.unwrap();
        assert!(reply.starts_with(b"HTTP/1.1 200"));
        c.write_all(b"hello").await.unwrap();
        let mut echo = [0u8; 5];
        c.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"hello");

        // Plain HTTP: the echo handler returns the rewritten request.
        let mut c = TcpStream::connect(listener.addr).await.unwrap();
        c.write_all(b"POST http://b.test/x HTTP/1.1\r\nHost: b.test\r\nContent-Length: 2\r\n\r\nhi").await.unwrap();
        c.shutdown().await.unwrap();
        let mut out = String::new();
        c.read_to_string(&mut out).await.unwrap();
        assert_eq!(out, "POST /x HTTP/1.1\r\nHost: b.test\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi");

        // SOCKS5 CONNECT with a domain
        let mut c = TcpStream::connect(listener.addr).await.unwrap();
        c.write_all(&[5, 1, 0]).await.unwrap();
        let mut m = [0u8; 2];
        c.read_exact(&mut m).await.unwrap();
        assert_eq!(m, [5, 0]);
        c.write_all(&[5, 1, 0, 3, 6, b'c', b'.', b't', b'e', b's', b't', 0, 80]).await.unwrap();
        let mut r = [0u8; 10];
        c.read_exact(&mut r).await.unwrap();
        assert_eq!(r[1], 0);
        c.write_all(b"socks").await.unwrap();
        c.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"socks");

        // SOCKS5 UDP ASSOCIATE
        let mut c = TcpStream::connect(listener.addr).await.unwrap();
        c.write_all(&[5, 1, 0]).await.unwrap();
        c.read_exact(&mut m).await.unwrap();
        c.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        c.read_exact(&mut r).await.unwrap();
        assert_eq!(r[..4], [5, 0, 0, 1]);
        let relay = SocketAddr::new("127.0.0.1".parse().unwrap(), u16::from_be_bytes([r[8], r[9]]));
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut packet = vec![0, 0, 0, 1, 9, 9, 9, 9, 0, 53];
        packet.extend_from_slice(b"query");
        udp.send_to(&packet, relay).await.unwrap();
        let mut back = [0u8; 64];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), udp.recv_from(&mut back)).await.unwrap().unwrap();
        assert_eq!(&back[..n], &packet[..]);

        let sessions = recorder.0.lock();
        let seen: Vec<String> = sessions.iter().map(|s| format!("{:?} {}", s.inbound, s.target)).collect();
        assert_eq!(seen, ["Http a.test:443", "Http b.test:80", "Socks5 c.test:80", "Socks5 9.9.9.9:53"]);
    }

    #[test]
    fn credentials_are_read_and_compared_in_full() {
        assert_eq!(base64_decode("dTpzM2NyZXQ=").unwrap(), b"u:s3cret");
        assert_eq!(base64_decode("dTpzM2NyZXQ").unwrap(), b"u:s3cret", "padding optional");
        assert_eq!(base64_decode("").unwrap(), b"");
        assert!(base64_decode("d").is_none() && base64_decode("d$==").is_none());
        let head = b"CONNECT a:1 HTTP/1.1\r\nProxy-Authorization: Basic dTpwOnc=\r\n\r\n";
        assert_eq!(proxy_credentials(head), Some((b"u".to_vec(), b"p:w".to_vec())), "the password may hold a colon");
        assert_eq!(proxy_credentials(b"CONNECT a:1 HTTP/1.1\r\nProxy-Authorization: Bearer x\r\n\r\n"), None);
        assert_eq!(proxy_credentials(b"CONNECT a:1 HTTP/1.1\r\n\r\n"), None);

        let options = InboundOptions {
            users: vec![
                Credential { username: "u".into(), password: "p".into() },
                Credential { username: "v".into(), password: "".into() },
            ],
            ..InboundOptions::mixed()
        };
        assert!(options.accepts(b"u", b"p"));
        assert!(options.accepts(b"v", b""));
        assert!(!options.accepts(b"u", b"pp") && !options.accepts(b"u", b"") && !options.accepts(b"", b"") && !options.accepts(b"U", b"p"));
        assert!(!options.accepts(b"u", b"q"));
        assert!(!InboundOptions::mixed().accepts(b"", b""), "no users: nothing to accept (and nothing asked)");
        assert_eq!((ct_eq(b"abc", b"abc"), ct_eq(b"abc", b"abd"), ct_eq(b"abc", b"ab"), ct_eq(b"", b"")), (1, 0, 0, 1));
        assert_eq!(format!("{:?}", options.users[0]), "Credential(u, ***)", "passwords stay out of logs");
    }

    #[tokio::test]
    async fn a_listener_labels_its_sessions_and_can_refuse_udp() {
        let recorder = Arc::new(Recorder(Mutex::new(Vec::new())));
        let options = InboundOptions { name: Some("work".into()), udp: false, proxy: Some("Office".into()), ..InboundOptions::mixed() };
        let listener = start_with("127.0.0.1:0".parse().unwrap(), recorder.clone(), Arc::new(ArcSwap::from_pointee(options))).await.unwrap();

        let mut c = TcpStream::connect(listener.addr).await.unwrap();
        c.write_all(&[5, 1, 0]).await.unwrap();
        let mut m = [0u8; 2];
        c.read_exact(&mut m).await.unwrap();
        c.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let mut r = [0u8; 10];
        c.read_exact(&mut r).await.unwrap();
        assert_eq!(r[1], 7, "UDP ASSOCIATE refused");

        let mut c = TcpStream::connect(listener.addr).await.unwrap();
        let client = c.local_addr().unwrap();
        c.write_all(b"CONNECT a.test:443 HTTP/1.1\r\n\r\n").await.unwrap();
        let mut reply = [0u8; 39];
        c.read_exact(&mut reply).await.unwrap();
        let sessions = recorder.0.lock();
        let s = &sessions[0];
        assert_eq!((s.inbound_name.as_deref(), s.special_proxy.as_deref()), (Some("work"), Some("Office")));
        assert_eq!((s.source, s.inbound_addr), (client, Some(listener.addr)), "both ends of the application's socket");
        drop(sessions);
        let addr = listener.addr;
        listener.stop().await;
        assert!(TcpStream::connect(addr).await.is_err(), "the port is released when stop returns");
    }
}
