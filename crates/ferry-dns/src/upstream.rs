//! Upstream DNS servers: plain UDP, plain TCP, DNS over TLS, DNS over HTTPS.
//!
//! A server is reached in one of two ways, fixed when it is built:
//! - directly: every socket comes from `ferry_common::net`, so the query
//!   leaves through the physical interface while TUN mode is on;
//! - through the caller's [`UpstreamDialer`], when `respect-rules` is on or
//!   the entry names a proxy (`#name`).
//!
//! A server given by name is resolved through the bootstrap servers
//! (`default-nameserver`) and nothing else. Those are IP literals reached
//! directly, so finding a DNS server never needs DNS, and never a tunnel.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ferry_common::{net, BoxDatagram, BoxStream, Target};
use futures_util::stream::{FuturesUnordered, StreamExt};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::TlsConnector;

use crate::hooks::{UpstreamDialer, UpstreamTarget};
use crate::message::{self, Question, CLASS_IN, RCODE_NOERROR, RCODE_NXDOMAIN, TYPE_A, TYPE_AAAA};

const UDP_FIRST_WAIT: Duration = Duration::from_secs(1);
const UDP_TOTAL: Duration = Duration::from_secs(3);
const STREAM_TOTAL: Duration = Duration::from_secs(5);
/// How long a resolved DoH/DoT hostname is trusted.
const HOST_TTL: Duration = Duration::from_secs(600);
/// Idle DoH connections older than this are not reused.
const IDLE_MAX_AGE: Duration = Duration::from_secs(20);
const IDLE_MAX_CONNS: usize = 4;
const MAX_MESSAGE: usize = 65535;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Transport {
    Udp,
    Tcp,
    Tls,
    Https { path: String },
}

/// The process-wide rustls provider if the application installed one, so the
/// whole binary shares a single crypto backend; otherwise ring.
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    if let Some(provider) = rustls::crypto::CryptoProvider::get_default() {
        return provider.clone();
    }
    // rustls marks ring as deprecated only because it lacks post-quantum key
    // exchange; it is otherwise fully supported.
    #[allow(deprecated)]
    Arc::new(rustls::crypto::ring::default_provider())
}

pub(crate) struct TlsConfigs {
    pub dot: TlsConnector,
    pub doh: TlsConnector,
}

impl TlsConfigs {
    pub fn new() -> io::Result<Self> {
        let build = |alpn: &[&[u8]]| -> io::Result<TlsConnector> {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let mut cfg = rustls::ClientConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?
            .with_root_certificates(roots)
            .with_no_client_auth();
            cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
            Ok(TlsConnector::from(Arc::new(cfg)))
        };
        Ok(Self { dot: build(&[])?, doh: build(&[b"http/1.1"])? })
    }
}

/// How an entry asks to be reached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Route {
    /// No `#name` suffix: direct, or by the rules when `respect-rules` is on.
    Default,
    /// `#DIRECT`: direct even when `respect-rules` is on.
    Direct,
    /// `#RULES`: by the rules even when `respect-rules` is off.
    Rules,
    /// `#name`: through that proxy or group.
    Via(String),
}

/// One nameserver entry, taken apart. Parsing touches nothing: no socket, no
/// TLS setup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Spec {
    /// The entry as written.
    pub label: String,
    pub transport: Transport,
    /// Hostname or IP literal.
    pub host: String,
    /// Set when `host` is an IP literal.
    pub ip: Option<IpAddr>,
    pub port: u16,
    pub route: Route,
    /// `key=value` options after `#` that Ferry does not act on
    /// (`h3=true`, `skip-cert-verify=true`, `ecs=...`).
    pub ignored: Vec<String>,
}

impl Spec {
    /// Parses one nameserver entry. The error says why it cannot be used.
    pub fn parse(entry: &str) -> Result<Spec, String> {
        let label = entry.trim().to_string();
        let (spec, fragment) = match label.split_once('#') {
            Some((spec, fragment)) => (spec.trim(), fragment),
            None => (label.as_str(), ""),
        };
        // Clash allows "#proxy-name" and "#key=value" options, joined by "&".
        let mut route = Route::Default;
        let mut ignored = Vec::new();
        for part in fragment.split('&').map(str::trim).filter(|p| !p.is_empty()) {
            if part.contains('=') {
                ignored.push(part.to_string());
            } else if part.eq_ignore_ascii_case("DIRECT") {
                route = Route::Direct;
            } else if part == "RULES" {
                route = Route::Rules;
            } else {
                route = Route::Via(part.to_string());
            }
        }
        let (scheme, rest) = match spec.split_once("://") {
            Some((s, r)) => (s.to_ascii_lowercase(), r),
            None => ("udp".to_string(), spec),
        };
        // mihomo's "system" entry means the operating system's resolver.
        // Ferry never asks it: its servers are not ones the profile names.
        if scheme == "system" || spec.eq_ignore_ascii_case("system") {
            return Err("the system resolver is not used".to_string());
        }
        let (transport, hostport, default_port) = match scheme.as_str() {
            "udp" => (Transport::Udp, rest, 53),
            "tcp" => (Transport::Tcp, rest, 53),
            "tls" => (Transport::Tls, rest, 853),
            "https" => {
                let (hostport, path) = match rest.find('/') {
                    Some(i) => (&rest[..i], rest[i..].to_string()),
                    None => (rest, "/dns-query".to_string()),
                };
                (Transport::Https { path }, hostport, 443)
            }
            other => return Err(format!("unsupported scheme {other}://")),
        };
        let Some((host, port)) = split_host_port(hostport.trim_end_matches('/'), default_port) else {
            return Err("invalid address".to_string());
        };
        if host.is_empty() {
            return Err("empty host".to_string());
        }
        Ok(Spec { label, transport, ip: host.parse().ok(), host, port, route, ignored })
    }

    /// True for servers given by IP: usable without any lookup.
    pub fn is_literal(&self) -> bool {
        self.ip.is_some()
    }
}

/// What an exchange may use besides the server itself.
#[derive(Clone, Copy)]
pub(crate) struct Net<'a> {
    /// Resolves the server's own hostname when it has one.
    pub bootstrap: &'a [Arc<Upstream>],
    pub dialer: Option<&'a Arc<dyn UpstreamDialer>>,
}

pub(crate) struct Upstream {
    pub block_ipv6: bool,
    pub label: String,
    pub transport: Transport,
    /// Hostname or IP literal, used for TLS verification and the Host header.
    host: String,
    /// Set when `host` is an IP literal.
    pub ip: Option<IpAddr>,
    port: u16,
    tls: Option<TlsConnector>,
    /// Reached through the [`UpstreamDialer`] instead of directly.
    pub routed: bool,
    /// The proxy the entry named, passed on to the dialer.
    via: Option<String>,
    resolved: Mutex<Option<(Instant, IpAddr)>>,
    idle: Mutex<Vec<(Instant, BoxStream)>>,
}

/// Splits `host`, `host:port`, `[v6]:port` and a bare IPv6 literal.
fn split_host_port(s: &str, default_port: u16) -> Option<(String, u16)> {
    if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None if after.is_empty() => default_port,
            None => return None,
        };
        return Some((host.to_string(), port));
    }
    if s.parse::<IpAddr>().is_ok() {
        return Some((s.to_string(), default_port));
    }
    match s.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => Some((host.to_string(), port.parse().ok()?)),
        Some(_) => None,
        None => Some((s.to_string(), default_port)),
    }
}

impl Upstream {
    /// Builds the server for a parsed entry. `routed` says whether it is
    /// reached through the dialer. Fails only when TLS cannot be set up.
    pub fn build(spec: &Spec, routed: bool, tls: &mut Option<TlsConfigs>) -> io::Result<Upstream> {
        let connector = match spec.transport {
            Transport::Tls | Transport::Https { .. } => {
                if tls.is_none() {
                    *tls = Some(TlsConfigs::new()?);
                }
                let configs = tls.as_ref().unwrap();
                Some(if spec.transport == Transport::Tls { configs.dot.clone() } else { configs.doh.clone() })
            }
            _ => None,
        };
        Ok(Upstream {
            block_ipv6: false,
            label: spec.label.clone(),
            transport: spec.transport.clone(),
            ip: spec.ip,
            host: spec.host.clone(),
            port: spec.port,
            tls: connector,
            routed,
            via: match &spec.route {
                Route::Via(name) => Some(name.clone()),
                _ => None,
            },
            resolved: Mutex::new(None),
            idle: Mutex::new(Vec::new()),
        })
    }

    /// Parses one nameserver entry as a directly reached server. Returns
    /// `None` (after logging) for entries Ferry cannot use, such as
    /// `dhcp://` or `quic://`.
    #[cfg(test)]
    pub fn parse(entry: &str, tls: &mut Option<TlsConfigs>) -> Option<Upstream> {
        match Spec::parse(entry) {
            Ok(spec) => Upstream::build(&spec, false, tls).ok(),
            Err(why) => {
                tracing::warn!(nameserver = %entry, "skipping nameserver: {why}");
                None
            }
        }
    }

    /// True for plain UDP/TCP servers given by IP: usable without any lookup.
    #[cfg(test)]
    pub fn is_bootstrap(&self) -> bool {
        self.ip.is_some() && matches!(self.transport, Transport::Udp | Transport::Tcp)
    }

    /// Forgets what was learned on the previous network: the server's
    /// resolved address and its idle connections.
    pub fn prune_idle(&self) {
        self.idle.lock().unwrap().retain(|(at, _)| at.elapsed() < IDLE_MAX_AGE);
    }

    pub fn reset(&self) {
        *self.resolved.lock().unwrap() = None;
        self.idle.lock().unwrap().clear();
    }

    /// Sends `query` and returns the raw response.
    pub async fn exchange(&self, query: &[u8], net: Net<'_>) -> io::Result<Vec<u8>> {
        let ip = match self.ip {
            Some(ip) => ip,
            None => self.resolve_host(net.bootstrap).await?,
        };
        let dialer = match (self.routed, net.dialer) {
            (false, _) => None,
            (true, Some(dialer)) => Some(dialer),
            // Never fall back to a direct socket: that is not the path the
            // configuration asked for.
            (true, None) => {
                return Err(io::Error::other(format!("{} must be reached through the rules, but no dialer is set", self.label)))
            }
        };
        self.exchange_ip(ip, query, dialer).await
    }

    async fn resolve_host(&self, bootstrap: &[Arc<Upstream>]) -> io::Result<IpAddr> {
        if let Some((at, ip)) = *self.resolved.lock().unwrap() {
            if at.elapsed() < HOST_TTL {
                return Ok(ip);
            }
        }
        // IPv4 first; a server with only an IPv6 address is found too.
        for qtype in [TYPE_A, TYPE_AAAA] {
            if qtype == TYPE_AAAA && self.block_ipv6 { break; }
            let q = Question { name: self.host.to_ascii_lowercase(), qtype, qclass: CLASS_IN };
            let query = message::build_query(rand::random(), &q)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "nameserver host is not a valid name"))?;
            // Bootstrap servers are IP literals reached directly: this lookup
            // cannot need another lookup, and cannot go through a tunnel.
            let resp = race(
                bootstrap
                    .iter()
                    .filter(|b| !b.routed)
                    .filter_map(|b| b.ip.map(|ip| (b, ip)))
                    .map(|(b, ip)| b.exchange_ip(ip, &query, None)),
            )
            .await
            .map_err(|e| io::Error::new(e.kind(), format!("cannot resolve nameserver {}: {e}", self.host)))?;
            if let Some(ip) = message::parse_response(&resp).and_then(|r| r.addrs.into_iter().next()) {
                *self.resolved.lock().unwrap() = Some((Instant::now(), ip));
                return Ok(ip);
            }
        }
        Err(io::Error::new(io::ErrorKind::NotFound, format!("cannot resolve nameserver {}", self.host)))
    }

    /// One exchange with the server at `ip`. Whatever the transport, the
    /// response is only returned if it is about the question in `query`.
    /// (Over UDP the transaction id has been checked as well.)
    async fn exchange_ip(
        &self,
        ip: IpAddr,
        query: &[u8],
        dialer: Option<&Arc<dyn UpstreamDialer>>,
    ) -> io::Result<Vec<u8>> {
        // Both bootstrap and ordinary upstreams pass here before opening
        // a fresh connection or checking an idle one out of the pool.
        if self.block_ipv6 && ip.is_ipv6() {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "IPv6 DNS upstream blocked by policy"));
        }
        let response = self.exchange_unchecked(ip, query, dialer).await?;
        if !message::same_question(query, &response) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} sent a response that does not answer the question", self.label),
            ));
        }
        Ok(response)
    }

    fn target(&self, addr: SocketAddr) -> UpstreamTarget {
        UpstreamTarget { addr, host: self.ip.is_none().then(|| self.host.clone()), via: self.via.clone() }
    }

    /// A stream to the server: direct, or through the dialer.
    async fn open(&self, addr: SocketAddr, dialer: Option<&Arc<dyn UpstreamDialer>>) -> io::Result<BoxStream> {
        match dialer {
            Some(dialer) => dialer.tcp(&self.target(addr)).await,
            None => Ok(Box::new(net::connect_tcp(addr).await?)),
        }
    }

    async fn exchange_unchecked(
        &self,
        ip: IpAddr,
        query: &[u8],
        dialer: Option<&Arc<dyn UpstreamDialer>>,
    ) -> io::Result<Vec<u8>> {
        let addr = SocketAddr::new(ip, self.port);
        let timed_out = || io::Error::new(io::ErrorKind::TimedOut, format!("{} timed out", self.label));
        let over_tcp = async {
            let mut stream = self.open(addr, dialer).await?;
            framed_exchange(&mut stream, query).await
        };
        match &self.transport {
            Transport::Udp => {
                // Setting up a tunnel takes longer than opening a socket.
                let limit = if dialer.is_some() { STREAM_TOTAL } else { UDP_TOTAL };
                let over_udp = async {
                    match dialer {
                        Some(dialer) => match dialer.udp(&self.target(addr)).await? {
                            Some(tunnel) => tunnel_exchange(tunnel, addr, query).await,
                            None => udp_exchange(addr, query).await,
                        },
                        None => udp_exchange(addr, query).await,
                    }
                };
                let resp = tokio::time::timeout(limit, over_udp).await.map_err(|_| timed_out())??;
                if message::parse_response(&resp).is_some_and(|r| r.truncated) {
                    return tokio::time::timeout(STREAM_TOTAL, over_tcp).await.map_err(|_| timed_out())?;
                }
                Ok(resp)
            }
            Transport::Tcp => tokio::time::timeout(STREAM_TOTAL, over_tcp).await.map_err(|_| timed_out())?,
            Transport::Tls => tokio::time::timeout(STREAM_TOTAL, async {
                let mut stream = self.tls_connect(addr, dialer).await?;
                framed_exchange(&mut stream, query).await
            })
            .await
            .map_err(|_| timed_out())?,
            Transport::Https { path } => {
                tokio::time::timeout(STREAM_TOTAL, self.doh_exchange(addr, path, query, dialer))
                    .await
                    .map_err(|_| timed_out())?
            }
        }
    }

    async fn tls_connect(&self, addr: SocketAddr, dialer: Option<&Arc<dyn UpstreamDialer>>) -> io::Result<BoxStream> {
        let connector = self.tls.as_ref().expect("TLS upstreams always carry a connector");
        let name = match self.ip {
            Some(ip) => ServerName::IpAddress(ip.into()),
            None => ServerName::try_from(self.host.clone())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS server name"))?,
        };
        let stream = self.open(addr, dialer).await?;
        Ok(Box::new(connector.connect(name, stream).await?))
    }

    async fn doh_exchange(
        &self,
        addr: SocketAddr,
        path: &str,
        query: &[u8],
        dialer: Option<&Arc<dyn UpstreamDialer>>,
    ) -> io::Result<Vec<u8>> {
        let host_header = match (self.ip, self.port) {
            (Some(IpAddr::V6(ip)), 443) => format!("[{ip}]"),
            (Some(IpAddr::V6(ip)), port) => format!("[{ip}]:{port}"),
            (_, 443) => self.host.clone(),
            (_, port) => format!("{}:{port}", self.host),
        };
        // A kept-alive connection may have been closed by the server in the
        // meantime; if it fails, try once more on a fresh one.
        let reused = {
            let mut idle = self.idle.lock().unwrap();
            idle.retain(|(at, _)| at.elapsed() < IDLE_MAX_AGE);
            idle.pop()
        };
        if let Some((_, mut conn)) = reused {
            if let Ok((resp, keep)) = http_post(&mut conn, &host_header, path, query).await {
                if keep {
                    self.park(conn);
                }
                return Ok(resp);
            }
        }
        let mut conn = self.tls_connect(addr, dialer).await?;
        let (resp, keep) = http_post(&mut conn, &host_header, path, query).await?;
        if keep {
            self.park(conn);
        }
        Ok(resp)
    }

    fn park(&self, conn: BoxStream) {
        let mut idle = self.idle.lock().unwrap();
        if idle.len() < IDLE_MAX_CONNS {
            idle.push((Instant::now(), conn));
        }
    }
}

/// Runs all exchanges at once and returns the first response that is a real
/// answer (NOERROR or NXDOMAIN). If none is, returns any response received,
/// otherwise the last error.
pub(crate) async fn race<I, F>(exchanges: I) -> io::Result<Vec<u8>>
where
    I: Iterator<Item = F>,
    F: Future<Output = io::Result<Vec<u8>>>,
{
    let mut pending: FuturesUnordered<F> = exchanges.collect();
    let mut fallback = None;
    let mut last_err = None;
    while let Some(result) = pending.next().await {
        match result {
            Ok(resp) => match message::parse_response(&resp) {
                Some(r) if r.rcode == RCODE_NOERROR || r.rcode == RCODE_NXDOMAIN => return Ok(resp),
                Some(_) => fallback = Some(resp),
                None => last_err = Some(io::Error::new(io::ErrorKind::InvalidData, "malformed DNS response")),
            },
            Err(e) => last_err = Some(e),
        }
    }
    match (fallback, last_err) {
        (Some(resp), _) => Ok(resp),
        (None, Some(e)) => Err(e),
        (None, None) => Err(io::Error::new(io::ErrorKind::NotFound, "no nameserver available")),
    }
}

async fn udp_exchange(addr: SocketAddr, query: &[u8]) -> io::Result<Vec<u8>> {
    let sock = net::bind_udp_for(addr)?;
    sock.connect(addr).await?;
    let mut buf = vec![0u8; 4096];
    let mut wait = UDP_FIRST_WAIT;
    // One retransmission; the caller bounds the total time.
    loop {
        sock.send(query).await?;
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            match tokio::time::timeout_at(deadline, sock.recv(&mut buf)).await {
                Ok(Ok(n)) => {
                    // Ignore anything that is not the answer to this query:
                    // keep waiting for the real one.
                    if message::answers(query, &buf[..n]) {
                        buf.truncate(n);
                        return Ok(buf);
                    }
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => break,
            }
        }
        wait = UDP_TOTAL;
    }
}

/// DNS over UDP through a datagram tunnel the dialer supplied. The same
/// rules as [`udp_exchange`]: one retransmission, and only a packet that
/// answers this query (id and question) is taken.
async fn tunnel_exchange(tunnel: BoxDatagram, addr: SocketAddr, query: &[u8]) -> io::Result<Vec<u8>> {
    let target = Target::from(addr);
    let mut buf = vec![0u8; 4096];
    let mut wait = UDP_FIRST_WAIT;
    loop {
        tunnel.send_to(query, &target).await?;
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            match tokio::time::timeout_at(deadline, tunnel.recv_from(&mut buf)).await {
                Ok(Ok((n, _from))) => {
                    if message::answers(query, &buf[..n]) {
                        buf.truncate(n);
                        return Ok(buf);
                    }
                }
                Ok(Err(e)) => return Err(e),
                Err(_) => break,
            }
        }
        wait = UDP_TOTAL;
    }
}

/// DNS over a stream: two-byte big-endian length, then the message.
pub(crate) async fn framed_exchange<S>(stream: &mut S, query: &[u8]) -> io::Result<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut out = Vec::with_capacity(query.len() + 2);
    out.extend_from_slice(&(query.len() as u16).to_be_bytes());
    out.extend_from_slice(query);
    stream.write_all(&out).await?;
    stream.flush().await?;
    let len = stream.read_u16().await? as usize;
    let mut resp = vec![0u8; len];
    stream.read_exact(&mut resp).await?;
    Ok(resp)
}

/// Buffered reader over the response side of an HTTP/1.1 connection.
struct HttpReader<'a, S> {
    stream: &'a mut S,
    buf: Vec<u8>,
    pos: usize,
}

impl<S: AsyncRead + Unpin> HttpReader<'_, S> {
    async fn fill(&mut self) -> io::Result<()> {
        if self.buf.len() > MAX_MESSAGE + 16 * 1024 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "HTTP response too large"));
        }
        let mut chunk = [0u8; 2048];
        let n = self.stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.buf.extend_from_slice(&chunk[..n]);
        Ok(())
    }

    async fn take(&mut self, n: usize) -> io::Result<&[u8]> {
        while self.buf.len() - self.pos < n {
            self.fill().await?;
        }
        let out = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    /// One line without its CRLF.
    async fn line(&mut self) -> io::Result<String> {
        loop {
            if let Some(i) = self.buf[self.pos..].windows(2).position(|w| w == b"\r\n") {
                let line = String::from_utf8_lossy(&self.buf[self.pos..self.pos + i]).into_owned();
                self.pos += i + 2;
                return Ok(line);
            }
            self.fill().await?;
        }
    }
}

/// One DoH round trip (RFC 8484 POST). Returns the DNS message and whether
/// the connection can be reused.
pub(crate) async fn http_post<S>(stream: &mut S, host: &str, path: &str, body: &[u8]) -> io::Result<(Vec<u8>, bool)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut req = Vec::with_capacity(256 + body.len());
    req.extend_from_slice(
        format!(
            "POST {path} HTTP/1.1\r\nHost: {host}\r\nAccept: application/dns-message\r\n\
             Content-Type: application/dns-message\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .as_bytes(),
    );
    req.extend_from_slice(body);
    stream.write_all(&req).await?;
    stream.flush().await?;

    let mut reader = HttpReader { stream, buf: Vec::with_capacity(2048), pos: 0 };
    let bad = |msg: &str| io::Error::new(io::ErrorKind::InvalidData, msg.to_string());
    let (header_len, status, content_length, chunked, close) = loop {
        let mut headers = [httparse::EMPTY_HEADER; 48];
        let mut resp = httparse::Response::new(&mut headers);
        match resp.parse(&reader.buf).map_err(|_| bad("malformed HTTP response"))? {
            httparse::Status::Complete(n) => {
                let mut content_length = None;
                let mut chunked = false;
                let mut close = resp.version == Some(0);
                for h in resp.headers.iter() {
                    let value = String::from_utf8_lossy(h.value);
                    let value = value.trim();
                    if h.name.eq_ignore_ascii_case("content-length") {
                        content_length = value.parse::<usize>().ok();
                    } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
                        chunked = value.to_ascii_lowercase().contains("chunked");
                    } else if h.name.eq_ignore_ascii_case("connection") {
                        let v = value.to_ascii_lowercase();
                        if v.contains("close") {
                            close = true;
                        } else if v.contains("keep-alive") {
                            close = false;
                        }
                    }
                }
                break (n, resp.code.unwrap_or(0), content_length, chunked, close);
            }
            httparse::Status::Partial => {
                if reader.buf.len() > 16 * 1024 {
                    return Err(bad("HTTP response header too large"));
                }
                reader.fill().await?;
            }
        }
    };
    reader.pos = header_len;

    let (message, reusable) = if chunked {
        let mut out = Vec::new();
        loop {
            let line = reader.line().await?;
            let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)
                .map_err(|_| bad("malformed chunk size"))?;
            if size == 0 {
                // Trailers, then the blank line.
                while !reader.line().await?.is_empty() {}
                break;
            }
            if out.len() + size > MAX_MESSAGE {
                return Err(bad("DoH response too large"));
            }
            out.extend_from_slice(reader.take(size).await?);
            reader.take(2).await?;
        }
        (out, true)
    } else if let Some(len) = content_length {
        if len > MAX_MESSAGE {
            return Err(bad("DoH response too large"));
        }
        (reader.take(len).await?.to_vec(), true)
    } else {
        // No length: the body runs until the server closes the connection.
        loop {
            match reader.fill().await {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e),
            }
        }
        (reader.buf[reader.pos..].to_vec(), false)
    };
    if status != 200 {
        return Err(io::Error::other(format!("DoH server answered HTTP {status}")));
    }
    // Leftover bytes would poison the next response on this connection.
    let clean = reader.pos == reader.buf.len() || !reusable;
    Ok((message, reusable && !close && clean))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(spec: &str) -> Option<Upstream> {
        Upstream::parse(spec, &mut None)
    }

    #[test]
    fn parses_nameserver_forms() {
        let u = parse("223.5.5.5").unwrap();
        assert_eq!((u.transport.clone(), u.ip, u.port), (Transport::Udp, "223.5.5.5".parse().ok(), 53));
        assert!(u.is_bootstrap());

        let u = parse("udp://1.1.1.1:5353").unwrap();
        assert_eq!(u.port, 5353);

        let u = parse("tcp://[2400:3200::1]:53").unwrap();
        assert_eq!((u.transport.clone(), u.ip), (Transport::Tcp, "2400:3200::1".parse().ok()));

        let u = parse("2400:3200::1").unwrap();
        assert_eq!((u.ip, u.port), ("2400:3200::1".parse().ok(), 53));

        let u = parse("tls://dns.alidns.com").unwrap();
        assert_eq!((u.transport.clone(), u.ip, u.port), (Transport::Tls, None, 853));
        assert!(!u.is_bootstrap());

        let u = parse("https://dns.alidns.com/dns-query#proxy").unwrap();
        assert_eq!(u.transport, Transport::Https { path: "/dns-query".into() });
        assert_eq!((u.host.as_str(), u.port), ("dns.alidns.com", 443));

        let u = parse("https://1.1.1.1").unwrap();
        assert_eq!(u.transport, Transport::Https { path: "/dns-query".into() });
        assert!(u.ip.is_some() && !u.is_bootstrap());

        assert!(parse("dhcp://en0").is_none());
        assert!(parse("quic://dns.adguard.com").is_none());
        assert!(parse("udp://").is_none());
        assert!(parse("1.1.1.1:notaport").is_none());
    }

    #[test]
    fn parses_the_options_after_the_hash() {
        let s = Spec::parse("https://dns.example/dns-query#Proxy A&h3=true").unwrap();
        assert_eq!(s.route, Route::Via("Proxy A".into()));
        assert_eq!(s.ignored, vec!["h3=true".to_string()]);
        assert_eq!((s.host.as_str(), s.port, s.is_literal()), ("dns.example", 443, false));
        assert_eq!(s.label, "https://dns.example/dns-query#Proxy A&h3=true");

        assert_eq!(Spec::parse("1.1.1.1#direct").unwrap().route, Route::Direct);
        assert_eq!(Spec::parse("1.1.1.1#RULES").unwrap().route, Route::Rules);
        assert_eq!(Spec::parse("1.1.1.1#skip-cert-verify=true").unwrap().route, Route::Default);
        assert_eq!(Spec::parse("tls://8.8.4.4").unwrap().route, Route::Default);
        assert!(Spec::parse("tls://8.8.4.4").unwrap().is_literal());

        assert_eq!(Spec::parse("dhcp://en0").unwrap_err(), "unsupported scheme dhcp://");
        assert_eq!(Spec::parse("system").unwrap_err(), "the system resolver is not used");
        assert_eq!(Spec::parse("system://").unwrap_err(), "the system resolver is not used");
        assert_eq!(Spec::parse("udp://").unwrap_err(), "empty host");
        assert_eq!(Spec::parse("1.1.1.1:notaport").unwrap_err(), "invalid address");

        // A named proxy is handed to the dialer; the route decides `routed`.
        let spec = Spec::parse("tcp://9.9.9.9#Node").unwrap();
        let up = Upstream::build(&spec, true, &mut None).unwrap();
        assert!(up.routed);
        let target = up.target("9.9.9.9:53".parse().unwrap());
        assert_eq!((target.host, target.via.as_deref()), (None, Some("Node")));
        assert_eq!(target.addr, "9.9.9.9:53".parse().unwrap());
    }

    async fn serve_http(response: &'static [u8]) -> (Vec<u8>, bool) {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let task = tokio::spawn(async move {
            let mut buf = vec![0u8; 1024];
            let n = server.read(&mut buf).await.unwrap();
            assert!(buf[..n].starts_with(b"POST /dns-query HTTP/1.1\r\nHost: example.com\r\n"));
            assert!(buf[..n].ends_with(b"\r\n\r\nQUERY"));
            server.write_all(response).await.unwrap();
            // Dropping the server half closes the connection.
        });
        let out = http_post(&mut client, "example.com", "/dns-query", b"QUERY").await.unwrap();
        task.await.unwrap();
        out
    }

    #[tokio::test]
    async fn http_content_length() {
        let (body, keep) = serve_http(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nANSWER").await;
        assert_eq!(body, b"ANSWER");
        assert!(keep);
    }

    #[tokio::test]
    async fn http_chunked_and_close() {
        let (body, keep) = serve_http(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nANS\r\n3;x=y\r\nWER\r\n0\r\n\r\n",
        )
        .await;
        assert_eq!(body, b"ANSWER");
        assert!(!keep);
    }

    #[tokio::test]
    async fn http_body_until_eof() {
        let (body, keep) = serve_http(b"HTTP/1.1 200 OK\r\n\r\nANSWER").await;
        assert_eq!(body, b"ANSWER");
        assert!(!keep);
    }

    #[tokio::test]
    async fn http_error_status() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 1024];
            let _ = server.read(&mut buf).await;
            let _ = server.write_all(b"HTTP/1.1 503 Busy\r\nContent-Length: 0\r\n\r\n").await;
        });
        let err = http_post(&mut client, "h", "/dns-query", b"Q").await.unwrap_err();
        assert!(err.to_string().contains("503"));
    }

    #[tokio::test]
    async fn race_prefers_real_answers() {
        let q = Question { name: "a.example".into(), qtype: TYPE_A, qclass: CLASS_IN };
        let query = message::build_query(1, &q).unwrap();
        let parsed = message::parse_query(&query).unwrap();
        let good = message::build_response(&query, &parsed, RCODE_NOERROR, &["1.2.3.4".parse().unwrap()], 60);
        let servfail = message::build_response(&query, &parsed, message::RCODE_SERVFAIL, &[], 0);

        let fut = |r: io::Result<Vec<u8>>, delay: u64| async move {
            tokio::time::sleep(Duration::from_millis(delay)).await;
            r
        };
        // The failure and the SERVFAIL arrive first; the real answer still wins.
        let got = race(
            vec![
                fut(Err(io::ErrorKind::TimedOut.into()), 1),
                fut(Ok(servfail.clone()), 5),
                fut(Ok(good.clone()), 30),
            ]
            .into_iter(),
        )
        .await
        .unwrap();
        assert_eq!(got, good);
        // Only a SERVFAIL: it is still returned so the client sees it.
        let got = race(vec![fut(Ok(servfail.clone()), 1)].into_iter()).await.unwrap();
        assert_eq!(got, servfail);
        // Nothing at all.
        assert!(race(std::iter::empty::<std::future::Ready<io::Result<Vec<u8>>>>()).await.is_err());
        assert!(race(vec![fut(Err(io::ErrorKind::TimedOut.into()), 1)].into_iter()).await.is_err());
    }
}
