//! Upstream DNS servers: plain UDP, plain TCP, DNS over TLS, DNS over HTTPS.
//!
//! Every socket comes from `ferry_common::net`, so upstream queries leave
//! through the physical interface while TUN mode is on.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ferry_common::net;
use futures_util::stream::{FuturesUnordered, StreamExt};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::message::{self, Question, CLASS_IN, RCODE_NOERROR, RCODE_NXDOMAIN, TYPE_A};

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

pub(crate) struct Upstream {
    pub label: String,
    pub transport: Transport,
    /// Hostname or IP literal, used for TLS verification and the Host header.
    host: String,
    /// Set when `host` is an IP literal.
    pub ip: Option<IpAddr>,
    port: u16,
    tls: Option<TlsConnector>,
    resolved: Mutex<Option<(Instant, IpAddr)>>,
    idle: Mutex<Vec<(Instant, Box<TlsStream<TcpStream>>)>>,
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
    /// Parses one nameserver entry. Returns `None` (after logging) for schemes
    /// Ferry does not speak, such as `dhcp://` or `quic://`.
    pub fn parse(spec: &str, tls: &mut Option<TlsConfigs>) -> Option<Upstream> {
        let label = spec.trim().to_string();
        // Clash allows "#proxy-name" and "#h3=true" suffixes; they do not apply here.
        let spec = label.split('#').next().unwrap_or("").trim();
        let (scheme, rest) = match spec.split_once("://") {
            Some((s, r)) => (s.to_ascii_lowercase(), r),
            None => ("udp".to_string(), spec),
        };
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
            other => {
                tracing::warn!(nameserver = %label, "skipping nameserver with unsupported scheme {other}://");
                return None;
            }
        };
        let Some((host, port)) = split_host_port(hostport.trim_end_matches('/'), default_port) else {
            tracing::warn!(nameserver = %label, "skipping nameserver with an invalid address");
            return None;
        };
        if host.is_empty() {
            tracing::warn!(nameserver = %label, "skipping nameserver with an empty host");
            return None;
        }
        let connector = match transport {
            Transport::Tls | Transport::Https { .. } => {
                if tls.is_none() {
                    match TlsConfigs::new() {
                        Ok(c) => *tls = Some(c),
                        Err(e) => {
                            tracing::warn!(nameserver = %label, "skipping nameserver, TLS setup failed: {e}");
                            return None;
                        }
                    }
                }
                let configs = tls.as_ref().unwrap();
                Some(if transport == Transport::Tls { configs.dot.clone() } else { configs.doh.clone() })
            }
            _ => None,
        };
        Some(Upstream {
            label,
            transport,
            ip: host.parse().ok(),
            host,
            port,
            tls: connector,
            resolved: Mutex::new(None),
            idle: Mutex::new(Vec::new()),
        })
    }

    /// True for plain UDP/TCP servers given by IP: usable without any lookup.
    pub fn is_bootstrap(&self) -> bool {
        self.ip.is_some() && matches!(self.transport, Transport::Udp | Transport::Tcp)
    }

    /// Sends `query` and returns the raw response. `bootstrap` resolves this
    /// server's own hostname when it has one.
    pub async fn exchange(&self, query: &[u8], bootstrap: &[Arc<Upstream>]) -> io::Result<Vec<u8>> {
        let ip = match self.ip {
            Some(ip) => ip,
            None => self.resolve_host(bootstrap).await?,
        };
        self.exchange_ip(ip, query).await
    }

    async fn resolve_host(&self, bootstrap: &[Arc<Upstream>]) -> io::Result<IpAddr> {
        if let Some((at, ip)) = *self.resolved.lock().unwrap() {
            if at.elapsed() < HOST_TTL {
                return Ok(ip);
            }
        }
        let q = Question { name: self.host.to_ascii_lowercase(), qtype: TYPE_A, qclass: CLASS_IN };
        let query = message::build_query(rand::random(), &q)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "nameserver host is not a valid name"))?;
        let resp = race(
            bootstrap
                .iter()
                .filter_map(|b| b.ip.map(|ip| (b, ip)))
                .map(|(b, ip)| b.exchange_ip(ip, &query)),
        )
        .await?;
        let ip = message::parse_response(&resp)
            .and_then(|r| r.addrs.into_iter().next())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, format!("cannot resolve nameserver {}", self.host))
            })?;
        *self.resolved.lock().unwrap() = Some((Instant::now(), ip));
        Ok(ip)
    }

    /// One exchange with the server at `ip`. Whatever the transport, the
    /// response is only returned if it is about the question in `query`.
    /// (Over UDP, `udp_exchange` has checked the transaction id as well.)
    async fn exchange_ip(&self, ip: IpAddr, query: &[u8]) -> io::Result<Vec<u8>> {
        let response = self.exchange_unchecked(ip, query).await?;
        if !message::same_question(query, &response) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} sent a response that does not answer the question", self.label),
            ));
        }
        Ok(response)
    }

    async fn exchange_unchecked(&self, ip: IpAddr, query: &[u8]) -> io::Result<Vec<u8>> {
        let addr = SocketAddr::new(ip, self.port);
        let timed_out = || io::Error::new(io::ErrorKind::TimedOut, format!("{} timed out", self.label));
        match &self.transport {
            Transport::Udp => {
                let resp = tokio::time::timeout(UDP_TOTAL, udp_exchange(addr, query))
                    .await
                    .map_err(|_| timed_out())??;
                if message::parse_response(&resp).is_some_and(|r| r.truncated) {
                    return tokio::time::timeout(STREAM_TOTAL, tcp_exchange(addr, query))
                        .await
                        .map_err(|_| timed_out())?;
                }
                Ok(resp)
            }
            Transport::Tcp => tokio::time::timeout(STREAM_TOTAL, tcp_exchange(addr, query))
                .await
                .map_err(|_| timed_out())?,
            Transport::Tls => tokio::time::timeout(STREAM_TOTAL, async {
                let mut stream = self.tls_connect(addr).await?;
                framed_exchange(&mut stream, query).await
            })
            .await
            .map_err(|_| timed_out())?,
            Transport::Https { path } => tokio::time::timeout(STREAM_TOTAL, self.doh_exchange(addr, path, query))
                .await
                .map_err(|_| timed_out())?,
        }
    }

    async fn tls_connect(&self, addr: SocketAddr) -> io::Result<Box<TlsStream<TcpStream>>> {
        let connector = self.tls.as_ref().expect("TLS upstreams always carry a connector");
        let name = match self.ip {
            Some(ip) => ServerName::IpAddress(ip.into()),
            None => ServerName::try_from(self.host.clone())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS server name"))?,
        };
        let tcp = net::connect_tcp(addr).await?;
        Ok(Box::new(connector.connect(name, tcp).await?))
    }

    async fn doh_exchange(&self, addr: SocketAddr, path: &str, query: &[u8]) -> io::Result<Vec<u8>> {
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
            if let Ok((resp, keep)) = http_post(&mut *conn, &host_header, path, query).await {
                if keep {
                    self.park(conn);
                }
                return Ok(resp);
            }
        }
        let mut conn = self.tls_connect(addr).await?;
        let (resp, keep) = http_post(&mut *conn, &host_header, path, query).await?;
        if keep {
            self.park(conn);
        }
        Ok(resp)
    }

    fn park(&self, conn: Box<TlsStream<TcpStream>>) {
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

async fn tcp_exchange(addr: SocketAddr, query: &[u8]) -> io::Result<Vec<u8>> {
    let mut stream = net::connect_tcp(addr).await?;
    framed_exchange(&mut stream, query).await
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
