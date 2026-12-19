//! Reads the host name out of the first bytes of a connection.
//!
//! A connection that arrives addressed to a bare IP (TUN traffic from a
//! program that resolved the name itself, for example over its own encrypted
//! DNS) cannot be matched by domain rules. The name is usually still there in
//! plain text: in the TLS ClientHello's server-name extension, or in the Host
//! header of a plain HTTP request. Only rule matching uses it; the connection
//! is still made to the address the program chose.

use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt};

/// Ports worth waiting on. Elsewhere the first bytes may never come, because
/// the server is the one that speaks first.
pub const PORTS: [u16; 4] = [80, 443, 8080, 8443];
/// How long to wait for the client's first bytes before routing without them.
pub const WAIT: Duration = Duration::from_millis(300);
/// A ClientHello with post-quantum key shares is under 2 KB; a request head
/// larger than this is not worth holding the connection for.
const MAX: usize = 16 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum Sniff {
    Host(String),
    /// Could still turn out to carry a name once more bytes arrive.
    Incomplete,
    /// Not TLS or HTTP, or it names no host.
    Nothing,
}

pub fn sniff(buf: &[u8]) -> Sniff {
    match buf.first() {
        None => Sniff::Incomplete,
        Some(0x16) => tls(buf),
        Some(_) => http(buf),
    }
}

/// Accepts what can stand in a rule as a domain: no IP literals, no ports,
/// nothing outside the characters host names are made of.
fn clean(name: &[u8]) -> Option<String> {
    let name = std::str::from_utf8(name).ok()?.trim_end_matches('.').to_ascii_lowercase();
    let ok = !name.is_empty()
        && name.len() <= 253
        && name.contains('.')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
        && name.parse::<std::net::IpAddr>().is_err();
    ok.then_some(name)
}

struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(head)
    }
    fn u8(&mut self) -> Option<usize> {
        self.take(1).map(|b| b[0] as usize)
    }
    fn u16(&mut self) -> Option<usize> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]) as usize)
    }
}

fn tls(buf: &[u8]) -> Sniff {
    // Gather the handshake bytes, which may be split over several records.
    let mut handshake: Vec<u8> = Vec::new();
    let mut rest = buf;
    loop {
        if rest.is_empty() {
            break;
        }
        if rest.len() < 5 {
            break;
        }
        if rest[0] != 0x16 || rest[1] != 0x03 {
            if handshake.is_empty() {
                return Sniff::Nothing;
            }
            break; // a different record type follows the hello
        }
        let len = u16::from_be_bytes([rest[3], rest[4]]) as usize;
        if len == 0 || len > 16384 + 256 {
            return Sniff::Nothing;
        }
        let have = (rest.len() - 5).min(len);
        handshake.extend_from_slice(&rest[5..5 + have]);
        if have < len {
            break;
        }
        rest = &rest[5 + len..];
        if handshake.len() >= 4 {
            let need = 4 + u32::from_be_bytes([0, handshake[1], handshake[2], handshake[3]]) as usize;
            if handshake.len() >= need {
                break;
            }
        }
    }

    if handshake.is_empty() {
        return Sniff::Incomplete;
    }
    if handshake[0] != 0x01 {
        return Sniff::Nothing; // not a ClientHello
    }
    if handshake.len() < 4 {
        return Sniff::Incomplete;
    }
    let need = 4 + u32::from_be_bytes([0, handshake[1], handshake[2], handshake[3]]) as usize;
    let whole = handshake.len() >= need;
    // A truncated hello is parsed as far as it goes: the name sits early
    // enough that it is often already there.
    let body = &handshake[4..handshake.len().min(need)];
    match server_name(body, whole) {
        Some(Some(host)) => Sniff::Host(host),
        Some(None) => Sniff::Nothing,
        None if whole => Sniff::Nothing,
        None => Sniff::Incomplete,
    }
}

/// `None`: ran out of bytes. `Some(None)`: parsed far enough to know there is
/// no usable name. `whole` says that `body` is the entire hello, not a prefix.
fn server_name(body: &[u8], whole: bool) -> Option<Option<String>> {
    let mut c = Cursor(body);
    c.take(2 + 32)?; // version, random
    let n = c.u8()?;
    c.take(n)?; // session id
    let n = c.u16()?;
    c.take(n)?; // cipher suites
    let n = c.u8()?;
    c.take(n)?; // compression methods
    if c.0.is_empty() {
        return whole.then_some(None); // a whole hello with no extensions at all
    }
    let total = c.u16()?;
    let truncated = c.0.len() < total;
    let mut ext = Cursor(&c.0[..c.0.len().min(total)]);
    loop {
        if ext.0.is_empty() {
            return if truncated { None } else { Some(None) };
        }
        let kind = ext.u16()?;
        let len = ext.u16()?;
        let data = ext.take(len)?;
        if kind != 0 {
            continue;
        }
        let mut list = Cursor(data);
        let n = list.u16()?;
        let mut names = Cursor(list.take(n)?);
        while !names.0.is_empty() {
            let name_type = names.u8()?;
            let n = names.u16()?;
            let name = names.take(n)?;
            if name_type == 0 {
                return Some(clean(name));
            }
        }
        return Some(None);
    }
}

const METHODS: [&[u8]; 9] =
    [b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ", b"TRACE "];

fn http(buf: &[u8]) -> Sniff {
    let could_be = METHODS.iter().any(|m| {
        let n = m.len().min(buf.len());
        buf[..n] == m[..n]
    });
    if !could_be {
        return Sniff::Nothing;
    }
    let end = buf.windows(4).position(|w| w == b"\r\n\r\n");
    let head = &buf[..end.unwrap_or(buf.len())];
    for line in head.split(|b| *b == b'\n').skip(1) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.len() > 5 && line[..5].eq_ignore_ascii_case(b"host:") {
            let complete = end.is_some() || head.len() > line.as_ptr() as usize - head.as_ptr() as usize + line.len();
            if !complete {
                return Sniff::Incomplete; // the value may still be arriving
            }
            let value = String::from_utf8_lossy(&line[5..]);
            let value = value.trim();
            // Drop a port, but leave bracketed IPv6 literals to be rejected whole.
            let host = match value.rsplit_once(':') {
                Some((h, port)) if !h.contains(':') && port.bytes().all(|b| b.is_ascii_digit()) => h,
                _ => value,
            };
            return clean(host.as_bytes()).map(Sniff::Host).unwrap_or(Sniff::Nothing);
        }
    }
    if end.is_some() {
        Sniff::Nothing
    } else {
        Sniff::Incomplete
    }
}

/// Reads the start of `stream` until it yields a host name, turns out not to
/// carry one, or `WAIT` passes. Returns everything read, which the caller
/// must replay to the destination, and the name if one was found.
pub async fn peek<S: AsyncRead + Unpin>(stream: &mut S) -> (Bytes, Option<String>) {
    let deadline = tokio::time::Instant::now() + WAIT;
    let mut buf = BytesMut::with_capacity(2048);
    let mut host = None;
    while buf.len() < MAX {
        match tokio::time::timeout_at(deadline, stream.read_buf(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => {}
            _ => break, // silence, end of stream or an error the relay will meet again
        }
        match sniff(&buf) {
            Sniff::Host(h) => {
                host = Some(h);
                break;
            }
            Sniff::Nothing => break,
            Sniff::Incomplete => {}
        }
    }
    (buf.freeze(), host)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    /// A real ClientHello, produced by rustls for the given name.
    pub(crate) fn hello(name: &str) -> Vec<u8> {
        use rustls::pki_types::ServerName;
        let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
            #[allow(deprecated)]
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
        let mut conn = rustls::ClientConnection::new(
            std::sync::Arc::new(config),
            ServerName::try_from(name.to_string()).unwrap(),
        )
        .unwrap();
        let mut out = Vec::new();
        conn.write_tls(&mut out).unwrap();
        out
    }

    #[test]
    fn reads_the_name_from_a_real_client_hello() {
        let bytes = hello("Chat.Example.com");
        assert_eq!(sniff(&bytes), Sniff::Host("chat.example.com".into()));
    }

    #[test]
    fn every_prefix_is_incomplete_or_already_right() {
        // rustls shuffles the order of its extensions, so in some hellos the
        // server name is the last one and is only known at the very end.
        // Every hello must be read right; most must give the name early.
        let mut early = 0;
        for _ in 0..20 {
            let bytes = hello("media.example.org");
            let mut found_at = None;
            for n in 0..=bytes.len() {
                match sniff(&bytes[..n]) {
                    Sniff::Incomplete => assert!(found_at.is_none(), "went back to incomplete at {n}"),
                    Sniff::Host(h) => {
                        assert_eq!(h, "media.example.org");
                        found_at.get_or_insert(n);
                    }
                    Sniff::Nothing => panic!("gave up at {n} of {}", bytes.len()),
                }
            }
            if found_at.unwrap() < bytes.len() {
                early += 1;
            }
        }
        assert!(early > 0, "the name is known before the hello ends");
    }

    #[test]
    fn a_hello_split_across_records_still_parses() {
        let bytes = hello("split.example.net");
        let payload = &bytes[5..];
        let mut split = Vec::new();
        for chunk in payload.chunks(40) {
            split.extend_from_slice(&[0x16, 0x03, 0x01]);
            split.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            split.extend_from_slice(chunk);
        }
        assert_eq!(sniff(&split), Sniff::Host("split.example.net".into()));
        assert_eq!(sniff(&split[..60]), Sniff::Incomplete);
    }

    #[test]
    fn a_hello_without_a_name_and_other_protocols_are_nothing() {
        // rustls sends no server-name extension for an IP address.
        assert_eq!(sniff(&hello("192.0.2.7")), Sniff::Nothing);
        assert_eq!(sniff(b"SSH-2.0-OpenSSH_9.6\r\n"), Sniff::Nothing);
        assert_eq!(sniff(&[0x16, 0x03, 0x01, 0x00, 0x05, 0x02, 0, 0, 1, 0]), Sniff::Nothing, "ServerHello");
        assert_eq!(sniff(&[0x17, 0x03, 0x03, 0x00, 0x10]), Sniff::Nothing, "application data");
        assert_eq!(sniff(&[0x16, 0x02, 0x00, 0x00, 0x10]), Sniff::Nothing, "not TLS");
        assert_eq!(sniff(b""), Sniff::Incomplete);
    }

    #[test]
    fn garbage_never_panics() {
        let base = hello("fuzz.example.com");
        let mut seed = 0x2545F4914F6CDD1Du64;
        for _ in 0..20_000 {
            let mut bytes = base.clone();
            for _ in 0..3 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let at = (seed as usize) % bytes.len();
                bytes[at] = (seed >> 32) as u8;
            }
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let cut = (seed as usize) % (bytes.len() + 1);
            let _ = sniff(&bytes[..cut]);
        }
    }

    #[test]
    fn reads_the_host_header() {
        let host = |s: &str| sniff(s.as_bytes());
        assert_eq!(host("GET / HTTP/1.1\r\nHost: Example.com\r\n\r\n"), Sniff::Host("example.com".into()));
        assert_eq!(
            host("POST /x HTTP/1.1\r\nAccept: */*\r\nhOsT:example.com:8080\r\n\r\nbody"),
            Sniff::Host("example.com".into())
        );
        assert_eq!(host("GET / HTTP/1.1\r\nHost: 192.0.2.1\r\n\r\n"), Sniff::Nothing);
        assert_eq!(host("GET / HTTP/1.1\r\nHost: [2001:db8::1]:80\r\n\r\n"), Sniff::Nothing);
        assert_eq!(host("GET / HTTP/1.0\r\n\r\n"), Sniff::Nothing);
        assert_eq!(host("GE"), Sniff::Incomplete);
        assert_eq!(host("GET / HTTP/1.1\r\nHo"), Sniff::Incomplete);
        assert_eq!(host("GET / HTTP/1.1\r\nHost: exam"), Sniff::Incomplete, "value may be cut short");
        assert_eq!(host("GET / HTTP/1.1\r\nHost: example.com\r\nAcc"), Sniff::Host("example.com".into()));
        assert_eq!(host("\x05\x01\x00"), Sniff::Nothing);
    }

    #[tokio::test]
    async fn peek_returns_every_byte_it_read() {
        let bytes = hello("peek.example.com");
        let (mut tx, mut rx) = tokio::io::duplex(64 * 1024);
        let sent = bytes.clone();
        tokio::spawn(async move {
            // Arrive in two segments, as a large hello does.
            tx.write_all(&sent[..100]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            tx.write_all(&sent[100..]).await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let (seen, host) = peek(&mut rx).await;
        assert_eq!(host.as_deref(), Some("peek.example.com"));
        assert_eq!(&seen[..], &bytes[..seen.len()]);
    }

    #[tokio::test]
    async fn peek_gives_up_on_a_silent_client() {
        let (_tx, mut rx) = tokio::io::duplex(1024);
        let started = std::time::Instant::now();
        let (seen, host) = peek(&mut rx).await;
        assert!(seen.is_empty() && host.is_none());
        assert!(started.elapsed() < WAIT + Duration::from_millis(250));
    }
}
