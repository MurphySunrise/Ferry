//! Plain upstream proxies: HTTP CONNECT and SOCKS5. TCP only.

use std::io;
use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine;
use ferry_common::{BoxStream, Dialer, Outbound, ProxyConfig, Target};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::transport::{check_target, lenient_bool, options, Transport};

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

pub struct Socks5 {
    name: String,
    transport: Transport,
    credentials: Option<(String, String)>,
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
    Ok(Arc::new(Socks5 { name: cfg.name.clone(), transport, credentials }))
}

#[async_trait]
impl Outbound for Socks5 {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "Socks5"
    }

    async fn connect_tcp(&self, target: &Target) -> io::Result<BoxStream> {
        check_target(target)?;
        let mut stream = self.transport.connect().await?;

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

        let mut request = bytes::BytesMut::with_capacity(3 + target.socks_len());
        request.extend_from_slice(&[5, 1, 0]);
        target.write_socks(&mut request);
        stream.write_all(&request).await?;
        stream.flush().await?;
        let mut reply = [0u8; 3];
        stream.read_exact(&mut reply).await?;
        if reply[1] != 0 {
            return Err(refused(format!("SOCKS5 proxy {} refused the connection (code {})", self.name, reply[1])));
        }
        // The bound address is of no use to us, but it has to be read.
        Target::read_socks(&mut stream).await?;
        Ok(stream)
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
}
