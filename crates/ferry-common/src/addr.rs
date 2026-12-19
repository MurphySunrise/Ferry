use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use bytes::{BufMut, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Host {
    Ip(IpAddr),
    Domain(String),
}

/// Where a connection wants to go: an IP or a domain, plus a port.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Target {
    pub host: Host,
    pub port: u16,
}

impl Target {
    pub fn ip(ip: IpAddr, port: u16) -> Self {
        Self { host: Host::Ip(ip), port }
    }

    pub fn domain(domain: impl Into<String>, port: u16) -> Self {
        Self { host: Host::Domain(domain.into()), port }
    }

    /// Parses `host` as an IP literal if possible (brackets allowed), otherwise
    /// keeps it as a domain.
    pub fn from_host_port(host: &str, port: u16) -> Self {
        let trimmed = host.trim_start_matches('[').trim_end_matches(']');
        match trimmed.parse::<IpAddr>() {
            Ok(ip) => Self::ip(ip, port),
            Err(_) => Self::domain(host.to_ascii_lowercase(), port),
        }
    }

    pub fn socket_addr(&self) -> Option<SocketAddr> {
        match &self.host {
            Host::Ip(ip) => Some(SocketAddr::new(*ip, self.port)),
            Host::Domain(_) => None,
        }
    }

    pub fn domain_str(&self) -> Option<&str> {
        match &self.host {
            Host::Domain(d) => Some(d),
            Host::Ip(_) => None,
        }
    }

    pub fn host_string(&self) -> String {
        match &self.host {
            Host::Ip(ip) => ip.to_string(),
            Host::Domain(d) => d.clone(),
        }
    }

    /// Length of the SOCKS5 address encoding produced by [`write_socks`].
    ///
    /// [`write_socks`]: Target::write_socks
    pub fn socks_len(&self) -> usize {
        match &self.host {
            Host::Ip(IpAddr::V4(_)) => 1 + 4 + 2,
            Host::Ip(IpAddr::V6(_)) => 1 + 16 + 2,
            Host::Domain(d) => 1 + 1 + d.len().min(255) + 2,
        }
    }

    /// Appends the SOCKS5 address form: ATYP (1 = IPv4, 3 = domain, 4 = IPv6),
    /// address, big-endian port. Shadowsocks and Trojan reuse this encoding.
    pub fn write_socks(&self, buf: &mut BytesMut) {
        match &self.host {
            Host::Ip(IpAddr::V4(ip)) => {
                buf.put_u8(1);
                buf.put_slice(&ip.octets());
            }
            Host::Ip(IpAddr::V6(ip)) => {
                buf.put_u8(4);
                buf.put_slice(&ip.octets());
            }
            Host::Domain(d) => {
                let bytes = d.as_bytes();
                let len = bytes.len().min(255);
                buf.put_u8(3);
                buf.put_u8(len as u8);
                buf.put_slice(&bytes[..len]);
            }
        }
        buf.put_u16(self.port);
    }

    /// Parses a SOCKS5 address from the start of `buf`. Returns the target and
    /// the number of bytes consumed, or `None` if `buf` is too short or the
    /// address type is unknown.
    pub fn parse_socks(buf: &[u8]) -> Option<(Target, usize)> {
        let atyp = *buf.first()?;
        match atyp {
            1 => {
                let b = buf.get(1..7)?;
                let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
                Some((Target::ip(ip.into(), u16::from_be_bytes([b[4], b[5]])), 7))
            }
            4 => {
                let b = buf.get(1..19)?;
                let mut o = [0u8; 16];
                o.copy_from_slice(&b[..16]);
                Some((Target::ip(Ipv6Addr::from(o).into(), u16::from_be_bytes([b[16], b[17]])), 19))
            }
            3 => {
                let len = *buf.get(1)? as usize;
                let b = buf.get(2..2 + len + 2)?;
                let domain = std::str::from_utf8(&b[..len]).ok()?;
                let port = u16::from_be_bytes([b[len], b[len + 1]]);
                Some((Target::from_host_port(domain, port), 2 + len + 2))
            }
            _ => None,
        }
    }

    /// Reads a SOCKS5 address from a stream.
    pub async fn read_socks<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Target> {
        let atyp = r.read_u8().await?;
        match atyp {
            1 => {
                let mut b = [0u8; 4];
                r.read_exact(&mut b).await?;
                let port = r.read_u16().await?;
                Ok(Target::ip(Ipv4Addr::from(b).into(), port))
            }
            4 => {
                let mut b = [0u8; 16];
                r.read_exact(&mut b).await?;
                let port = r.read_u16().await?;
                Ok(Target::ip(Ipv6Addr::from(b).into(), port))
            }
            3 => {
                let len = r.read_u8().await? as usize;
                let mut b = vec![0u8; len];
                r.read_exact(&mut b).await?;
                let port = r.read_u16().await?;
                let domain = String::from_utf8(b)
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "domain is not UTF-8"))?;
                Ok(Target::from_host_port(&domain, port))
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown SOCKS address type {other}"),
            )),
        }
    }
}

impl From<SocketAddr> for Target {
    fn from(addr: SocketAddr) -> Self {
        Target::ip(addr.ip(), addr.port())
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            Host::Ip(IpAddr::V6(ip)) => write!(f, "[{}]:{}", ip, self.port),
            Host::Ip(IpAddr::V4(ip)) => write!(f, "{}:{}", ip, self.port),
            Host::Domain(d) => write!(f, "{}:{}", d, self.port),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socks_round_trip() {
        for t in [
            Target::from_host_port("1.2.3.4", 80),
            Target::from_host_port("[2001:db8::1]", 443),
            Target::from_host_port("Example.COM", 8443),
        ] {
            let mut buf = BytesMut::new();
            t.write_socks(&mut buf);
            assert_eq!(buf.len(), t.socks_len());
            let (parsed, used) = Target::parse_socks(&buf).unwrap();
            assert_eq!(used, buf.len());
            assert_eq!(parsed, t);
        }
        assert_eq!(Target::from_host_port("Example.COM", 1).domain_str(), Some("example.com"));
        assert!(Target::parse_socks(&[3, 5, b'a']).is_none());
    }
}
