//! Trojan: a short authenticated header inside TLS, then raw bytes.
//!
//! Request: `hex(SHA224(password)) CRLF cmd addr CRLF payload`, where `addr` is
//! the SOCKS5 address form. UDP (cmd 3) frames each packet as
//! `addr | u16 length | CRLF | payload` in both directions.

use std::io;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bytes::{BufMut, Bytes, BytesMut};
use ferry_common::{BoxDatagram, BoxStream, Dialer, Outbound, OutboundDatagram, ProxyConfig, Target};
use serde::Deserialize;
use sha2::{Digest, Sha224};
use tokio::sync::mpsc;

use crate::crypto::hex;
use crate::framed::{Codec, Decoded, FramedStream};
use crate::transport::{check_target, invalid, options, unsupported, StreamOpts, Transport};
use crate::udp::{recv_into, Connecting, Inbox, Incoming, Link, NamesApart, OpenDatagram};

const CMD_CONNECT: u8 = 1;
const CMD_UDP: u8 = 3;

#[derive(Deserialize, Default)]
#[serde(rename_all = "kebab-case", default)]
struct Options {
    password: String,
    #[serde(flatten)]
    stream: StreamOpts,
    ss_opts: Option<serde_json::Value>,
}

pub struct Trojan {
    name: String,
    transport: Transport,
    /// `hex(SHA224(password))`, 56 ASCII bytes.
    auth: [u8; 56],
    udp: bool,
}

pub fn build(cfg: &ProxyConfig, dialer: Dialer) -> io::Result<Arc<dyn Outbound>> {
    let opts: Options = options(cfg)?;
    if opts.password.is_empty() {
        return Err(invalid(cfg, "missing field `password`"));
    }
    let ss_enabled = opts
        .ss_opts
        .as_ref()
        .and_then(|v| v.get("enabled"))
        .is_some_and(|v| v.as_bool().unwrap_or(false));
    if ss_enabled {
        return Err(unsupported(cfg, "trojan-go `ss-opts` is not supported"));
    }
    let transport = Transport::from_opts(cfg, dialer, &opts.stream, true, &["h2", "http/1.1"])?;
    Ok(Arc::new(Trojan { name: cfg.name.clone(), transport, auth: password_hash(&opts.password), udp: cfg.udp }))
}

fn password_hash(password: &str) -> [u8; 56] {
    let digest = Sha224::digest(password.as_bytes());
    let mut out = [0u8; 56];
    out.copy_from_slice(hex(&digest).as_bytes());
    out
}

fn request_header(auth: &[u8; 56], cmd: u8, target: &Target) -> BytesMut {
    let mut header = BytesMut::with_capacity(56 + 2 + 1 + target.socks_len() + 2);
    header.put_slice(auth);
    header.put_slice(b"\r\n");
    header.put_u8(cmd);
    target.write_socks(&mut header);
    header.put_slice(b"\r\n");
    header
}

fn udp_frame(data: &[u8], target: &Target, dst: &mut BytesMut) {
    target.write_socks(dst);
    dst.put_u16(data.len() as u16);
    dst.put_slice(b"\r\n");
    dst.put_slice(data);
}

#[async_trait]
impl Outbound for Trojan {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "Trojan"
    }

    fn supports_udp(&self) -> bool {
        self.udp
    }

    async fn connect_tcp(&self, target: &Target) -> io::Result<BoxStream> {
        check_target(target)?;
        let stream = self.transport.connect().await?;
        let header = request_header(&self.auth, CMD_CONNECT, target);
        Ok(Box::new(FramedStream::new(stream, HeaderCodec { header: Some(header) })))
    }

    async fn connect_udp(&self) -> io::Result<BoxDatagram> {
        if !self.udp {
            return Err(io::Error::new(io::ErrorKind::Unsupported, format!("{} does not support UDP", self.name)));
        }
        // Connect now, so a server that cannot be reached is reported here.
        let stream = self.transport.connect().await?;
        let shared = TrojanDatagram::new(self.transport.clone(), self.auth, stream);
        let (transport, auth) = (self.transport.clone(), self.auth);
        let open: OpenDatagram = Arc::new(move || {
            let transport = transport.clone();
            Box::pin(async move {
                let stream = transport.connect().await?;
                Ok(TrojanDatagram::new(transport, auth, stream))
            })
        });
        Ok(Box::new(NamesApart::new(shared, open)))
    }
}

/// Sends a fixed header in front of the first write, then gets out of the way.
pub(crate) struct HeaderCodec {
    pub(crate) header: Option<BytesMut>,
}

impl Codec for HeaderCodec {
    fn encode(&mut self, src: &[u8], dst: &mut BytesMut) -> io::Result<usize> {
        if let Some(header) = self.header.take() {
            dst.reserve(header.len() + src.len());
            dst.put_slice(&header);
        }
        dst.put_slice(src);
        Ok(src.len())
    }

    fn decode(&mut self, _src: &mut BytesMut, _dst: &mut BytesMut, _reply: &mut BytesMut) -> io::Result<Decoded> {
        // Never called: reads are passed through.
        Ok(Decoded::NeedMore)
    }

    fn header_pending(&self) -> bool {
        self.header.is_some()
    }

    fn write_passthrough(&self) -> bool {
        self.header.is_none()
    }

    fn read_passthrough(&self) -> bool {
        true
    }
}

struct Tunnel {
    /// The stream `connect_udp` opened, until the first packet claims it.
    ready: Option<BoxStream>,
    link: Option<Link>,
}

struct TrojanDatagram {
    transport: Transport,
    auth: [u8; 56],
    tunnel: Mutex<Tunnel>,
    inbox_tx: Inbox,
    inbox: tokio::sync::Mutex<mpsc::Receiver<(Bytes, Target)>>,
}

impl TrojanDatagram {
    fn new(transport: Transport, auth: [u8; 56], stream: BoxStream) -> BoxDatagram {
        let (inbox_tx, inbox) = mpsc::channel(128);
        Box::new(TrojanDatagram {
            transport,
            auth,
            tunnel: Mutex::new(Tunnel { ready: Some(stream), link: None }),
            inbox_tx,
            inbox: tokio::sync::Mutex::new(inbox),
        })
    }
}

#[async_trait]
impl OutboundDatagram for TrojanDatagram {
    async fn send_to(&self, data: &[u8], target: &Target) -> io::Result<()> {
        check_target(target)?;
        if data.len() > u16::MAX as usize {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "UDP packet too large"));
        }
        let mut frame = BytesMut::with_capacity(target.socks_len() + 4 + data.len());
        udp_frame(data, target, &mut frame);
        let frame = frame.freeze();

        let mut tunnel = self.tunnel.lock().unwrap();
        if let Some(link) = &tunnel.link {
            if link.send(frame.clone()) {
                return Ok(());
            }
            let failure = link.take_failure();
            tunnel.link = None;
            // The stream never opened, so what was queued on it is gone: say
            // so, and let the next packet try again.
            if let Some(e) = failure {
                return Err(e);
            }
        }
        // A new stream (the first, or one replacing a stream that ended)
        // starts with the request header, in the same write as this packet.
        let mut first = request_header(&self.auth, CMD_UDP, target);
        first.extend_from_slice(&frame);
        let connecting: Connecting = match tunnel.ready.take() {
            Some(stream) => Box::pin(async move { Ok(stream) }),
            None => {
                let transport = self.transport.clone();
                Box::pin(async move { transport.connect().await })
            }
        };
        tunnel.link = Some(Link::open(connecting, first.freeze(), Incoming::Addressed, self.inbox_tx.clone()));
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Target)> {
        recv_into(&self.inbox, buf).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_header_layout() {
        // SHA-224("abc") from FIPS 180-2.
        assert_eq!(
            std::str::from_utf8(&password_hash("abc")).unwrap(),
            "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
        );
        let header = request_header(&password_hash("abc"), CMD_CONNECT, &Target::domain("example.com", 443));
        assert_eq!(&header[..56], b"23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7");
        assert_eq!(&header[56..58], b"\r\n");
        assert_eq!(header[58], 1);
        assert_eq!(&header[59..61], &[3, 11]);
        assert_eq!(&header[61..72], b"example.com");
        assert_eq!(&header[72..74], &443u16.to_be_bytes());
        assert_eq!(&header[74..], b"\r\n");
    }

    #[test]
    fn udp_frame_layout() {
        let mut frame = BytesMut::new();
        udp_frame(b"ping", &Target::from_host_port("8.8.8.8", 53), &mut frame);
        assert_eq!(&frame[..], &[1, 8, 8, 8, 8, 0, 53, 0, 4, b'\r', b'\n', b'p', b'i', b'n', b'g']);
    }

    #[test]
    fn header_codec_prepends_once() {
        let mut codec = HeaderCodec { header: Some(BytesMut::from(&b"HDR"[..])) };
        assert!(codec.header_pending() && !codec.write_passthrough());
        let mut wire = BytesMut::new();
        codec.encode(b"data", &mut wire).unwrap();
        assert_eq!(&wire[..], b"HDRdata");
        assert!(!codec.header_pending() && codec.write_passthrough());
    }
}
