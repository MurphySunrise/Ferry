//! VLESS without flow control: a UUID header, then raw bytes. Encryption is
//! left to the TLS layer underneath.
//!
//! Request: `version(0) | uuid(16) | addons length(0) | cmd | port | atyp | addr | payload`
//! Response: `version | addons length | addons | payload`
//! UDP (cmd 2) is bound to one destination per stream; packets are
//! `u16 length | payload` in both directions.

use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use bytes::{Buf, BufMut, BytesMut};
use ferry_common::{BoxDatagram, BoxStream, Dialer, Host, Outbound, ProxyConfig, Target};
use serde::Deserialize;

use crate::crypto::parse_uuid;
use crate::framed::{Codec, Decoded, FramedStream};
use crate::transport::{check_target, invalid, options, unsupported, StreamOpts, Transport};
use crate::udp::{Connecting, PerTargetDatagram};

const CMD_TCP: u8 = 1;
const CMD_UDP: u8 = 2;

#[derive(Deserialize, Default)]
#[serde(rename_all = "kebab-case", default)]
struct Options {
    uuid: String,
    flow: Option<String>,
    #[serde(flatten)]
    stream: StreamOpts,
}

pub struct Vless {
    name: String,
    transport: Transport,
    uuid: [u8; 16],
    udp: bool,
}

pub fn build(cfg: &ProxyConfig, dialer: Dialer) -> io::Result<Arc<dyn Outbound>> {
    let opts: Options = options(cfg)?;
    let uuid = parse_uuid(opts.uuid.trim()).ok_or_else(|| invalid(cfg, "field `uuid` is missing or not a UUID"))?;
    if let Some(flow) = opts.flow.as_deref().filter(|f| !f.trim().is_empty()) {
        return Err(unsupported(cfg, format!("flow `{flow}` is not supported yet")));
    }
    let transport = Transport::from_opts(cfg, dialer, &opts.stream, false, &[])?;
    Ok(Arc::new(Vless { name: cfg.name.clone(), transport, uuid, udp: cfg.udp }))
}

/// Appends `port | atyp | addr` in the V2Ray form (1 = IPv4, 2 = domain, 3 = IPv6).
/// Callers have checked the target with `check_target`, so a domain fits.
pub(crate) fn write_v2ray_addr(target: &Target, dst: &mut BytesMut) {
    dst.put_u16(target.port);
    match &target.host {
        Host::Ip(IpAddr::V4(ip)) => {
            dst.put_u8(1);
            dst.put_slice(&ip.octets());
        }
        Host::Ip(IpAddr::V6(ip)) => {
            dst.put_u8(3);
            dst.put_slice(&ip.octets());
        }
        Host::Domain(domain) => {
            let bytes = &domain.as_bytes()[..domain.len().min(255)];
            dst.put_u8(2);
            dst.put_u8(bytes.len() as u8);
            dst.put_slice(bytes);
        }
    }
}

fn request_header(uuid: &[u8; 16], cmd: u8, target: &Target) -> BytesMut {
    let mut header = BytesMut::with_capacity(1 + 16 + 1 + 1 + 2 + 1 + 256);
    header.put_u8(0);
    header.put_slice(uuid);
    header.put_u8(0);
    header.put_u8(cmd);
    write_v2ray_addr(target, &mut header);
    header
}

enum Response {
    /// Waiting for `version | addons length`.
    Head,
    /// Skipping this many bytes of addons.
    Addons(usize),
    Done,
}

struct VlessCodec {
    header: Option<BytesMut>,
    response: Response,
}

impl VlessCodec {
    fn new(uuid: &[u8; 16], cmd: u8, target: &Target) -> Self {
        Self { header: Some(request_header(uuid, cmd, target)), response: Response::Head }
    }
}

impl Codec for VlessCodec {
    fn encode(&mut self, src: &[u8], dst: &mut BytesMut) -> io::Result<usize> {
        if let Some(header) = self.header.take() {
            dst.reserve(header.len() + src.len());
            dst.put_slice(&header);
        }
        dst.put_slice(src);
        Ok(src.len())
    }

    fn decode(&mut self, src: &mut BytesMut, _dst: &mut BytesMut, _reply: &mut BytesMut) -> io::Result<Decoded> {
        match self.response {
            Response::Head => {
                if src.len() < 2 {
                    return Ok(Decoded::NeedMore);
                }
                let addons = src[1] as usize;
                src.advance(2);
                self.response = if addons == 0 { Response::Done } else { Response::Addons(addons) };
                Ok(Decoded::Progress)
            }
            Response::Addons(remaining) => {
                let n = remaining.min(src.len());
                if n == 0 {
                    return Ok(Decoded::NeedMore);
                }
                src.advance(n);
                self.response = if n == remaining { Response::Done } else { Response::Addons(remaining - n) };
                Ok(Decoded::Progress)
            }
            // Never reached: once the header is consumed reads pass through.
            Response::Done => Ok(Decoded::NeedMore),
        }
    }

    fn header_pending(&self) -> bool {
        self.header.is_some()
    }

    fn write_passthrough(&self) -> bool {
        self.header.is_none()
    }

    fn read_passthrough(&self) -> bool {
        matches!(self.response, Response::Done)
    }
}

#[async_trait]
impl Outbound for Vless {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "Vless"
    }

    fn supports_udp(&self) -> bool {
        self.udp
    }

    async fn connect_tcp(&self, target: &Target) -> io::Result<BoxStream> {
        check_target(target)?;
        let stream = self.transport.connect().await?;
        Ok(Box::new(FramedStream::new(stream, VlessCodec::new(&self.uuid, CMD_TCP, target))))
    }

    async fn connect_udp(&self) -> io::Result<BoxDatagram> {
        if !self.udp {
            return Err(io::Error::new(io::ErrorKind::Unsupported, format!("{} does not support UDP", self.name)));
        }
        let transport = self.transport.clone();
        let uuid = self.uuid;
        let connect = move |target: Target| {
            let transport = transport.clone();
            Box::pin(async move {
                let stream = transport.connect().await?;
                Ok(Box::new(FramedStream::new(stream, VlessCodec::new(&uuid, CMD_UDP, &target))) as BoxStream)
            }) as Connecting
        };
        Ok(Box::new(PerTargetDatagram::new(Box::new(connect), true)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_header_layout() {
        let uuid = parse_uuid("b831381d-6324-4d53-ad4f-8cda48b30811").unwrap();
        let header = request_header(&uuid, CMD_TCP, &Target::domain("example.com", 443));
        assert_eq!(header[0], 0, "version");
        assert_eq!(&header[1..17], &uuid);
        assert_eq!(header[17], 0, "no addons");
        assert_eq!(header[18], 1, "TCP");
        assert_eq!(&header[19..21], &443u16.to_be_bytes());
        assert_eq!(&header[21..23], &[2, 11]);
        assert_eq!(&header[23..], b"example.com");

        let v4 = request_header(&uuid, CMD_UDP, &Target::from_host_port("1.2.3.4", 53));
        assert_eq!(&v4[18..], &[2, 0, 53, 1, 1, 2, 3, 4]);
        let v6 = request_header(&uuid, CMD_TCP, &Target::from_host_port("::1", 80));
        assert_eq!(v6[21], 3);
        assert_eq!(v6.len(), 22 + 16);
    }

    #[test]
    fn response_header_is_stripped_across_reads() {
        let mut codec = VlessCodec::new(&[0; 16], CMD_TCP, &Target::domain("a.b", 1));
        let (mut out, mut reply) = (BytesMut::new(), BytesMut::new());
        // version 0, three bytes of addons, split over three reads.
        let mut src = BytesMut::from(&[0u8, 3, 9][..]);
        while let Decoded::Progress = codec.decode(&mut src, &mut out, &mut reply).unwrap() {}
        assert!(!codec.read_passthrough());
        src.extend_from_slice(&[9]);
        while let Decoded::Progress = codec.decode(&mut src, &mut out, &mut reply).unwrap() {}
        assert!(!codec.read_passthrough());
        src.extend_from_slice(&[9, b'o', b'k']);
        while !codec.read_passthrough() {
            assert!(matches!(codec.decode(&mut src, &mut out, &mut reply).unwrap(), Decoded::Progress));
        }
        assert_eq!(&src[..], b"ok", "payload stays in the buffer for the pass-through path");
        assert!(out.is_empty());
    }
}
