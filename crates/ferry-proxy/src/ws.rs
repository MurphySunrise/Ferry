//! WebSocket client transport (RFC 6455): the upgrade handshake and a codec
//! that carries the byte stream in binary frames.

use std::collections::BTreeMap;
use std::io;

use base64::Engine;
use bytes::{Buf, BufMut, BytesMut};
use ferry_common::BoxStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::crypto::{fast_random, random_bytes};
use crate::framed::{Codec, Decoded, FramedStream};

const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_RESPONSE_HEAD: usize = 16 * 1024;
const DEFAULT_USER_AGENT: &str =
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

#[derive(Clone, Debug)]
pub struct WsConfig {
    pub path: String,
    pub host: String,
    /// Extra request headers, `Host` excluded.
    pub headers: BTreeMap<String, String>,
}

impl WsConfig {
    /// Builds the config from `ws-opts`. `default_host` (the TLS server name or
    /// the server address) is used when the options carry no `Host` header.
    pub fn new(path: Option<String>, headers: BTreeMap<String, String>, default_host: &str) -> Self {
        let mut path = path.unwrap_or_default();
        if !path.starts_with('/') {
            path.insert(0, '/');
        }
        let mut host = default_host.to_owned();
        let mut rest = BTreeMap::new();
        for (k, v) in headers {
            if k.eq_ignore_ascii_case("host") {
                host = v;
            } else {
                rest.insert(k, v);
            }
        }
        Self { path, host, headers: rest }
    }
}

fn accept_key(key: &str) -> String {
    let digest = ring::digest::digest(
        &ring::digest::SHA1_FOR_LEGACY_USE_ONLY,
        format!("{key}{GUID}").as_bytes(),
    );
    base64::engine::general_purpose::STANDARD.encode(digest.as_ref())
}

fn bad_response(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("WebSocket handshake: {}", msg.into()))
}

/// Performs the HTTP upgrade on `stream` and returns the framed stream.
pub async fn connect(mut stream: BoxStream, cfg: &WsConfig) -> io::Result<BoxStream> {
    let mut nonce = [0u8; 16];
    random_bytes(&mut nonce);
    let key = base64::engine::general_purpose::STANDARD.encode(nonce);

    let mut request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\n",
        cfg.path, cfg.host, key
    );
    if !cfg.headers.keys().any(|k| k.eq_ignore_ascii_case("user-agent")) {
        request.push_str(&format!("User-Agent: {DEFAULT_USER_AGENT}\r\n"));
    }
    for (name, value) in &cfg.headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;

    let mut buf = BytesMut::with_capacity(1024);
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > MAX_RESPONSE_HEAD {
            return Err(bad_response("response header too large"));
        }
        if stream.read_buf(&mut buf).await? == 0 {
            return Err(bad_response("connection closed before the upgrade finished"));
        }
    };
    let head = buf.split_to(head_end);
    let head = std::str::from_utf8(&head).map_err(|_| bad_response("response is not text"))?;
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or_default();
    let code = status.split_whitespace().nth(1).unwrap_or_default();
    if !status.starts_with("HTTP/1.1") || code != "101" {
        return Err(bad_response(format!("server answered {status:?}")));
    }
    let accept = lines
        .filter_map(|l| l.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("sec-websocket-accept"))
        .map(|(_, value)| value.trim());
    if accept != Some(accept_key(&key).as_str()) {
        return Err(bad_response("wrong Sec-WebSocket-Accept"));
    }
    Ok(Box::new(FramedStream::with_read_buf(stream, WsCodec::default(), buf)))
}

enum ReadState {
    Header,
    Payload { opcode: u8, remaining: u64, mask: Option<[u8; 4]>, offset: usize },
}

pub struct WsCodec {
    state: ReadState,
}

impl Default for WsCodec {
    fn default() -> Self {
        Self { state: ReadState::Header }
    }
}

fn apply_mask(data: &mut [u8], mask: [u8; 4], offset: usize) {
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= mask[(offset + i) & 3];
    }
}

/// Appends one masked client frame.
fn write_frame(opcode: u8, payload: &[u8], dst: &mut BytesMut) {
    let len = payload.len();
    dst.reserve(14 + len);
    dst.put_u8(0x80 | opcode);
    if len < 126 {
        dst.put_u8(0x80 | len as u8);
    } else if len <= u16::MAX as usize {
        dst.put_u8(0x80 | 126);
        dst.put_u16(len as u16);
    } else {
        dst.put_u8(0x80 | 127);
        dst.put_u64(len as u64);
    }
    let mask = (fast_random() as u32).to_le_bytes();
    dst.put_slice(&mask);
    let start = dst.len();
    dst.put_slice(payload);
    apply_mask(&mut dst[start..], mask, 0);
}

impl Codec for WsCodec {
    fn encode(&mut self, src: &[u8], dst: &mut BytesMut) -> io::Result<usize> {
        if !src.is_empty() {
            write_frame(0x2, src, dst);
        }
        Ok(src.len())
    }

    fn decode(&mut self, src: &mut BytesMut, dst: &mut BytesMut, reply: &mut BytesMut) -> io::Result<Decoded> {
        match &mut self.state {
            ReadState::Header => {
                if src.len() < 2 {
                    return Ok(Decoded::NeedMore);
                }
                let opcode = src[0] & 0x0f;
                let masked = src[1] & 0x80 != 0;
                let len7 = (src[1] & 0x7f) as usize;
                let ext = match len7 {
                    126 => 2,
                    127 => 8,
                    _ => 0,
                };
                let head = 2 + ext + if masked { 4 } else { 0 };
                if src.len() < head {
                    return Ok(Decoded::NeedMore);
                }
                let remaining = match ext {
                    2 => u16::from_be_bytes([src[2], src[3]]) as u64,
                    8 => u64::from_be_bytes(src[2..10].try_into().unwrap()),
                    _ => len7 as u64,
                };
                if opcode >= 0x8 && remaining > 125 {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "oversized WebSocket control frame"));
                }
                let mask = masked.then(|| {
                    let m = &src[head - 4..head];
                    [m[0], m[1], m[2], m[3]]
                });
                src.advance(head);
                if opcode == 0x8 {
                    return Ok(Decoded::Eof);
                }
                self.state = ReadState::Payload { opcode, remaining, mask, offset: 0 };
                Ok(Decoded::Progress)
            }
            ReadState::Payload { opcode, remaining, mask, offset } => match *opcode {
                0x0..=0x2 => {
                    let n = (*remaining).min(src.len() as u64) as usize;
                    if n == 0 && *remaining > 0 {
                        return Ok(Decoded::NeedMore);
                    }
                    let start = dst.len();
                    dst.extend_from_slice(&src[..n]);
                    src.advance(n);
                    if let Some(mask) = *mask {
                        apply_mask(&mut dst[start..], mask, *offset);
                    }
                    *offset += n;
                    *remaining -= n as u64;
                    if *remaining == 0 {
                        self.state = ReadState::Header;
                    }
                    Ok(Decoded::Progress)
                }
                0x9 | 0xA => {
                    let n = *remaining as usize;
                    if src.len() < n {
                        return Ok(Decoded::NeedMore);
                    }
                    let mut payload = src.split_to(n);
                    if let Some(mask) = *mask {
                        apply_mask(&mut payload, mask, 0);
                    }
                    if *opcode == 0x9 {
                        write_frame(0xA, &payload, reply);
                    }
                    self.state = ReadState::Header;
                    Ok(Decoded::Progress)
                }
                other => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unknown WebSocket opcode {other:#x}"),
                )),
            },
        }
    }

    /// A Close frame ends both directions, and so does closing the stream
    /// underneath, so a WebSocket cannot be shut down for writing only.
    fn half_close(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_key_matches_rfc_6455_example() {
        assert_eq!(accept_key("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    #[test]
    fn decodes_rfc_6455_example_frames() {
        let mut codec = WsCodec::default();
        let (mut out, mut reply) = (BytesMut::new(), BytesMut::new());
        // Unmasked text "Hello", masked text "Hello", unmasked ping "Hello" (RFC 6455 section 5.7).
        let mut src = BytesMut::new();
        src.extend_from_slice(&[0x81, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f]);
        src.extend_from_slice(&[0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58]);
        src.extend_from_slice(&[0x89, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f]);
        while let Decoded::Progress = codec.decode(&mut src, &mut out, &mut reply).unwrap() {}
        assert_eq!(&out[..], b"HelloHello");
        // The pong echoes the ping payload in a masked frame.
        assert_eq!(reply[0], 0x8A);
        assert_eq!(reply[1], 0x80 | 5);
        let mask = [reply[2], reply[3], reply[4], reply[5]];
        let mut body = reply[6..].to_vec();
        apply_mask(&mut body, mask, 0);
        assert_eq!(body, b"Hello");
    }

    #[test]
    fn encode_then_decode_all_length_forms() {
        for len in [0usize, 1, 125, 126, 65535, 65536, 70000] {
            let payload: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
            let mut wire = BytesMut::new();
            let mut codec = WsCodec::default();
            assert_eq!(codec.encode(&payload, &mut wire).unwrap(), len);
            let (mut out, mut reply) = (BytesMut::new(), BytesMut::new());
            // Feed in two halves to exercise partial frames.
            let mut first = wire.split_to(wire.len() / 2);
            while let Decoded::Progress = codec.decode(&mut first, &mut out, &mut reply).unwrap() {}
            first.unsplit(wire);
            while let Decoded::Progress = codec.decode(&mut first, &mut out, &mut reply).unwrap() {}
            assert_eq!(&out[..], &payload[..], "len {len}");
        }
    }

    /// A peer that pings without ever reading must not make the client
    /// queue pongs without limit.
    #[tokio::test]
    async fn pongs_for_a_peer_that_never_reads_are_bounded() {
        let (ours, mut theirs) = tokio::io::duplex(1024);
        let mut client = FramedStream::new(Box::new(ours) as BoxStream, WsCodec::default());
        const PINGS: usize = 200_000;
        let peer = tokio::spawn(async move {
            let block: Vec<u8> = std::iter::repeat_n([0x89u8, 0x00], 1000).flatten().collect();
            for _ in 0..PINGS / 1000 {
                theirs.write_all(&block).await.unwrap();
            }
            // One byte of data, so that the client's read returns.
            theirs.write_all(&[0x82, 0x01, b'x']).await.unwrap();
            theirs
        });
        let mut one = [0u8; 1];
        client.read_exact(&mut one).await.unwrap();
        assert_eq!(&one, b"x");
        let mut theirs = peer.await.unwrap();

        // Only now does the peer read; count what the client had queued.
        let drained = tokio::spawn(async move {
            let (mut total, mut buf) = (0usize, vec![0u8; 65536]);
            while let Ok(Ok(n)) = tokio::time::timeout(std::time::Duration::from_millis(300), theirs.read(&mut buf)).await {
                if n == 0 {
                    break;
                }
                total += n;
            }
            total
        });
        client.flush().await.unwrap();
        let queued = drained.await.unwrap();
        assert!(queued >= 6, "at least one pong is sent");
        assert!(queued <= 80 * 1024, "{queued} bytes of pongs were queued for {PINGS} pings");
    }

    #[tokio::test]
    async fn shutdown_sends_no_close_frame() {
        let (ours, mut theirs) = tokio::io::duplex(1024);
        let mut client = FramedStream::new(Box::new(ours) as BoxStream, WsCodec::default());
        client.write_all(b"hi").await.unwrap();
        client.shutdown().await.unwrap();
        // The data frame arrives and nothing else: no Close, no end of stream.
        let mut frame = [0u8; 8];
        theirs.read_exact(&mut frame).await.unwrap();
        assert_eq!(frame[..2], [0x82, 0x80 | 2]);
        let mut more = [0u8; 1];
        assert!(tokio::time::timeout(std::time::Duration::from_millis(100), theirs.read(&mut more)).await.is_err());
        // The other direction still works.
        theirs.write_all(&[0x82, 0x02, b'o', b'k']).await.unwrap();
        let mut answer = [0u8; 2];
        client.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer, b"ok");
    }

    #[test]
    fn close_frame_ends_the_stream() {
        let mut codec = WsCodec::default();
        let (mut out, mut reply) = (BytesMut::new(), BytesMut::new());
        let mut src = BytesMut::from(&[0x88u8, 0x02, 0x03, 0xe8][..]);
        assert!(matches!(codec.decode(&mut src, &mut out, &mut reply).unwrap(), Decoded::Eof));
    }
}
