//! Shadowsocks: the classic AEAD ciphers (SIP004, TCP and UDP) and the 2022
//! edition (SIP022, TCP only).

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::Engine;
use bytes::{Buf, BufMut, BytesMut};
use ferry_common::{BoxDatagram, BoxStream, Dialer, Outbound, OutboundDatagram, ProxyConfig, Target};
use serde::Deserialize;
use tokio::net::UdpSocket;

use crate::crypto::{evp_bytes_to_key, fast_random, hkdf_sha1, random_bytes, AeadKey, AeadKind, NonceCounter, TAG_LEN};
use crate::framed::{Codec, Decoded, FramedStream};
use crate::transport::{check_target, invalid, options, unsupported, Transport};
use crate::udp::{NamesApart, OpenDatagram};

/// Largest payload of one classic AEAD chunk.
const MAX_CHUNK: usize = 0x3FFF;
/// Largest payload of one 2022 chunk.
const MAX_CHUNK_2022: usize = 0xFFFF;
/// Largest random padding SIP022 allows in the request header.
const MAX_PADDING_2022: u64 = 900;
/// How far a 2022 response timestamp may be from the local clock.
const MAX_TIME_DIFF: u64 = 30;
const SUBKEY_CONTEXT_2022: &str = "shadowsocks 2022 session subkey";

#[derive(Deserialize, Default)]
#[serde(rename_all = "kebab-case", default)]
struct Options {
    cipher: String,
    password: String,
    plugin: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Edition {
    Classic,
    V2022,
}

struct Method {
    kind: AeadKind,
    edition: Edition,
}

fn method(name: &str) -> Option<Method> {
    let (kind, edition) = match name.to_ascii_lowercase().as_str() {
        "aes-128-gcm" => (AeadKind::Aes128Gcm, Edition::Classic),
        "aes-256-gcm" => (AeadKind::Aes256Gcm, Edition::Classic),
        "chacha20-ietf-poly1305" | "chacha20-poly1305" => (AeadKind::ChaCha20Poly1305, Edition::Classic),
        "2022-blake3-aes-128-gcm" => (AeadKind::Aes128Gcm, Edition::V2022),
        "2022-blake3-aes-256-gcm" => (AeadKind::Aes256Gcm, Edition::V2022),
        "2022-blake3-chacha20-poly1305" => (AeadKind::ChaCha20Poly1305, Edition::V2022),
        _ => return None,
    };
    Some(Method { kind, edition })
}

pub struct Shadowsocks {
    name: String,
    transport: Transport,
    kind: AeadKind,
    edition: Edition,
    /// Master key (classic) or pre-shared key (2022); `kind.key_len()` bytes.
    key: Arc<[u8]>,
    udp: bool,
}

pub fn build(cfg: &ProxyConfig, dialer: Dialer) -> io::Result<Arc<dyn Outbound>> {
    let opts: Options = options(cfg)?;
    if opts.plugin.as_deref().is_some_and(|p| !p.trim().is_empty()) {
        return Err(unsupported(cfg, "Shadowsocks plugins are not supported yet"));
    }
    if opts.cipher.is_empty() {
        return Err(invalid(cfg, "missing field `cipher`"));
    }
    let Some(method) = method(&opts.cipher) else {
        return Err(unsupported(cfg, format!("cipher `{}` is not supported", opts.cipher)));
    };
    if opts.password.is_empty() {
        return Err(invalid(cfg, "missing field `password`"));
    }
    let key: Vec<u8> = match method.edition {
        Edition::Classic => evp_bytes_to_key(opts.password.as_bytes(), method.kind.key_len()),
        Edition::V2022 => {
            if opts.password.contains(':') {
                return Err(unsupported(cfg, "Shadowsocks 2022 multi-user keys are not supported yet"));
            }
            let key = base64::engine::general_purpose::STANDARD
                .decode(opts.password.trim())
                .map_err(|_| invalid(cfg, "field `password` must be a base64 key for 2022 ciphers"))?;
            if key.len() != method.kind.key_len() {
                return Err(invalid(
                    cfg,
                    format!("field `password` must decode to {} bytes for `{}`", method.kind.key_len(), opts.cipher),
                ));
            }
            key
        }
    };
    Ok(Arc::new(Shadowsocks {
        name: cfg.name.clone(),
        transport: Transport::tcp(cfg, dialer)?,
        kind: method.kind,
        edition: method.edition,
        key: key.into(),
        // UDP for the 2022 edition uses a separate packet format that is not implemented.
        udp: cfg.udp && method.edition == Edition::Classic,
    }))
}

#[async_trait]
impl Outbound for Shadowsocks {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "Shadowsocks"
    }

    fn supports_udp(&self) -> bool {
        self.udp
    }

    async fn connect_tcp(&self, target: &Target) -> io::Result<BoxStream> {
        check_target(target)?;
        let stream = self.transport.connect().await?;
        Ok(match self.edition {
            Edition::Classic => Box::new(FramedStream::new(stream, ClassicCodec::new(self.kind, self.key.clone(), target))),
            Edition::V2022 => Box::new(FramedStream::new(stream, Codec2022::new(self.kind, self.key.clone(), target))),
        })
    }

    async fn connect_udp(&self) -> io::Result<BoxDatagram> {
        if !self.udp {
            return Err(io::Error::new(io::ErrorKind::Unsupported, format!("{} does not support UDP", self.name)));
        }
        let shared = ClassicDatagram::open(self.transport.clone(), self.kind, self.key.clone()).await?;
        let (transport, kind, key) = (self.transport.clone(), self.kind, self.key.clone());
        let open: OpenDatagram = Arc::new(move || Box::pin(ClassicDatagram::open(transport.clone(), kind, key.clone())));
        Ok(Box::new(NamesApart::new(shared, open)))
    }
}

fn classic_subkey(kind: AeadKind, master: &[u8], salt: &[u8]) -> AeadKey {
    let mut subkey = [0u8; 32];
    let subkey = &mut subkey[..kind.key_len()];
    hkdf_sha1(master, salt, b"ss-subkey", subkey);
    AeadKey::new(kind, subkey)
}

/// Appends `sealed(u16 length) | sealed(parts...)`, one chunk.
fn seal_chunk(key: &AeadKey, nonce: &mut NonceCounter, parts: &[&[u8]], dst: &mut BytesMut) {
    let len: usize = parts.iter().map(|p| p.len()).sum();
    dst.reserve(2 + TAG_LEN + len + TAG_LEN);
    let start = dst.len();
    dst.put_u16(len as u16);
    key.seal(nonce.next(), &[], dst, start);
    let start = dst.len();
    for part in parts {
        dst.put_slice(part);
    }
    key.seal(nonce.next(), &[], dst, start);
}

/// Opens the sealed prefix of `src` (`len` bytes of plaintext plus tag) and
/// hands the plaintext to `f`. Returns `None` if `src` is still too short.
fn open_front<T>(
    key: &AeadKey,
    nonce: &mut NonceCounter,
    src: &mut BytesMut,
    len: usize,
    f: impl FnOnce(&[u8]) -> io::Result<T>,
) -> io::Result<Option<T>> {
    let sealed = len + TAG_LEN;
    if src.len() < sealed {
        return Ok(None);
    }
    let plain = key.open(nonce.next(), &[], &mut src[..sealed])?;
    let out = f(plain)?;
    src.advance(sealed);
    Ok(Some(out))
}

// ---- Classic AEAD, TCP ----

struct ClassicCodec {
    kind: AeadKind,
    master: Arc<[u8]>,
    /// The destination, until it has been written into the first chunk.
    target: Option<Target>,
    enc: Option<AeadKey>,
    enc_nonce: NonceCounter,
    dec: Option<AeadKey>,
    dec_nonce: NonceCounter,
    /// Payload length of the chunk being read, once its length block is open.
    chunk_len: Option<usize>,
}

impl ClassicCodec {
    fn new(kind: AeadKind, master: Arc<[u8]>, target: &Target) -> Self {
        Self {
            kind,
            master,
            target: Some(target.clone()),
            enc: None,
            enc_nonce: NonceCounter::default(),
            dec: None,
            dec_nonce: NonceCounter::default(),
            chunk_len: None,
        }
    }
}

impl Codec for ClassicCodec {
    fn encode(&mut self, mut src: &[u8], dst: &mut BytesMut) -> io::Result<usize> {
        let total = src.len();
        if self.enc.is_none() {
            let mut salt = [0u8; 32];
            let salt = &mut salt[..self.kind.key_len()];
            random_bytes(salt);
            dst.put_slice(salt);
            self.enc = Some(classic_subkey(self.kind, &self.master, salt));
        }
        let key = self.enc.as_ref().unwrap();
        if let Some(target) = self.target.take() {
            // The address and the first payload bytes share the first chunk.
            let mut addr = BytesMut::with_capacity(target.socks_len());
            target.write_socks(&mut addr);
            let n = src.len().min(MAX_CHUNK - addr.len());
            seal_chunk(key, &mut self.enc_nonce, &[&addr, &src[..n]], dst);
            src = &src[n..];
        }
        for chunk in src.chunks(MAX_CHUNK) {
            seal_chunk(key, &mut self.enc_nonce, &[chunk], dst);
        }
        Ok(total)
    }

    fn decode(&mut self, src: &mut BytesMut, dst: &mut BytesMut, _reply: &mut BytesMut) -> io::Result<Decoded> {
        let Some(key) = &self.dec else {
            let salt_len = self.kind.key_len();
            if src.len() < salt_len {
                return Ok(Decoded::NeedMore);
            }
            self.dec = Some(classic_subkey(self.kind, &self.master, &src[..salt_len]));
            src.advance(salt_len);
            return Ok(Decoded::Progress);
        };
        let done = match self.chunk_len {
            None => open_front(key, &mut self.dec_nonce, src, 2, |plain| {
                let len = u16::from_be_bytes([plain[0], plain[1]]) as usize;
                if len > MAX_CHUNK {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "Shadowsocks chunk too large"));
                }
                Ok(Some(len))
            })?
            .map(|len| self.chunk_len = len),
            Some(len) => open_front(key, &mut self.dec_nonce, src, len, |plain| {
                dst.extend_from_slice(plain);
                Ok(())
            })?
            .map(|()| self.chunk_len = None),
        };
        Ok(if done.is_some() { Decoded::Progress } else { Decoded::NeedMore })
    }

    fn header_pending(&self) -> bool {
        self.target.is_some()
    }
}

// ---- Classic AEAD, UDP ----

struct ClassicDatagram {
    socket: UdpSocket,
    server: SocketAddr,
    kind: AeadKind,
    key: Arc<[u8]>,
}

impl ClassicDatagram {
    /// A socket of its own, so the server sees an association of its own.
    async fn open(transport: Transport, kind: AeadKind, key: Arc<[u8]>) -> io::Result<BoxDatagram> {
        let (socket, server) = transport.dialer().udp(transport.server()).await?;
        Ok(Box::new(ClassicDatagram { socket, server, kind, key }))
    }
}

#[async_trait]
impl OutboundDatagram for ClassicDatagram {
    async fn send_to(&self, data: &[u8], target: &Target) -> io::Result<()> {
        // salt | sealed(address | payload), fresh subkey per packet, zero nonce.
        check_target(target)?;
        let salt_len = self.kind.key_len();
        let mut packet = BytesMut::with_capacity(salt_len + target.socks_len() + data.len() + TAG_LEN);
        packet.resize(salt_len, 0);
        random_bytes(&mut packet);
        let key = classic_subkey(self.kind, &self.key, &packet);
        target.write_socks(&mut packet);
        packet.put_slice(data);
        key.seal([0u8; 12], &[], &mut packet, salt_len);
        self.socket.send_to(&packet, self.server).await?;
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Target)> {
        let salt_len = self.kind.key_len();
        loop {
            // Decrypt in the caller's buffer, then slide the payload to the front.
            let (n, from) = self.socket.recv_from(buf).await?;
            if from != self.server || n < salt_len + TAG_LEN {
                continue;
            }
            let (salt, sealed) = buf[..n].split_at_mut(salt_len);
            let key = classic_subkey(self.kind, &self.key, salt);
            let Ok(plain) = key.open([0u8; 12], &[], sealed) else {
                continue;
            };
            let Some((target, used)) = Target::parse_socks(plain) else {
                continue;
            };
            let payload_len = plain.len() - used;
            let start = salt_len + used;
            buf.copy_within(start..start + payload_len, 0);
            return Ok((payload_len, target));
        }
    }
}

// ---- 2022 edition, TCP ----

fn subkey_2022(kind: AeadKind, psk: &[u8], salt: &[u8]) -> AeadKey {
    let mut material = [0u8; 64];
    let material = &mut material[..psk.len() + salt.len()];
    material[..psk.len()].copy_from_slice(psk);
    material[psk.len()..].copy_from_slice(salt);
    let derived = blake3::derive_key(SUBKEY_CONTEXT_2022, material);
    AeadKey::new(kind, &derived[..kind.key_len()])
}

fn unix_time() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

enum Read2022 {
    Salt,
    FixedHeader,
    Length,
    Payload(usize),
}

struct Codec2022 {
    kind: AeadKind,
    psk: Arc<[u8]>,
    target: Option<Target>,
    /// Our request salt; the server must echo it in its response header.
    salt: [u8; 32],
    enc: Option<AeadKey>,
    enc_nonce: NonceCounter,
    dec: Option<AeadKey>,
    dec_nonce: NonceCounter,
    read: Read2022,
}

impl Codec2022 {
    fn new(kind: AeadKind, psk: Arc<[u8]>, target: &Target) -> Self {
        Self {
            kind,
            psk,
            target: Some(target.clone()),
            salt: [0u8; 32],
            enc: None,
            enc_nonce: NonceCounter::default(),
            dec: None,
            dec_nonce: NonceCounter::default(),
            read: Read2022::Salt,
        }
    }
}

impl Codec for Codec2022 {
    fn encode(&mut self, mut src: &[u8], dst: &mut BytesMut) -> io::Result<usize> {
        let total = src.len();
        let salt_len = self.kind.key_len();
        if let Some(target) = self.target.take() {
            random_bytes(&mut self.salt[..salt_len]);
            dst.put_slice(&self.salt[..salt_len]);
            let key = subkey_2022(self.kind, &self.psk, &self.salt[..salt_len]);

            // A header without payload must carry padding instead.
            let padding = if src.is_empty() { 1 + (fast_random() % MAX_PADDING_2022) as usize } else { 0 };
            let addr_len = target.socks_len();
            let n = src.len().min(MAX_CHUNK_2022 - addr_len - 2 - padding);
            let variable_len = addr_len + 2 + padding + n;

            // Fixed header: type 0 (client), timestamp, length of what follows.
            dst.reserve(11 + TAG_LEN + variable_len + TAG_LEN);
            let start = dst.len();
            dst.put_u8(0);
            dst.put_u64(unix_time());
            dst.put_u16(variable_len as u16);
            key.seal(self.enc_nonce.next(), &[], dst, start);

            // Variable header: address, padding, first payload.
            let start = dst.len();
            target.write_socks(dst);
            dst.put_u16(padding as u16);
            dst.put_bytes(0, padding);
            dst.put_slice(&src[..n]);
            key.seal(self.enc_nonce.next(), &[], dst, start);

            src = &src[n..];
            self.enc = Some(key);
        }
        let key = self.enc.as_ref().unwrap();
        for chunk in src.chunks(MAX_CHUNK_2022) {
            seal_chunk(key, &mut self.enc_nonce, &[chunk], dst);
        }
        Ok(total)
    }

    fn decode(&mut self, src: &mut BytesMut, dst: &mut BytesMut, _reply: &mut BytesMut) -> io::Result<Decoded> {
        let salt_len = self.kind.key_len();
        let bad = |msg: &'static str| io::Error::new(io::ErrorKind::InvalidData, msg);
        let next = match self.read {
            Read2022::Salt => {
                if src.len() < salt_len {
                    return Ok(Decoded::NeedMore);
                }
                self.dec = Some(subkey_2022(self.kind, &self.psk, &src[..salt_len]));
                src.advance(salt_len);
                Some(Read2022::FixedHeader)
            }
            Read2022::FixedHeader => {
                // type 1 (server) | timestamp | our request salt | first chunk length
                let request_salt = &self.salt[..salt_len];
                let key = self.dec.as_ref().unwrap();
                open_front(key, &mut self.dec_nonce, src, 1 + 8 + salt_len + 2, |plain| {
                    if plain[0] != 1 {
                        return Err(bad("Shadowsocks 2022: unexpected response header type"));
                    }
                    let timestamp = u64::from_be_bytes(plain[1..9].try_into().unwrap());
                    if timestamp.abs_diff(unix_time()) > MAX_TIME_DIFF {
                        return Err(bad("Shadowsocks 2022: server clock differs from local clock by more than 30 s"));
                    }
                    if &plain[9..9 + salt_len] != request_salt {
                        return Err(bad("Shadowsocks 2022: response does not match the request"));
                    }
                    let len = u16::from_be_bytes([plain[9 + salt_len], plain[10 + salt_len]]) as usize;
                    Ok(Read2022::Payload(len))
                })?
            }
            Read2022::Length => {
                let key = self.dec.as_ref().unwrap();
                open_front(key, &mut self.dec_nonce, src, 2, |plain| {
                    Ok(Read2022::Payload(u16::from_be_bytes([plain[0], plain[1]]) as usize))
                })?
            }
            Read2022::Payload(len) => {
                let key = self.dec.as_ref().unwrap();
                open_front(key, &mut self.dec_nonce, src, len, |plain| {
                    dst.extend_from_slice(plain);
                    Ok(Read2022::Length)
                })?
            }
        };
        Ok(match next {
            Some(state) => {
                self.read = state;
                Decoded::Progress
            }
            None => Decoded::NeedMore,
        })
    }

    fn header_pending(&self) -> bool {
        self.target.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drain(codec: &mut impl Codec, wire: &mut BytesMut) -> Vec<u8> {
        let (mut out, mut reply) = (BytesMut::new(), BytesMut::new());
        while let Decoded::Progress = codec.decode(wire, &mut out, &mut reply).unwrap() {}
        out.to_vec()
    }

    /// Reads a classic client stream the way a server would.
    fn classic_server_read(kind: AeadKind, master: &[u8], wire: &mut BytesMut) -> Vec<u8> {
        let key = classic_subkey(kind, master, &wire.split_to(kind.key_len()));
        let mut nonce = NonceCounter::default();
        let mut out = Vec::new();
        while !wire.is_empty() {
            let len = open_front(&key, &mut nonce, wire, 2, |p| Ok(u16::from_be_bytes([p[0], p[1]]) as usize))
                .unwrap()
                .unwrap();
            open_front(&key, &mut nonce, wire, len, |p| {
                out.extend_from_slice(p);
                Ok(())
            })
            .unwrap()
            .unwrap();
        }
        out
    }

    #[test]
    fn classic_stream_layout() {
        for kind in [AeadKind::Aes128Gcm, AeadKind::Aes256Gcm, AeadKind::ChaCha20Poly1305] {
            let master: Arc<[u8]> = evp_bytes_to_key(b"secret", kind.key_len()).into();
            let target = Target::domain("example.com", 443);
            let mut codec = ClassicCodec::new(kind, master.clone(), &target);
            assert!(codec.header_pending());
            let payload = vec![0xabu8; 40_000];
            let mut wire = BytesMut::new();
            assert_eq!(codec.encode(&payload, &mut wire).unwrap(), payload.len());
            assert!(!codec.header_pending());

            // salt, then the address shares the first chunk with the payload.
            let plain = classic_server_read(kind, &master, &mut wire);
            let (parsed, used) = Target::parse_socks(&plain).unwrap();
            assert_eq!(parsed, target);
            assert_eq!(&plain[used..], &payload[..]);

            // The reverse direction: a server stream split at an awkward place.
            let server_key_salt = [9u8; 32];
            let salt = &server_key_salt[..kind.key_len()];
            let key = classic_subkey(kind, &master, salt);
            let mut nonce = NonceCounter::default();
            let mut wire = BytesMut::from(salt);
            seal_chunk(&key, &mut nonce, &[b"hello "], &mut wire);
            seal_chunk(&key, &mut nonce, &[b"world"], &mut wire);
            let mut tail = wire.split_off(wire.len() - 7);
            let mut got = drain(&mut codec, &mut wire);
            wire.unsplit(std::mem::take(&mut tail));
            got.extend(drain(&mut codec, &mut wire));
            assert_eq!(got, b"hello world");
        }
    }

    #[test]
    fn header_only_write_carries_just_the_address() {
        let kind = AeadKind::Aes128Gcm;
        let master: Arc<[u8]> = evp_bytes_to_key(b"secret", 16).into();
        let target = Target::from_host_port("10.0.0.1", 22);
        let mut codec = ClassicCodec::new(kind, master.clone(), &target);
        let mut wire = BytesMut::new();
        codec.encode(&[], &mut wire).unwrap();
        assert!(!codec.header_pending());
        assert_eq!(wire.len(), 16 + 2 + TAG_LEN + 7 + TAG_LEN);
        assert_eq!(classic_server_read(kind, &master, &mut wire), [1, 10, 0, 0, 1, 0, 22]);
    }

    #[test]
    fn tampered_chunk_is_rejected() {
        let master: Arc<[u8]> = evp_bytes_to_key(b"secret", 16).into();
        let mut codec = ClassicCodec::new(AeadKind::Aes128Gcm, master.clone(), &Target::domain("a.b", 1));
        let key = classic_subkey(AeadKind::Aes128Gcm, &master, &[3u8; 16]);
        let mut wire = BytesMut::from(&[3u8; 16][..]);
        seal_chunk(&key, &mut NonceCounter::default(), &[b"data"], &mut wire);
        let last = wire.len() - 1;
        wire[last] ^= 1;
        let (mut out, mut reply) = (BytesMut::new(), BytesMut::new());
        let mut result = Ok(());
        loop {
            match codec.decode(&mut wire, &mut out, &mut reply) {
                Ok(Decoded::Progress) => continue,
                Ok(_) => break,
                Err(e) => {
                    result = Err(e);
                    break;
                }
            }
        }
        assert!(result.is_err());
        assert!(out.is_empty());
    }

    #[test]
    fn v2022_request_layout_and_response_checks() {
        for kind in [AeadKind::Aes128Gcm, AeadKind::Aes256Gcm, AeadKind::ChaCha20Poly1305] {
            let psk: Arc<[u8]> = vec![5u8; kind.key_len()].into();
            let salt_len = kind.key_len();
            let target = Target::domain("example.com", 443);
            let mut codec = Codec2022::new(kind, psk.clone(), &target);
            let mut wire = BytesMut::new();
            codec.encode(b"first payload", &mut wire).unwrap();

            // Server side of the request.
            let salt = wire.split_to(salt_len);
            let key = subkey_2022(kind, &psk, &salt);
            let mut nonce = NonceCounter::default();
            let variable_len = open_front(&key, &mut nonce, &mut wire, 11, |p| {
                assert_eq!(p[0], 0);
                assert!(u64::from_be_bytes(p[1..9].try_into().unwrap()).abs_diff(unix_time()) < 5);
                Ok(u16::from_be_bytes([p[9], p[10]]) as usize)
            })
            .unwrap()
            .unwrap();
            open_front(&key, &mut nonce, &mut wire, variable_len, |p| {
                let (parsed, used) = Target::parse_socks(p).unwrap();
                assert_eq!(parsed, target);
                assert_eq!(&p[used..used + 2], &[0, 0], "no padding when there is payload");
                assert_eq!(&p[used + 2..], b"first payload");
                Ok(())
            })
            .unwrap()
            .unwrap();
            assert!(wire.is_empty());

            // A well-formed response.
            let respond = |timestamp: u64, echoed: &[u8]| {
                let server_salt = [8u8; 32];
                let key = subkey_2022(kind, &psk, &server_salt[..salt_len]);
                let mut nonce = NonceCounter::default();
                let mut wire = BytesMut::from(&server_salt[..salt_len]);
                let start = wire.len();
                wire.put_u8(1);
                wire.put_u64(timestamp);
                wire.put_slice(echoed);
                wire.put_u16(5);
                key.seal(nonce.next(), &[], &mut wire, start);
                let start = wire.len();
                wire.put_slice(b"hello");
                key.seal(nonce.next(), &[], &mut wire, start);
                seal_chunk(&key, &mut nonce, &[b" world"], &mut wire);
                wire
            };
            let mut wire = respond(unix_time(), &salt);
            assert_eq!(drain(&mut codec, &mut wire), b"hello world");

            // Stale timestamp and wrong salt are both refused.
            for mut wire in [respond(unix_time() - 120, &salt), respond(unix_time(), &vec![0u8; salt_len])] {
                let mut codec = Codec2022::new(kind, psk.clone(), &target);
                codec.salt[..salt_len].copy_from_slice(&salt);
                codec.target = None;
                let (mut out, mut reply) = (BytesMut::new(), BytesMut::new());
                let failed = loop {
                    match codec.decode(&mut wire, &mut out, &mut reply) {
                        Ok(Decoded::Progress) => continue,
                        Ok(_) => break false,
                        Err(_) => break true,
                    }
                };
                assert!(failed);
            }
        }
    }

    #[test]
    fn v2022_header_without_payload_is_padded() {
        let kind = AeadKind::Aes128Gcm;
        let psk: Arc<[u8]> = vec![5u8; 16].into();
        let mut codec = Codec2022::new(kind, psk.clone(), &Target::from_host_port("1.1.1.1", 53));
        let mut wire = BytesMut::new();
        codec.encode(&[], &mut wire).unwrap();
        let salt = wire.split_to(16);
        let key = subkey_2022(kind, &psk, &salt);
        let mut nonce = NonceCounter::default();
        let len = open_front(&key, &mut nonce, &mut wire, 11, |p| Ok(u16::from_be_bytes([p[9], p[10]]) as usize))
            .unwrap()
            .unwrap();
        open_front(&key, &mut nonce, &mut wire, len, |p| {
            let padding = u16::from_be_bytes([p[7], p[8]]) as usize;
            assert!((1..=900).contains(&padding));
            assert_eq!(p.len(), 7 + 2 + padding);
            Ok(())
        })
        .unwrap()
        .unwrap();
    }

    #[test]
    fn build_reports_config_problems() {
        let cfg = |json: &str| serde_json::from_str::<ProxyConfig>(json).unwrap();
        let kind_of = |json: &str| build(&cfg(json), Dialer::system()).err().map(|e| e.kind());
        let base = r#""name":"n","type":"ss","server":"s","port":1"#;
        assert_eq!(kind_of(&format!(r#"{{{base},"cipher":"aes-128-gcm","password":"p"}}"#)), None);
        assert_eq!(
            kind_of(&format!(r#"{{{base},"cipher":"rc4-md5","password":"p"}}"#)),
            Some(io::ErrorKind::Unsupported)
        );
        assert_eq!(
            kind_of(&format!(r#"{{{base},"cipher":"aes-128-gcm","password":"p","plugin":"obfs"}}"#)),
            Some(io::ErrorKind::Unsupported)
        );
        assert_eq!(kind_of(&format!(r#"{{{base},"cipher":"aes-128-gcm"}}"#)), Some(io::ErrorKind::InvalidInput));
        assert_eq!(
            kind_of(&format!(r#"{{{base},"cipher":"2022-blake3-aes-128-gcm","password":"not base64!"}}"#)),
            Some(io::ErrorKind::InvalidInput)
        );
        assert_eq!(
            kind_of(r#"{"name":"n","type":"ss","cipher":"aes-128-gcm","password":"p"}"#),
            Some(io::ErrorKind::InvalidInput)
        );
    }
}
