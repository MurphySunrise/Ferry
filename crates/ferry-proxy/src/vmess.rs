//! VMess with the AEAD request header (`alterId: 0`).
//!
//! Wire format, client to server:
//!   `auth id(16) | sealed header length(2+16) | connection nonce(8) | sealed header`
//! followed by the body as chunks `masked u16 size | sealed payload`. The
//! server answers with a sealed response header and a body in the same chunk
//! format under keys derived from the request's.

use std::io;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use async_trait::async_trait;
use bytes::{Buf, BufMut, BytesMut};
use ferry_common::{BoxDatagram, BoxStream, Dialer, Outbound, ProxyConfig, Target};
use serde::de::Deserializer;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use shake::{ExtendableOutput, Update, XofReader};

use crate::crypto::{md5, parse_uuid, random_bytes, sha256, AeadKey, AeadKind, TAG_LEN};
use crate::framed::{Codec, Decoded, FramedStream};
use crate::transport::{check_target, invalid, options, unsupported, StreamOpts, Transport};
use crate::udp::{Connecting, PerTargetDatagram};
use crate::vless::write_v2ray_addr;

const CMD_TCP: u8 = 1;
const CMD_UDP: u8 = 2;

/// Request option bits.
const OPT_CHUNK_STREAM: u8 = 0x01;
const OPT_CHUNK_MASKING: u8 = 0x04;

/// Largest value of a chunk's length field the protocol allows.
const MAX_CHUNK_SIZE: usize = 1 << 14;
/// Payload bytes per chunk when carrying a byte stream; the length field also
/// counts the authentication tag.
const STREAM_CHUNK: usize = MAX_CHUNK_SIZE - TAG_LEN;

const CMD_KEY_SUFFIX: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";
const KDF_ROOT: &[u8] = b"VMess AEAD KDF";
const KDF_AUTH_ID: &[u8] = b"AES Auth ID Encryption";
const KDF_HEADER_LEN_KEY: &[u8] = b"VMess Header AEAD Key_Length";
const KDF_HEADER_LEN_NONCE: &[u8] = b"VMess Header AEAD Nonce_Length";
const KDF_HEADER_KEY: &[u8] = b"VMess Header AEAD Key";
const KDF_HEADER_NONCE: &[u8] = b"VMess Header AEAD Nonce";
const KDF_RESP_LEN_KEY: &[u8] = b"AEAD Resp Header Len Key";
const KDF_RESP_LEN_IV: &[u8] = b"AEAD Resp Header Len IV";
const KDF_RESP_KEY: &[u8] = b"AEAD Resp Header Key";
const KDF_RESP_IV: &[u8] = b"AEAD Resp Header IV";

fn lenient_u64<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    Ok(match serde_json::Value::deserialize(d)? {
        serde_json::Value::Number(n) => n.as_u64().unwrap_or(u64::MAX),
        serde_json::Value::String(s) => s.trim().parse().unwrap_or(u64::MAX),
        serde_json::Value::Null => 0,
        _ => u64::MAX,
    })
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "kebab-case", default)]
struct Options {
    uuid: String,
    #[serde(rename = "alterId", alias = "alter-id", alias = "alterid", deserialize_with = "lenient_u64")]
    alter_id: u64,
    cipher: Option<String>,
    #[serde(flatten)]
    stream: StreamOpts,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Security {
    Aes128Gcm,
    ChaCha20Poly1305,
    None,
}

impl Security {
    /// The value of the 4-bit security field in the request header.
    fn id(self) -> u8 {
        match self {
            Security::Aes128Gcm => 3,
            Security::ChaCha20Poly1305 => 4,
            Security::None => 5,
        }
    }
}

pub struct Vmess {
    name: String,
    transport: Transport,
    cmd_key: [u8; 16],
    security: Security,
    udp: bool,
}

pub fn build(cfg: &ProxyConfig, dialer: Dialer) -> io::Result<Arc<dyn Outbound>> {
    let opts: Options = options(cfg)?;
    let uuid = parse_uuid(opts.uuid.trim()).ok_or_else(|| invalid(cfg, "field `uuid` is missing or not a UUID"))?;
    if opts.alter_id != 0 {
        return Err(unsupported(cfg, "only `alterId: 0` (AEAD header) is supported"));
    }
    let security = match opts.cipher.as_deref().unwrap_or("auto").to_ascii_lowercase().as_str() {
        // Every machine Ferry targets has hardware AES, where V2Ray's `auto` means AES-128-GCM.
        "" | "auto" | "aes-128-gcm" => Security::Aes128Gcm,
        "chacha20-poly1305" => Security::ChaCha20Poly1305,
        "none" => Security::None,
        other => return Err(unsupported(cfg, format!("cipher `{other}` is not supported"))),
    };
    let transport = Transport::from_opts(cfg, dialer, &opts.stream, false, &[])?;
    Ok(Arc::new(Vmess {
        name: cfg.name.clone(),
        transport,
        cmd_key: md5(&[&uuid, CMD_KEY_SUFFIX]),
        security,
        udp: cfg.udp,
    }))
}

#[async_trait]
impl Outbound for Vmess {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "Vmess"
    }

    fn supports_udp(&self) -> bool {
        self.udp
    }

    async fn connect_tcp(&self, target: &Target) -> io::Result<BoxStream> {
        check_target(target)?;
        let stream = self.transport.connect().await?;
        Ok(Box::new(FramedStream::new(stream, VmessCodec::new(&self.cmd_key, self.security, CMD_TCP, target))))
    }

    async fn connect_udp(&self) -> io::Result<BoxDatagram> {
        if !self.udp {
            return Err(io::Error::new(io::ErrorKind::Unsupported, format!("{} does not support UDP", self.name)));
        }
        let transport = self.transport.clone();
        let (cmd_key, security) = (self.cmd_key, self.security);
        let connect = move |target: Target| {
            let transport = transport.clone();
            Box::pin(async move {
                let stream = transport.connect().await?;
                Ok(Box::new(FramedStream::new(stream, VmessCodec::new(&cmd_key, security, CMD_UDP, &target))) as BoxStream)
            }) as Connecting
        };
        // The chunk layer keeps packet boundaries, so writes carry no length prefix.
        Ok(Box::new(PerTargetDatagram::new(Box::new(connect), false)))
    }
}

// ---- Key derivation ----

/// V2Ray's nested HMAC: `keys[0]` keys an HMAC-SHA256, and each further key
/// keys an HMAC whose underlying hash is the HMAC built so far.
fn nested_hmac(keys: &[&[u8]], msg: &[u8]) -> [u8; 32] {
    let Some((key, inner)) = keys.split_last() else {
        let mut out = [0u8; 32];
        out.copy_from_slice(&Sha256::digest(msg));
        return out;
    };
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&nested_hmac(inner, key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut buf = Vec::with_capacity(64 + msg.len());
    buf.extend(block.iter().map(|b| b ^ 0x36));
    buf.extend_from_slice(msg);
    let inner_hash = nested_hmac(inner, &buf);
    buf.clear();
    buf.extend(block.iter().map(|b| b ^ 0x5c));
    buf.extend_from_slice(&inner_hash);
    nested_hmac(inner, &buf)
}

fn kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    let mut keys: Vec<&[u8]> = Vec::with_capacity(path.len() + 1);
    keys.push(KDF_ROOT);
    keys.extend_from_slice(path);
    nested_hmac(&keys, key)
}

fn kdf16(key: &[u8], path: &[&[u8]]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(&kdf(key, path)[..16]);
    out
}

fn kdf_nonce(key: &[u8], path: &[&[u8]]) -> [u8; 12] {
    let mut out = [0u8; 12];
    out.copy_from_slice(&kdf(key, path)[..12]);
    out
}

fn fnv1a32(data: &[u8]) -> u32 {
    data.iter().fold(0x811c_9dc5u32, |hash, b| (hash ^ *b as u32).wrapping_mul(0x0100_0193))
}

// ---- Request header ----

/// `AES-128-ECB(kdf(cmd_key, "AES Auth ID Encryption"), time(8) | random(4) | crc32(4))`
fn auth_id(cmd_key: &[u8; 16], unix_time: u64, random: [u8; 4]) -> [u8; 16] {
    let mut block = [0u8; 16];
    block[..8].copy_from_slice(&unix_time.to_be_bytes());
    block[8..12].copy_from_slice(&random);
    let crc = crc32fast::hash(&block[..12]);
    block[12..].copy_from_slice(&crc.to_be_bytes());
    let cipher = aes::Aes128::new(&kdf16(cmd_key, &[KDF_AUTH_ID]).into());
    let mut block = aes::Block::from(block);
    cipher.encrypt_block(&mut block);
    block.into()
}

/// The values a request picks at random; kept together so tests can fix them.
struct RequestSecrets {
    body_key: [u8; 16],
    body_iv: [u8; 16],
    response_auth: u8,
    padding: Vec<u8>,
    auth_random: [u8; 4],
    connection_nonce: [u8; 8],
}

impl RequestSecrets {
    fn random() -> Self {
        let mut bytes = [0u8; 16 + 16 + 1 + 1 + 4 + 8 + 15];
        random_bytes(&mut bytes);
        let padding_len = (bytes[33] & 0x0f) as usize;
        Self {
            body_key: bytes[..16].try_into().unwrap(),
            body_iv: bytes[16..32].try_into().unwrap(),
            response_auth: bytes[32],
            auth_random: bytes[34..38].try_into().unwrap(),
            connection_nonce: bytes[38..46].try_into().unwrap(),
            padding: bytes[46..46 + padding_len].to_vec(),
        }
    }
}

fn plain_request_header(secrets: &RequestSecrets, security: Security, cmd: u8, target: &Target) -> BytesMut {
    let mut h = BytesMut::with_capacity(48 + 260 + secrets.padding.len());
    h.put_u8(1); // version
    h.put_slice(&secrets.body_iv);
    h.put_slice(&secrets.body_key);
    h.put_u8(secrets.response_auth);
    h.put_u8(OPT_CHUNK_STREAM | OPT_CHUNK_MASKING);
    h.put_u8(((secrets.padding.len() as u8) << 4) | security.id());
    h.put_u8(0); // reserved
    h.put_u8(cmd);
    write_v2ray_addr(target, &mut h);
    h.put_slice(&secrets.padding);
    let checksum = fnv1a32(&h);
    h.put_u32(checksum);
    h
}

fn seal_request_header(cmd_key: &[u8; 16], plain: &[u8], auth_id: &[u8; 16], connection_nonce: &[u8; 8]) -> BytesMut {
    let path_tail: [&[u8]; 2] = [auth_id, connection_nonce];
    let key_for = |label: &'static [u8]| {
        AeadKey::new(AeadKind::Aes128Gcm, &kdf16(cmd_key, &[label, path_tail[0], path_tail[1]]))
    };
    let nonce_for = |label: &'static [u8]| kdf_nonce(cmd_key, &[label, path_tail[0], path_tail[1]]);

    let mut out = BytesMut::with_capacity(16 + 18 + 8 + plain.len() + TAG_LEN);
    out.put_slice(auth_id);
    let start = out.len();
    out.put_u16(plain.len() as u16);
    key_for(KDF_HEADER_LEN_KEY).seal(nonce_for(KDF_HEADER_LEN_NONCE), auth_id, &mut out, start);
    out.put_slice(connection_nonce);
    let start = out.len();
    out.put_slice(plain);
    key_for(KDF_HEADER_KEY).seal(nonce_for(KDF_HEADER_NONCE), auth_id, &mut out, start);
    out
}

// ---- Body ----

/// One direction of the chunked body.
pub(crate) struct Body {
    /// `None` for security `none`.
    key: Option<AeadKey>,
    iv: [u8; 16],
    count: u16,
    mask: shake::Shake128Reader,
}

impl Body {
    fn new(security: Security, key: &[u8; 16], iv: &[u8; 16]) -> Self {
        let aead = match security {
            Security::Aes128Gcm => Some(AeadKey::new(AeadKind::Aes128Gcm, key)),
            Security::ChaCha20Poly1305 => {
                let first = md5(&[key]);
                let mut long = [0u8; 32];
                long[..16].copy_from_slice(&first);
                long[16..].copy_from_slice(&md5(&[&first]));
                Some(AeadKey::new(AeadKind::ChaCha20Poly1305, &long))
            }
            Security::None => None,
        };
        let mut shake = shake::Shake128::default();
        shake.update(iv);
        Self { key: aead, iv: *iv, count: 0, mask: shake.finalize_xof() }
    }

    fn overhead(&self) -> usize {
        if self.key.is_some() {
            TAG_LEN
        } else {
            0
        }
    }

    fn next_mask(&mut self) -> u16 {
        let mut bytes = [0u8; 2];
        self.mask.read(&mut bytes);
        u16::from_be_bytes(bytes)
    }

    fn next_nonce(&mut self) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[..2].copy_from_slice(&self.count.to_be_bytes());
        nonce[2..].copy_from_slice(&self.iv[2..12]);
        self.count = self.count.wrapping_add(1);
        nonce
    }

    /// Appends one chunk. An empty `payload` is the end-of-stream marker.
    fn seal(&mut self, payload: &[u8], dst: &mut BytesMut) {
        let size = (payload.len() + self.overhead()) as u16;
        dst.reserve(2 + size as usize);
        dst.put_u16(size ^ self.next_mask());
        let start = dst.len();
        dst.put_slice(payload);
        let nonce = self.next_nonce();
        if let Some(key) = &self.key {
            key.seal(nonce, &[], dst, start);
        }
    }
}

enum Read {
    ResponseLen,
    ResponseHeader(usize),
    ChunkSize,
    Chunk(usize),
}

struct VmessCodec {
    /// The sealed request header, until it has been sent.
    header: Option<BytesMut>,
    /// True for UDP: one chunk is one packet, and decoded packets are handed
    /// up as `u16 length | payload`.
    packets: bool,
    enc: Body,
    dec: Body,
    response_key: [u8; 16],
    response_iv: [u8; 16],
    response_auth: u8,
    read: Read,
    closed: bool,
}

impl VmessCodec {
    fn new(cmd_key: &[u8; 16], security: Security, cmd: u8, target: &Target) -> Self {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        Self::with_secrets(cmd_key, security, cmd, target, RequestSecrets::random(), now)
    }

    fn with_secrets(
        cmd_key: &[u8; 16],
        security: Security,
        cmd: u8,
        target: &Target,
        secrets: RequestSecrets,
        unix_time: u64,
    ) -> Self {
        let plain = plain_request_header(&secrets, security, cmd, target);
        let id = auth_id(cmd_key, unix_time, secrets.auth_random);
        let header = seal_request_header(cmd_key, &plain, &id, &secrets.connection_nonce);
        let response_key: [u8; 16] = sha256(&secrets.body_key)[..16].try_into().unwrap();
        let response_iv: [u8; 16] = sha256(&secrets.body_iv)[..16].try_into().unwrap();
        Self {
            header: Some(header),
            packets: cmd == CMD_UDP,
            enc: Body::new(security, &secrets.body_key, &secrets.body_iv),
            dec: Body::new(security, &response_key, &response_iv),
            response_key,
            response_iv,
            response_auth: secrets.response_auth,
            read: Read::ResponseLen,
            closed: false,
        }
    }
}

fn bad(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

impl Codec for VmessCodec {
    fn encode(&mut self, src: &[u8], dst: &mut BytesMut) -> io::Result<usize> {
        if let Some(header) = self.header.take() {
            dst.put_slice(&header);
        }
        if src.is_empty() {
            // An empty chunk would mean end of stream, so send nothing.
            return Ok(0);
        }
        if self.packets {
            if src.len() + TAG_LEN > u16::MAX as usize {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "UDP packet too large for VMess"));
            }
            self.enc.seal(src, dst);
        } else {
            for chunk in src.chunks(STREAM_CHUNK) {
                self.enc.seal(chunk, dst);
            }
        }
        Ok(src.len())
    }

    fn decode(&mut self, src: &mut BytesMut, dst: &mut BytesMut, _reply: &mut BytesMut) -> io::Result<Decoded> {
        match self.read {
            Read::ResponseLen => {
                if src.len() < 2 + TAG_LEN {
                    return Ok(Decoded::NeedMore);
                }
                let key = AeadKey::new(AeadKind::Aes128Gcm, &kdf16(&self.response_key, &[KDF_RESP_LEN_KEY]));
                let nonce = kdf_nonce(&self.response_iv, &[KDF_RESP_LEN_IV]);
                let plain = key
                    .open(nonce, &[], &mut src[..2 + TAG_LEN])
                    .map_err(|_| bad("VMess: the server rejected the request or uses another protocol"))?;
                let len = u16::from_be_bytes([plain[0], plain[1]]) as usize;
                src.advance(2 + TAG_LEN);
                self.read = Read::ResponseHeader(len);
                Ok(Decoded::Progress)
            }
            Read::ResponseHeader(len) => {
                if src.len() < len + TAG_LEN {
                    return Ok(Decoded::NeedMore);
                }
                let key = AeadKey::new(AeadKind::Aes128Gcm, &kdf16(&self.response_key, &[KDF_RESP_KEY]));
                let nonce = kdf_nonce(&self.response_iv, &[KDF_RESP_IV]);
                let plain = key.open(nonce, &[], &mut src[..len + TAG_LEN])?;
                // response auth | options | command | command length | command
                if plain.first() != Some(&self.response_auth) {
                    return Err(bad("VMess: response does not match the request"));
                }
                src.advance(len + TAG_LEN);
                self.read = Read::ChunkSize;
                Ok(Decoded::Progress)
            }
            Read::ChunkSize => {
                if src.len() < 2 {
                    return Ok(Decoded::NeedMore);
                }
                let size = (u16::from_be_bytes([src[0], src[1]]) ^ self.dec.next_mask()) as usize;
                src.advance(2);
                if size < self.dec.overhead() {
                    return Err(bad("VMess: chunk shorter than its authentication tag"));
                }
                self.read = Read::Chunk(size);
                // A zero-size chunk (security `none`) carries nothing to wait for.
                Ok(if size == 0 { Decoded::Eof } else { Decoded::Progress })
            }
            Read::Chunk(size) => {
                if src.len() < size {
                    return Ok(Decoded::NeedMore);
                }
                let nonce = self.dec.next_nonce();
                let plain: &[u8] = match &self.dec.key {
                    Some(key) => key.open(nonce, &[], &mut src[..size])?,
                    None => &src[..size],
                };
                if plain.is_empty() {
                    return Ok(Decoded::Eof);
                }
                if self.packets {
                    dst.put_u16(plain.len() as u16);
                }
                dst.extend_from_slice(plain);
                src.advance(size);
                self.read = Read::ChunkSize;
                Ok(Decoded::Progress)
            }
        }
    }

    fn header_pending(&self) -> bool {
        self.header.is_some()
    }

    fn encode_close(&mut self, dst: &mut BytesMut) {
        // Nothing to close if the request never went out; packets have no end marker.
        if self.header.is_none() && !self.packets && !self.closed {
            self.closed = true;
            self.enc.seal(&[], dst);
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use aes::cipher::BlockCipherDecrypt;

    fn hex(bytes: &[u8]) -> String {
        crate::crypto::hex(bytes)
    }

    #[test]
    fn nested_hmac_depth_one_is_plain_hmac_sha256() {
        // With no path the KDF is HMAC-SHA256 keyed by the root label; check it
        // against ring's independent HMAC.
        for msg in [&b""[..], b"key material", &[7u8; 200]] {
            let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, KDF_ROOT);
            assert_eq!(&kdf(msg, &[])[..], ring::hmac::sign(&key, msg).as_ref());
        }
        // RFC 4231 test case 2, through the generic code path.
        assert_eq!(
            hex(&nested_hmac(&[b"Jefe"], b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // RFC 4231 test case 6: a key longer than the block is hashed first.
        assert_eq!(
            hex(&nested_hmac(&[&[0xaa; 131]], b"Test Using Larger Than Block-Size Key - Hash Key First")),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    /// HMAC over an arbitrary hash function with a 64-byte block, written
    /// the textbook way, to check the recursion at depth two and three.
    fn hmac_over(hash: &dyn Fn(&[u8]) -> [u8; 32], key: &[u8], msg: &[u8]) -> [u8; 32] {
        let mut block = [0u8; 64];
        block[..key.len()].copy_from_slice(key);
        let ipad: Vec<u8> = block.iter().map(|b| b ^ 0x36).chain(msg.iter().copied()).collect();
        let inner = hash(&ipad);
        let opad: Vec<u8> = block.iter().map(|b| b ^ 0x5c).chain(inner.iter().copied()).collect();
        hash(&opad)
    }

    #[test]
    fn nested_hmac_matches_textbook_composition() {
        let level0 = |m: &[u8]| -> [u8; 32] { Sha256::digest(m).into() };
        let level1 = |m: &[u8]| hmac_over(&level0, KDF_ROOT, m);
        let level2 = |m: &[u8]| hmac_over(&level1, b"first", m);
        let level3 = |m: &[u8]| hmac_over(&level2, b"second", m);
        assert_eq!(kdf(b"key", &[b"first"]), level2(b"key"));
        assert_eq!(kdf(b"key", &[b"first", b"second"]), level3(b"key"));
    }

    #[test]
    fn fnv1a_known_values() {
        assert_eq!(fnv1a32(b""), 0x811c9dc5);
        assert_eq!(fnv1a32(b"a"), 0xe40c292c);
        assert_eq!(fnv1a32(b"foobar"), 0xbf9cf968);
    }

    fn fixed_secrets() -> RequestSecrets {
        RequestSecrets {
            body_key: [0x11; 16],
            body_iv: [0x22; 16],
            response_auth: 0x33,
            padding: vec![0xee; 5],
            auth_random: [1, 2, 3, 4],
            connection_nonce: [9; 8],
        }
    }

    #[test]
    fn plain_header_layout() {
        let h = plain_request_header(&fixed_secrets(), Security::Aes128Gcm, CMD_TCP, &Target::domain("example.com", 443));
        assert_eq!(h[0], 1);
        assert_eq!(&h[1..17], &[0x22; 16]);
        assert_eq!(&h[17..33], &[0x11; 16]);
        assert_eq!(h[33], 0x33);
        assert_eq!(h[34], 0x05, "chunk stream + chunk masking");
        assert_eq!(h[35], (5 << 4) | 3, "padding length and AES-128-GCM");
        assert_eq!(h[36], 0);
        assert_eq!(h[37], 1);
        assert_eq!(&h[38..40], &443u16.to_be_bytes());
        assert_eq!(&h[40..42], &[2, 11]);
        assert_eq!(&h[42..53], b"example.com");
        assert_eq!(&h[53..58], &[0xee; 5]);
        assert_eq!(&h[58..], &fnv1a32(&h[..58]).to_be_bytes());
    }

    /// What a server learns from a request: the plain header and how many
    /// bytes of `wire` it occupied. `None` if `wire` does not hold it all yet.
    pub(crate) fn try_open_request_header(cmd_key: &[u8; 16], wire: &[u8], now: u64) -> Option<(BytesMut, usize)> {
        if wire.len() < 42 {
            return None;
        }
        let id: [u8; 16] = wire[..16].try_into().unwrap();
        let cipher = aes::Aes128::new(&kdf16(cmd_key, &[KDF_AUTH_ID]).into());
        let mut block = aes::Block::from(id);
        cipher.decrypt_block(&mut block);
        let block: [u8; 16] = block.into();
        assert_eq!(crc32fast::hash(&block[..12]).to_be_bytes(), block[12..]);
        assert!(u64::from_be_bytes(block[..8].try_into().unwrap()).abs_diff(now) < 120);

        let nonce: [u8; 8] = wire[34..42].try_into().unwrap();
        let key = |label: &'static [u8]| AeadKey::new(AeadKind::Aes128Gcm, &kdf16(cmd_key, &[label, &id, &nonce]));
        let mut sealed_len = wire[16..34].to_vec();
        let len_plain = key(KDF_HEADER_LEN_KEY)
            .open(kdf_nonce(cmd_key, &[KDF_HEADER_LEN_NONCE, &id, &nonce]), &id, &mut sealed_len)
            .unwrap();
        let len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
        if wire.len() < 42 + len + TAG_LEN {
            return None;
        }
        let mut sealed = wire[42..42 + len + TAG_LEN].to_vec();
        let plain = key(KDF_HEADER_KEY)
            .open(kdf_nonce(cmd_key, &[KDF_HEADER_NONCE, &id, &nonce]), &id, &mut sealed)
            .unwrap();
        let plain = BytesMut::from(&plain[..]);
        assert_eq!(&plain[plain.len() - 4..], &fnv1a32(&plain[..plain.len() - 4]).to_be_bytes());
        Some((plain, 42 + len + TAG_LEN))
    }

    pub(crate) fn open_request_header(cmd_key: &[u8; 16], wire: &mut BytesMut, now: u64) -> BytesMut {
        let (plain, used) = try_open_request_header(cmd_key, wire, now).expect("complete header");
        wire.advance(used);
        plain
    }

    async fn read_chunk<R: tokio::io::AsyncRead + Unpin>(reader: &mut R, body: &mut Body) -> io::Result<Vec<u8>> {
        use tokio::io::AsyncReadExt;
        let size = (reader.read_u16().await? ^ body.next_mask()) as usize;
        let mut sealed = vec![0u8; size];
        reader.read_exact(&mut sealed).await?;
        let nonce = body.next_nonce();
        Ok(match &body.key {
            Some(key) => key.open(nonce, &[], &mut sealed)?.to_vec(),
            None => sealed,
        })
    }

    /// A minimal VMess server for the loopback tests: serves one connection,
    /// relaying TCP to the requested target or echoing UDP through a socket.
    pub(crate) async fn serve(mut stream: ferry_common::BoxStream, uuid: &str) -> io::Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let cmd_key = md5(&[&parse_uuid(uuid).unwrap(), CMD_KEY_SUFFIX]);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let mut buf = BytesMut::new();
        let plain = loop {
            if let Some((plain, used)) = try_open_request_header(&cmd_key, &buf, now) {
                buf.advance(used);
                break plain;
            }
            if stream.read_buf(&mut buf).await? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        };
        assert_eq!(plain[0], 1);
        assert_eq!(plain[34], OPT_CHUNK_STREAM | OPT_CHUNK_MASKING);
        let (iv, key, auth, security, cmd) = (&plain[1..17], &plain[17..33], plain[33], plain[35] & 0x0f, plain[37]);
        let port = u16::from_be_bytes([plain[38], plain[39]]);
        let host = match plain[40] {
            1 => std::net::Ipv4Addr::new(plain[41], plain[42], plain[43], plain[44]).to_string(),
            2 => String::from_utf8(plain[42..42 + plain[41] as usize].to_vec()).unwrap(),
            other => panic!("address type {other} not used in tests"),
        };
        let mut request = server_body(security, key, iv);
        let mut response = server_body(security, &sha256(key)[..16], &sha256(iv)[..16]);

        // Whatever followed the header in the same read is body.
        let (reader, mut writer) = tokio::io::split(stream);
        let mut reader = tokio::io::AsyncReadExt::chain(std::io::Cursor::new(buf.to_vec()), reader);
        let mut out = BytesMut::new();
        seal_response_header(key, iv, auth, &mut out);
        writer.write_all(&out).await?;

        if cmd == CMD_UDP {
            let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
            loop {
                let packet = read_chunk(&mut reader, &mut request).await?;
                // Made-up `.test` names stand for loopback (see `loopback_tests::v4`).
                let to = match host.ends_with(".test") {
                    true => std::net::SocketAddr::from(([127, 0, 0, 1], port)),
                    false => tokio::net::lookup_host((host.as_str(), port)).await?.find(std::net::SocketAddr::is_ipv4).unwrap(),
                };
                socket.send_to(&packet, to).await?;
                let mut reply = vec![0u8; 65536];
                let (n, _) = socket.recv_from(&mut reply).await?;
                out.clear();
                response.seal(&reply[..n], &mut out);
                writer.write_all(&out).await?;
            }
        }
        let target = tokio::net::TcpStream::connect((host.as_str(), port)).await?;
        let (mut target_reader, mut target_writer) = target.into_split();
        let upload = async {
            loop {
                let chunk = read_chunk(&mut reader, &mut request).await?;
                if chunk.is_empty() {
                    return target_writer.shutdown().await;
                }
                target_writer.write_all(&chunk).await?;
            }
        };
        let download = async {
            let mut buf = vec![0u8; 8192];
            let mut out = BytesMut::new();
            loop {
                let n = target_reader.read(&mut buf).await?;
                out.clear();
                response.seal(&buf[..n], &mut out);
                writer.write_all(&out).await?;
                if n == 0 {
                    return writer.flush().await;
                }
            }
        };
        let (up, down) = tokio::join!(upload, download);
        up.and(down)
    }

    /// The sealed response header a server sends for a request.
    pub(crate) fn seal_response_header(body_key: &[u8], body_iv: &[u8], response_auth: u8, dst: &mut BytesMut) {
        let response_key = &sha256(body_key)[..16];
        let response_iv = &sha256(body_iv)[..16];
        let start = dst.len();
        dst.put_u16(4);
        AeadKey::new(AeadKind::Aes128Gcm, &kdf16(response_key, &[KDF_RESP_LEN_KEY])).seal(
            kdf_nonce(response_iv, &[KDF_RESP_LEN_IV]),
            &[],
            dst,
            start,
        );
        let start = dst.len();
        dst.put_slice(&[response_auth, 0, 0, 0]);
        AeadKey::new(AeadKind::Aes128Gcm, &kdf16(response_key, &[KDF_RESP_KEY])).seal(
            kdf_nonce(response_iv, &[KDF_RESP_IV]),
            &[],
            dst,
            start,
        );
    }

    pub(crate) fn server_body(security_id: u8, key: &[u8], iv: &[u8]) -> Body {
        let security = match security_id {
            3 => Security::Aes128Gcm,
            4 => Security::ChaCha20Poly1305,
            5 => Security::None,
            other => panic!("unexpected security {other}"),
        };
        Body::new(security, key.try_into().unwrap(), iv.try_into().unwrap())
    }

    /// Reads every complete chunk in `wire`; returns the payloads and whether
    /// the end marker was seen.
    pub(crate) fn read_chunks(body: &mut Body, wire: &mut BytesMut) -> (Vec<Vec<u8>>, bool) {
        let mut chunks = Vec::new();
        while wire.len() >= 2 {
            let size = (u16::from_be_bytes([wire[0], wire[1]]) ^ body.next_mask()) as usize;
            wire.advance(2);
            let nonce = body.next_nonce();
            let mut sealed = wire.split_to(size);
            let plain = match &body.key {
                Some(key) => key.open(nonce, &[], &mut sealed).unwrap().to_vec(),
                None => sealed.to_vec(),
            };
            if plain.is_empty() {
                return (chunks, true);
            }
            chunks.push(plain);
        }
        (chunks, false)
    }

    #[test]
    fn full_exchange_for_every_cipher() {
        let cmd_key = md5(&[&parse_uuid("b831381d-6324-4d53-ad4f-8cda48b30811").unwrap(), CMD_KEY_SUFFIX]);
        let target = Target::domain("example.com", 443);
        for security in [Security::Aes128Gcm, Security::ChaCha20Poly1305, Security::None] {
            let now = 1_700_000_000;
            let mut codec = VmessCodec::with_secrets(&cmd_key, security, CMD_TCP, &target, fixed_secrets(), now);
            let payload = vec![0x5au8; 40_000];
            let mut wire = BytesMut::new();
            assert!(codec.header_pending());
            codec.encode(&payload, &mut wire).unwrap();
            codec.encode_close(&mut wire);
            assert!(!codec.header_pending());

            // Server side: open the header, then read the body with the keys it carries.
            let plain = open_request_header(&cmd_key, &mut wire, now);
            assert_eq!(plain, plain_request_header(&fixed_secrets(), security, CMD_TCP, &target));
            let mut body = server_body(plain[35] & 0x0f, &plain[17..33], &plain[1..17]);
            let (chunks, ended) = read_chunks(&mut body, &mut wire);
            assert_eq!(chunks.concat(), payload);
            assert_eq!(chunks.len(), 3, "40000 bytes in chunks of just under 16 KiB");
            assert!(chunks.iter().all(|c| c.len() + body.overhead() <= MAX_CHUNK_SIZE), "chunk over 2^14");
            assert_eq!(chunks[0].len(), STREAM_CHUNK);
            assert!(ended, "shutdown sends the end marker");

            // Server response, delivered in two pieces.
            let mut wire = BytesMut::new();
            seal_response_header(&plain[17..33], &plain[1..17], plain[33], &mut wire);
            let mut response = server_body(plain[35] & 0x0f, &sha256(&plain[17..33])[..16], &sha256(&plain[1..17])[..16]);
            response.seal(b"hello ", &mut wire);
            response.seal(b"world", &mut wire);
            response.seal(&[], &mut wire);
            let (mut out, mut reply) = (BytesMut::new(), BytesMut::new());
            let mut tail = wire.split_off(30);
            let mut ended = false;
            for _ in 0..2 {
                loop {
                    match codec.decode(&mut wire, &mut out, &mut reply).unwrap() {
                        Decoded::Progress => continue,
                        Decoded::NeedMore => break,
                        Decoded::Eof => {
                            ended = true;
                            break;
                        }
                    }
                }
                wire.unsplit(std::mem::take(&mut tail));
            }
            assert_eq!(&out[..], b"hello world");
            assert!(ended, "{security:?}");
        }
    }

    #[test]
    fn wrong_response_auth_is_rejected() {
        let cmd_key = [1u8; 16];
        let secrets = fixed_secrets();
        let mut wire = BytesMut::new();
        seal_response_header(&secrets.body_key, &secrets.body_iv, 0x34, &mut wire);
        let mut codec =
            VmessCodec::with_secrets(&cmd_key, Security::Aes128Gcm, CMD_TCP, &Target::domain("a.b", 1), secrets, 0);
        let (mut out, mut reply) = (BytesMut::new(), BytesMut::new());
        assert!(matches!(codec.decode(&mut wire, &mut out, &mut reply), Ok(Decoded::Progress)));
        assert!(codec.decode(&mut wire, &mut out, &mut reply).is_err());
    }

    #[test]
    fn packet_mode_keeps_boundaries() {
        let cmd_key = [1u8; 16];
        let target = Target::from_host_port("8.8.8.8", 53);
        let mut codec = VmessCodec::with_secrets(&cmd_key, Security::Aes128Gcm, CMD_UDP, &target, fixed_secrets(), 0);
        let mut wire = BytesMut::new();
        codec.encode(&vec![1u8; 20_000], &mut wire).unwrap();
        codec.encode(b"two", &mut wire).unwrap();
        let plain = open_request_header(&cmd_key, &mut wire, 0);
        assert_eq!(plain[37], CMD_UDP);
        let mut body = server_body(3, &plain[17..33], &plain[1..17]);
        let (chunks, _) = read_chunks(&mut body, &mut wire);
        assert_eq!(chunks.iter().map(Vec::len).collect::<Vec<_>>(), [20_000, 3]);

        let mut wire = BytesMut::new();
        seal_response_header(&plain[17..33], &plain[1..17], plain[33], &mut wire);
        let mut response = server_body(3, &sha256(&plain[17..33])[..16], &sha256(&plain[1..17])[..16]);
        response.seal(b"abc", &mut wire);
        response.seal(b"de", &mut wire);
        let (mut out, mut reply) = (BytesMut::new(), BytesMut::new());
        while let Decoded::Progress = codec.decode(&mut wire, &mut out, &mut reply).unwrap() {}
        assert_eq!(&out[..], &[0, 3, b'a', b'b', b'c', 0, 2, b'd', b'e']);
    }

    #[test]
    fn build_reports_config_problems() {
        let kind_of = |extra: &str| {
            let json = format!(r#"{{"name":"n","type":"vmess","server":"s","port":1{extra}}}"#);
            build(&serde_json::from_str(&json).unwrap(), Dialer::system()).err().map(|e| e.kind())
        };
        let uuid = r#","uuid":"b831381d-6324-4d53-ad4f-8cda48b30811""#;
        assert_eq!(kind_of(&format!(r#"{uuid},"alterId":0,"cipher":"auto""#)), None);
        assert_eq!(kind_of(&format!(r#"{uuid},"alterId":"0","network":"ws","tls":true"#)), None);
        assert_eq!(kind_of(&format!(r#"{uuid},"alterId":64"#)), Some(io::ErrorKind::Unsupported));
        assert_eq!(kind_of(&format!(r#"{uuid},"cipher":"aes-128-cfb""#)), Some(io::ErrorKind::Unsupported));
        assert_eq!(kind_of(&format!(r#"{uuid},"network":"grpc""#)), Some(io::ErrorKind::Unsupported));
        assert_eq!(kind_of(r#","uuid":"nope""#), Some(io::ErrorKind::InvalidInput));
    }
}
