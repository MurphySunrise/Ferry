//! Small wrappers around the crypto primitives the protocols share.

use std::cell::Cell;
use std::io;

use bytes::BytesMut;
use md5::{Digest, Md5};
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};

pub const TAG_LEN: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AeadKind {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl AeadKind {
    pub fn key_len(self) -> usize {
        match self {
            AeadKind::Aes128Gcm => 16,
            AeadKind::Aes256Gcm | AeadKind::ChaCha20Poly1305 => 32,
        }
    }

    fn algorithm(self) -> &'static aead::Algorithm {
        match self {
            AeadKind::Aes128Gcm => &aead::AES_128_GCM,
            AeadKind::Aes256Gcm => &aead::AES_256_GCM,
            AeadKind::ChaCha20Poly1305 => &aead::CHACHA20_POLY1305,
        }
    }
}

/// An AEAD key with a 12-byte nonce and a 16-byte tag.
pub struct AeadKey(LessSafeKey);

impl AeadKey {
    /// Panics if `key` is not `kind.key_len()` bytes; callers derive keys of
    /// the right size.
    pub fn new(kind: AeadKind, key: &[u8]) -> Self {
        let unbound = UnboundKey::new(kind.algorithm(), key).expect("AEAD key length");
        Self(LessSafeKey::new(unbound))
    }

    /// Encrypts `buf[start..]` in place and appends the tag.
    pub fn seal(&self, nonce: [u8; 12], aad: &[u8], buf: &mut BytesMut, start: usize) {
        let tag = self
            .0
            .seal_in_place_separate_tag(Nonce::assume_unique_for_key(nonce), Aad::from(aad), &mut buf[start..])
            .expect("AEAD seal");
        buf.extend_from_slice(tag.as_ref());
    }

    /// Decrypts `in_out` (ciphertext followed by tag) in place and returns the
    /// plaintext part.
    pub fn open<'a>(&self, nonce: [u8; 12], aad: &[u8], in_out: &'a mut [u8]) -> io::Result<&'a mut [u8]> {
        self.0
            .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(aad), in_out)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "AEAD authentication failed"))
    }
}

/// The 96-bit little-endian counter nonce Shadowsocks uses.
#[derive(Default)]
pub struct NonceCounter([u8; 12]);

impl NonceCounter {
    /// Returns the current nonce and increments the counter.
    pub fn next(&mut self) -> [u8; 12] {
        let current = self.0;
        for b in self.0.iter_mut() {
            *b = b.wrapping_add(1);
            if *b != 0 {
                break;
            }
        }
        current
    }
}

/// Cryptographically secure random bytes (salts, keys, IVs).
pub fn random_bytes(buf: &mut [u8]) {
    SystemRandom::new().fill(buf).expect("system random source");
}

thread_local! {
    static FAST_RNG: Cell<u64> = const { Cell::new(0) };
}

/// A fast non-cryptographic random number, for WebSocket masks and padding
/// lengths. Seeded per thread from the system source.
pub fn fast_random() -> u64 {
    FAST_RNG.with(|state| {
        let mut x = state.get();
        if x == 0 {
            let mut seed = [0u8; 8];
            random_bytes(&mut seed);
            x = u64::from_le_bytes(seed) | 1;
        }
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        state.set(x);
        x
    })
}

pub fn md5(parts: &[&[u8]]) -> [u8; 16] {
    let mut h = Md5::new();
    for p in parts {
        h.update(p);
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&h.finalize());
    out
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(ring::digest::digest(&ring::digest::SHA256, data).as_ref());
    out
}

/// OpenSSL's `EVP_BytesToKey` with MD5 and no salt: how Shadowsocks turns a
/// password into a master key.
pub fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(key_len + 16);
    let mut prev: Option<[u8; 16]> = None;
    while key.len() < key_len {
        let block = match &prev {
            Some(p) => md5(&[p, password]),
            None => md5(&[password]),
        };
        key.extend_from_slice(&block);
        prev = Some(block);
    }
    key.truncate(key_len);
    key
}

struct OutLen(usize);

impl ring::hkdf::KeyType for OutLen {
    fn len(&self) -> usize {
        self.0
    }
}

pub fn hkdf_sha1(key: &[u8], salt: &[u8], info: &[u8], out: &mut [u8]) {
    let prk = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA1_FOR_LEGACY_USE_ONLY, salt).extract(key);
    prk.expand(&[info], OutLen(out.len()))
        .and_then(|okm| okm.fill(out))
        .expect("HKDF output length");
}

/// Parses a UUID in the usual hex form, with or without dashes.
pub fn parse_uuid(s: &str) -> Option<[u8; 16]> {
    let hex: Vec<u8> = s.bytes().filter(|b| *b != b'-').collect();
    if hex.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, pair) in hex.chunks(2).enumerate() {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out[i] = (hi * 16 + lo) as u8;
    }
    Some(out)
}

pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 15) as usize] as char);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn hkdf_sha1_rfc5869_case_4() {
        let ikm = [0x0bu8; 11];
        let salt = unhex("000102030405060708090a0b0c");
        let info = unhex("f0f1f2f3f4f5f6f7f8f9");
        let mut okm = [0u8; 42];
        hkdf_sha1(&ikm, &salt, &info, &mut okm);
        assert_eq!(
            hex(&okm),
            "085a01ea1b10f36933068b56efa5ad81a4f14b822f5b091568a9cdd4f155fda2c22e422478d305f3f896"
        );
    }

    #[test]
    fn md5_and_bytes_to_key() {
        // RFC 1321 test suite.
        assert_eq!(hex(&md5(&[b"abc"])), "900150983cd24fb0d6963f7d28e17f72");
        let key = evp_bytes_to_key(b"abc", 32);
        assert_eq!(&key[..16], &md5(&[b"abc"]));
        assert_eq!(&key[16..], &md5(&[&md5(&[b"abc"]), b"abc"]));
    }

    #[test]
    fn nonce_counter_is_little_endian() {
        let mut n = NonceCounter::default();
        assert_eq!(n.next(), [0u8; 12]);
        assert_eq!(n.next()[0], 1);
        let mut n = NonceCounter([0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        n.next();
        assert_eq!(n.next(), [0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn aead_round_trip_and_tamper() {
        for kind in [AeadKind::Aes128Gcm, AeadKind::Aes256Gcm, AeadKind::ChaCha20Poly1305] {
            let key = AeadKey::new(kind, &vec![7u8; kind.key_len()]);
            let mut buf = BytesMut::from(&b"head-plaintext"[..]);
            key.seal([1; 12], b"aad", &mut buf, 5);
            assert_eq!(&buf[..5], b"head-");
            assert_eq!(buf.len(), 14 + TAG_LEN);
            let mut body = buf[5..].to_vec();
            assert_eq!(key.open([1; 12], b"aad", &mut body).unwrap(), b"plaintext");
            let mut bad = buf[5..].to_vec();
            bad[0] ^= 1;
            assert!(key.open([1; 12], b"aad", &mut bad).is_err());
        }
    }

    #[test]
    fn uuid_parsing() {
        let u = parse_uuid("b831381d-6324-4d53-ad4f-8cda48b30811").unwrap();
        assert_eq!(hex(&u), "b831381d63244d53ad4f8cda48b30811");
        assert!(parse_uuid("not-a-uuid").is_none());
    }
}
