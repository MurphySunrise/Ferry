//! TLS client side, on rustls.

use std::io;
use std::sync::{Arc, OnceLock};

use ferry_common::BoxStream;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio_rustls::TlsConnector;

// rustls marks the ring provider deprecated because it lacks post-quantum key
// exchange; it is kept here because it needs no C toolchain to build.
#[allow(deprecated)]
fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER.get_or_init(|| Arc::new(rustls::crypto::ring::default_provider())).clone()
}

fn roots() -> Arc<RootCertStore> {
    static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    ROOTS
        .get_or_init(|| {
            let mut store = RootCertStore::empty();
            store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            Arc::new(store)
        })
        .clone()
}

/// Accepts any certificate. Used only when a node sets `skip-cert-verify`.
#[derive(Debug)]
struct NoVerify(Arc<CryptoProvider>);

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Accepts the server's certificate if its SHA-256 digest (of the DER form)
/// is the pinned one, as mihomo's `fingerprint` does:
///
/// - the leaf matches: accepted, with no chain or name check (this is what
///   lets a self-signed server be trusted without `skip-cert-verify`);
/// - a certificate further up the chain matches: the leaf must chain up to
///   that certificate, which then acts as the only trust anchor, and carry the
///   server name;
/// - nothing matches: refused.
///
/// The handshake signature is always checked against the leaf's key, so a
/// server that merely replays the pinned certificate cannot pass.
#[derive(Debug)]
struct PinVerify {
    pin: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinVerify {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if crate::crypto::sha256(end_entity) == self.pin {
            return Ok(ServerCertVerified::assertion());
        }
        for (i, cert) in intermediates.iter().enumerate() {
            if crate::crypto::sha256(cert) != self.pin {
                continue;
            }
            let mut anchor = RootCertStore::empty();
            anchor.add(cert.clone().into_owned())?;
            let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(anchor), self.provider.clone())
                .build()
                .map_err(|e| rustls::Error::General(e.to_string()))?;
            return verifier.verify_server_cert(end_entity, &intermediates[..i], server_name, ocsp_response, now);
        }
        Err(rustls::Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// How the server's certificate is checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verify {
    /// Against the bundled web PKI roots, for the server name. The default.
    Standard,
    /// Not at all (`skip-cert-verify`).
    Skip,
    /// Against a pinned SHA-256 digest (`fingerprint`); takes precedence
    /// over `skip-cert-verify`, as in mihomo.
    Pin([u8; 32]),
}

/// Reads a certificate fingerprint as mihomo writes it: the SHA-256 digest
/// in hex, upper or lower case, with or without colons.
pub fn parse_fingerprint(text: &str) -> Result<[u8; 32], String> {
    const CLIENT_FINGERPRINTS: [&str; 11] =
        ["chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized", "none"];
    let trimmed = text.trim();
    if CLIENT_FINGERPRINTS.contains(&trimmed.to_ascii_lowercase().as_str()) {
        return Err(format!("`fingerprint: {trimmed}` names a browser; that belongs in `client-fingerprint`"));
    }
    let digits: Vec<u8> = trimmed.bytes().filter(|b| *b != b':').collect();
    let nibble = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    if digits.len() != 64 {
        return Err(format!("`fingerprint` must be a SHA-256 digest in hex (64 digits), got {} digits", digits.len()));
    }
    let mut pin = [0u8; 32];
    for (i, pair) in digits.chunks(2).enumerate() {
        match (nibble(pair[0]), nibble(pair[1])) {
            (Some(hi), Some(lo)) => pin[i] = hi << 4 | lo,
            _ => return Err("`fingerprint` is not hexadecimal".to_owned()),
        }
    }
    Ok(pin)
}

/// A reusable TLS client configuration for one node. Keeping it per node lets
/// rustls resume sessions across connections to the same server.
#[derive(Clone)]
pub struct TlsClient {
    connector: TlsConnector,
    server_name: ServerName<'static>,
}

impl TlsClient {
    /// `sni` is the name to present and verify: a domain or an IP literal.
    pub fn new(sni: &str, skip_verify: bool, alpn: &[String]) -> io::Result<Self> {
        Self::with_verify(sni, if skip_verify { Verify::Skip } else { Verify::Standard }, alpn)
    }

    pub fn with_verify(sni: &str, verify: Verify, alpn: &[String]) -> io::Result<Self> {
        let server_name = ServerName::try_from(sni.to_owned())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid TLS server name {sni:?}")))?;
        let builder = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(io::Error::other)?;
        let mut config = match verify {
            Verify::Standard => builder.with_root_certificates(roots()).with_no_client_auth(),
            Verify::Skip => builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoVerify(provider())))
                .with_no_client_auth(),
            Verify::Pin(pin) => builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(PinVerify { pin, provider: provider() }))
                .with_no_client_auth(),
        };
        config.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
        Ok(Self { connector: TlsConnector::from(Arc::new(config)), server_name })
    }

    pub async fn connect(&self, stream: BoxStream) -> io::Result<BoxStream> {
        let tls = self.connector.connect(self.server_name.clone(), stream).await?;
        Ok(Box::new(tls))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_are_read_as_mihomo_writes_them() {
        let hex = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let pin = crate::crypto::sha256(b"abc");
        assert_eq!(parse_fingerprint(hex), Ok(pin));
        assert_eq!(parse_fingerprint(&hex.to_ascii_uppercase()), Ok(pin));
        let colons: Vec<String> = hex.as_bytes().chunks(2).map(|p| String::from_utf8_lossy(p).into_owned()).collect();
        assert_eq!(parse_fingerprint(&format!(" {} ", colons.join(":"))), Ok(pin));
        assert!(parse_fingerprint(&hex[..62]).is_err());
        assert!(parse_fingerprint(&format!("{}zz", &hex[..62])).is_err());
        assert!(parse_fingerprint("chrome").unwrap_err().contains("client-fingerprint"));
    }
}
