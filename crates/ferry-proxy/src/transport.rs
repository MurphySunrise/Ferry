//! The layers below a proxy protocol: TCP, then optionally TLS, then
//! optionally WebSocket. Built once per node from its config.

use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use ferry_common::{BoxStream, Dialer, ProxyConfig, Target};
use serde::de::Deserializer;
use serde::Deserialize;
use serde_json::Value;

use crate::tls::{TlsClient, Verify};
use crate::ws::{self, WsConfig};

/// Time allowed for the TLS and WebSocket handshakes after TCP connects.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);

pub fn invalid(cfg: &ProxyConfig, msg: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, format!("proxy {:?}: {msg}", cfg.name))
}

pub fn unsupported(cfg: &ProxyConfig, msg: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, format!("proxy {:?}: {msg}", cfg.name))
}

/// Decodes a node's protocol-specific options, naming the node on failure.
pub fn options<T: serde::de::DeserializeOwned>(cfg: &ProxyConfig) -> io::Result<T> {
    cfg.options().map_err(|e| invalid(cfg, e))
}

/// The node's server address; fails if `server` or `port` is missing.
pub fn server_of(cfg: &ProxyConfig) -> io::Result<Target> {
    if cfg.server.trim().is_empty() {
        return Err(invalid(cfg, "missing field `server`"));
    }
    if cfg.port == 0 {
        return Err(invalid(cfg, "missing or zero field `port`"));
    }
    Ok(Target::from_host_port(cfg.server.trim(), cfg.port))
}

/// Refuses a destination the wire formats cannot carry: Shadowsocks, Trojan,
/// VLESS, VMess and SOCKS5 all store a domain's length in one byte, and a
/// name cut to fit would be a different host.
pub fn check_target(target: &Target) -> io::Result<()> {
    match target.domain_str() {
        Some(domain) if domain.len() > 255 => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("a domain name of {} bytes is too long to proxy", domain.len()),
        )),
        _ => Ok(()),
    }
}

/// Accepts `true`, `"true"`, `1` and their negatives; subscriptions are sloppy.
pub fn lenient_bool<'de, D: Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    Ok(match Value::deserialize(d)? {
        Value::Bool(b) => b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes" | "on"),
        _ => false,
    })
}

/// A string-to-string map whose values may be written as numbers or lists.
pub fn string_map<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<String, String>, D::Error> {
    let raw = Option::<BTreeMap<String, Value>>::deserialize(d)?.unwrap_or_default();
    Ok(raw
        .into_iter()
        .filter_map(|(k, v)| {
            let v = match v {
                Value::String(s) => s,
                Value::Array(items) => items.first()?.as_str()?.to_owned(),
                Value::Null => return None,
                other => other.to_string(),
            };
            Some((k, v))
        })
        .collect())
}

/// A list of strings that may also be written as one string.
pub fn string_list<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    Ok(match Value::deserialize(d)? {
        Value::String(s) => vec![s],
        Value::Array(items) => items.into_iter().filter_map(|v| v.as_str().map(str::to_owned)).collect(),
        _ => Vec::new(),
    })
}

#[derive(Deserialize, Default, Debug, Clone)]
#[serde(rename_all = "kebab-case", default)]
pub struct WsOpts {
    pub path: Option<String>,
    #[serde(deserialize_with = "string_map")]
    pub headers: BTreeMap<String, String>,
    #[serde(deserialize_with = "lenient_bool")]
    pub v2ray_http_upgrade: bool,
}

/// The transport fields VLESS, VMess and Trojan share (mihomo names).
#[derive(Deserialize, Default, Debug, Clone)]
#[serde(rename_all = "kebab-case", default)]
pub struct StreamOpts {
    #[serde(deserialize_with = "lenient_bool")]
    pub tls: bool,
    pub servername: Option<String>,
    pub sni: Option<String>,
    #[serde(deserialize_with = "lenient_bool")]
    pub skip_cert_verify: bool,
    #[serde(deserialize_with = "string_list")]
    pub alpn: Vec<String>,
    pub network: Option<String>,
    pub ws_opts: Option<WsOpts>,
    /// Legacy spelling of `ws-opts.path`.
    pub ws_path: Option<String>,
    /// Legacy spelling of `ws-opts.headers`.
    #[serde(deserialize_with = "string_map")]
    pub ws_headers: BTreeMap<String, String>,
    pub reality_opts: Option<Value>,
    /// A pinned certificate digest. Set by protocols that read `fingerprint`
    /// themselves (AnyTLS); not read from the shared fields.
    #[serde(skip)]
    pub pin: Option<[u8; 32]>,
}

fn is_set(v: &Option<Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Object(m)) => !m.is_empty(),
        Some(Value::String(s)) => !s.is_empty(),
        Some(_) => true,
    }
}

#[derive(Clone)]
pub struct Transport {
    server: Target,
    dialer: Dialer,
    tls: Option<TlsClient>,
    ws: Option<WsConfig>,
}

impl Transport {
    /// Plain TCP to the node's server.
    pub fn tcp(cfg: &ProxyConfig, dialer: Dialer) -> io::Result<Self> {
        Ok(Self { server: server_of(cfg)?, dialer, tls: None, ws: None })
    }

    /// TCP plus whatever `opts` asks for. `force_tls` is for protocols that
    /// are always inside TLS (Trojan); `default_alpn` applies when the node
    /// does not list any.
    pub fn from_opts(
        cfg: &ProxyConfig,
        dialer: Dialer,
        opts: &StreamOpts,
        force_tls: bool,
        default_alpn: &[&str],
    ) -> io::Result<Self> {
        let server = server_of(cfg)?;
        if is_set(&opts.reality_opts) {
            return Err(unsupported(cfg, "REALITY is not supported yet"));
        }
        let network = opts.network.as_deref().unwrap_or("tcp").to_ascii_lowercase();
        let use_ws = match network.as_str() {
            "" | "tcp" => false,
            "ws" => true,
            other => return Err(unsupported(cfg, format!("transport `{other}` is not supported yet"))),
        };
        let ws_opts = opts.ws_opts.clone().unwrap_or_default();
        if use_ws && ws_opts.v2ray_http_upgrade {
            return Err(unsupported(cfg, "HTTP-upgrade transport is not supported yet"));
        }
        let mut ws_headers = opts.ws_headers.clone();
        ws_headers.extend(ws_opts.headers.clone());
        let ws_host = ws_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("host"))
            .map(|(_, v)| v.clone());

        let use_tls = force_tls || opts.tls;
        let sni = opts
            .servername
            .clone()
            .or_else(|| opts.sni.clone())
            .filter(|s| !s.trim().is_empty())
            .or_else(|| ws_host.clone().filter(|_| use_ws))
            .unwrap_or_else(|| server.host_string());
        let tls = if use_tls {
            let alpn: Vec<String> = if use_ws {
                // The upgrade handshake is HTTP/1.1; never let the server pick h2.
                vec!["http/1.1".to_owned()]
            } else if opts.alpn.is_empty() {
                default_alpn.iter().map(|s| (*s).to_owned()).collect()
            } else {
                opts.alpn.clone()
            };
            let verify = match (opts.pin, opts.skip_cert_verify) {
                (Some(pin), _) => Verify::Pin(pin),
                (None, true) => Verify::Skip,
                (None, false) => Verify::Standard,
            };
            Some(TlsClient::with_verify(sni.trim(), verify, &alpn).map_err(|e| invalid(cfg, e))?)
        } else {
            None
        };
        let ws = use_ws.then(|| {
            let default_host = if use_tls { sni.trim().to_owned() } else { server.host_string() };
            WsConfig::new(ws_opts.path.clone().or_else(|| opts.ws_path.clone()), ws_headers, &default_host)
        });
        Ok(Self { server, dialer, tls, ws })
    }

    /// TCP with optional TLS, for the HTTP and SOCKS5 upstreams.
    pub fn with_tls(cfg: &ProxyConfig, dialer: Dialer, tls: bool, sni: Option<&str>, skip_verify: bool) -> io::Result<Self> {
        let server = server_of(cfg)?;
        let tls = if tls {
            let name = sni.map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned).unwrap_or_else(|| server.host_string());
            Some(TlsClient::new(&name, skip_verify, &[]).map_err(|e| invalid(cfg, e))?)
        } else {
            None
        };
        Ok(Self { server, dialer, tls, ws: None })
    }

    pub fn server(&self) -> &Target {
        &self.server
    }

    pub fn dialer(&self) -> &Dialer {
        &self.dialer
    }

    /// Opens a connection to the server and runs the transport handshakes.
    pub async fn connect(&self) -> io::Result<BoxStream> {
        Ok(self.connect_with_peer().await?.0)
    }

    /// Like [`connect`], and also tells which address of the server the
    /// connection ended up on.
    ///
    /// [`connect`]: Transport::connect
    pub async fn connect_with_peer(&self) -> io::Result<(BoxStream, SocketAddr)> {
        let tcp = self.dialer.tcp(&self.server).await?;
        let peer = tcp.peer_addr()?;
        Ok((self.handshake(Box::new(tcp)).await?, peer))
    }

    /// Connects to one known address of the server, without resolving its
    /// name, and runs the transport handshakes (TLS still verifies the
    /// configured name). For work done off the caller's task, where the
    /// caller's task-local context (pinned address, DNS loop detection) is
    /// not available.
    pub async fn connect_addr(&self, addr: SocketAddr) -> io::Result<BoxStream> {
        let tcp = self.dialer.tcp(&Target::from(addr)).await?;
        self.handshake(Box::new(tcp)).await
    }

    async fn handshake(&self, mut stream: BoxStream) -> io::Result<BoxStream> {
        if self.tls.is_none() && self.ws.is_none() {
            return Ok(stream);
        }
        let handshake = async {
            if let Some(tls) = &self.tls {
                stream = tls.connect(stream).await?;
            }
            if let Some(ws) = &self.ws {
                stream = ws::connect(stream, ws).await?;
            }
            Ok::<_, io::Error>(stream)
        };
        tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake).await.map_err(|_| {
            io::Error::new(io::ErrorKind::TimedOut, format!("handshake with {} timed out", self.server))
        })?
    }
}
