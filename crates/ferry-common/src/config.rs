use serde::de::{self, DeserializeOwned, Deserializer};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// One entry of the `proxies:` list in a Clash-format profile.
///
/// The fields every protocol shares are typed; everything else (cipher,
/// password, uuid, tls, ws-opts...) stays in `extra` under its original
/// kebab-case key and is decoded by the protocol implementation with
/// [`ProxyConfig::options`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProxyConfig {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub server: String,
    #[serde(default, deserialize_with = "lenient_u16")]
    pub port: u16,
    #[serde(default)]
    pub udp: bool,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl ProxyConfig {
    /// Decodes the protocol-specific fields into `T`.
    pub fn options<T: DeserializeOwned>(&self) -> Result<T, serde_json::Error> {
        serde_json::from_value(Value::Object(self.extra.clone()))
    }
}

/// Accepts `443`, `"443"` and `443.0`; some subscriptions quote the port.
pub fn lenient_u16<'de, D: Deserializer<'de>>(d: D) -> Result<u16, D::Error> {
    let v = Value::deserialize(d)?;
    let n = match &v {
        Value::Number(n) => n.as_u64().or_else(|| n.as_f64().map(|f| f as u64)),
        Value::String(s) => s.trim().parse::<u64>().ok(),
        Value::Null => Some(0),
        _ => None,
    };
    match n {
        Some(n) if n <= u16::MAX as u64 => Ok(n as u16),
        _ => Err(de::Error::custom(format!("invalid port: {v}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_common_and_extra_fields() {
        let cfg: ProxyConfig = serde_json::from_str(
            r#"{"name":"n","type":"ss","server":"example.com","port":"8388","cipher":"aes-128-gcm","password":"p"}"#,
        )
        .unwrap();
        assert_eq!(cfg.port, 8388);
        assert!(!cfg.udp);
        #[derive(Deserialize)]
        struct Ss {
            cipher: String,
        }
        assert_eq!(cfg.options::<Ss>().unwrap().cipher, "aes-128-gcm");
    }
}
