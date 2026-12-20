//! Optional application exits. Pins are local, not part of a subscription.
//! A group is eligible only when every member is a concrete proxy. The
//! digest binds the full proxy configuration, not just its display name.
use crate::proxies::{GroupKind, OnFailure, Registry};
use crate::strict::TargetSetting;
use ferry_common::{InboundKind, Network, Session};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

const DOMAINS: &[&str] = &[
    "claude.ai",
    "claude.com",
    "claude.app",
    "anthropic.com",
    "claudeusercontent.com",
    "claudemcpcontent.com",
];
const CLAUDE: &[&str] = &[
    "Claude",
    "Claude Helper",
    "Claude Helper (Renderer)",
    "Claude Helper (GPU)",
    "Claude Helper (Plugin)",
];
const SKY: &[&str] = &[
    "Skydive",
    "Skydive Helper",
    "Skydive Helper (Renderer)",
    "Skydive Helper (GPU)",
    "Skydive Helper (Plugin)",
];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pin {
    pub name: String,
    pub members: Vec<[u8; 32]>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Exits {
    pub claude: Option<Pin>,
    pub skydive: Option<Pin>,
    pub udp_target: Option<SocketAddr>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum App {
    Claude,
    Skydive,
}

impl App {
    pub fn label(self) -> &'static str {
        match self {
            Self::Claude => "Claude",
            Self::Skydive => "Skydive",
        }
    }
}

impl Pin {
    pub fn create(registry: &Registry, name: &str, app: App) -> Result<Self, &'static str> {
        let nodes = match registry.group(name) {
            None => vec![name],
            Some(g)
                if app == App::Claude
                    && g.kind == GroupKind::Fallback
                    && g.on_failure() == OnFailure::Reject
                    && !g.members.is_empty()
                    && g.unavailable.is_empty() =>
            {
                g.members.iter().map(String::as_str).collect()
            }
            Some(_) => return Err("只能使用具体节点，或全部成员都可用且失败时拒绝连接的备用组"),
        };
        let mut members = Vec::new();
        for node in nodes {
            let n = registry.node(node).ok_or("节点不存在或不是具体节点")?;
            if matches!(n.outbound.kind(), "Direct" | "Reject") {
                return Err("不能使用直连或拒绝节点");
            }
            if app == App::Skydive && !n.outbound.supports_udp() {
                return Err("Skydive 出口必须支持 UDP");
            }
            members.push(*registry.exit_ids.get(node).ok_or("无法确认节点配置")?);
        }
        Ok(Self {
            name: name.into(),
            members,
        })
    }

    pub fn valid(&self, r: &Registry, app: App) -> bool {
        if let Some(g) = r.group(&self.name) {
            app == App::Claude
                && g.kind == GroupKind::Fallback
                && g.on_failure() == OnFailure::Reject
                && !g.members.is_empty()
                && g.unavailable.is_empty()
                && self.members.len() == g.members.len()
                && g.members
                    .iter()
                    .zip(&self.members)
                    .all(|(name, id)| r.exit_ids.get(name) == Some(id))
        } else {
            self.members.len() == 1
                && r.exit_ids.get(&self.name) == self.members.first()
                && r.node(&self.name)
                    .is_some_and(|n| app == App::Claude || n.outbound.supports_udp())
        }
    }
}

fn claude_domain(name: &str) -> bool {
    let n = name.trim_end_matches('.');
    DOMAINS.iter().any(|d| {
        n.eq_ignore_ascii_case(d)
            || n.get(n.len().saturating_sub(d.len() + 1)..)
                .is_some_and(|s| s.strip_prefix('.').is_some_and(|tail| tail.eq_ignore_ascii_case(d)))
    })
}

pub(crate) fn program(session: &Session, app: App) -> bool {
    let matches = |name: &str, path: &str| {
        let names = match app {
            App::Claude => CLAUDE,
            App::Skydive => SKY,
        };
        names.iter().any(|n| name.eq_ignore_ascii_case(n))
            || (app == App::Claude && path.contains("/.local/share/claude/versions/"))
    };
    matches(
        session.process.as_deref().unwrap_or_default(),
        session.process_path.as_deref().unwrap_or_default(),
    ) || session
        .process_origin
        .as_ref()
        .is_some_and(|(name, path)| matches(name, path))
}

impl Exits {
    pub fn enabled(&self) -> bool {
        self.claude.is_some() || self.skydive.is_some()
    }

    pub fn matched(&self, session: &Session) -> Option<(App, &Pin)> {
        if !self.enabled() {
            return None;
        }
        let local = session.inbound == InboundKind::Tun || session.source.ip().to_canonical().is_loopback();
        if let Some(pin) = &self.claude {
            if session.target.domain_str().is_some_and(claude_domain)
                || session.sniffed_host.as_deref().is_some_and(claude_domain)
            {
                return Some((App::Claude, pin));
            }
        }
        if !local
            || session
                .target
                .socket_addr()
                .is_some_and(|a| crate::geoip::is_lan(a.ip()))
        {
            return None;
        }
        if let Some(pin) = &self.claude {
            if program(session, App::Claude) {
                return Some((App::Claude, pin));
            }
        }
        if let Some(pin) = &self.skydive {
            if program(session, App::Skydive)
                || (session.network == Network::Udp
                    && self.udp_target.is_some()
                    && self.udp_target == session.target.socket_addr())
            {
                return Some((App::Skydive, pin));
            }
        }
        None
    }

    pub fn extend_scope(&self, apps: &mut Vec<String>, targets: &mut Vec<TargetSetting>) {
        for (enabled, names) in [(self.claude.is_some(), CLAUDE), (self.skydive.is_some(), SKY)] {
            if enabled {
                for name in names {
                    if !apps.iter().any(|n| n.eq_ignore_ascii_case(name)) {
                        apps.push((*name).into());
                    }
                }
            }
        }
        if let (Some(_), Some(SocketAddr::V4(at))) = (&self.skydive, self.udp_target) {
            let target = TargetSetting {
                proto: "udp".into(),
                networks: vec![at.ip().to_string()],
                ports: vec![at.port().to_string()],
            };
            if !targets.contains(&target) {
                targets.push(target);
            }
        }
    }
}
