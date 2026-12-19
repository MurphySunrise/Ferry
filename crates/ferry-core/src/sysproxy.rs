//! macOS system proxy settings, through `networksetup` and `scutil`.

use anyhow::{bail, Context, Result};
use tokio::process::Command;

const BYPASS: &[&str] = &[
    "127.0.0.1",
    "localhost",
    "*.local",
    "192.168.0.0/16",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "169.254.0.0/16",
    "::1",
];

async fn networksetup(args: &[&str]) -> Result<String> {
    let out = Command::new("/usr/sbin/networksetup")
        .args(args)
        .output()
        .await
        .context("无法运行 networksetup")?;
    if !out.status.success() {
        let msg = String::from_utf8_lossy(&out.stdout).trim().to_string()
            + String::from_utf8_lossy(&out.stderr).trim();
        bail!("networksetup {} 失败：{}", args.first().unwrap_or(&""), msg);
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Network services that are switched on (Wi-Fi, Ethernet, ...).
pub fn parse_services(listing: &str) -> Vec<String> {
    listing
        .lines()
        .skip(1) // "An asterisk (*) denotes that a network service is disabled."
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('*'))
        .map(str::to_string)
        .collect()
}

/// The `networksetup` invocations that point one service at the local port.
pub fn enable_commands(service: &str, port: u16) -> Vec<Vec<String>> {
    let port = port.to_string();
    let mut bypass = vec!["-setproxybypassdomains".to_string(), service.to_string()];
    bypass.extend(BYPASS.iter().map(|s| s.to_string()));
    let set = |flag: &str| vec![flag.to_string(), service.to_string(), "127.0.0.1".to_string(), port.clone()];
    vec![
        set("-setwebproxy"),
        set("-setsecurewebproxy"),
        set("-setsocksfirewallproxy"),
        bypass,
    ]
}

pub fn disable_commands(service: &str) -> Vec<Vec<String>> {
    ["-setwebproxystate", "-setsecurewebproxystate", "-setsocksfirewallproxystate"]
        .iter()
        .map(|flag| vec![flag.to_string(), service.to_string(), "off".to_string()])
        .collect()
}

async fn apply(commands_for: impl Fn(&str) -> Vec<Vec<String>>) -> Result<()> {
    let services = parse_services(&networksetup(&["-listallnetworkservices"]).await?);
    if services.is_empty() {
        bail!("没有找到已启用的网络服务");
    }
    let mut done = 0;
    let mut last_error = None;
    for service in &services {
        let mut ok = true;
        for command in commands_for(service) {
            let args: Vec<&str> = command.iter().map(String::as_str).collect();
            if let Err(e) = networksetup(&args).await {
                ok = false;
                last_error = Some(e);
                break;
            }
        }
        done += ok as usize;
    }
    match (done, last_error) {
        (0, Some(e)) => Err(e),
        _ => Ok(()),
    }
}

pub async fn enable(port: u16) -> Result<()> {
    apply(|service| enable_commands(service, port)).await
}

pub async fn disable() -> Result<()> {
    apply(disable_commands).await
}

/// Whether the system currently sends HTTP traffic to `127.0.0.1:port`.
pub async fn points_at(port: u16) -> bool {
    let Ok(out) = Command::new("/usr/sbin/scutil").arg("--proxy").output().await else { return false };
    parse_scutil(&String::from_utf8_lossy(&out.stdout)) == Some(("127.0.0.1".to_string(), port))
}

/// Extracts the enabled HTTP proxy from `scutil --proxy` output.
pub fn parse_scutil(text: &str) -> Option<(String, u16)> {
    let field = |name: &str| {
        text.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            (k.trim() == name).then(|| v.trim().to_string())
        })
    };
    if field("HTTPEnable")? != "1" {
        return None;
    }
    Some((field("HTTPProxy")?, field("HTTPPort")?.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_service_list_and_scutil() {
        let listing = "An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n*Thunderbolt Bridge\nUSB 10/100/1000 LAN\n";
        assert_eq!(parse_services(listing), ["Wi-Fi", "USB 10/100/1000 LAN"]);

        let on = "<dictionary> {\n  HTTPEnable : 1\n  HTTPPort : 7890\n  HTTPProxy : 127.0.0.1\n  HTTPSEnable : 1\n}";
        assert_eq!(parse_scutil(on), Some(("127.0.0.1".into(), 7890)));
        assert_eq!(parse_scutil("<dictionary> {\n  HTTPEnable : 0\n}"), None);
        assert_eq!(parse_scutil("<dictionary> {\n}"), None);
    }

    #[test]
    fn builds_commands() {
        let cmds = enable_commands("Wi-Fi", 7890);
        assert_eq!(cmds[0], ["-setwebproxy", "Wi-Fi", "127.0.0.1", "7890"]);
        assert_eq!(cmds.len(), 4);
        assert!(cmds[3].contains(&"192.168.0.0/16".to_string()));
        assert_eq!(disable_commands("Wi-Fi")[2], ["-setsocksfirewallproxystate", "Wi-Fi", "off"]);
    }
}
