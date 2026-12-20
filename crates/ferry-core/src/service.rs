//! The privileged service: a launchd daemon that runs the core as root so TUN
//! mode can create its device and change routes. `install` and `uninstall`
//! must themselves run as root; the GUI gets there through the macOS
//! administrator prompt.
//!
//! The service keeps its data in a directory only root can write to. It must
//! not use the user's own data directory: a root process writing where an
//! ordinary process can plant links or swap files can be steered into
//! overwriting anything on the system. The one thing the desktop app needs
//! from that directory is the API secret, which is handed to the installing
//! user.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use anyhow::{bail, Context, Result};

pub const LABEL: &str = "com.ferry.core";
/// The daemon runs a root-owned copy of the binary. Running the user's copy as
/// root would let any program that can write to it become root.
const HELPER: &str = "/Library/PrivilegedHelperTools/com.ferry.core";
const PLIST: &str = "/Library/LaunchDaemons/com.ferry.core.plist";
const LOG: &str = "/var/log/ferry-core.log";
/// Data directory of the service, owned by root.
pub const DATA_DIR: &str = "/Library/Application Support/Ferry";

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

pub fn plist(helper: &str, dir: &str, owner_uid: u32) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{label}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{helper}</string>
        <string>run</string>
        <string>--dir</string>
        <string>{dir}</string>
        <string>--owner-uid</string>
        <string>{owner_uid}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ThrottleInterval</key>
    <integer>5</integer>
    <key>StandardErrorPath</key>
    <string>{log}</string>
    <key>StandardOutPath</key>
    <string>{log}</string>
</dict>
</plist>
"#,
        label = LABEL,
        helper = xml_escape(helper),
        dir = xml_escape(dir),
        log = LOG,
    )
}

fn require_root() -> Result<()> {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        bail!("需要管理员权限：请通过应用里的「安装服务」按钮，或用 sudo 运行这条命令");
    }
    Ok(())
}

fn launchctl(args: &[&str]) -> Result<bool> {
    let status = Command::new("/bin/launchctl").args(args).status().context("无法运行 launchctl")?;
    Ok(status.success())
}

/// Installs and starts the service. `owner_uid` is the user whose desktop app
/// will talk to it.
pub fn install(owner_uid: u32) -> Result<()> {
    require_root()?;
    let exe = std::env::current_exe().context("找不到当前程序的路径")?;

    // Stop a previous copy before replacing its binary.
    let _ = launchctl(&["bootout", &format!("system/{LABEL}")]);

    let helper = Path::new(HELPER);
    std::fs::create_dir_all(helper.parent().unwrap())?;
    std::fs::copy(&exe, helper).with_context(|| format!("无法复制程序到 {HELPER}"))?;
    std::os::unix::fs::chown(helper, Some(0), Some(0))?;
    std::fs::set_permissions(helper, std::fs::Permissions::from_mode(0o755))?;

    let data = Path::new(DATA_DIR);
    std::fs::create_dir_all(data)?;
    std::os::unix::fs::chown(data, Some(0), Some(0))?;
    std::fs::set_permissions(data, std::fs::Permissions::from_mode(0o755))?;

    std::fs::write(PLIST, plist(HELPER, DATA_DIR, owner_uid))?;
    std::os::unix::fs::chown(PLIST, Some(0), Some(0))?;
    std::fs::set_permissions(PLIST, std::fs::Permissions::from_mode(0o644))?;

    let _ = launchctl(&["enable", &format!("system/{LABEL}")]);
    if !launchctl(&["bootstrap", "system", PLIST])? {
        bail!("launchd 没有接受这个服务，详情见 {LOG}");
    }
    println!("服务已安装并启动");
    Ok(())
}

pub fn uninstall() -> Result<()> {
    require_root()?;
    let _ = launchctl(&["bootout", &format!("system/{LABEL}")]);
    for path in [PLIST, HELPER] {
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("无法删除 {path}")),
        }
    }
    // If the service died with TUN on, its record of what to undo (system
    // DNS) is in the data directory; act on it before deleting it.
    #[cfg(feature = "full")]
    if let Err(e) = ferry_tun::recover(Path::new(DATA_DIR)) {
        eprintln!("没能恢复 TUN 改过的系统 DNS 设置：{e}");
    }
    // Strict mode's firewall rules, which outlive the service on purpose.
    #[cfg(feature = "full")]
    if let Err(e) = ferry_tun::strict_clear(Path::new(DATA_DIR)).into_result() {
        eprintln!("没能移除严格模式的防火墙规则（重启电脑可以清除）：{e}");
    }
    // The service's copies of the subscriptions (their URLs carry tokens).
    match std::fs::remove_dir_all(DATA_DIR) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("无法删除 {DATA_DIR}")),
    }
    println!("服务已卸载");
    Ok(())
}

pub fn installed() -> bool {
    Path::new(PLIST).exists()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plist_escapes_paths() {
        let text = plist(HELPER, "/Library/A&B/Ferry", 501);
        assert!(text.contains("<string>/Library/A&amp;B/Ferry</string>"));
        assert!(text.contains("<string>--owner-uid</string>\n        <string>501</string>"));
        assert!(text.contains("<string>com.ferry.core</string>"));
        assert_eq!(text.matches("<string>run</string>").count(), 1);
    }
}
