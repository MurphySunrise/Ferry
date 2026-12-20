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
    let target = format!("system/{LABEL}");
    if !launchctl(&["bootout", &target])? {
        // Retrying after a recovery failure may find an already unloaded
        // job. Unknown errors must not result in deleting a live service.
        let check = Command::new("/bin/launchctl").args(["print", &target]).output()?;
        if check.status.success() || !String::from_utf8_lossy(&check.stderr).contains("Could not find service") {
            bail!("无法确认服务已经停止，已保留安装和恢复记录");
        }
    }
    // Keep the plist (and thus the GUI uninstall action), helper and state
    // available for a retry if any part of network recovery is incomplete.
    let dir = Path::new(DATA_DIR);
    let proxy = crate::sysproxy::restore_using(&crate::sysproxy::SystemRunner, dir)
        .and_then(|r| {
            if !r.pending.is_empty() || !r.failed.is_empty() {
                bail!("部分网络服务尚未恢复，请在网络服务可用时重试");
            }
            Ok(())
        });
    #[cfg(feature = "full")]
    let network = [
        ferry_tun::recover(dir).context("无法恢复 DNS"),
        ferry_tun::strict_clear(dir).into_result().map(|_| ()).context("无法移除严格模式规则"),
    ];
    #[cfg(not(feature = "full"))]
    let network = [if dir.join("tun-state.json").try_exists()? || dir.join("strict-state.json").try_exists()? {
        Err(anyhow::anyhow!("请使用完整版内核恢复 DNS 和防火墙"))
    } else {
        Ok(())
    }];
    ensure_recovered(std::iter::once(proxy).chain(network))?;
    // Retain the uninstall action until even data removal has succeeded.
    match std::fs::remove_dir_all(DATA_DIR) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("无法删除 {DATA_DIR}")),
    }
    for path in [HELPER, PLIST] {
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("无法删除 {path}")),
        }
    }
    println!("服务已卸载");
    Ok(())
}

pub fn installed() -> bool {
    Path::new(PLIST).exists()
}

fn ensure_recovered(results: impl IntoIterator<Item = Result<()>>) -> Result<()> {
    let errors: Vec<_> = results.into_iter().filter_map(Result::err).map(|e| format!("{e:#}")).collect();
    if !errors.is_empty() {
        bail!("卸载未完成，已保留恢复记录，请重试：{}", errors.join("；"));
    }
    Ok(())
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

    #[test]
    fn p55_uninstall_keeps_recovery_state_if_any_step_fails() {
        let err = ensure_recovered([Ok(()), Err(anyhow::anyhow!("DNS")), Err(anyhow::anyhow!("PF"))])
            .unwrap_err().to_string();
        assert!(err.contains("DNS") && err.contains("PF"));
        assert!(ensure_recovered([Ok(()), Ok(())]).is_ok());
    }
}
