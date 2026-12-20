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
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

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

    // A previous copy may still be using the binary and saving state.
    stop_installed_service()?;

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
    stop_installed_service()?;
    let dir = Path::new(DATA_DIR);
    recover_network(dir)?;
    remove_installation(dir, Path::new(HELPER), Path::new(PLIST))?;
    println!("服务已卸载");
    Ok(())
}

fn stop_installed_service() -> Result<()> {
    stop_service(Path::new("/bin/launchctl"), Path::new("/usr/bin/pgrep"), Duration::from_secs(30))
}

/// A plain bootout can return while the old core is still restoring the
/// network and writing addresses.json. Never race either operation.
fn stop_service(ctl: &Path, pgrep: &Path, timeout: Duration) -> Result<()> {
    let target = format!("system/{LABEL}");
    let deadline = Instant::now() + timeout;
    let help = bounded_output(Command::new(ctl).args(["help", "bootout"]).stdout(Stdio::piped()), deadline)?;
    // Some releases print help to stderr, including when it succeeds.
    let synchronous = [&help.stdout, &help.stderr].iter()
        .any(|s| String::from_utf8_lossy(s).contains("--wait"));
    let mut bootout = Command::new(ctl);
    bootout.arg("bootout");
    if synchronous {
        bootout.arg("--wait");
    }
    let status = bounded_output(bootout.arg(&target).stdout(Stdio::null()), deadline)?.status;
    if !status.success() || !synchronous {
        // Legacy bootout is asynchronous. On retry, a previous bootout may
        // also have unloaded the job without finishing the process exit.
        loop {
            let check = bounded_output(Command::new(ctl).args(["print", &target]).stdout(Stdio::null()), deadline)?;
            if !check.status.success() && String::from_utf8_lossy(&check.stderr).contains("Could not find service") {
                break;
            }
            if !status.success() || !check.status.success() {
                bail!("无法确认服务已经停止，已保留安装和恢复记录");
            }
            pause_until(deadline)?;
        }
    }

    // The helper executable has a distinct name. Never signal a process
    // based on its name. Only an explicit no-match permits cleanup.
    loop {
        let mut probe = Command::new(pgrep);
        probe.args(["-x", "-u", "0", r"com\.ferry\.core"]).stdout(Stdio::null());
        match bounded_output(&mut probe, deadline)?.status.code() {
            Some(1) => return Ok(()),
            Some(0) => pause_until(deadline)?,
            _ => bail!("无法确认服务进程已经退出，已保留安装和恢复记录"),
        }
    }
}

fn pause_until(deadline: Instant) -> Result<()> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        bail!("等待服务退出超时，已保留安装和恢复记录，请稍后重试");
    }
    std::thread::sleep(left.min(Duration::from_millis(50)));
    Ok(())
}

/// launchctl warns that --wait can block indefinitely. On failure reap
/// only our own command, leaving the daemon and its recovery data alone.
fn bounded_output(command: &mut Command, deadline: Instant) -> Result<std::process::Output> {
    // Only capture brief help/diagnostics. Discard the potentially large
    // service description and the PID list so neither can fill a pipe.
    let mut child = command.stderr(Stdio::piped()).spawn().context("无法运行服务管理命令")?;
    let error = loop {
        match child.try_wait() {
            Ok(Some(_)) => return Ok(child.wait_with_output()?),
            Ok(None) => {
                if let Err(error) = pause_until(deadline) {
                    break error;
                }
            }
            Err(error) => break error.into(),
        }
    };
    let _ = child.kill();
    let _ = child.wait();
    Err(error)
}

fn recover_network(dir: &Path) -> Result<()> {
    // Keep the plist (and thus the GUI uninstall action), helper and state
    // available for a retry if any part of network recovery is incomplete.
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
    ensure_recovered(std::iter::once(proxy).chain(network))
}

fn remove_installation(dir: &Path, helper: &Path, plist: &Path) -> Result<()> {
    // Retain the uninstall action until even data removal has succeeded.
    match std::fs::remove_dir_all(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("无法删除 {}", dir.display())),
    }
    if dir.try_exists()? {
        bail!("服务数据目录仍在，已保留卸载入口，请稍后重试");
    }
    for path in [helper, plist] {
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("无法删除 {}", path.display())),
        }
    }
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

    // Run the real stop/cleanup logic against isolated substitutes. No
    // launchd job, administrator permissions or network settings are used.
    struct Fixture(std::path::PathBuf);

    impl Fixture {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("ferry-uninstall-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir(&dir).unwrap();
            std::fs::create_dir(dir.join("state")).unwrap();
            for name in ["helper", "plist", "state/recovery"] {
                std::fs::write(dir.join(name), b"saved").unwrap();
            }
            Self(dir)
        }

        fn script(&self, name: &str, body: &str) -> std::path::PathBuf {
            let path = self.0.join(name);
            std::fs::write(&path, format!("#!/bin/sh\ncd \"${{0%/*}}\" || exit 2\n{body}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
            path
        }

        fn remove(&self) -> Result<()> {
            remove_installation(&self.0.join("state"), &self.0.join("helper"), &self.0.join("plist"))
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn uninstall_waits_for_last_address_write() {
        let f = Fixture::new();
        let ctl = f.script("launchctl", r#"
            case "$1" in
                help) echo 'bootout [--wait]' ;;
                bootout)
                    if [ "$2" = --wait ] && [ "$3" = system/com.ferry.core ]; then
                        echo saved > state/addresses.json
                    fi ;;
                print) echo 'Could not find service' >&2; exit 113 ;;
                *) exit 2 ;;
            esac"#);
        let probe = f.script("pgrep", "exit 1");
        stop_service(&ctl, &probe, Duration::from_secs(3)).unwrap();
        let cache = f.0.join("state/addresses.json");
        let finished = cache.exists();
        f.remove().unwrap();
        // Model a pending write scheduled immediately after remove_dir_all.
        // The real atomic writer creates missing parent directories.
        if !finished {
            crate::fsutil::write(&cache, b"late").unwrap();
        }
        assert!(!f.0.join("state").exists(), "late save recreated the data directory");
        assert!(!f.0.join("helper").exists() && !f.0.join("plist").exists());
        f.remove().unwrap(); // a retry with everything already gone
    }

    #[test]
    fn legacy_bootout_waits_for_the_helper_after_job_removal() {
        let f = Fixture::new();
        let ctl = f.script("launchctl", r#"
            case "$1" in
                help) echo 'bootout <target>' ;;
                bootout) test "$2" = system/com.ferry.core ;;
                print) echo 'Could not find service' >&2; exit 113 ;;
                *) exit 2 ;;
            esac"#);
        let probe = f.script("pgrep", r#"
            if [ ! -e stopping ]; then touch stopping; exit 0; fi
            echo saved > state/addresses.json
            exit 1"#);
        stop_service(&ctl, &probe, Duration::from_secs(3)).unwrap();
        assert!(f.0.join("state/addresses.json").exists());
        f.remove().unwrap();
        assert!(!f.0.join("state").exists());
    }

    #[test]
    fn retry_requires_both_missing_job_and_absent_process() {
        let f = Fixture::new();
        let ctl = f.script("launchctl", r#"
            if [ "$1" = print ]; then echo 'Could not find service' >&2; fi
            exit 113"#);
        for code in [0, 2] {
            let probe = f.script("pgrep", &format!("exit {code}"));
            assert!(stop_service(&ctl, &probe, Duration::from_millis(350)).is_err());
        }
        let probe = f.script("pgrep", "exit 1");
        let unknown = f.script("unknown", "echo 'access denied' >&2; exit 1");
        assert!(stop_service(&unknown, &probe, Duration::from_secs(3)).is_err());
        assert!(f.0.join("state/recovery").exists() && f.0.join("plist").exists());
        stop_service(&ctl, &probe, Duration::from_secs(3)).unwrap();
    }

    #[test]
    fn stuck_bootout_times_out_without_deleting_recovery_state() {
        let f = Fixture::new();
        let ctl = f.script("launchctl", r#"
            if [ "$1" = help ]; then echo 'bootout [--wait]' >&2; exit 0; fi
            test "$2" = --wait || exit 2
            exec /bin/sleep 20"#);
        let probe = f.script("pgrep", "exit 1");
        let error = stop_service(&ctl, &probe, Duration::from_millis(800)).unwrap_err();
        assert!(error.to_string().contains("超时"));
        assert!(f.0.join("state/recovery").exists() && f.0.join("plist").exists());
    }

    #[test]
    fn failed_data_removal_preserves_the_uninstall_entry() {
        let f = Fixture::new();
        let not_a_directory = f.0.join("state/recovery");
        assert!(remove_installation(&not_a_directory, &f.0.join("helper"), &f.0.join("plist")).is_err());
        assert!(not_a_directory.exists() && f.0.join("helper").exists() && f.0.join("plist").exists());
    }
}
