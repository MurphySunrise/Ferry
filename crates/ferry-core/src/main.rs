use std::path::PathBuf;
use std::process::ExitCode;

use ferry_core::core::{Core, DEFAULT_API_ADDR};
use ferry_core::logbus::LogBus;
use ferry_core::{api, service, sysproxy};

const USAGE: &str = "\
Ferry 代理内核

用法：
  ferry run [--dir <数据目录>] [--api <地址:端口>]   启动内核
            [--exit-with-parent]                    标准输入关闭时退出（由界面启动时使用）
            [--owner-uid <用户编号>]                以管理员权限运行时，把接口密钥交给这个用户
  ferry service install --uid <用户编号>            安装 TUN 所需的系统服务（需要管理员权限）
  ferry service uninstall                           卸载系统服务（需要管理员权限）
  ferry sysproxy clear --port <端口> [--dir <数据目录>]
                                                    内核已不在时用：给了数据目录且里面有接管记录，就按记录原样恢复；
                                                    之后（或没给数据目录时）只把仍指向本机这个端口的系统代理关掉，别的设置不动
  ferry sysproxy status [--port <端口>] [--dir <数据目录>]
                                                    只读：逐个网络服务显示系统代理现在指向哪里
  ferry whose <tcp|udp> <地址:端口>                 查这个本机端口属于哪个程序（写按程序分流的规则时用）
  ferry --version

数据目录默认是 ~/Library/Application Support/Ferry，控制接口默认监听 127.0.0.1:9790。
系统服务使用自己的数据目录 /Library/Application Support/Ferry，只有管理员能写。";

fn default_dir() -> PathBuf {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        return PathBuf::from(service::DATA_DIR);
    }
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    home.join("Library/Application Support/Ferry")
}

/// Pulls `--name value` out of the argument list.
fn take_option(args: &mut Vec<String>, name: &str) -> Result<Option<String>, String> {
    match args.iter().position(|a| a == name) {
        None => Ok(None),
        Some(i) if i + 1 < args.len() => {
            let value = args.remove(i + 1);
            args.remove(i);
            Ok(Some(value))
        }
        Some(_) => Err(format!("{name} 后面缺少值")),
    }
}

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let result = (|| -> Result<(), String> {
        let dir = take_option(&mut args, "--dir")?.map(PathBuf::from);
        let api = take_option(&mut args, "--api")?;
        let exit_with_parent = match args.iter().position(|a| a == "--exit-with-parent") {
            Some(i) => {
                args.remove(i);
                true
            }
            None => false,
        };
        let port = take_option(&mut args, "--port")?;
        let parse_uid = |v: Option<String>, flag: &str| -> Result<Option<u32>, String> {
            v.map(|s| s.parse::<u32>().map_err(|_| format!("{flag} 后面要跟一个用户编号（数字）"))).transpose()
        };
        let owner_uid = parse_uid(take_option(&mut args, "--owner-uid")?, "--owner-uid")?;
        let uid = parse_uid(take_option(&mut args, "--uid")?, "--uid")?;
        let words: Vec<&str> = args.iter().map(String::as_str).collect();
        match words.as_slice() {
            ["run"] => run(
                dir.unwrap_or_else(default_dir),
                api.unwrap_or_else(|| DEFAULT_API_ADDR.to_string()),
                exit_with_parent,
                owner_uid,
            ),
            ["service", "install"] => {
                let uid = uid.ok_or("service install 需要 --uid <用户编号>")?;
                service::install(uid).map_err(|e| format!("{e:#}"))
            }
            ["service", "uninstall"] => service::uninstall().map_err(|e| format!("{e:#}")),
            ["sysproxy", "clear"] => {
                let port: u16 = port
                    .ok_or("sysproxy clear 需要 --port <端口>")?
                    .parse()
                    .map_err(|_| "端口要是 1 到 65535 之间的数字".to_string())?;
                clear_sysproxy(dir.as_deref(), port)
            }
            ["sysproxy", "status"] => {
                let dir = dir.unwrap_or_else(default_dir);
                let port = match port {
                    Some(p) => p.parse().map_err(|_| "端口要是 1 到 65535 之间的数字".to_string())?,
                    None => saved_port(&dir),
                };
                show_sysproxy(&dir, port);
                Ok(())
            }
            ["whose", network, addr] => {
                let network = match *network {
                    "tcp" => ferry_common::Network::Tcp,
                    "udp" => ferry_common::Network::Udp,
                    _ => return Err("第一个参数只能是 tcp 或 udp".into()),
                };
                let addr: std::net::SocketAddr =
                    addr.parse().map_err(|_| "地址要写成 地址:端口，例如 192.168.1.5:50123".to_string())?;
                match ferry_core::process::lookup(network, addr) {
                    Some(p) => {
                        println!("程序名：{}\n路径：{}\n进程号：{}", p.name, p.path, p.pid);
                        if let Some(o) = p.origin {
                            println!("创建者或委托方：{}（{}，进程号 {}）", o.name, o.path, o.pid);
                        }
                        Ok(())
                    }
                    None => Err("没有找到占用这个端口的程序（查看其他用户的程序需要管理员权限）".into()),
                }
            }
            ["--version"] | ["-V"] | ["version"] => {
                println!("ferry {}", env!("CARGO_PKG_VERSION"));
                Ok(())
            }
            [] | ["--help"] | ["-h"] | ["help"] => {
                println!("{USAGE}");
                Ok(())
            }
            other => Err(format!("不认识的命令：{}\n\n{USAGE}", other.join(" "))),
        }
    })();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

/// Used by the GUI when the core has died without cleaning up: a system proxy
/// that points at a port nobody listens on cuts off every browser. Given a
/// data directory with a takeover record in it, the original settings are
/// put back exactly; whatever still points at the port after that (no
/// directory given, no record, or one this user cannot read) is switched
/// off. Everything else is left alone. The first line printed is `cleared`
/// or `not-ours`; the GUI looks for it.
fn clear_sysproxy(dir: Option<&std::path::Path>, port: u16) -> Result<(), String> {
    if port == 0 {
        return Err("端口要是 1 到 65535 之间的数字".into());
    }
    let report = sysproxy::clear_using(&sysproxy::SystemRunner, dir, port).map_err(|e| format!("{e:#}"))?;
    println!("{}", if report.cleared() { "cleared" } else { "not-ours" });
    if let Some(restore) = &report.restore {
        for service in &restore.restored {
            println!("已按记录恢复：{service}");
        }
        for note in restore.left_alone.iter().chain(&restore.notes) {
            println!("{}：{}", note.service, note.reason);
        }
        for service in &restore.pending {
            println!("{service}：现在不在，记录已保留，它回来时再恢复");
        }
    }
    for service in &report.turned_off {
        println!("已关闭仍指向本机 {port} 端口的代理：{service}");
    }
    for warning in &report.warnings {
        eprintln!("{warning}");
    }
    Ok(())
}

/// The mixed port the core in `dir` last saved; the default when it has none.
fn saved_port(dir: &std::path::Path) -> u16 {
    std::fs::read(dir.join("settings.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .and_then(|settings| settings["mixedPort"].as_u64())
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port != 0)
        .unwrap_or(7890)
}

/// Prints what every network service's proxy settings point at. Read-only.
fn show_sysproxy(dir: &std::path::Path, port: u16) {
    use sysproxy::ServiceState;
    let status = sysproxy::status_using(&sysproxy::SystemRunner, dir, port);
    println!("本机端口：{port}");
    println!(
        "接管记录：{}",
        match (status.record, status.holding) {
            (false, _) => "没有",
            (true, true) => "有（Ferry 正在接管，或上次运行没有正常退出）",
            (true, false) => "有（只剩还没恢复完的网络服务）",
        }
    );
    println!("系统当前实际把 HTTP 流量发给 Ferry：{}", if status.effective { "是" } else { "否" });
    for service in &status.services {
        let state = match service.state {
            ServiceState::Ours => "指向 Ferry",
            ServiceState::Partial => "部分指向 Ferry",
            ServiceState::Other => "其他程序的代理",
            ServiceState::Off => "未设置代理",
            ServiceState::Disabled => "服务已停用",
            ServiceState::Tunnel => "隧道接口（不设代理）",
            ServiceState::Unknown => "读取失败",
        };
        let recorded = if service.recorded { "，原始设置已记录" } else { "" };
        let detail = if service.detail.is_empty() { String::new() } else { format!("：{}", service.detail) };
        println!("  {} — {state}{detail}{recorded}", service.service);
    }
    for service in &status.pending {
        println!("  {service} — 现在不在，原始设置仍在记录里");
    }
    if let Some(error) = &status.error {
        eprintln!("{error}");
    }
}

/// Raises the limit on open files as far as the system allows. A program
/// started from the desktop gets a soft limit of 256, and every proxied
/// connection needs two sockets, so the default runs out at about 120
/// concurrent connections. Returns the limit now in force.
fn raise_open_file_limit() -> u64 {
    // SAFETY: getrlimit/setrlimit only read and write the struct passed in.
    unsafe {
        let mut limit: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) != 0 {
            return 0;
        }
        // macOS reports an "unlimited" hard limit but refuses values above
        // the per-process maximum, so try downwards from a generous target.
        for target in [65_536u64, 32_768, 10_240, 4_096] {
            let wanted = target.min(limit.rlim_max);
            if wanted <= limit.rlim_cur {
                break;
            }
            let raised = libc::rlimit { rlim_cur: wanted, rlim_max: limit.rlim_max };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &raised) == 0 {
                return wanted;
            }
        }
        limit.rlim_cur
    }
}

fn control_address(address: &str, privileged: bool) -> Result<String, String> {
    if !privileged { return Ok(address.to_string()); }
    let local = address.parse::<std::net::SocketAddr>()
        .map_err(|_| "特权服务的控制接口需要本机回环 IP 和端口".to_string())?;
    if !local.ip().is_loopback() {
        return Err("特权服务的控制接口仅允许本机回环地址".to_string());
    }
    Ok(local.to_string())
}

#[test]
fn audit_privileged_control_stays_on_loopback() {
    assert!(control_address(DEFAULT_API_ADDR, true).is_ok());
    assert!(control_address("[::1]:0", true).is_ok());
    for host in ["0.0.0.0:0", "[::]:9790", "192.0.2.1:9790"] {
        assert!(control_address(host, true).is_err());
        assert!(control_address(host, false).is_ok());
    }
}

fn run(dir: PathBuf, api_addr: String, exit_with_parent: bool, owner_uid: Option<u32>) -> Result<(), String> {
    // SAFETY: geteuid takes no arguments and cannot fail.
    let api_addr = control_address(&api_addr, unsafe { libc::geteuid() } == 0)?;
    let open_files = raise_open_file_limit();
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("无法启动运行时：{e}"))?;
    runtime.block_on(async move {
        // Claim the API port first: if another Ferry core is already running,
        // stop here, before touching the proxy port or any system setting.
        let listener = tokio::net::TcpListener::bind(&api_addr)
            .await
            .map_err(|e| format!("控制接口 {api_addr} 无法监听：{e}（可能已有一个 Ferry 内核在运行）"))?;

        // Register synchronously before any takeover. Signals during startup
        // stay queued. Never cancel a partially applied network operation.
        let stop = termination_signals().map_err(|e| format!("无法监听退出信号：{e}"))?;
        let logs = LogBus::new();
        logs.install();
        let stop = async move {
            tokio::select! {
                _ = stop => {}
                _ = parent_gone(), if exit_with_parent => tracing::info!("启动内核的界面已经不在了"),
            }
        };
        tokio::pin!(stop);
        let quitting = std::sync::atomic::AtomicBool::new(false);
        let start = Core::start_observing(dir, logs, owner_uid, &quitting);
        tokio::pin!(start);
        let core = tokio::select! {
            biased;
            _ = &mut stop => {
                quitting.store(true, std::sync::atomic::Ordering::Release);
                let core = start.await.map_err(|e| format!("启动失败：{e:#}"))?;
                core.shutdown().await;
                return Ok(());
            }
            result = &mut start => result.map_err(|e| format!("启动失败：{e:#}"))?,
        };
        tracing::info!("控制接口已监听 {api_addr}");
        if open_files > 0 && open_files < 4096 {
            tracing::warn!("系统只允许同时打开 {open_files} 个文件，并发连接多时可能不够");
        }
        let server = api::serve(core.clone(), listener);

        stop.await;
        tracing::info!("正在退出，恢复系统网络设置");
        core.shutdown().await;
        server.abort();
        Ok(())
    })
}

/// Resolves when standard input reaches end of file. The GUI starts the core
/// with a pipe on stdin and never writes to it, so this happens exactly when
/// the GUI process is gone, however it went (quit, crash, force quit). The
/// core then shuts down properly instead of lingering with the system proxy
/// still pointing at it.
async fn parent_gone() {
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    std::thread::spawn(move || {
        use std::io::Read;
        let mut sink = [0u8; 256];
        let mut stdin = std::io::stdin();
        loop {
            match stdin.read(&mut sink) {
                Ok(0) => break,
                Ok(_) => continue,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        let _ = tx.send(());
    });
    let _ = rx.await;
}

fn termination_signals() -> std::io::Result<impl std::future::Future<Output = ()>> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    let mut hup = signal(SignalKind::hangup())?;
    Ok(async move {
        tokio::select! {
            _ = term.recv() => {}
            _ = int.recv() => {}
            _ = hup.recv() => {}
        }
    })
}

#[tokio::test]
async fn p55_signal_is_queued_before_wait_is_polled() {
    // Signal only this test executable, never a running Ferry process.
    let stop = termination_signals().unwrap();
    // SAFETY: raise takes a valid Unix signal and no pointers.
    assert_eq!(unsafe { libc::raise(libc::SIGHUP) }, 0);
    tokio::time::timeout(std::time::Duration::from_secs(2), stop).await.unwrap();
}
