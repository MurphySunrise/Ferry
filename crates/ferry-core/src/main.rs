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
  ferry sysproxy clear --port <端口>                系统代理若仍指向本机这个端口，就把它关掉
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
                clear_sysproxy(port)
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
/// that points at a port nobody listens on cuts off every browser. Leaves the
/// setting alone when it points anywhere else. Prints `cleared` or `not-ours`.
fn clear_sysproxy(port: u16) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("无法启动运行时：{e}"))?;
    runtime.block_on(async {
        if sysproxy::points_at(port).await {
            sysproxy::disable().await.map_err(|e| format!("{e:#}"))?;
            println!("cleared");
        } else {
            println!("not-ours");
        }
        Ok(())
    })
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

fn run(dir: PathBuf, api_addr: String, exit_with_parent: bool, owner_uid: Option<u32>) -> Result<(), String> {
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

        let logs = LogBus::new();
        logs.install();
        let core = Core::start(dir, logs, owner_uid).await.map_err(|e| format!("启动失败：{e:#}"))?;
        tracing::info!("控制接口已监听 {api_addr}");
        if open_files > 0 && open_files < 4096 {
            tracing::warn!("系统只允许同时打开 {open_files} 个文件，并发连接多时可能不够");
        }
        let server = api::serve(core.clone(), listener);

        if exit_with_parent {
            tokio::select! {
                _ = wait_for_signal() => {}
                _ = parent_gone() => tracing::info!("启动内核的界面已经不在了"),
            }
        } else {
            wait_for_signal().await;
        }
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

async fn wait_for_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
    let mut int = signal(SignalKind::interrupt()).expect("SIGINT handler");
    let mut hup = signal(SignalKind::hangup()).expect("SIGHUP handler");
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
        _ = hup.recv() => {}
    }
}
