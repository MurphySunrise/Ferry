//! TUN mode for macOS.
//!
//! [`start`] creates a utun device, points the machine's traffic at it, and
//! runs a userspace network stack that turns the captured packets back into
//! TCP streams and UDP associations for an [`InboundHandler`]. DNS queries are
//! answered by `ferry-dns` with fake addresses, so the handler can recover the
//! domain a connection was meant for.
//!
//! Every change made to the host (routes, the system DNS setting) is recorded
//! in a state file before it is made and undone by [`TunHandle::shutdown`], by
//! dropping the handle, or after a crash by [`recover`].

pub mod device;
mod packet;
mod stack;
mod sys;

use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ferry_common::{net, InboundHandler};
use ferry_dns::Dns;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub use sys::{CommandRunner, SystemRunner};

#[derive(Clone, Debug)]
pub struct TunOptions {
    /// Network of the device, e.g. `198.18.0.1/16`. The device takes the first
    /// host address; the second is where system DNS is pointed. Use the same
    /// range as the fake-IP pool.
    pub address: String,
    pub mtu: u16,
    /// Install routes and take over system DNS.
    pub auto_route: bool,
    /// Answer every UDP packet to port 53 with `Dns::handle_query`.
    pub dns_hijack: bool,
    /// Directory for `tun-state.json`, the record used to undo host changes
    /// after a crash. Must be the same on every run.
    pub state_dir: PathBuf,
}

impl Default for TunOptions {
    fn default() -> Self {
        Self {
            address: "198.18.0.1/16".to_string(),
            mtu: 1500,
            auto_route: true,
            dns_hijack: true,
            state_dir: std::env::temp_dir().join("ferry"),
        }
    }
}

/// A running TUN. Dropping it stops the stack and undoes the host changes;
/// [`shutdown`](TunHandle::shutdown) does the same and reports errors.
pub struct TunHandle {
    name: String,
    cancel: CancellationToken,
    tasks: Vec<JoinHandle<()>>,
    system: Option<Arc<sys::System>>,
}

impl TunHandle {
    /// The device name, e.g. `utun7`.
    pub fn device_name(&self) -> &str {
        &self.name
    }

    /// Restores routes and DNS, stops the stack (resetting open connections),
    /// and removes the interface pin from outgoing sockets.
    pub async fn shutdown(mut self) -> io::Result<()> {
        let result = match self.system.take() {
            Some(system) => tokio::task::spawn_blocking(move || system.rollback())
                .await
                .unwrap_or_else(|e| Err(io::Error::other(e))),
            None => Ok(()),
        };
        self.cancel.cancel();
        for task in self.tasks.drain(..) {
            let _ = task.await;
        }
        net::set_outbound_interface(None);
        result
    }
}

impl Drop for TunHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(system) = self.system.take() {
            if let Err(e) = system.rollback() {
                tracing::error!("could not undo TUN network changes: {e}");
            }
            net::set_outbound_interface(None);
        }
    }
}

/// Name and index of the interface that currently carries the default route
/// (e.g. `en0`).
pub fn default_interface() -> io::Result<(String, u32)> {
    let name = sys::default_interface_name(&SystemRunner)?;
    let index = sys::interface_index(&name)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("interface {name} has no index")))?;
    Ok((name, index))
}

/// Undoes whatever a previous run left behind (reads the state file in
/// `state_dir`). Safe to call always; does nothing when there is no file.
/// Restoring the DNS setting needs root, like [`start`].
pub fn recover(state_dir: &Path) -> io::Result<()> {
    sys::recover_with(&SystemRunner, state_dir)
}

/// Starts TUN mode. Returns `PermissionDenied` when not running as root.
#[cfg(target_os = "macos")]
pub async fn start(
    opts: TunOptions,
    handler: Arc<dyn InboundHandler>,
    dns: Arc<Dns>,
) -> io::Result<TunHandle> {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "TUN mode needs root: install the Ferry service, or run the core with sudo",
        ));
    }
    let (network, prefix) = sys::parse_cidr(&opts.address)?;
    let address = Ipv4Addr::from(u32::from(network) + 1);
    let dns_address = Ipv4Addr::from(u32::from(network) + 2);
    if opts.mtu < 576 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "TUN MTU must be at least 576"));
    }

    let state_dir = opts.state_dir.clone();
    let recovered = tokio::task::spawn_blocking(move || recover(&state_dir)).await;
    if let Ok(Err(e)) = recovered {
        tracing::warn!("could not undo the previous run's network changes: {e}");
    }

    // Pin outgoing sockets to the physical interface before any route points
    // at the TUN, so Ferry never captures its own traffic.
    let (interface, index) = tokio::task::spawn_blocking(default_interface)
        .await
        .unwrap_or_else(|e| Err(io::Error::other(e)))?;
    net::set_outbound_interface(Some(index));

    let runner: Arc<dyn CommandRunner> = Arc::new(SystemRunner);
    let setup = async {
        let device = Arc::new(device::Utun::create()?);
        let name = device.name().to_string();
        let system = Arc::new(sys::System::new(runner.clone(), &opts.state_dir, &name, dns_address));
        let (r, n, s, i) = (runner.clone(), name.clone(), system.clone(), interface.clone());
        let (mtu, auto_route) = (opts.mtu, opts.auto_route);
        tokio::task::spawn_blocking(move || {
            sys::configure_device(&*r, &n, address, network, prefix, mtu)?;
            if auto_route {
                s.install(&i)?;
            } else {
                s.interface_changed(&i)?;
            }
            Ok::<_, io::Error>(())
        })
        .await
        .unwrap_or_else(|e| Err(io::Error::other(e)))?;
        Ok::<_, io::Error>((device, name, system))
    };
    let (device, name, system) = match setup.await {
        Ok(v) => v,
        Err(e) => {
            net::set_outbound_interface(None);
            return Err(e);
        }
    };
    tracing::info!(device = %name, %address, via = %interface, auto_route = opts.auto_route, "TUN started");

    let cancel = CancellationToken::new();
    let cfg = stack::StackConfig {
        address,
        prefix,
        mtu: opts.mtu as usize,
        dns_hijack: opts.dns_hijack,
        udp_idle: Duration::from_secs(60),
    };
    let stack_task = {
        let (cancel, system) = (cancel.clone(), system.clone());
        tokio::spawn(async move {
            if let Err(e) = stack::run(device, cfg, handler, dns, cancel).await {
                // The device is gone; routes that point at it would black-hole
                // the whole machine, so take them out right away.
                tracing::error!("TUN stack stopped: {e}; restoring the network");
                let _ = tokio::task::spawn_blocking(move || system.rollback()).await;
                net::set_outbound_interface(None);
            }
        })
    };
    let monitor_task = tokio::spawn(monitor::run(system.clone(), runner, cancel.clone()));

    Ok(TunHandle { name, cancel, tasks: vec![stack_task, monitor_task], system: Some(system) })
}

#[cfg(not(target_os = "macos"))]
pub async fn start(
    _opts: TunOptions,
    _handler: Arc<dyn InboundHandler>,
    _dns: Arc<Dns>,
) -> io::Result<TunHandle> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "TUN mode is only implemented for macOS"))
}

/// Watches for the default route moving to another interface and re-pins
/// outgoing sockets (and the DNS takeover) when it does.
#[cfg(target_os = "macos")]
mod monitor {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::sync::Arc;
    use std::time::Duration;

    use ferry_common::net;
    use tokio::io::unix::AsyncFd;
    use tokio::io::Interest;
    use tokio_util::sync::CancellationToken;

    use crate::sys::{self, CommandRunner, System};

    /// Checked this often even without a routing event, in case one was missed.
    const FALLBACK_INTERVAL: Duration = Duration::from_secs(30);
    /// Routing changes come in bursts; wait for them to settle.
    const SETTLE: Duration = Duration::from_secs(1);

    fn open_route_socket() -> io::Result<AsyncFd<OwnedFd>> {
        // SAFETY: plain libc calls on a descriptor we own.
        unsafe {
            let raw = libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, libc::AF_UNSPEC);
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            let fd = OwnedFd::from_raw_fd(raw);
            let flags = libc::fcntl(raw, libc::F_GETFL);
            if flags < 0 || libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
                return Err(io::Error::last_os_error());
            }
            libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC);
            // The OwnedFd lives inside the AsyncFd and is never swapped.
            AsyncFd::register_with_interest(fd, Interest::READABLE).map_err(io::Error::from)
        }
    }

    #[cfg(test)]
    pub(super) fn open_route_socket_for_test() -> io::Result<()> {
        open_route_socket().map(drop)
    }

    /// Whether a routing message can mean the default route moved: interface
    /// and address events, and changes to network (not host) routes through a
    /// gateway. Neighbour-table chatter is ignored.
    pub(super) fn is_relevant(message: &[u8]) -> bool {
        if message.len() < 4 {
            return false;
        }
        match message[3] as libc::c_int {
            libc::RTM_IFINFO | libc::RTM_NEWADDR | libc::RTM_DELADDR => true,
            libc::RTM_ADD | libc::RTM_DELETE | libc::RTM_CHANGE => {
                // rt_msghdr: msglen u16, version u8, type u8, index u16, pad, flags i32 at offset 8.
                let Some(flags) = message.get(8..12) else { return false };
                let flags = i32::from_ne_bytes([flags[0], flags[1], flags[2], flags[3]]);
                flags & libc::RTF_GATEWAY != 0 && flags & libc::RTF_HOST == 0
            }
            _ => false,
        }
    }

    /// Waits until a relevant routing message arrives.
    async fn route_event(socket: &AsyncFd<OwnedFd>) -> io::Result<()> {
        let mut buf = [0u8; 2048];
        loop {
            let mut guard = socket.readable().await?;
            let mut relevant = false;
            loop {
                // SAFETY: `buf` is a live buffer of the stated length.
                let n = unsafe { libc::read(socket.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
                if n > 0 {
                    relevant |= is_relevant(&buf[..n as usize]);
                    continue;
                }
                if n == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    guard.clear_ready();
                    break;
                }
                if err.kind() != io::ErrorKind::Interrupted {
                    return Err(err);
                }
            }
            if relevant {
                return Ok(());
            }
        }
    }

    fn refresh(runner: &dyn CommandRunner, system: &System) {
        // Offline: keep the old pin; the next event brings us back here.
        let Ok(name) = sys::default_interface_name(runner) else { return };
        let Some(index) = sys::interface_index(&name) else { return };
        if net::outbound_interface() != Some(index) {
            tracing::info!(interface = %name, "default route moved; re-pinning outgoing sockets");
            net::set_outbound_interface(Some(index));
        }
        if let Err(e) = system.interface_changed(&name) {
            tracing::warn!("could not move the DNS takeover to {name}: {e}");
        }
    }

    pub(super) async fn run(system: Arc<System>, runner: Arc<dyn CommandRunner>, cancel: CancellationToken) {
        let socket = match open_route_socket() {
            Ok(s) => Some(s),
            Err(e) => {
                tracing::warn!("no routing socket ({e}); checking the default route on a timer only");
                None
            }
        };
        loop {
            let event = async {
                match &socket {
                    Some(s) => {
                        if route_event(s).await.is_err() {
                            tokio::time::sleep(FALLBACK_INTERVAL).await;
                        }
                    }
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                _ = cancel.cancelled() => return,
                _ = event => {
                    tokio::select! {
                        _ = cancel.cancelled() => return,
                        _ = tokio::time::sleep(SETTLE) => {}
                    }
                }
                _ = tokio::time::sleep(FALLBACK_INTERVAL) => {}
            }
            let (r, s) = (runner.clone(), system.clone());
            let _ = tokio::task::spawn_blocking(move || refresh(&*r, &s)).await;
        }
    }
}

#[cfg(test)]
mod stack_tests;

#[cfg(all(test, target_os = "macos"))]
mod host_tests {
    use super::*;

    fn route_message(kind: libc::c_int, flags: libc::c_int) -> Vec<u8> {
        let mut m = vec![0u8; 92];
        m[3] = kind as u8;
        m[8..12].copy_from_slice(&flags.to_ne_bytes());
        m
    }

    #[test]
    fn only_default_route_candidates_wake_the_monitor() {
        use monitor::is_relevant;
        let gateway = libc::RTF_UP | libc::RTF_GATEWAY | libc::RTF_STATIC;
        assert!(is_relevant(&route_message(libc::RTM_ADD, gateway)));
        assert!(is_relevant(&route_message(libc::RTM_DELETE, gateway)));
        assert!(is_relevant(&route_message(libc::RTM_CHANGE, gateway)));
        assert!(is_relevant(&route_message(libc::RTM_IFINFO, 0)));
        assert!(is_relevant(&route_message(libc::RTM_NEWADDR, 0)));
        assert!(is_relevant(&route_message(libc::RTM_DELADDR, 0)));
        // Neighbour entries and host routes come and go all the time.
        assert!(!is_relevant(&route_message(libc::RTM_ADD, libc::RTF_UP | libc::RTF_HOST | libc::RTF_LLINFO)));
        assert!(!is_relevant(&route_message(libc::RTM_ADD, gateway | libc::RTF_HOST)));
        assert!(!is_relevant(&route_message(libc::RTM_GET, gateway)));
        assert!(!is_relevant(&[0, 0, 5]));
        assert!(!is_relevant(&route_message(libc::RTM_ADD, gateway)[..10]));
    }

    #[tokio::test]
    async fn start_refuses_without_root() {
        struct Nobody;
        #[async_trait::async_trait]
        impl InboundHandler for Nobody {
            async fn handle_tcp(&self, _: ferry_common::BoxStream, _: ferry_common::Session) {}
            async fn handle_udp(&self, _: Box<dyn ferry_common::UdpAssociation>, _: ferry_common::Session) {}
        }
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            return; // never bring a real TUN up from the test suite
        }
        let dns = Dns::new(ferry_dns::DnsConfig::default()).unwrap();
        let err = start(TunOptions::default(), Arc::new(Nobody), dns).await.err().expect("must not start");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        // Nothing was pinned or changed on the way.
        assert_eq!(net::outbound_interface(), None);
    }

    /// Read-only look at this machine; run by hand:
    /// `cargo test -p ferry-tun -- --ignored --nocapture`
    #[tokio::test]
    #[ignore]
    async fn this_machine() {
        let (name, index) = default_interface().unwrap();
        println!("default interface: {name} (index {index})");
        let order = SystemRunner.run("/usr/sbin/networksetup", &["-listnetworkserviceorder"]).unwrap();
        let service = sys::parse_service_for_device(&order, &name);
        println!("network service: {service:?}");
        if let Some(service) = &service {
            let out = SystemRunner.run("/usr/sbin/networksetup", &["-getdnsservers", service]).unwrap();
            println!("manual DNS servers: {:?}", sys::parse_dns_servers(&out));
        }
        assert!(service.is_some());
        // The routing socket opens without root.
        monitor::open_route_socket_for_test().unwrap();
        // No leftovers from an earlier run in the default state directory.
        println!("state file present: {}", TunOptions::default().state_dir.join(sys::STATE_FILE).exists());
    }
}
