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
//!
//! IPv6 is captured only when asked for ([`TunOptions::ipv6`]); see
//! [`Ipv6Mode`] for what happens to IPv6 traffic either way.
//!
//! The one exception is strict mode ([`TunOptions::strict`]), pf rules that
//! steer selected traffic into the tunnel when it would go round it: only
//! [`TunHandle::shutdown`] and [`strict_clear`] remove those. What is
//! steered is a scope the caller sets ([`StrictScope`]); whether the rules
//! are really in effect is asked of pf ([`TunHandle::strict_status`]).

pub mod device;
mod packet;
mod stack;
mod strict;
mod sys;

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ferry_common::{net, InboundHandler};
use ferry_dns::Dns;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub use strict::{
    strict_active, strict_clear, strict_loaded, Cleanup, Leftover, SteerProto, SteerSocket, SteerTarget, StrictScope,
    StrictStatus,
};
pub use sys::{CommandRunner, SystemRunner, TunCheck};

/// The IPv6 range the device takes when IPv6 is captured and neither
/// [`TunOptions::address6`] nor the DNS layer names one.
pub const DEFAULT_ADDRESS6: &str = "fdfe:dcba:9876::/64";

/// What TUN mode does with IPv6 packets.
///
/// Four different things are easily called "IPv6 off", and they are kept
/// apart here and in the DNS layer's policy (`ferry_dns::Ipv6Policy`):
///
/// 1. not answering AAAA questions (the DNS layer; says nothing about
///    packets),
/// 2. letting IPv6 go out directly,
/// 3. taking IPv6 into the tunnel,
/// 4. stopping IPv6 from leaving.
///
/// | DNS policy              | TUN         | AAAA answers | IPv6 packets |
/// |-------------------------|-------------|--------------|--------------|
/// | `proxy`                 | `Capture`   | fake (with an IPv6 fake range) or empty | enter the tunnel and follow the rules like IPv4 |
/// | `direct`                | `Capture`   | real         | enter the tunnel; the core sends them out directly |
/// | `suppress-aaaa` (old name `disabled`) | `Untouched` | empty | not captured: whatever is sent to an IPv6 address leaves through the physical interface, past Ferry |
/// | `block`                 | `Block`     | empty        | enter the tunnel and are refused there; nothing is dialled |
///
/// With `Untouched` nothing is added for IPv6: no address, no route. IPv6
/// traffic that happens anyway (an address literal, an address cached from
/// before TUN mode, an application with its own resolver such as DNS over
/// HTTPS) leaves through the physical interface directly, past Ferry and
/// its rules. Only the DNS layer's empty AAAA answers keep ordinary
/// applications off IPv6; that is not "IPv6 disabled", and is not called
/// so. To make sure no IPv6 traffic goes out past Ferry, use `Block` (or
/// `Capture` and let the core decide).
///
/// What neither `Capture` nor `Block` reaches, because the split routes do
/// not: link-local and multicast destinations (their routes are per
/// interface and more specific), sockets an application bound to an
/// interface itself (`IPV6_BOUND_IF`, which root processes and some system
/// services use), another VPN's more specific routes, anything sent
/// before the tunnel is up or after it stopped, and Ferry's own sockets
/// (pinned to the physical interface on purpose: a proxy server or DNS
/// server the profile gives as an IPv6 address is still connected to). Nothing here changes the
/// system's own IPv6 settings (`networksetup -setv6off` is never run).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Ipv6Mode {
    /// Leave IPv6 alone: not captured, not blocked (the default, and the
    /// behaviour of earlier versions, where it was called `Disabled`).
    #[default]
    Untouched,
    /// Give the device an IPv6 address and, with
    /// [`auto_route`](TunOptions::auto_route), route `::/1` and `8000::/1`
    /// through it, so that IPv6 TCP and UDP reach the handler as IPv4 does.
    /// The routes are recorded and undone like the IPv4 ones; the address
    /// goes with the device. The system DNS setting stays the single IPv4
    /// address: the system resolver asks AAAA questions over it too, and
    /// queries to port 53 of any IPv6 address are answered as well.
    ///
    /// Ferry's own IPv6 sockets are kept out of the tunnel by the same pin
    /// as IPv4 ones (`IPV6_BOUND_IF`, through `ferry_common::net`), to the
    /// interface of the IPv4 default route. If that interface has no IPv6
    /// route, Ferry's own IPv6 connections fail instead of looping; [`start`]
    /// logs a warning then.
    Capture,
    /// Take IPv6 into the tunnel exactly as [`Capture`](Ipv6Mode::Capture)
    /// does (the same address, the same two routes, recorded and undone the
    /// same way) and refuse it there: a TCP connection attempt is answered
    /// with a reset, a UDP packet with an ICMPv6 "administratively
    /// prohibited" error, so applications fail at once instead of waiting.
    /// Nothing IPv6 reaches the handler, so nothing is dialled for it.
    /// Whether the routes are in place can be read back with
    /// [`TunHandle::verify`].
    Block,
}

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
    /// Strict mode: pf rules that steer into the TUN device IPv4 TCP and UDP
    /// traffic that would otherwise leave through a physical interface past
    /// the tunnel, which is what happens to a socket bound to that
    /// interface's address (WebRTC). Off by default.
    ///
    /// Only what [`strict_scope`](Self::strict_scope) names is steered: the
    /// sockets of selected programs and the destinations the user listed.
    /// With an empty scope nothing is steered and pf is not touched, so
    /// turning this on does nothing by itself; the scope is set here and
    /// kept up to date with [`TunHandle::strict_set_scope`]. Everything
    /// else on the machine, other firewall rules included, is left as it
    /// is. What is really in effect is reported by
    /// [`TunHandle::strict_status`].
    ///
    /// [`start`] fails if strict mode is asked for and cannot be set up
    /// (the main pf ruleset does not evaluate `com.apple/*`, the scope is
    /// unusable, or the rules do not take effect); it never starts with
    /// strict mode silently missing.
    ///
    /// The rules stay loaded if Ferry dies, pointing at a device that is
    /// gone, until TUN mode is started again with strict mode,
    /// [`TunHandle::shutdown`] is called on a handle, or [`strict_clear`]
    /// is.
    ///
    /// When false, [`start`] removes rules that an earlier run left behind.
    pub strict: bool,
    /// What strict mode steers from the start. Ignored unless `strict` is
    /// true. Empty by default.
    pub strict_scope: StrictScope,
    /// What happens to IPv6. [`Ipv6Mode::Untouched`] by default. Strict
    /// mode stays IPv4 only either way.
    pub ipv6: Ipv6Mode,
    /// IPv6 network of the device when IPv6 is captured, e.g.
    /// `fdfe:dcba:9876::/64`; the device takes its first host (`::1`).
    /// Use the DNS layer's IPv6 fake range. When `None`, that range
    /// (`Dns::fake_range6`) is used, and failing that [`DEFAULT_ADDRESS6`].
    /// Ignored when `ipv6` is `Untouched`.
    pub address6: Option<String>,
}

impl Default for TunOptions {
    fn default() -> Self {
        Self {
            address: "198.18.0.1/16".to_string(),
            mtu: 1500,
            auto_route: true,
            dns_hijack: true,
            state_dir: std::env::temp_dir().join("ferry"),
            strict: false,
            strict_scope: StrictScope::default(),
            ipv6: Ipv6Mode::Untouched,
            address6: None,
        }
    }
}

/// The device's IPv6 network for `opts`, or `None` when IPv6 is not
/// captured. Also returns warnings to log: a range that differs from the
/// DNS layer's IPv6 fake range, or one outside unique-local space.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn ipv6_device(opts: &TunOptions, dns_range: Option<(Ipv6Addr, u8)>) -> io::Result<(Option<sys::Ipv6Device>, Vec<String>)> {
    if opts.ipv6 == Ipv6Mode::Untouched {
        return Ok((None, Vec::new()));
    }
    let mut warnings = Vec::new();
    let (network, prefix) = match (opts.address6.as_deref().map(str::trim).filter(|a| !a.is_empty()), dns_range) {
        (Some(text), dns) => {
            let range = sys::parse_cidr6(text)?;
            if let Some((n, p)) = dns.filter(|dns| *dns != range) {
                warnings.push(format!(
                    "TUN IPv6 range {}/{} differs from the DNS IPv6 fake range {n}/{p}; fake IPv6 addresses reach the TUN only through the split routes",
                    range.0, range.1
                ));
            }
            range
        }
        (None, Some(range)) => range,
        (None, None) => sys::parse_cidr6(DEFAULT_ADDRESS6)?,
    };
    if network.segments()[0] & 0xfe00 != 0xfc00 {
        warnings.push(format!(
            "TUN IPv6 range {network}/{prefix} is not unique-local space (fc00::/7); real hosts in it become unreachable"
        ));
    }
    Ok((Some(sys::Ipv6Device { address: sys::first_host6(network), network, prefix }), warnings))
}

/// What to tell the user about Ferry's own IPv6 connections, given the
/// interface outgoing sockets are pinned to (that of the IPv4 default
/// route) and the one carrying the IPv6 default route. The pin is one
/// interface for both families, so Ferry's own IPv6 sockets can only leave
/// through `pinned`. Where that has no IPv6 route they fail; they never
/// loop into the tunnel.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn ipv6_pin_warning(pinned: &str, default6: Option<&str>) -> Option<String> {
    match default6 {
        None => Some(format!(
            "no IPv6 default route: IPv6 is captured, but Ferry's own IPv6 connections (direct IPv6, IPv6 proxy servers) cannot leave {pinned} and will fail"
        )),
        Some(interface) if interface != pinned => Some(format!(
            "IPv6 leaves this machine through {interface}, but Ferry's outgoing sockets are pinned to {pinned} (the IPv4 default route); Ferry's own IPv6 connections may fail"
        )),
        Some(_) => None,
    }
}

/// A running TUN. Dropping it stops the stack and undoes the host changes;
/// [`shutdown`](TunHandle::shutdown) does the same and reports errors.
///
/// Strict mode is the exception: only `shutdown` removes its rules. A handle
/// that is dropped, like a stack that failed, leaves them loaded until TUN
/// mode is started again or [`strict_clear`] is called.
pub struct TunHandle {
    name: String,
    cancel: CancellationToken,
    tasks: Vec<JoinHandle<()>>,
    system: Option<Arc<sys::System>>,
    /// Set if strict mode was asked for on this tunnel.
    strict: Option<Arc<strict::Strict>>,
    running: Arc<AtomicBool>,
    /// The device's IPv6 address, when IPv6 is captured.
    address6: Option<Ipv6Addr>,
    /// What this tunnel was started to do with IPv6.
    ipv6: Ipv6Mode,
}

impl TunHandle {
    /// The device name, e.g. `utun7`.
    pub fn device_name(&self) -> &str {
        &self.name
    }

    /// The device's own IPv6 address when IPv6 is taken into the tunnel
    /// ([`Ipv6Mode::Capture`], [`Ipv6Mode::Block`]), `None` otherwise.
    pub fn ipv6_address(&self) -> Option<Ipv6Addr> {
        self.address6
    }

    /// What this tunnel does with IPv6: the mode it was started with.
    /// Whether its IPv6 routes are still in place is what
    /// [`verify`](Self::verify) reads back.
    pub fn ipv6_mode(&self) -> Ipv6Mode {
        self.ipv6
    }

    /// False once the stack has stopped, whether it was told to or failed.
    /// After a failure the host changes have already been undone; the handle
    /// is then only good for dropping (or `shutdown`, which does nothing
    /// more), and TUN mode has to be started afresh.
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }

    /// Replaces what strict mode steers. Meant to be called often, with the
    /// selected programs' sockets as they are at the moment: pfctl runs only
    /// when the rules come out different from the ones loaded, and otherwise
    /// this costs one look at the interface list. When pfctl does run this
    /// blocks for as long as that takes, so call it from a blocking context.
    ///
    /// The status returned is as of the last look at pf (the last load, or
    /// the monitor's last check); [`strict_status`](Self::strict_status)
    /// asks pf now.
    ///
    /// Errors: strict mode is not on for this tunnel, the tunnel has
    /// stopped, a target names neither a destination nor a port (nothing is
    /// changed then), or the rules could not be loaded or did not take
    /// effect. In the last case nothing of them is left loaded and the
    /// reason is also in `strict_status().error`. A scope that worked
    /// before is not kept in that case: nothing is steered until a load
    /// succeeds, which is tried again by the next call that comes ten
    /// seconds or more later and by the monitor.
    pub fn strict_set_scope(&self, scope: StrictScope) -> io::Result<StrictStatus> {
        let Some(strict) = &self.strict else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "strict mode is not on for this tunnel (TunOptions::strict)",
            ));
        };
        if !self.is_running() {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "the tunnel has stopped"));
        }
        strict.set_scope(&scope)
    }

    /// Asks pf what is loaded and compares it with what the scope calls for.
    /// Runs pfctl (a few short commands, so call it from a blocking context)
    /// and changes nothing. If strict mode was not asked for on this tunnel,
    /// `requested` is false and so is everything else.
    pub fn strict_status(&self) -> StrictStatus {
        let Some(strict) = &self.strict else {
            return StrictStatus::default();
        };
        let mut status = strict.status();
        if !self.is_running() && status.error.is_none() {
            status.in_effect = false;
            status.error = Some("the tunnel has stopped; rules that are still loaded point at a device that is gone".to_string());
        }
        status
    }

    /// Reads back from the system whether the tunnel's host changes are in
    /// place: its split routes in the routing table on this device, and the
    /// taken-over service's DNS servers (see [`TunCheck`]). Changes nothing.
    /// Runs `netstat` and `networksetup` (a few short commands, so call it
    /// from a blocking context). Errors when the tunnel has stopped or a
    /// read fails.
    pub fn verify(&self) -> io::Result<TunCheck> {
        if !self.is_running() {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "the tunnel has stopped"));
        }
        match &self.system {
            Some(system) => system.verify(),
            None => Ok(TunCheck::default()),
        }
    }

    /// Removes the strict mode rules (and the pf states of the flows they
    /// steered, see [`strict_clear`]), restores routes and DNS, stops the
    /// stack (resetting open connections), and removes the interface pin from
    /// outgoing sockets. Afterwards the machine's traffic goes direct again.
    ///
    /// This also holds for a handle whose stack has already failed: to keep
    /// the strict mode rules in place until TUN mode is back, drop the handle
    /// instead.
    pub async fn shutdown(mut self) -> io::Result<()> {
        let (strict, system) = (self.strict.take(), self.system.take());
        let result = tokio::task::spawn_blocking(move || {
            // The steering goes first, while there is still a tunnel to
            // steer into. If it cannot be removed the rest is undone all the
            // same, and the record stays for `strict_clear`.
            let cleared = strict.map_or(Ok(()), |strict| {
                strict.clear().into_result().map(drop).map_err(|e| {
                    io::Error::new(e.kind(), format!("the strict mode rules could not be removed: {e}"))
                })
            });
            let restored = system.map_or(Ok(()), |system| system.rollback());
            cleared.and(restored)
        })
        .await
        .unwrap_or_else(|e| Err(io::Error::other(e)));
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
        if self.strict.take().is_some() {
            tracing::warn!("TUN handle dropped with strict mode on: its pf rules stay loaded until TUN mode is back");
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

/// Whether `error`, as returned by [`start`] or [`default_interface`], means
/// that the machine has no default route (it is offline, or the network is
/// not up yet). Nothing was changed in that case and starting again later
/// may well succeed.
pub fn is_no_default_route(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|inner| inner.is::<sys::NoDefaultRoute>())
}

/// Undoes whatever a previous run left behind (reads the state file in
/// `state_dir`). Safe to call always; does nothing when there is no file.
/// Restoring the DNS setting needs root, like [`start`].
///
/// Strict mode rules are not touched: see [`strict_active`] and
/// [`strict_clear`].
pub fn recover(state_dir: &Path) -> io::Result<()> {
    sys::recover_with(&SystemRunner, state_dir)
}

/// Runs the stack to its end and cleans up after it. If the stack stops for
/// any reason other than being told to (the device failed, or the task
/// panicked), the routes and the DNS takeover point at something that no
/// longer answers and would cut the whole machine off, so they are undone
/// here, right away. In every case the monitor is stopped as well and
/// `running` turns false.
async fn supervise<F>(
    stack: F,
    monitor: JoinHandle<()>,
    system: Arc<sys::System>,
    cancel: CancellationToken,
    running: Arc<AtomicBool>,
) where
    F: std::future::Future<Output = io::Result<()>> + Send + 'static,
{
    // A task of its own, so that a panic comes back here as an error.
    let failure = match tokio::spawn(stack).await {
        Ok(Ok(())) => None,
        Ok(Err(e)) => Some(e.to_string()),
        Err(e) if e.is_panic() => Some("the stack task panicked".to_string()),
        Err(e) => Some(e.to_string()),
    };
    running.store(false, Ordering::Relaxed);
    // The monitor must be gone before the pin is removed, or it would put it back.
    cancel.cancel();
    let _ = monitor.await;
    if let Some(reason) = failure {
        tracing::error!("TUN stack stopped: {reason}; restoring the network");
        let undone = tokio::task::spawn_blocking(move || system.rollback())
            .await
            .unwrap_or_else(|e| Err(io::Error::other(e)));
        if let Err(e) = undone {
            tracing::error!("could not undo TUN network changes: {e}");
        }
        net::set_outbound_interface(None);
    }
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
    let (ipv6, warnings) = ipv6_device(&opts, dns.fake_range6())?;
    if ipv6.is_some() && opts.mtu < 1280 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "TUN MTU must be at least 1280 when IPv6 is captured"));
    }
    for warning in warnings {
        tracing::warn!("{warning}");
    }

    // If this fails the record stays on disk; `System::install` takes it
    // over, so what was there before Ferry is still restored at shutdown.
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
    // Only where IPv6 is carried: under `Block` Ferry makes no IPv6
    // connection for anyone, so how its own would leave does not matter.
    if ipv6.is_some() && opts.ipv6 == Ipv6Mode::Capture {
        let r = runner.clone();
        let default6 = tokio::task::spawn_blocking(move || sys::default_interface_name6(&*r)).await;
        let default6 = match default6 {
            Ok(Ok(default6)) => default6,
            _ => None,
        };
        if let Some(warning) = ipv6_pin_warning(&interface, default6.as_deref()) {
            tracing::warn!("{warning}");
        }
    }
    let setup = async {
        let device = Arc::new(device::Utun::create()?);
        let name = device.name().to_string();
        let system =
            Arc::new(sys::System::new(runner.clone(), &opts.state_dir, &name, dns_address).with_ipv6(ipv6));
        let (r, n, s, i) = (runner.clone(), name.clone(), system.clone(), interface.clone());
        let (mtu, auto_route) = (opts.mtu, opts.auto_route);
        tokio::task::spawn_blocking(move || {
            sys::configure_device(&*r, &n, address, network, prefix, mtu)?;
            if let Some(v6) = &ipv6 {
                sys::configure_device6(&*r, &n, v6)?;
            }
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

    // Device and routes are up: now there is a tunnel for the strict mode
    // rules to steer into, and one to carry the traffic when the rules of a
    // crashed run come out.
    let strict = if opts.strict {
        let strict = Arc::new(strict::Strict::new(runner.clone(), &opts.state_dir, &name, address));
        let (applying, scope) = (strict.clone(), opts.strict_scope.clone());
        let applied = tokio::task::spawn_blocking(move || applying.start(&scope).map(drop))
            .await
            .unwrap_or_else(|e| Err(io::Error::other(e)));
        if let Err(e) = applied {
            let undone = tokio::task::spawn_blocking(move || system.rollback()).await;
            if let Ok(Err(undo)) = undone {
                tracing::error!("could not undo TUN network changes: {undo}");
            }
            drop(device);
            net::set_outbound_interface(None);
            return Err(io::Error::new(e.kind(), format!("strict mode could not be applied: {e}")));
        }
        Some(strict)
    } else {
        let dir = opts.state_dir.clone();
        match tokio::task::spawn_blocking(move || strict_clear(&dir)).await {
            Ok(Cleanup::Nothing) | Err(_) => {}
            Ok(Cleanup::Done { .. }) => tracing::info!("removed the strict mode rules of an earlier run"),
            Ok(unfinished) => tracing::warn!("could not remove the strict mode rules of an earlier run: {unfinished}"),
        }
        None
    };
    tracing::info!(
        device = %name, %address, address6 = ?ipv6.map(|v6| v6.address), ipv6 = ?opts.ipv6, via = %interface,
        auto_route = opts.auto_route, strict = opts.strict,
        "TUN started"
    );

    let cancel = CancellationToken::new();
    let cfg = stack::StackConfig {
        address,
        prefix,
        address6: ipv6.map(|v6| (v6.address, v6.prefix)),
        block6: opts.ipv6 == Ipv6Mode::Block,
        mtu: opts.mtu as usize,
        dns_hijack: opts.dns_hijack,
        udp_idle: Duration::from_secs(60),
        linger: Duration::from_secs(30),
        // Strict mode's cleanup needs to know which flows were steered.
        observer: strict.clone().map(|strict| strict as Arc<dyn stack::FlowObserver>),
    };
    let running = Arc::new(AtomicBool::new(true));
    let monitor_task = tokio::spawn(monitor::run(system.clone(), strict.clone(), runner, cancel.clone()));
    let stack_task = tokio::spawn(supervise(
        stack::run(device, cfg, handler, dns, cancel.clone()),
        monitor_task,
        system.clone(),
        cancel.clone(),
        running.clone(),
    ));

    Ok(TunHandle {
        name,
        cancel,
        tasks: vec![stack_task],
        system: Some(system),
        strict,
        running,
        address6: ipv6.map(|v6| v6.address),
        ipv6: opts.ipv6,
    })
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
/// outgoing sockets (and the DNS takeover) when it does. When IPv6 is
/// captured it also puts back the device's IPv6 address and the IPv6 split
/// routes if they have gone. Strict mode's rules
/// name the physical interfaces, their addresses and the networks the
/// machine is connected to, so they are brought up to date at the same time,
/// and pf is asked whether it still holds them and acts on them: on every
/// network change and at least every [`FALLBACK_INTERVAL`], which is also
/// what catches a wake from sleep and somebody else's change to pf.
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

    use crate::strict::{Check, Strict};
    use crate::sys::{self, CommandRunner, System};

    /// Checked this often even without a routing event, in case one was missed.
    const FALLBACK_INTERVAL: Duration = Duration::from_secs(30);
    /// Routing changes come in bursts; wait for them to settle.
    const SETTLE: Duration = Duration::from_secs(1);
    /// New steered flows are written to the strict mode record this long
    /// after the first of them was seen, so that a burst makes one write and
    /// the record is written at most this often.
    const FLOW_RECORD_DELAY: Duration = Duration::from_secs(2);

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

    pub(super) fn refresh(runner: &dyn CommandRunner, system: &System, strict: Option<&Strict>) {
        if let Some(strict) = strict {
            match strict.check() {
                Check::Fine => {}
                Check::Updated => tracing::info!("interfaces or connected networks changed; strict mode rules loaded again"),
                Check::Repaired(why) => tracing::warn!("strict mode was not in effect ({why}); it has been put back"),
                Check::Failing { why, news: true } => tracing::warn!("strict mode is not in effect: {why}"),
                Check::Failing { why, news: false } => tracing::debug!("strict mode is still not in effect: {why}"),
            }
        }
        // The routes point at the tunnel, not at the physical interface, so
        // this is done even while offline.
        reapply_ipv6(system);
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

    /// See [`System::reapply_ipv6`].
    pub(super) fn reapply_ipv6(system: &System) {
        match system.reapply_ipv6() {
            Ok(repaired) if !repaired.is_empty() => {
                tracing::warn!("TUN IPv6 setup had gone and was put back: {}", repaired.join(", "))
            }
            Ok(_) => {}
            Err(e) => tracing::warn!("could not check the TUN IPv6 setup: {e}"),
        }
    }

    /// Keeps the strict mode record's list of steered flows up to date.
    /// The stack only notes them in memory; the file is written here.
    pub(super) async fn record_flows(strict: Arc<Strict>, cancel: CancellationToken) {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => return,
                _ = strict.flow_seen() => {}
            }
            tokio::select! {
                _ = cancel.cancelled() => return,
                _ = tokio::time::sleep(FLOW_RECORD_DELAY) => {}
            }
            let strict = strict.clone();
            let _ = tokio::task::spawn_blocking(move || strict.record_flows()).await;
        }
    }

    pub(super) async fn run(
        system: Arc<System>,
        strict: Option<Arc<Strict>>,
        runner: Arc<dyn CommandRunner>,
        cancel: CancellationToken,
    ) {
        match strict.clone() {
            Some(recorded) => {
                tokio::join!(watch(system, strict, runner, cancel.clone()), record_flows(recorded, cancel));
            }
            None => watch(system, strict, runner, cancel).await,
        }
    }

    async fn watch(
        system: Arc<System>,
        strict: Option<Arc<Strict>>,
        runner: Arc<dyn CommandRunner>,
        cancel: CancellationToken,
    ) {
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
            let (r, s, k) = (runner.clone(), system.clone(), strict.clone());
            let _ = tokio::task::spawn_blocking(move || refresh(&*r, &s, k.as_deref())).await;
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

    /// What `start` hands to `supervise`, with a fake stack and fake commands.
    async fn supervised(
        tag: &str,
        stack: impl std::future::Future<Output = io::Result<()>> + Send + 'static,
    ) -> (Arc<sys::tests::FakeRunner>, CancellationToken, Arc<AtomicBool>, bool) {
        let dir = sys::tests::temp_dir(tag);
        let runner = sys::tests::runner_with_wifi();
        let system = Arc::new(sys::System::new(runner.clone(), &dir, "utun7", Ipv4Addr::new(198, 18, 0, 2)));
        system.install("en0").unwrap();
        runner.take_log();
        let cancel = CancellationToken::new();
        let running = Arc::new(AtomicBool::new(true));
        let monitor = {
            let cancel = cancel.clone();
            tokio::spawn(async move { cancel.cancelled().await })
        };
        tokio::time::timeout(
            Duration::from_secs(5),
            supervise(stack, monitor, system, cancel.clone(), running.clone()),
        )
        .await
        .expect("the supervisor (and with it the monitor) must finish");
        let state_left = dir.join(sys::STATE_FILE).exists();
        let _ = std::fs::remove_dir_all(&dir);
        (runner, cancel, running, state_left)
    }

    const UNDO: [&str; 4] = [
        "route -n delete -net 0.0.0.0/1 -interface utun7",
        "route -n delete -net 128.0.0.0/1 -interface utun7",
        "networksetup -getdnsservers Wi-Fi",
        "networksetup -setdnsservers Wi-Fi Empty",
    ];

    #[tokio::test]
    async fn a_failed_stack_undoes_the_host_changes() {
        let (runner, cancel, running, state_left) =
            supervised("stack-error", async { Err(io::Error::other("device gone")) }).await;
        assert_eq!(runner.take_log()[..4], UNDO);
        assert!(cancel.is_cancelled(), "the monitor is told to stop");
        assert!(!running.load(Ordering::Relaxed));
        assert!(!state_left);
    }

    #[tokio::test]
    async fn a_panicking_stack_undoes_the_host_changes() {
        let (runner, cancel, running, state_left) = supervised("stack-panic", async {
            if true {
                panic!("simulated stack bug (expected in this test)");
            }
            Ok(())
        })
        .await;
        assert_eq!(runner.take_log()[..4], UNDO);
        assert!(cancel.is_cancelled());
        assert!(!running.load(Ordering::Relaxed));
        assert!(!state_left);
    }

    #[tokio::test]
    async fn a_stack_that_was_told_to_stop_leaves_the_rollback_to_shutdown() {
        let (runner, cancel, running, state_left) = supervised("stack-stopped", async { Ok(()) }).await;
        assert!(runner.take_log().is_empty());
        assert!(cancel.is_cancelled());
        assert!(!running.load(Ordering::Relaxed));
        assert!(state_left);
    }

    #[test]
    fn ipv6_is_off_by_default() {
        let opts = TunOptions::default();
        assert_eq!((opts.ipv6, opts.address6.as_deref()), (Ipv6Mode::Untouched, None));
        let fake6 = Some(("fdfe:dcba:9876::".parse().unwrap(), 64));
        assert_eq!(ipv6_device(&opts, fake6).unwrap(), (None, vec![]));
        // An address alone does not switch it on.
        let opts = TunOptions { address6: Some("fd00::/64".into()), ..TunOptions::default() };
        assert_eq!(ipv6_device(&opts, None).unwrap(), (None, vec![]));
    }

    /// P5 item 06: what each mode asks of the routing table, through the
    /// same steps `start` takes (the device's IPv6 network from the
    /// options, then the install), with fake commands. `Untouched` asks for
    /// nothing IPv6; `Capture` and `Block` ask for the same two routes,
    /// which are undone the same way and can be read back.
    #[test]
    fn each_ipv6_mode_asks_for_its_routes() {
        const V6_ROUTES: [&str; 2] =
            ["route -n add -inet6 -net ::/1 -interface utun7", "route -n add -inet6 -net 8000::/1 -interface utun7"];
        for (mode, takes_ipv6) in [(Ipv6Mode::Untouched, false), (Ipv6Mode::Capture, true), (Ipv6Mode::Block, true)] {
            let opts = TunOptions { ipv6: mode, ..TunOptions::default() };
            let (device6, _) = ipv6_device(&opts, None).unwrap();
            assert_eq!(device6.is_some(), takes_ipv6, "{mode:?}");
            let dir = sys::tests::temp_dir(&format!("mode-{mode:?}"));
            let runner = sys::tests::runner_with_wifi();
            let system = sys::System::new(runner.clone(), &dir, "utun7", Ipv4Addr::new(198, 18, 0, 2)).with_ipv6(device6);
            system.install("en0").unwrap();
            let log = runner.take_log();
            let asked: Vec<&String> = log.iter().filter(|line| line.contains("inet6")).collect();
            if takes_ipv6 {
                assert_eq!(asked, V6_ROUTES.iter().collect::<Vec<_>>(), "{mode:?}");
                // And they can be read back: this is what the status rests on.
                runner.reply("ifconfig utun7 inet6", sys::tests::IFCONFIG6_OURS);
                runner.reply("netstat -rn -f inet", sys::tests::NETSTAT_OURS);
                runner.reply("netstat -rn -f inet6", sys::tests::NETSTAT6_OURS);
                let check = system.verify().unwrap();
                assert!(["::/1", "8000::/1"].iter().all(|r| check.routes_present.iter().any(|p| p == r)), "{mode:?}: {check:?}");
                // Gone from the table: reported as missing, not assumed.
                runner.reply("netstat -rn -f inet6", &sys::tests::NETSTAT6_OURS.replace("\n::/1 ", "\n::/2 "));
                assert_eq!(system.verify().unwrap().routes_missing, vec!["::/1"], "{mode:?}");
            } else {
                assert!(asked.is_empty(), "{mode:?} must not touch IPv6: {asked:?}");
            }
            // Nothing in any mode goes near the system's own IPv6 switch.
            assert!(!log.iter().any(|line| line.contains("setv6")), "{log:?}");
            system.rollback().unwrap();
            let undone = runner.take_log();
            assert_eq!(undone.iter().filter(|line| line.contains("delete -inet6")).count(), if takes_ipv6 { 2 } else { 0 }, "{mode:?}");
            assert!(!undone.iter().any(|line| line.contains("setv6")), "{undone:?}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn ipv6_device_range() {
        let capture = |address6: Option<&str>| TunOptions {
            ipv6: Ipv6Mode::Capture,
            address6: address6.map(str::to_string),
            ..TunOptions::default()
        };
        let range = |s: &str| -> (Ipv6Addr, u8) {
            let (n, p) = s.split_once('/').unwrap();
            (n.parse().unwrap(), p.parse().unwrap())
        };
        // The DNS layer's IPv6 fake range, when nothing else is said.
        let (v6, warnings) = ipv6_device(&capture(None), Some(range("fd12:3456::/48"))).unwrap();
        let v6 = v6.unwrap();
        assert_eq!((v6.address, v6.network, v6.prefix), ("fd12:3456::1".parse().unwrap(), range("fd12:3456::/48").0, 48));
        assert!(warnings.is_empty());
        // Failing that, the default.
        let (v6, _) = ipv6_device(&capture(None), None).unwrap();
        assert_eq!(v6.unwrap(), sys::tests::v6_device());
        // An explicit range wins; one that differs from the DNS range, or
        // lies outside unique-local space, is warned about.
        let (v6, warnings) = ipv6_device(&capture(Some("fdfe:dcba:9876::7/64")), Some(range("fdfe:dcba:9876::/64"))).unwrap();
        assert_eq!((v6.unwrap(), warnings.len()), (sys::tests::v6_device(), 0));
        let (_, warnings) = ipv6_device(&capture(Some("fd00:1::/64")), Some(range("fdfe:dcba:9876::/64"))).unwrap();
        assert!(warnings.len() == 1 && warnings[0].contains("differs"), "{warnings:?}");
        let (_, warnings) = ipv6_device(&capture(Some("2001:db8::/64")), None).unwrap();
        assert!(warnings.len() == 1 && warnings[0].contains("unique-local"), "{warnings:?}");
        // A range that cannot be used stops the start.
        for bad in ["fe80::/64", "fdfe::1", "::/64", "198.18.0.1/16"] {
            assert_eq!(ipv6_device(&capture(Some(bad)), None).unwrap_err().kind(), io::ErrorKind::InvalidInput, "{bad}");
        }
    }

    #[test]
    fn ipv6_pin_warnings() {
        assert_eq!(ipv6_pin_warning("en0", Some("en0")), None);
        assert!(ipv6_pin_warning("en0", None).unwrap().contains("no IPv6 default route"));
        assert!(ipv6_pin_warning("en0", Some("en7")).unwrap().contains("through en7"));
    }

    #[test]
    fn the_monitor_puts_ipv6_back_even_while_offline() {
        let dir = sys::tests::temp_dir("monitor6");
        let runner = sys::tests::runner_with_wifi();
        let system = sys::System::new(runner.clone(), &dir, "utun7", Ipv4Addr::new(198, 18, 0, 2))
            .with_ipv6(Some(sys::tests::v6_device()));
        system.install("en0").unwrap();
        // Offline (no IPv4 default route), so nothing is re-pinned; and
        // ::/1 has gone from the routing table.
        runner.reply("netstat -rn -f inet", "Routing tables\n\nInternet:\n");
        runner.reply("netstat -rn -f inet6", &sys::tests::NETSTAT6_OURS.replace("\n::/1 ", "\n::/2 "));
        runner.reply("ifconfig utun7 inet6", sys::tests::IFCONFIG6_OURS);
        runner.take_log();
        let pinned = net::outbound_interface();
        monitor::refresh(&*runner, &system, None);
        let log = runner.take_log();
        assert!(log.contains(&"route -n add -inet6 -net ::/1 -interface utun7".to_string()), "{log:?}");
        assert!(!log.iter().any(|l| l.contains("8000::/1")), "{log:?}");
        assert_eq!(net::outbound_interface(), pinned);
        system.rollback().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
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
