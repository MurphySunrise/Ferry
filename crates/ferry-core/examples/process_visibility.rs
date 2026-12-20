//! What this process may learn about other processes, and what the
//! program lookup (`ferry_core::process`) answers as a result (P5 item 07).
//!
//! Prints, for this process, a child of the same user and pid 1 (launchd,
//! owned by root): whether `proc_pidinfo(PROC_PIDTBSDINFO)`, `proc_pidpath`
//! and `proc_name` answer, and with which error; whether the socket tables
//! (`net.inet.{tcp,udp}.pcblist_n`) can be read; and what
//! `process::identify` says about a UDP socket of this process and one of
//! the child. Only sockets this example creates are looked up.
//!
//! `cargo run -p ferry-core --example process_visibility`
//!
//! Under a restricted sandbox (the condition that makes the four
//! cross-process tests take their "cannot see" branch):
//!
//! ```sh
//! printf '(version 1)(allow default)(deny process-info*)(allow process-info* (target self))' > /tmp/p.sb
//! sandbox-exec -f /tmp/p.sb <target>/debug/examples/process_visibility
//! ```
//!
//! Changes nothing on the system; the child exits when this does.

#[cfg(target_os = "macos")]
fn main() {
    use std::io::{BufRead, BufReader, Write};
    use std::net::{SocketAddr, UdpSocket};

    use ferry_common::Network;
    use ferry_core::process::{identify, Query};

    if std::env::args().nth(1).as_deref() == Some("hold") {
        // The child: a UDP socket on loopback, its address on stdout, then
        // wait until the parent closes stdin.
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        println!("{}", socket.local_addr().unwrap());
        std::io::stdout().flush().unwrap();
        let _ = std::io::stdin().read_line(&mut String::new());
        return;
    }

    fn errno() -> String {
        let e = std::io::Error::last_os_error();
        format!("errno {} ({e})", e.raw_os_error().unwrap_or(0))
    }

    fn probe(label: &str, pid: i32) {
        // SAFETY: a zeroed proc_bsdinfo is a valid value of this C struct,
        // writable for its size; the buffers below are writable for their length.
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        let n = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, (&mut info as *mut libc::proc_bsdinfo).cast(), size) };
        let bsd = if n == size { format!("ok (uid {})", info.pbi_uid) } else { format!("failed, {}", errno()) };
        let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
        let path = if n > 0 { format!("ok ({})", String::from_utf8_lossy(&buf[..n as usize])) } else { format!("failed, {}", errno()) };
        let mut short = [0u8; 256];
        let n = unsafe { libc::proc_name(pid, short.as_mut_ptr().cast(), short.len() as u32) };
        let name = if n > 0 { format!("ok ({})", String::from_utf8_lossy(&short[..n as usize])) } else { format!("failed, {}", errno()) };
        println!("{label} pid {pid}:\n  proc_pidinfo(BSDINFO) {bsd}\n  proc_pidpath          {path}\n  proc_name             {name}");
    }

    fn table(name: &std::ffi::CStr) -> String {
        let mut len: libc::size_t = 0;
        // SAFETY: a null buffer asks only for the size.
        let rc = unsafe { libc::sysctlbyname(name.as_ptr(), std::ptr::null_mut(), &mut len, std::ptr::null_mut(), 0) };
        if rc == 0 {
            format!("readable ({len} bytes)")
        } else {
            format!("not readable, {}", errno())
        }
    }

    let mut version = [0u8; 64];
    let mut len = version.len();
    // SAFETY: `version` is writable for `len` bytes.
    unsafe { libc::sysctlbyname(c"kern.osproductversion".as_ptr(), version.as_mut_ptr().cast(), &mut len, std::ptr::null_mut(), 0) };
    // SAFETY: no preconditions.
    let euid = unsafe { libc::geteuid() };
    println!("macOS {}, euid {euid}", String::from_utf8_lossy(&version[..len.saturating_sub(1)]));
    println!("net.inet.tcp.pcblist_n: {}", table(c"net.inet.tcp.pcblist_n"));
    println!("net.inet.udp.pcblist_n: {}", table(c"net.inet.udp.pcblist_n"));

    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("hold")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("start the child");
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
    let theirs: SocketAddr = line.trim().parse().unwrap();

    probe("this process", std::process::id() as i32);
    probe("child (same user)", child.id() as i32);
    probe("launchd (root)", 1);

    let mine = UdpSocket::bind("127.0.0.1:0").unwrap();
    let ask = |what: &str, at: SocketAddr| {
        println!("identify {what} {at}: {:?}", identify(&Query { network: Network::Udp, local: at, remote: None }));
    };
    ask("own socket", mine.local_addr().unwrap());
    ask("child's socket", theirs);
    drop(child.stdin.take());
    let _ = child.wait();
}

#[cfg(not(target_os = "macos"))]
fn main() {
    println!("macOS only: elsewhere the program lookup always answers Unknown");
}
