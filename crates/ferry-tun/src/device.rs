//! The packet device under the stack. The real one is a macOS utun; tests use
//! an in-memory one.

use std::future::Future;
use std::io;

/// A layer-3 device: whole IP packets in, whole IP packets out.
pub trait PacketDevice: Send + Sync + 'static {
    /// Waits for the next packet from the host and copies it into `buf`.
    fn recv(&self, buf: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send;

    /// Takes a packet only if one is ready right now.
    fn try_recv(&self, buf: &mut [u8]) -> io::Result<Option<usize>>;

    /// Hands one packet to the host. Never waits: if the device queue is full
    /// the packet is dropped, as on any network.
    fn send(&self, packet: &[u8]) -> io::Result<()>;
}

#[cfg(target_os = "macos")]
pub use utun::Utun;

#[cfg(target_os = "macos")]
mod utun {
    use std::io;
    use std::mem;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

    use tokio::io::unix::AsyncFd;
    use tokio::io::Interest;

    use super::PacketDevice;

    const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control";
    /// utun prefixes every packet with the address family as a 4-byte
    /// big-endian integer.
    const HEADER_V4: [u8; 4] = [0, 0, 0, libc::AF_INET as u8];
    const HEADER_V6: [u8; 4] = [0, 0, 0, libc::AF_INET6 as u8];

    pub struct Utun {
        fd: AsyncFd<OwnedFd>,
        name: String,
    }

    fn cvt(ret: libc::c_int) -> io::Result<libc::c_int> {
        if ret < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(ret)
        }
    }

    impl Utun {
        /// Creates the next free utun device. Needs root.
        pub fn create() -> io::Result<Utun> {
            // SAFETY: plain libc calls on a descriptor we own; every struct is
            // zero-initialised and sized by `mem::size_of`.
            unsafe {
                let raw = cvt(libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL))?;
                let fd = OwnedFd::from_raw_fd(raw);

                let mut info: libc::ctl_info = mem::zeroed();
                for (dst, src) in info.ctl_name.iter_mut().zip(UTUN_CONTROL_NAME) {
                    *dst = *src as libc::c_char;
                }
                cvt(libc::ioctl(raw, libc::CTLIOCGINFO, &mut info))?;

                let mut addr: libc::sockaddr_ctl = mem::zeroed();
                addr.sc_len = mem::size_of::<libc::sockaddr_ctl>() as u8;
                addr.sc_family = libc::AF_SYSTEM as u8;
                addr.ss_sysaddr = libc::AF_SYS_CONTROL as u16;
                addr.sc_id = info.ctl_id;
                addr.sc_unit = 0; // let the kernel pick the unit number
                cvt(libc::connect(
                    raw,
                    &addr as *const libc::sockaddr_ctl as *const libc::sockaddr,
                    mem::size_of::<libc::sockaddr_ctl>() as libc::socklen_t,
                ))
                .map_err(|e| {
                    if e.kind() == io::ErrorKind::PermissionDenied {
                        io::Error::new(io::ErrorKind::PermissionDenied, "creating a utun device needs root")
                    } else {
                        e
                    }
                })?;

                let mut name = [0u8; libc::IFNAMSIZ];
                let mut len = name.len() as libc::socklen_t;
                cvt(libc::getsockopt(
                    raw,
                    libc::SYSPROTO_CONTROL,
                    libc::UTUN_OPT_IFNAME,
                    name.as_mut_ptr() as *mut libc::c_void,
                    &mut len,
                ))?;
                let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
                let name = String::from_utf8_lossy(&name[..end]).into_owned();

                let flags = cvt(libc::fcntl(raw, libc::F_GETFL))?;
                cvt(libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK))?;
                cvt(libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC))?;

                // The OwnedFd lives inside the AsyncFd and is never swapped,
                // so the registered descriptor stays valid for its lifetime.
                let fd = AsyncFd::register_with_interest(fd, Interest::READABLE).map_err(io::Error::from)?;
                Ok(Utun { fd, name })
            }
        }

        pub fn name(&self) -> &str {
            &self.name
        }

        fn read_raw(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
            let mut header = [0u8; 4];
            let iov = [
                libc::iovec { iov_base: header.as_mut_ptr() as *mut libc::c_void, iov_len: header.len() },
                libc::iovec { iov_base: buf.as_mut_ptr() as *mut libc::c_void, iov_len: buf.len() },
            ];
            // SAFETY: both iovecs point at live buffers of the stated lengths.
            let n = unsafe { libc::readv(fd, iov.as_ptr(), 2) };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok((n as usize).saturating_sub(header.len()))
        }
    }

    impl PacketDevice for Utun {
        async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
            loop {
                let mut guard = self.fd.readable().await?;
                match guard.try_io(|fd| Self::read_raw(fd.as_raw_fd(), buf)) {
                    Ok(result) => return result,
                    Err(_would_block) => continue,
                }
            }
        }

        fn try_recv(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
            match Self::read_raw(self.fd.as_raw_fd(), buf) {
                Ok(n) => Ok(Some(n)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
                Err(e) => Err(e),
            }
        }

        fn send(&self, packet: &[u8]) -> io::Result<()> {
            let header = match packet.first().map(|b| b >> 4) {
                Some(4) => HEADER_V4,
                Some(6) => HEADER_V6,
                _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, "not an IP packet")),
            };
            let iov = [
                libc::iovec { iov_base: header.as_ptr() as *mut libc::c_void, iov_len: header.len() },
                libc::iovec { iov_base: packet.as_ptr() as *mut libc::c_void, iov_len: packet.len() },
            ];
            // SAFETY: both iovecs point at live buffers of the stated lengths;
            // writev does not write through them.
            let n = unsafe { libc::writev(self.fd.as_raw_fd(), iov.as_ptr(), 2) };
            if n < 0 {
                let err = io::Error::last_os_error();
                // A full device queue is ordinary packet loss, not a failure.
                return match err.raw_os_error() {
                    Some(libc::ENOBUFS) | Some(libc::EAGAIN) => Ok(()),
                    _ => Err(err),
                };
            }
            Ok(())
        }
    }
}
