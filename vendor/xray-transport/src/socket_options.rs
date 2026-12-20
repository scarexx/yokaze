//! Xray-core's `streamSettings.sockopt`, applied to each socket an outbound
//! opens, as `applyOutboundSocketOptions` and Go's `net.Dialer` apply them.
//!
//! [`SocketOptionsProtector`] runs where Go's `Dialer.Control` runs: after
//! the platform's own protection and before the socket connects or sends. On
//! Linux and Android, and on Apple platforms, the options go on in Xray-core's
//! order for that platform. The first one that fails stops the rest and is
//! only reported, except binding to an interface, whose failure fails the
//! dial. TCP keepalive then follows Go's dialer: on after 45 seconds idle and
//! every 45 seconds unless the options say otherwise, whatever happened to the
//! options before it.

// Systems Xray-core sets no outbound socket option on compile only the parts
// every system shares.
#![cfg_attr(
    not(any(target_os = "linux", target_os = "android", target_vendor = "apple")),
    allow(dead_code)
)]

use std::{fmt, io, sync::Arc, time::Duration};

use crate::{SocketHandle, SocketProtector};

/// Default OS-level TCP keepalive idle timeout in seconds (30 s) when
/// `tcp_keep_alive_idle` is unset (`0`).
pub const DEFAULT_TCP_KEEPALIVE_IDLE_SECS: i32 = 30;
/// Default OS-level TCP keepalive probe interval in seconds (10 s) when
/// `tcp_keep_alive_interval` is unset (`0`).
pub const DEFAULT_TCP_KEEPALIVE_INTERVAL_SECS: i32 = 10;
/// Default TCP keepalive idle seconds retained for source compatibility.
pub const DEFAULT_TCP_KEEPALIVE_SECS: i32 = DEFAULT_TCP_KEEPALIVE_IDLE_SECS;

/// Applies the conservative OS-level default TCP keepalive (30 s idle, 10 s
/// probe interval) to an outbound TCP stream on a best-effort basis.
pub(crate) fn apply_default_tcp_keepalive(stream: &tokio::net::TcpStream) {
    let params = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(DEFAULT_TCP_KEEPALIVE_IDLE_SECS as u64))
        .with_interval(Duration::from_secs(
            DEFAULT_TCP_KEEPALIVE_INTERVAL_SECS as u64,
        ));
    let _ = socket2::SockRef::from(stream).set_tcp_keepalive(&params);
}

/// Win32 `SIO_TCP_INITIAL_RTO` (`_WSAIOW(IOC_VENDOR, 17)` = `0x98000011`) ioctl
/// control code for configuring initial TCP SYN retransmission timeout and
/// maximum SYN retransmissions before `connect()`.
#[cfg(windows)]
pub(crate) const SIO_TCP_INITIAL_RTO: u32 = 0x9800_0011;

/// Initial SYN retransmission timeout in milliseconds (300 ms) applied to
/// Windows outbound TCP connect sockets so a dropped first SYN recovers in
/// under 1 second instead of Windows' default 3s / 6s / 12s backoff.
#[cfg(windows)]
pub(crate) const DEFAULT_WINDOWS_TCP_INITIAL_RTO_MS: u16 = 300;

/// Maximum SYN retransmissions (`3`) paired with
/// [`DEFAULT_WINDOWS_TCP_INITIAL_RTO_MS`] on Windows outbound TCP sockets.
#[cfg(windows)]
pub(crate) const DEFAULT_WINDOWS_TCP_MAX_SYN_RETRANSMISSIONS: u8 = 3;

/// Win32 `TCP_INITIAL_RTO_PARAMETERS` (`<mstcpip.h>`).
#[cfg(windows)]
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TcpInitialRtoParameters {
    pub(crate) rtt: u16,
    pub(crate) max_syn_retransmissions: u8,
}

#[cfg(windows)]
#[link(name = "ws2_32")]
extern "system" {
    fn WSAIoctl(
        s: usize,
        dw_io_control_code: u32,
        lpv_in_buffer: *const std::ffi::c_void,
        cb_in_buffer: u32,
        lpv_out_buffer: *mut std::ffi::c_void,
        cb_out_buffer: u32,
        lpcb_bytes_returned: *mut u32,
        lp_overlapped: *mut std::ffi::c_void,
        lp_completion_routine: *const std::ffi::c_void,
    ) -> i32;
    fn WSAGetLastError() -> i32;
}

/// Applies Win32 `SIO_TCP_INITIAL_RTO` (`rtt = 300 ms`,
/// `max_syn_retransmissions = 3`) to an unconnected Windows TCP socket.
///
/// Must be called BEFORE `connect()`. Callers should treat errors as
/// best-effort and never fail an outbound dial if the host OS rejects the
/// ioctl.
#[cfg(windows)]
pub(crate) fn apply_windows_tcp_initial_rto<S: std::os::windows::io::AsRawSocket>(
    socket: &S,
) -> io::Result<()> {
    let params = TcpInitialRtoParameters {
        rtt: DEFAULT_WINDOWS_TCP_INITIAL_RTO_MS,
        max_syn_retransmissions: DEFAULT_WINDOWS_TCP_MAX_SYN_RETRANSMISSIONS,
    };
    let mut bytes_returned: u32 = 0;
    // SAFETY: `socket.as_raw_socket()` is a live Winsock handle owned by the
    // caller for the duration of this synchronous `WSAIoctl` call; `params` and
    // `bytes_returned` are stack-allocated with exact sizes and valid alignment.
    let rc = unsafe {
        WSAIoctl(
            socket.as_raw_socket() as usize,
            SIO_TCP_INITIAL_RTO,
            (&params as *const TcpInitialRtoParameters).cast::<std::ffi::c_void>(),
            std::mem::size_of::<TcpInitialRtoParameters>() as u32,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned,
            std::ptr::null_mut(),
            std::ptr::null(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        // SAFETY: `WSAGetLastError` reads the calling thread's Winsock error.
        let code = unsafe { WSAGetLastError() };
        Err(io::Error::from_raw_os_error(code))
    }
}

/// The socket-level part of one outbound's `sockopt`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SocketOptions {
    /// `SO_MARK` on Linux and Android; zero sets nothing.
    pub mark: i32,
    /// `tcpFastOpen` as Xray-core stores it: zero when unset, 256 for `true`,
    /// -1 for `false`, otherwise the configured number.
    pub tcp_fast_open: i32,
    /// `tproxy` set to `tproxy` or `redirect`: Linux `IP_TRANSPARENT`.
    pub transparent: bool,
    /// Seconds; zero keeps the conservative 30-second idle / 10-second interval
    /// defaults, negative turns keepalive off.
    pub tcp_keep_alive_idle: i32,
    pub tcp_keep_alive_interval: i32,
    pub tcp_congestion: String,
    pub tcp_window_clamp: i32,
    pub tcp_max_seg: i32,
    /// Milliseconds, Linux `TCP_USER_TIMEOUT`.
    pub tcp_user_timeout: i32,
    /// The device sockets are bound to; empty binds none.
    pub interface: String,
    /// Multipath TCP on Linux and Android, falling back to TCP.
    pub multipath_tcp: bool,
    pub custom: Vec<CustomSocketOption>,
}

/// One `customSockopt` entry, as text read when a socket is set up.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CustomSocketOption {
    pub system: String,
    pub network: String,
    pub level: String,
    pub opt: String,
    pub value: String,
    pub kind: String,
}

/// Receives an option that failed without failing its dial, as Xray-core
/// logs "failed to apply socket options".
pub type SocketOptionsReport = Arc<dyn Fn(&io::Error) + Send + Sync>;

/// Protects a socket with the platform's protector, then applies `options`.
pub struct SocketOptionsProtector {
    inner: Option<Arc<dyn SocketProtector>>,
    options: Arc<SocketOptions>,
    report: Option<SocketOptionsReport>,
}

impl SocketOptionsProtector {
    pub fn new(
        inner: Option<Arc<dyn SocketProtector>>,
        options: Arc<SocketOptions>,
        report: Option<SocketOptionsReport>,
    ) -> Self {
        Self {
            inner,
            options,
            report,
        }
    }
}

impl fmt::Debug for SocketOptionsProtector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SocketOptionsProtector")
            .field("inner", &self.inner.is_some())
            .field("options", &self.options)
            .field("report", &self.report.is_some())
            .finish()
    }
}

impl SocketProtector for SocketOptionsProtector {
    fn protect(&self, socket: SocketHandle) -> io::Result<()> {
        if let Some(inner) = &self.inner {
            inner.protect(socket)?;
        }
        self.options.apply(socket, self.report.as_deref())
    }

    fn multipath_tcp(&self) -> bool {
        self.options.multipath_tcp
    }

    fn manages_tcp_keepalive(&self) -> bool {
        true
    }
}

/// Why an option stopped the others: an interface that cannot be bound fails
/// the dial, as Xray-core's `BindError` does; anything else is only reported.
enum ApplyError {
    Bind(io::Error),
    Other(io::Error),
}

fn option_error(what: impl fmt::Display, error: io::Error) -> ApplyError {
    ApplyError::Other(io::Error::new(error.kind(), format!("{what}: {error}")))
}

fn bind_error(what: impl fmt::Display, error: io::Error) -> ApplyError {
    ApplyError::Bind(io::Error::new(
        error.kind(),
        format!("failed to bind to interface: {what}: {error}"),
    ))
}

/// What Go's dialer tells `Control` about a socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SocketKind {
    tcp: bool,
    ipv6: bool,
}

impl SocketKind {
    /// Go's network name: `tcp4`, `tcp6`, `udp4` or `udp6`.
    fn network(self) -> &'static str {
        match (self.tcp, self.ipv6) {
            (true, false) => "tcp4",
            (true, true) => "tcp6",
            (false, false) => "udp4",
            (false, true) => "udp6",
        }
    }
}

impl SocketOptions {
    /// Xray-core's `ParseTFOValue`: -1 sets nothing, otherwise the value
    /// to set, with a disabled option set to zero.
    fn parsed_tcp_fast_open(&self) -> i32 {
        match self.tcp_fast_open {
            0 => -1,
            value if value < 0 => 0,
            value => value,
        }
    }

    /// Resolves the effective OS-level TCP keepalive `(idle, interval)` pair.
    ///
    /// Unset (`0`) values fall back to [`DEFAULT_TCP_KEEPALIVE_IDLE_SECS`] (30 s)
    /// and [`DEFAULT_TCP_KEEPALIVE_INTERVAL_SECS`] (10 s). Negative values
    /// explicitly disable keepalive (`Ok(None)`). Opposite signs fail with
    /// `InvalidInput`, preserving Go's wrapping 32-bit sign check.
    pub fn resolve_tcp_keepalive(&self) -> io::Result<Option<(Duration, Duration)>> {
        // Go multiplies the two int32 values, wrapping as it does.
        if self
            .tcp_keep_alive_idle
            .wrapping_mul(self.tcp_keep_alive_interval)
            < 0
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "invalid TcpKeepAliveIdle or TcpKeepAliveInterval value: {} {}",
                    self.tcp_keep_alive_idle, self.tcp_keep_alive_interval
                ),
            ));
        }
        if self.tcp_keep_alive_idle < 0 || self.tcp_keep_alive_interval < 0 {
            return Ok(None);
        }
        let idle = if self.tcp_keep_alive_idle > 0 {
            self.tcp_keep_alive_idle
        } else {
            DEFAULT_TCP_KEEPALIVE_IDLE_SECS
        };
        let interval = if self.tcp_keep_alive_interval > 0 {
            self.tcp_keep_alive_interval
        } else {
            DEFAULT_TCP_KEEPALIVE_INTERVAL_SECS
        };
        Ok(Some((
            Duration::from_secs(idle as u64),
            Duration::from_secs(interval as u64),
        )))
    }

    /// Applies the options to `socket`, an unconnected TCP socket or a UDP
    /// socket. Fails when the socket must not be used: a TCP socket whose
    /// keepalive times have opposite signs, or an interface that cannot be
    /// bound.
    pub fn apply(
        &self,
        socket: SocketHandle,
        report: Option<&(dyn Fn(&io::Error) + Send + Sync)>,
    ) -> io::Result<()> {
        #[cfg(unix)]
        {
            let fd = socket.raw() as std::os::fd::RawFd;
            let Some(kind) = sys::socket_kind(fd) else {
                return Ok(());
            };
            let keepalive = if kind.tcp {
                Some(self.resolve_tcp_keepalive()?)
            } else {
                None
            };
            match sys::apply_outbound(fd, kind, self) {
                Ok(()) => {}
                Err(ApplyError::Bind(error)) => return Err(error),
                Err(ApplyError::Other(error)) => {
                    if let Some(report) = report {
                        report(&error);
                    }
                }
            }
            if let Some(keepalive) = keepalive {
                sys::set_keepalive(fd, keepalive);
            }
            Ok(())
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::{BorrowedSocket, RawSocket};

            let _ = report;
            // SAFETY: `socket` is a live socket owned by the caller for the
            // duration of `apply`.
            let borrowed = unsafe { BorrowedSocket::borrow_raw(socket.raw() as RawSocket) };
            let sock_ref = socket2::SockRef::from(&borrowed);
            let is_tcp = sock_ref
                .r#type()
                .map(|kind| kind == socket2::Type::STREAM)
                .unwrap_or(false);
            if is_tcp {
                match self.resolve_tcp_keepalive()? {
                    Some((idle, interval)) => {
                        let params = socket2::TcpKeepalive::new()
                            .with_time(idle)
                            .with_interval(interval);
                        let _ = sock_ref.set_tcp_keepalive(&params);
                    }
                    None => {
                        let _ = sock_ref.set_keepalive(false);
                    }
                }
            }
            Ok(())
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (socket, report);
            Ok(())
        }
    }
}

/// Go's `strconv.Atoi` as `customSockopt` uses it, errors ignored: invalid
/// text is zero and an out-of-range number its nearest 64-bit bound.
fn go_atoi(text: &str) -> i64 {
    let (negative, digits) = match text.as_bytes() {
        [b'-', rest @ ..] => (true, rest),
        [b'+', rest @ ..] => (false, rest),
        rest => (false, rest),
    };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return 0;
    }
    let mut value: i128 = 0;
    for digit in digits {
        value = value * 10 + i128::from(digit - b'0');
        if value > i128::from(i64::MAX) + 1 {
            break;
        }
    }
    let value = if negative { -value } else { value };
    value.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

#[cfg(unix)]
pub(crate) mod sys {
    use std::{io, os::fd::RawFd};

    use libc::{c_int, c_void, socklen_t};

    use super::{bind_error, go_atoi, option_error, ApplyError, SocketKind, SocketOptions};

    pub(crate) fn set_int(fd: RawFd, level: c_int, name: c_int, value: c_int) -> io::Result<()> {
        // SAFETY: `fd` is a live socket owned by the caller, and the option
        // value is a local `c_int` whose size is passed with it.
        let result = unsafe {
            libc::setsockopt(
                fd,
                level,
                name,
                (&value as *const c_int).cast::<c_void>(),
                std::mem::size_of::<c_int>() as socklen_t,
            )
        };
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Go's `SetsockoptString`: the bytes without a terminator, and no
    /// pointer at all for an empty value.
    fn set_bytes(fd: RawFd, level: c_int, name: c_int, value: &[u8]) -> io::Result<()> {
        let pointer = if value.is_empty() {
            std::ptr::null()
        } else {
            value.as_ptr().cast::<c_void>()
        };
        // SAFETY: `fd` is a live socket owned by the caller, and `pointer`
        // is null or points at `value.len()` readable bytes.
        let result =
            unsafe { libc::setsockopt(fd, level, name, pointer, value.len() as socklen_t) };
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub(crate) fn get_int(fd: RawFd, level: c_int, name: c_int) -> io::Result<c_int> {
        let mut value: c_int = 0;
        let mut length = std::mem::size_of::<c_int>() as socklen_t;
        // SAFETY: `fd` is a live socket, and `value` and `length` are local
        // and describe a writable `c_int`.
        let result = unsafe {
            libc::getsockopt(
                fd,
                level,
                name,
                (&mut value as *mut c_int).cast::<c_void>(),
                &mut length,
            )
        };
        if result == 0 {
            Ok(value)
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Whether `fd` is a TCP socket or a datagram one, and of which family.
    /// A raw socket, the `xicmp` mask's without `dgram`, takes what a UDP
    /// socket takes: left alone, it went out unbound and unmarked.
    pub(super) fn socket_kind(fd: RawFd) -> Option<SocketKind> {
        let tcp = match get_int(fd, libc::SOL_SOCKET, libc::SO_TYPE).ok()? {
            libc::SOCK_STREAM => true,
            libc::SOCK_DGRAM | libc::SOCK_RAW => false,
            _ => return None,
        };
        // SAFETY: `storage` is a zeroed, writable `sockaddr_storage` and
        // `length` holds its size.
        let family = unsafe {
            let mut storage: libc::sockaddr_storage = std::mem::zeroed();
            let mut length = std::mem::size_of::<libc::sockaddr_storage>() as socklen_t;
            if libc::getsockname(
                fd,
                (&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr>(),
                &mut length,
            ) != 0
            {
                return None;
            }
            c_int::from(storage.ss_family)
        };
        let ipv6 = match family {
            libc::AF_INET => false,
            libc::AF_INET6 => true,
            _ => return None,
        };
        Some(SocketKind { tcp, ipv6 })
    }

    /// Go's `runtime.GOOS` for the running platform.
    const GOOS: &str = if cfg!(target_os = "android") {
        "android"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "macos") {
        "darwin"
    } else if cfg!(target_vendor = "apple") {
        // Go names iOS `ios`; it runs on no other Apple system, whose
        // kernel this one shares.
        "ios"
    } else {
        std::env::consts::OS
    };

    /// `customSockopt`, the same on every platform Xray-core applies it on.
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "android", target_vendor = "apple")),
        allow(dead_code)
    )]
    fn apply_custom(
        fd: RawFd,
        kind: SocketKind,
        options: &SocketOptions,
    ) -> Result<(), ApplyError> {
        for custom in &options.custom {
            if !custom.system.is_empty() && custom.system != GOOS {
                continue;
            }
            if !kind.network().starts_with(custom.network.as_str()) {
                continue;
            }
            if custom.opt.is_empty() {
                return Err(ApplyError::Other(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "No opt!",
                )));
            }
            // Go passes these ints to the system call, which reads 32 bits.
            let opt = go_atoi(&custom.opt) as c_int;
            let level = if custom.level.is_empty() {
                0x6
            } else {
                go_atoi(&custom.level) as c_int
            };
            match custom.kind.as_str() {
                "int" => {
                    let value = go_atoi(&custom.value) as c_int;
                    set_int(fd, level, opt, value).map_err(|error| {
                        option_error(
                            format_args!("failed to set CustomSockoptInt {opt} {value}"),
                            error,
                        )
                    })?;
                }
                "str" => {
                    set_bytes(fd, level, opt, custom.value.as_bytes()).map_err(|error| {
                        option_error(
                            format_args!(
                                "failed to set CustomSockoptString {opt} {}",
                                custom.value
                            ),
                            error,
                        )
                    })?;
                }
                other => {
                    return Err(ApplyError::Other(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("unknown CustomSockopt type: {other}"),
                    )));
                }
            }
        }
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    mod platform {
        use super::*;

        const SO_MARK: c_int = 36;
        const SO_BINDTODEVICE: c_int = 25;
        const SOL_IP: c_int = 0;
        const SOL_TCP: c_int = 6;
        const TCP_MAXSEG: c_int = 2;
        const TCP_KEEPIDLE: c_int = 4;
        const TCP_KEEPINTVL: c_int = 5;
        const TCP_WINDOW_CLAMP: c_int = 10;
        const TCP_CONGESTION: c_int = 13;
        const TCP_USER_TIMEOUT: c_int = 18;
        const IP_TRANSPARENT: c_int = 19;
        const TCP_FASTOPEN_CONNECT: c_int = 30;

        /// `sockopt_linux.go`'s `applyOutboundSocketOptions`, with the
        /// interface bound first. There the mark comes first, and an option
        /// that fails stops the rest: a mark the process may not set, as on
        /// Android, left the socket unbound and the dial went on.
        pub(in super::super) fn apply_outbound(
            fd: RawFd,
            kind: SocketKind,
            options: &SocketOptions,
        ) -> Result<(), ApplyError> {
            if !options.interface.is_empty() {
                set_bytes(
                    fd,
                    libc::SOL_SOCKET,
                    SO_BINDTODEVICE,
                    options.interface.as_bytes(),
                )
                .map_err(|error| bind_error("failed to set Interface", error))?;
            }
            if options.mark != 0 {
                set_int(fd, libc::SOL_SOCKET, SO_MARK, options.mark)
                    .map_err(|error| option_error("failed to set SO_MARK", error))?;
            }
            if kind.tcp {
                let mut tfo = options.parsed_tcp_fast_open();
                if tfo > 0 {
                    tfo = 1;
                }
                if tfo >= 0 {
                    set_int(fd, SOL_TCP, TCP_FASTOPEN_CONNECT, tfo).map_err(|error| {
                        option_error(
                            format_args!("failed to set TCP_FASTOPEN_CONNECT {tfo}"),
                            error,
                        )
                    })?;
                }
                if !options.tcp_congestion.is_empty() {
                    set_bytes(
                        fd,
                        SOL_TCP,
                        TCP_CONGESTION,
                        options.tcp_congestion.as_bytes(),
                    )
                    .map_err(|error| option_error("failed to set TCP_CONGESTION", error))?;
                }
                if options.tcp_window_clamp > 0 {
                    set_int(
                        fd,
                        libc::IPPROTO_TCP,
                        TCP_WINDOW_CLAMP,
                        options.tcp_window_clamp,
                    )
                    .map_err(|error| option_error("failed to set TCP_WINDOW_CLAMP", error))?;
                }
                if options.tcp_user_timeout > 0 {
                    set_int(
                        fd,
                        libc::IPPROTO_TCP,
                        TCP_USER_TIMEOUT,
                        options.tcp_user_timeout,
                    )
                    .map_err(|error| option_error("failed to set TCP_USER_TIMEOUT", error))?;
                }
                if options.tcp_max_seg > 0 {
                    set_int(fd, libc::IPPROTO_TCP, TCP_MAXSEG, options.tcp_max_seg)
                        .map_err(|error| option_error("failed to set TCP_MAXSEG", error))?;
                }
            }
            apply_custom(fd, kind, options)?;
            if options.transparent {
                set_int(fd, SOL_IP, IP_TRANSPARENT, 1)
                    .map_err(|error| option_error("failed to set IP_TRANSPARENT", error))?;
            }
            Ok(())
        }

        pub(in super::super) fn set_keepalive_times(
            fd: RawFd,
            idle: c_int,
            interval: c_int,
        ) -> io::Result<()> {
            set_int(fd, libc::IPPROTO_TCP, TCP_KEEPIDLE, idle)?;
            set_int(fd, libc::IPPROTO_TCP, TCP_KEEPINTVL, interval)
        }
    }

    #[cfg(target_vendor = "apple")]
    mod platform {
        use super::*;
        use std::ffi::CString;

        const TCP_KEEPALIVE: c_int = 0x10;
        const TCP_KEEPINTVL: c_int = 0x101;
        const TCP_FASTOPEN: c_int = 0x105;
        const TCP_FASTOPEN_CLIENT: c_int = 0x02;
        const IP_BOUND_IF: c_int = 25;
        const IPV6_BOUND_IF: c_int = 125;

        /// `sockopt_darwin.go`'s `applyOutboundSocketOptions`, with the
        /// interface bound first. The kernel accepts `TCP_FASTOPEN` only on a
        /// listening socket, so a configured `tcpFastOpen` stops the options
        /// after it here as it does there; there the binding is one of them,
        /// and the dial went on over whatever interface the system chose.
        pub(in super::super) fn apply_outbound(
            fd: RawFd,
            kind: SocketKind,
            options: &SocketOptions,
        ) -> Result<(), ApplyError> {
            if !options.interface.is_empty() {
                let index = CString::new(options.interface.as_str())
                    .ok()
                    // SAFETY: `name` is a valid NUL-terminated string.
                    .map(|name| unsafe { libc::if_nametoindex(name.as_ptr()) })
                    .filter(|index| *index != 0)
                    .ok_or_else(|| {
                        bind_error(
                            format_args!("failed to get interface {}", options.interface),
                            io::Error::new(io::ErrorKind::NotFound, "no such network interface"),
                        )
                    })?;
                let (level, name, what) = if kind.ipv6 {
                    (
                        libc::IPPROTO_IPV6,
                        IPV6_BOUND_IF,
                        "failed to set IPV6_BOUND_IF",
                    )
                } else {
                    (libc::IPPROTO_IP, IP_BOUND_IF, "failed to set IP_BOUND_IF")
                };
                set_int(fd, level, name, index as c_int)
                    .map_err(|error| bind_error(what, error))?;
            }
            if kind.tcp {
                let mut tfo = options.parsed_tcp_fast_open();
                if tfo > 0 {
                    tfo = TCP_FASTOPEN_CLIENT;
                }
                if tfo >= 0 {
                    set_int(fd, libc::IPPROTO_TCP, TCP_FASTOPEN, tfo).map_err(ApplyError::Other)?;
                }
                let idle = options.tcp_keep_alive_idle;
                let interval = options.tcp_keep_alive_interval;
                if idle > 0 || interval > 0 {
                    if idle > 0 {
                        set_int(fd, libc::IPPROTO_TCP, TCP_KEEPALIVE, idle)
                            .map_err(|error| option_error("failed to set TCP_KEEPALIVE", error))?;
                    }
                    if interval > 0 {
                        set_int(fd, libc::IPPROTO_TCP, TCP_KEEPINTVL, interval)
                            .map_err(|error| option_error("failed to set TCP_KEEPINTVL", error))?;
                    }
                    set_int(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1)
                        .map_err(|error| option_error("failed to set SO_KEEPALIVE", error))?;
                } else if interval < 0 || idle < 0 {
                    set_int(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 0)
                        .map_err(|error| option_error("failed to unset SO_KEEPALIVE", error))?;
                }
            }
            apply_custom(fd, kind, options)
        }

        pub(in super::super) fn set_keepalive_times(
            fd: RawFd,
            idle: c_int,
            interval: c_int,
        ) -> io::Result<()> {
            set_int(fd, libc::IPPROTO_TCP, TCP_KEEPALIVE, idle)?;
            set_int(fd, libc::IPPROTO_TCP, TCP_KEEPINTVL, interval)
        }
    }

    /// Xray-core sets no outbound socket option on other systems.
    #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
    mod platform {
        use super::*;

        pub(in super::super) fn apply_outbound(
            _fd: RawFd,
            _kind: SocketKind,
            _options: &SocketOptions,
        ) -> Result<(), ApplyError> {
            Ok(())
        }

        pub(in super::super) fn set_keepalive_times(
            _fd: RawFd,
            _idle: c_int,
            _interval: c_int,
        ) -> io::Result<()> {
            Ok(())
        }
    }

    pub(super) use platform::apply_outbound;

    /// Applies resolved TCP keepalive timings (`None` leaves keepalive off),
    /// ignoring kernel errors just as Go's dialer does.
    pub(super) fn set_keepalive(
        fd: RawFd,
        keepalive: Option<(std::time::Duration, std::time::Duration)>,
    ) {
        let Some((idle, interval)) = keepalive else {
            return;
        };
        if set_int(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1).is_ok() {
            let _ = platform::set_keepalive_times(
                fd,
                idle.as_secs() as c_int,
                interval.as_secs() as c_int,
            );
        }
    }
}

#[cfg(all(test, unix))]
mod socket_tests {
    use super::*;
    use std::os::fd::AsRawFd;
    use std::sync::Mutex;

    use libc::c_int;

    fn socket(tcp: bool, ipv6: bool) -> socket2::Socket {
        let domain = if ipv6 {
            socket2::Domain::IPV6
        } else {
            socket2::Domain::IPV4
        };
        let kind = if tcp {
            socket2::Type::STREAM
        } else {
            socket2::Type::DGRAM
        };
        socket2::Socket::new(domain, kind, None).expect("socket")
    }

    fn handle(socket: &socket2::Socket) -> SocketHandle {
        SocketHandle {
            raw: socket.as_raw_fd() as i64,
        }
    }

    fn get(socket: &socket2::Socket, level: c_int, name: c_int) -> c_int {
        let mut value: c_int = 0;
        let mut length = std::mem::size_of::<c_int>() as libc::socklen_t;
        // SAFETY: a live socket and a local `c_int` of the size passed.
        let result = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                level,
                name,
                (&mut value as *mut c_int).cast(),
                &mut length,
            )
        };
        assert_eq!(result, 0, "{}", io::Error::last_os_error());
        value
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    const KEEPALIVE_IDLE: c_int = 4;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const KEEPALIVE_INTERVAL: c_int = 5;
    #[cfg(target_vendor = "apple")]
    const KEEPALIVE_IDLE: c_int = 0x10;
    #[cfg(target_vendor = "apple")]
    const KEEPALIVE_INTERVAL: c_int = 0x101;

    fn keepalive(socket: &socket2::Socket) -> (bool, c_int, c_int) {
        (
            get(socket, libc::SOL_SOCKET, libc::SO_KEEPALIVE) != 0,
            get(socket, libc::IPPROTO_TCP, KEEPALIVE_IDLE),
            get(socket, libc::IPPROTO_TCP, KEEPALIVE_INTERVAL),
        )
    }

    /// Collects what the options report.
    #[derive(Default)]
    struct Reports(Mutex<Vec<String>>);

    impl Reports {
        fn report(&self) -> impl Fn(&io::Error) + Send + Sync + '_ {
            |error| self.0.lock().unwrap().push(error.to_string())
        }

        fn taken(&self) -> Vec<String> {
            std::mem::take(&mut self.0.lock().unwrap())
        }
    }

    fn apply(
        options: &SocketOptions,
        socket: &socket2::Socket,
        reports: &Reports,
    ) -> io::Result<()> {
        let report = reports.report();
        options.apply(handle(socket), Some(&report))
    }

    #[test]
    fn every_tcp_socket_keeps_alive_after_30_seconds_and_every_10() {
        for ipv6 in [false, true] {
            let tcp = socket(true, ipv6);
            apply(&SocketOptions::default(), &tcp, &Reports::default()).unwrap();
            assert_eq!(keepalive(&tcp), (true, 30, 10), "ipv6 {ipv6}");
        }
        let udp = socket(false, false);
        apply(&SocketOptions::default(), &udp, &Reports::default()).unwrap();
        assert_eq!(get(&udp, libc::SOL_SOCKET, libc::SO_KEEPALIVE), 0);
    }

    #[test]
    fn keepalive_times_replace_the_defaults_and_a_negative_one_turns_it_off() {
        let times = |idle, interval| SocketOptions {
            tcp_keep_alive_idle: idle,
            tcp_keep_alive_interval: interval,
            ..SocketOptions::default()
        };
        let tcp = socket(true, false);
        apply(&times(60, 0), &tcp, &Reports::default()).unwrap();
        assert_eq!(keepalive(&tcp), (true, 60, 10));
        let tcp = socket(true, false);
        apply(&times(0, 20), &tcp, &Reports::default()).unwrap();
        assert_eq!(keepalive(&tcp), (true, 30, 20));
        for (idle, interval) in [(-1, 0), (0, -1), (-1, -1)] {
            let tcp = socket(true, false);
            apply(&times(idle, interval), &tcp, &Reports::default()).unwrap();
            assert!(!keepalive(&tcp).0, "{idle} {interval}");
        }
    }

    #[test]
    fn keepalive_times_of_opposite_signs_fail_a_tcp_socket_only() {
        let times = |idle, interval| SocketOptions {
            tcp_keep_alive_idle: idle,
            tcp_keep_alive_interval: interval,
            ..SocketOptions::default()
        };
        // Go multiplies the two in 32 bits: 50000² wraps negative, 65536²
        // to zero.
        for (idle, interval) in [(5, -1), (-1, 5), (50_000, 50_000)] {
            let error = apply(
                &times(idle, interval),
                &socket(true, false),
                &Reports::default(),
            )
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert!(error.to_string().contains("invalid TcpKeepAliveIdle"));
            apply(
                &times(idle, interval),
                &socket(false, false),
                &Reports::default(),
            )
            .unwrap();
        }
        apply(
            &times(65_536, 65_536),
            &socket(true, false),
            &Reports::default(),
        )
        .unwrap();
    }

    #[test]
    fn an_interface_that_cannot_be_bound_fails_the_socket() {
        let options = SocketOptions {
            interface: "xray-missing0".to_owned(),
            ..SocketOptions::default()
        };
        for tcp in [true, false] {
            let reports = Reports::default();
            let error = apply(&options, &socket(tcp, false), &reports).unwrap_err();
            assert!(
                error.to_string().contains("failed to bind to interface"),
                "{error}"
            );
            assert!(reports.taken().is_empty());
        }
    }

    #[test]
    fn custom_options_apply_in_order_and_one_that_fails_stops_the_rest() {
        let nodelay = |network: &str| CustomSocketOption {
            network: network.to_owned(),
            opt: libc::TCP_NODELAY.to_string(),
            value: "1".to_owned(),
            kind: "int".to_owned(),
            ..CustomSocketOption::default()
        };
        let options = |custom: Vec<CustomSocketOption>| SocketOptions {
            custom,
            ..SocketOptions::default()
        };
        let tcp = socket(true, false);
        let reports = Reports::default();
        apply(&options(vec![nodelay("tcp4")]), &tcp, &reports).unwrap();
        assert_ne!(get(&tcp, libc::IPPROTO_TCP, libc::TCP_NODELAY), 0);
        assert!(reports.taken().is_empty());

        // Another system or network skips an entry; it is not an error.
        let tcp = socket(true, false);
        let other_system = CustomSocketOption {
            system: "plan9".to_owned(),
            ..nodelay("")
        };
        apply(
            &options(vec![other_system, nodelay("tcp6"), nodelay("udp")]),
            &tcp,
            &reports,
        )
        .unwrap();
        assert_eq!(get(&tcp, libc::IPPROTO_TCP, libc::TCP_NODELAY), 0);
        assert!(reports.taken().is_empty());

        for (first, message) in [
            (
                CustomSocketOption {
                    kind: "bool".to_owned(),
                    ..nodelay("")
                },
                "unknown CustomSockopt type: bool",
            ),
            (
                CustomSocketOption {
                    opt: String::new(),
                    ..nodelay("")
                },
                "No opt!",
            ),
        ] {
            let tcp = socket(true, false);
            apply(&options(vec![first, nodelay("")]), &tcp, &reports).unwrap();
            assert_eq!(get(&tcp, libc::IPPROTO_TCP, libc::TCP_NODELAY), 0);
            assert_eq!(reports.taken(), [message]);
            // Keepalive is the dialer's, not one of the options it stopped.
            assert_eq!(keepalive(&tcp), (true, 30, 10));
        }
    }

    #[cfg(target_vendor = "apple")]
    #[test]
    fn apple_binds_to_an_interface_by_index() {
        let index = {
            let name = std::ffi::CString::new("lo0").unwrap();
            // SAFETY: a valid NUL-terminated name.
            unsafe { libc::if_nametoindex(name.as_ptr()) as c_int }
        };
        let options = SocketOptions {
            interface: "lo0".to_owned(),
            ..SocketOptions::default()
        };
        for tcp in [true, false] {
            let ipv4 = socket(tcp, false);
            apply(&options, &ipv4, &Reports::default()).unwrap();
            assert_eq!(get(&ipv4, libc::IPPROTO_IP, 25), index);
            let ipv6 = socket(tcp, true);
            apply(&options, &ipv6, &Reports::default()).unwrap();
            assert_eq!(get(&ipv6, libc::IPPROTO_IPV6, 125), index);
        }
    }

    /// Apple kernels take `TCP_FASTOPEN` only on a listening socket, so a
    /// configured `tcpFastOpen` stops every option after it on a TCP socket,
    /// as in Xray-core, while a UDP socket never reads it. The interface is
    /// bound before it, so it is bound all the same.
    #[cfg(target_vendor = "apple")]
    #[test]
    fn apple_tcp_fast_open_stops_the_tcp_options_after_it() {
        let lo0 = {
            let name = std::ffi::CString::new("lo0").unwrap();
            // SAFETY: a valid NUL-terminated name.
            unsafe { libc::if_nametoindex(name.as_ptr()) as c_int }
        };
        for tcp_fast_open in [256, -1, 3] {
            let options = SocketOptions {
                tcp_fast_open,
                interface: "lo0".to_owned(),
                tcp_keep_alive_idle: 30,
                ..SocketOptions::default()
            };
            let reports = Reports::default();
            let tcp = socket(true, false);
            apply(&options, &tcp, &reports).unwrap();
            assert_eq!(get(&tcp, libc::IPPROTO_IP, 25), lo0, "{tcp_fast_open}");
            assert_eq!(reports.taken().len(), 1);
            // The dialer still turns keepalive on with the configured idle time.
            assert_eq!(keepalive(&tcp), (true, 30, 10));

            let udp = socket(false, false);
            apply(&options, &udp, &reports).unwrap();
            assert_ne!(get(&udp, libc::IPPROTO_IP, 25), 0);
            assert!(reports.taken().is_empty());
        }
    }

    /// Whether this process may set `SO_MARK`, which takes `CAP_NET_ADMIN`.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn may_mark() -> bool {
        let probe = socket(true, false);
        let value: c_int = 1;
        // SAFETY: a live socket and a local `c_int` of the size passed.
        unsafe {
            libc::setsockopt(
                probe.as_raw_fd(),
                libc::SOL_SOCKET,
                36,
                (&value as *const c_int).cast(),
                std::mem::size_of::<c_int>() as libc::socklen_t,
            ) == 0
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn linux_sets_the_tcp_options_in_order() {
        const TCP_USER_TIMEOUT: c_int = 18;
        const TCP_FASTOPEN_CONNECT: c_int = 30;
        let options = SocketOptions {
            tcp_fast_open: 256,
            tcp_congestion: "reno".to_owned(),
            tcp_user_timeout: 5000,
            ..SocketOptions::default()
        };
        let reports = Reports::default();
        let tcp = socket(true, false);
        apply(&options, &tcp, &reports).unwrap();
        assert_eq!(get(&tcp, 6, TCP_FASTOPEN_CONNECT), 1);
        assert_eq!(get(&tcp, libc::IPPROTO_TCP, TCP_USER_TIMEOUT), 5000);
        assert!(reports.taken().is_empty());
        // UDP takes none of them.
        let udp = socket(false, false);
        apply(&options, &udp, &reports).unwrap();
        assert!(reports.taken().is_empty());

        // `false` turns the option off, and an unknown algorithm stops the
        // options after it.
        let options = SocketOptions {
            tcp_fast_open: -1,
            tcp_congestion: "xray-missing".to_owned(),
            tcp_user_timeout: 5000,
            ..SocketOptions::default()
        };
        let tcp = socket(true, false);
        apply(&options, &tcp, &reports).unwrap();
        assert_eq!(get(&tcp, 6, TCP_FASTOPEN_CONNECT), 0);
        assert_eq!(get(&tcp, libc::IPPROTO_TCP, TCP_USER_TIMEOUT), 0);
        assert_eq!(reports.taken().len(), 1);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn linux_mark_comes_before_the_tcp_options_and_needs_privilege() {
        const SO_MARK: c_int = 36;
        const TCP_USER_TIMEOUT: c_int = 18;
        let options = SocketOptions {
            mark: 77,
            tcp_user_timeout: 5000,
            ..SocketOptions::default()
        };
        let reports = Reports::default();
        let tcp = socket(true, false);
        apply(&options, &tcp, &reports).unwrap();
        if may_mark() {
            assert_eq!(get(&tcp, libc::SOL_SOCKET, SO_MARK), 77);
            assert_eq!(get(&tcp, libc::IPPROTO_TCP, TCP_USER_TIMEOUT), 5000);
            assert!(reports.taken().is_empty());
        } else {
            assert_eq!(get(&tcp, libc::IPPROTO_TCP, TCP_USER_TIMEOUT), 0);
            assert_eq!(reports.taken().len(), 1);
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn linux_multipath_tcp_connects_or_falls_back_to_tcp() {
        struct Multipath;
        impl SocketProtector for Multipath {
            fn protect(&self, _socket: SocketHandle) -> io::Result<()> {
                Ok(())
            }
            fn multipath_tcp(&self) -> bool {
                true
            }
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let accepted = tokio::spawn(async move { listener.accept().await.unwrap() });
        let stream = crate::connect_tcp_stream(address, Some(&Multipath))
            .await
            .unwrap();
        accepted.await.unwrap();
        let protocol = {
            let socket = socket2::SockRef::from(&stream);
            socket.protocol().unwrap()
        };
        assert!(
            protocol == Some(socket2::Protocol::from(262))
                || protocol == Some(socket2::Protocol::TCP),
            "{protocol:?}"
        );
        // A refused connection is retried as TCP and still refused.
        drop(stream);
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let refused = closed.local_addr().unwrap();
        drop(closed);
        assert!(crate::connect_tcp_stream(refused, Some(&Multipath))
            .await
            .is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_atoi_reads_what_strconv_reads_and_zeroes_the_rest() {
        assert_eq!(go_atoi("42"), 42);
        assert_eq!(go_atoi("+7"), 7);
        assert_eq!(go_atoi("-0"), 0);
        assert_eq!(go_atoi("-13"), -13);
        assert_eq!(go_atoi(""), 0);
        assert_eq!(go_atoi("+"), 0);
        assert_eq!(go_atoi(" 1"), 0);
        assert_eq!(go_atoi("1_000"), 0);
        assert_eq!(go_atoi("0x10"), 0);
        assert_eq!(go_atoi("99999999999999999999"), i64::MAX);
        assert_eq!(go_atoi("-99999999999999999999"), i64::MIN);
        assert_eq!(go_atoi("-9223372036854775808"), i64::MIN);
    }

    #[test]
    fn parsed_tcp_fast_open_is_xray_cores_parse_tfo_value() {
        let parsed = |tcp_fast_open| {
            SocketOptions {
                tcp_fast_open,
                ..SocketOptions::default()
            }
            .parsed_tcp_fast_open()
        };
        assert_eq!(parsed(0), -1);
        assert_eq!(parsed(-1), 0);
        assert_eq!(parsed(i32::MIN), 0);
        assert_eq!(parsed(256), 256);
        assert_eq!(parsed(5), 5);
    }

    #[test]
    fn resolve_tcp_keepalive_defaults_to_30s_idle_10s_interval_and_honors_overrides() {
        let times = |idle, interval| SocketOptions {
            tcp_keep_alive_idle: idle,
            tcp_keep_alive_interval: interval,
            ..SocketOptions::default()
        };

        assert_eq!(
            SocketOptions::default().resolve_tcp_keepalive().unwrap(),
            Some((Duration::from_secs(30), Duration::from_secs(10)))
        );
        assert_eq!(
            times(60, 0).resolve_tcp_keepalive().unwrap(),
            Some((Duration::from_secs(60), Duration::from_secs(10)))
        );
        assert_eq!(
            times(0, 20).resolve_tcp_keepalive().unwrap(),
            Some((Duration::from_secs(30), Duration::from_secs(20)))
        );
        assert_eq!(
            times(45, 15).resolve_tcp_keepalive().unwrap(),
            Some((Duration::from_secs(45), Duration::from_secs(15)))
        );
        for (idle, interval) in [(-1, 0), (0, -1), (-1, -1)] {
            assert_eq!(
                times(idle, interval).resolve_tcp_keepalive().unwrap(),
                None,
                "{idle} {interval}"
            );
        }
        for (idle, interval) in [(5, -1), (-1, 5), (50_000, 50_000)] {
            let error = times(idle, interval).resolve_tcp_keepalive().unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_socket_options_apply_default_override_and_disabled_keepalive() {
        use std::os::windows::io::AsRawSocket;

        let make_socket = |tcp: bool, ipv6: bool| {
            let domain = if ipv6 {
                socket2::Domain::IPV6
            } else {
                socket2::Domain::IPV4
            };
            let kind = if tcp {
                socket2::Type::STREAM
            } else {
                socket2::Type::DGRAM
            };
            socket2::Socket::new(domain, kind, None).expect("create socket")
        };
        let handle = |socket: &socket2::Socket| SocketHandle {
            raw: socket.as_raw_socket() as i64,
        };

        // Default SocketOptions enables OS TCP keepalive (30s / 10s) on TCP sockets only.
        for ipv6 in [false, true] {
            let tcp = make_socket(true, ipv6);
            SocketOptions::default().apply(handle(&tcp), None).unwrap();
            assert!(tcp.keepalive().unwrap(), "ipv6 {ipv6}");
        }
        let udp = make_socket(false, false);
        SocketOptions::default().apply(handle(&udp), None).unwrap();
        // Windows rejects SO_KEEPALIVE on datagram sockets with WSAENOPROTOOPT (10042).
        assert!(matches!(udp.keepalive(), Ok(false) | Err(_)));

        // Explicit positive override enables keepalive.
        let tcp = make_socket(true, false);
        SocketOptions {
            tcp_keep_alive_idle: 45,
            tcp_keep_alive_interval: 15,
            ..SocketOptions::default()
        }
        .apply(handle(&tcp), None)
        .unwrap();
        assert!(tcp.keepalive().unwrap());

        // Explicit negative value disables keepalive even if previously enabled.
        SocketOptions {
            tcp_keep_alive_idle: -1,
            ..SocketOptions::default()
        }
        .apply(handle(&tcp), None)
        .unwrap();
        assert!(!tcp.keepalive().unwrap());

        // Opposite signs fail TCP sockets only.
        let invalid = SocketOptions {
            tcp_keep_alive_idle: 5,
            tcp_keep_alive_interval: -1,
            ..SocketOptions::default()
        };
        let err = invalid.apply(handle(&tcp), None).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        invalid.apply(handle(&udp), None).unwrap();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_sio_tcp_initial_rto_layout_and_loopback_connect_succeed() {
        use std::net::Ipv4Addr;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Verify exact Win32 ABI layout of TCP_INITIAL_RTO_PARAMETERS (<mstcpip.h>).
        assert_eq!(SIO_TCP_INITIAL_RTO, 0x9800_0011);
        assert_eq!(std::mem::size_of::<TcpInitialRtoParameters>(), 4);
        assert_eq!(std::mem::align_of::<TcpInitialRtoParameters>(), 2);
        assert_eq!(DEFAULT_WINDOWS_TCP_INITIAL_RTO_MS, 300);
        assert_eq!(DEFAULT_WINDOWS_TCP_MAX_SYN_RETRANSMISSIONS, 3);

        // Succeeds on unconnected IPv4 and IPv6 tokio TcpSockets and socket2::Socket.
        let v4_sock2 = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .expect("socket2 IPv4 TCP");
        apply_windows_tcp_initial_rto(&v4_sock2)
            .expect("SIO_TCP_INITIAL_RTO on unconnected socket2 IPv4 TCP");

        let v6_socket = tokio::net::TcpSocket::new_v6().expect("tokio IPv6 TcpSocket");
        apply_windows_tcp_initial_rto(&v6_socket)
            .expect("SIO_TCP_INITIAL_RTO on unconnected IPv6 TcpSocket");

        // Configure SIO_TCP_INITIAL_RTO before connect() on a real loopback TcpSocket.
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind loopback listener");
        let addr = listener.local_addr().unwrap();

        let accept_task = tokio::spawn(async move {
            let (mut server, _) = listener.accept().await.expect("accept loopback");
            let mut buf = [0u8; 4];
            server.read_exact(&mut buf).await.expect("read ping");
            assert_eq!(&buf, b"rto!");
            server.write_all(b"ok").await.expect("write ack");
        });

        let v4_socket = tokio::net::TcpSocket::new_v4().expect("tokio IPv4 TcpSocket");
        apply_windows_tcp_initial_rto(&v4_socket)
            .expect("SIO_TCP_INITIAL_RTO on unconnected IPv4 TcpSocket");
        let mut client = v4_socket.connect(addr).await.expect("connect loopback");
        client.write_all(b"rto!").await.expect("write ping");
        let mut ack = [0u8; 2];
        client.read_exact(&mut ack).await.expect("read ack");
        assert_eq!(&ack, b"ok");
        accept_task.await.unwrap();
    }
}
