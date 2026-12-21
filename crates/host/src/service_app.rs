use std::{
    collections::VecDeque,
    ffi::OsString,
    fs::{self, OpenOptions},
    io::{self, Write},
    os::windows::ffi::OsStrExt,
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crate::{
    flows::FlowJournal,
    identity::pipe_sid,
    network::{ControlRequest, NetworkLifecycle, current_connect_stage, verify_wintun},
};
use clap::Parser;
use tokio::{
    net::windows::named_pipe::NamedPipeServer,
    sync::{Semaphore, mpsc, oneshot, watch},
};
use vpn_ipc::{
    CONTROL_VERSION, Command, Control, NetworkState, Reply, Request, ServiceMode, Snapshot,
    VERSION, deadline,
    pipe::{DEFAULT_PIPE, LEGACY_PIPE, listen, local_client_pid},
    receive, send,
};
use windows_service::{
    define_windows_service,
    service::{
        PowerEventParam, ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState,
        ServiceStatus, ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, FILETIME, INVALID_HANDLE_VALUE},
    Storage::FileSystem::{
        CreateFileW, FILE_APPEND_DATA, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_ALWAYS, WriteFile,
    },
    System::Threading::GetCurrentProcessId,
};
#[cfg(feature = "experimental-wfp-redirect")]
use {
    crate::redirect::RedirectListener,
    clap::Args as ClapArgs,
    std::{collections::BTreeMap, net::SocketAddr},
};

const SERVICE_NAME: &str = "Yokaze";
const LEGACY_SERVICE_NAME: &str = "NexusVpn";
const MAX_CLIENTS: usize = 16;
const MAX_SUBSCRIBERS: usize = MAX_CLIENTS / 2;
const PIPE_SPARE_LISTENERS: usize = 2;
const MAX_CRASH_LOG_BYTES: u64 = 64 * 1024;
const MAX_CRASH_MSG_CHARS: usize = 160;
static SCM_OPTIONS: OnceLock<Args> = OnceLock::new();
static CRASH_DIR: OnceLock<PathBuf> = OnceLock::new();
static SEH_CRASH_PATH: OnceLock<Vec<u16>> = OnceLock::new();
static SEH_FALLBACK_CRASH_PATH: OnceLock<Vec<u16>> = OnceLock::new();
static POWER_RESUME_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub(crate) fn power_resume_generation() -> u64 {
    POWER_RESUME_SEQ.load(std::sync::atomic::Ordering::Acquire)
}

#[derive(Parser)]
struct Args {
    /// Run under the current user for development and IPC diagnostics.
    #[arg(long)]
    foreground: bool,
    #[arg(long, default_value = DEFAULT_PIPE, requires = "foreground")]
    pipe: String,
    /// Settings for the Wintun or System Proxy backend.
    #[arg(long)]
    network_config: Option<PathBuf>,
    /// Tokio network workers.
    #[arg(long, default_value_t = 4, value_parser = clap::value_parser!(u32).range(1..=16))]
    io_workers: u32,
    /// Delegate managed network operations to one Windows user SID.
    #[arg(long, requires = "network_config", value_parser = control_sid)]
    control_sid: Option<String>,
    /// Validate and load the official DLL without creating a network adapter.
    #[arg(long)]
    verify_wintun: Option<PathBuf>,
    #[cfg(feature = "experimental-wfp-redirect")]
    #[command(flatten)]
    redirect: RedirectOptions,
}

fn control_sid(value: &str) -> Result<String, &'static str> {
    let tail = value
        .strip_prefix("S-1-")
        .ok_or("expected a canonical SID")?;
    if value.len() > 184
        || tail
            .split('-')
            .any(|part| part.is_empty() || !part.bytes().all(|c| c.is_ascii_digit()))
    {
        return Err("expected a canonical SID");
    }
    Ok(value.into())
}

#[cfg(feature = "experimental-wfp-redirect")]
#[derive(ClapArgs)]
struct RedirectOptions {
    /// Local, operator-controlled Mihomo profile for the WFP TCP relay.
    #[arg(long, requires = "redirect_listen")]
    redirect_profile: Option<PathBuf>,
    /// Inline VLESS RAW node to use for redirected TCP connections.
    #[arg(long, requires = "redirect_profile")]
    redirect_node: Option<String>,
    /// Loopback address targeted by the WFP callout.
    #[arg(long, requires = "redirect_profile")]
    redirect_listen: Option<SocketAddr>,
    /// Local MRS provider cache entry (NAME=PATH). Repeat for each provider.
    #[arg(long, requires = "redirect_profile", conflicts_with = "redirect_node")]
    redirect_mrs: Vec<String>,
    /// Saved JSON choices for select groups.
    #[arg(long, requires = "redirect_profile", conflicts_with = "redirect_node")]
    redirect_selections: Option<PathBuf>,
    /// Directory for automatic HTTP MRS provider updates.
    #[arg(long, requires = "redirect_profile", conflicts_with = "redirect_node")]
    redirect_provider_cache: Option<PathBuf>,
}

#[cfg(feature = "experimental-wfp-redirect")]
impl RedirectOptions {
    async fn prepare(&self) -> io::Result<Option<RedirectListener>> {
        match (&self.redirect_profile, self.redirect_listen) {
            (Some(profile), Some(address)) => {
                let mut mrs = BTreeMap::new();
                for spec in &self.redirect_mrs {
                    let (name, path) = spec
                        .split_once('=')
                        .filter(|(name, path)| !name.is_empty() && !path.is_empty())
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "expected provider NAME=PATH",
                            )
                        })?;
                    if mrs.insert(name.into(), path.into()).is_some() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "duplicate provider mapping",
                        ));
                    }
                }
                RedirectListener::bind(
                    profile,
                    self.redirect_node.as_deref(),
                    address,
                    &mrs,
                    self.redirect_selections.as_deref(),
                    self.redirect_provider_cache.as_deref(),
                )
                .await
                .map(Some)
            }
            _ => Ok(None),
        }
    }
}

enum ServiceNetwork {
    Idle,
    Managed(Box<NetworkLifecycle>),
    #[cfg(feature = "experimental-wfp-redirect")]
    Experimental(Box<RedirectListener>),
}

impl ServiceNetwork {
    async fn prepare(options: &Args) -> io::Result<Self> {
        #[cfg(feature = "experimental-wfp-redirect")]
        if options.redirect.redirect_profile.is_some() {
            if options.network_config.is_some() {
                return Err(io::Error::other("choose one network backend"));
            }
            if let Some(listener) = options.redirect.prepare().await? {
                return Ok(Self::Experimental(Box::new(listener)));
            }
        }
        options
            .network_config
            .as_deref()
            .map_or(Ok(Self::Idle), |path| {
                Ok(Self::Managed(Box::new(NetworkLifecycle::from_file(path)?)))
            })
    }

    fn announce(&self) -> io::Result<()> {
        #[cfg(feature = "experimental-wfp-redirect")]
        if let Self::Experimental(listener) = self {
            println!("REDIRECT_READY {}", listener.local_addr()?);
        }
        Ok(())
    }
}

fn install_panic_hook() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let line = format_crash_breadcrumb(info);
        if let Some(path) = crash_log_path() {
            write_crash_breadcrumb(&path, &line);
        }
        crate::network::write_service_log("panic", &line);
        eprintln!("yokaze-service panic: {line}");
        previous(info);
    }));
}

#[repr(C)]
struct ExceptionPointers {
    exception_record: *const u8,
    context_record: *const u8,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn SetUnhandledExceptionFilter(
        filter: Option<unsafe extern "system" fn(*const ExceptionPointers) -> i32>,
    ) -> *mut std::ffi::c_void;
    fn GetModuleHandleExW(
        flags: u32,
        module_name: *const std::ffi::c_void,
        module: *mut *mut std::ffi::c_void,
    ) -> i32;
    fn GetModuleFileNameW(module: *mut std::ffi::c_void, filename: *mut u16, size: u32) -> u32;
    fn GetSystemTimeAsFileTime(filetime: *mut FILETIME);
}

unsafe fn read_u32_at(base: *const u8, offset: usize) -> u32 {
    unsafe { std::ptr::read_unaligned(base.add(offset).cast::<u32>()) }
}

unsafe fn read_u64_at(base: *const u8, offset: usize) -> u64 {
    unsafe { std::ptr::read_unaligned(base.add(offset).cast::<u64>()) }
}

struct StackBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackBuf<N> {
    const fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    #[cfg(test)]
    fn as_str(&self) -> &str {
        std::str::from_utf8(self.as_bytes()).unwrap_or("")
    }

    fn push_byte(&mut self, byte: u8) {
        if self.len < N {
            self.buf[self.len] = byte;
            self.len += 1;
        }
    }

    fn push_str(&mut self, s: &str) {
        let remaining = N.saturating_sub(self.len);
        if remaining == 0 {
            return;
        }
        let bytes = s.as_bytes();
        let mut copy_len = bytes.len().min(remaining);
        while copy_len > 0 && !s.is_char_boundary(copy_len) {
            copy_len -= 1;
        }
        if copy_len > 0 {
            self.buf[self.len..self.len + copy_len].copy_from_slice(&bytes[..copy_len]);
            self.len += copy_len;
        }
    }

    fn push_u64(&mut self, mut value: u64) {
        if value == 0 {
            self.push_byte(b'0');
            return;
        }
        let mut digits = [0u8; 20];
        let mut idx = digits.len();
        while value > 0 {
            idx -= 1;
            digits[idx] = b'0' + (value % 10) as u8;
            value /= 10;
        }
        let slice = &digits[idx..];
        let copy_len = slice.len().min(N.saturating_sub(self.len));
        if copy_len > 0 {
            self.buf[self.len..self.len + copy_len].copy_from_slice(&slice[..copy_len]);
            self.len += copy_len;
        }
    }

    fn push_u32(&mut self, value: u32) {
        self.push_u64(u64::from(value));
    }

    fn push_hex_u64(&mut self, mut value: u64) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        if value == 0 {
            self.push_byte(b'0');
            return;
        }
        let mut digits = [0u8; 16];
        let mut idx = digits.len();
        while value > 0 {
            idx -= 1;
            digits[idx] = HEX[(value & 0xf) as usize];
            value >>= 4;
        }
        let slice = &digits[idx..];
        let copy_len = slice.len().min(N.saturating_sub(self.len));
        if copy_len > 0 {
            self.buf[self.len..self.len + copy_len].copy_from_slice(&slice[..copy_len]);
            self.len += copy_len;
        }
    }

    fn push_hex_u32_padded(&mut self, value: u32) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut digits = [0u8; 8];
        let mut i = 0;
        while i < 8 {
            let shift = (7 - i) * 4;
            digits[i] = HEX[((value >> shift) & 0xf) as usize];
            i += 1;
        }
        let copy_len = digits.len().min(N.saturating_sub(self.len));
        if copy_len > 0 {
            self.buf[self.len..self.len + copy_len].copy_from_slice(&digits[..copy_len]);
            self.len += copy_len;
        }
    }

    fn push_utf16_ascii_lossy(&mut self, units: &[u16]) {
        for &unit in units {
            if self.len >= N {
                break;
            }
            let byte = if (0x20..=0x7e).contains(&unit) {
                unit as u8
            } else {
                b'?'
            };
            self.push_byte(byte);
        }
    }
}

fn utf16_basename(path: &[u16]) -> &[u16] {
    let mut start = 0;
    let mut i = 0;
    while i < path.len() {
        if path[i] == u16::from(b'\\') || path[i] == u16::from(b'/') {
            start = i + 1;
        }
        i += 1;
    }
    &path[start..]
}

struct SehRegisters {
    rip: u64,
    rsp: u64,
    rbp: u64,
    rax: u64,
    rbx: u64,
    rcx: u64,
    rdx: u64,
    rsi: u64,
    rdi: u64,
    r8: u64,
    r9: u64,
}

struct SehExceptionInfo<'a> {
    ts: u64,
    pid: u32,
    code: u32,
    module_path: Option<&'a [u16]>,
    rva: u64,
    addr: u64,
    info0: u64,
    info1: u64,
    stage: &'a str,
    regs: Option<SehRegisters>,
}

fn format_seh_crash_line<const N: usize>(out: &mut StackBuf<N>, info: &SehExceptionInfo<'_>) {
    out.push_str("ts=");
    out.push_u64(info.ts);
    out.push_str(" pid=");
    out.push_u32(info.pid);
    out.push_str(" seh code=0x");
    out.push_hex_u32_padded(info.code);
    out.push_str(" loc=");
    if let Some(path) = info.module_path {
        let base = utf16_basename(path);
        if base.is_empty() {
            out.push_str("module");
        } else {
            out.push_utf16_ascii_lossy(base);
        }
        out.push_str("+0x");
        out.push_hex_u64(info.rva);
    } else {
        out.push_str("unknown");
    }
    out.push_str(" addr=0x");
    out.push_hex_u64(info.addr);
    out.push_str(" op=");
    out.push_u64(info.info0);
    out.push_str(" target=0x");
    out.push_hex_u64(info.info1);
    out.push_str(" stage=");
    out.push_str(info.stage);
    if let Some(r) = &info.regs {
        out.push_str(" rip=0x");
        out.push_hex_u64(r.rip);
        out.push_str(" rsp=0x");
        out.push_hex_u64(r.rsp);
        out.push_str(" rbp=0x");
        out.push_hex_u64(r.rbp);
        out.push_str(" rax=0x");
        out.push_hex_u64(r.rax);
        out.push_str(" rbx=0x");
        out.push_hex_u64(r.rbx);
        out.push_str(" rcx=0x");
        out.push_hex_u64(r.rcx);
        out.push_str(" rdx=0x");
        out.push_hex_u64(r.rdx);
        out.push_str(" rsi=0x");
        out.push_hex_u64(r.rsi);
        out.push_str(" rdi=0x");
        out.push_hex_u64(r.rdi);
        out.push_str(" r8=0x");
        out.push_hex_u64(r.r8);
        out.push_str(" r9=0x");
        out.push_hex_u64(r.r9);
    }
    if out.len < N {
        out.push_byte(b'\n');
    } else if N > 0 {
        out.buf[N - 1] = b'\n';
    }
}

fn encode_wide_nul(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain([0]).collect()
}

fn ensure_parent_dir(path: &Path) {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = fs::create_dir_all(parent);
    }
}

fn set_crash_dir(dir: PathBuf) {
    let path = dir.join("last-crash.txt");
    if CRASH_DIR.set(dir).is_ok() {
        ensure_parent_dir(&path);
        let _ = SEH_CRASH_PATH.set(encode_wide_nul(&path));
    }
}

unsafe extern "system" fn seh_unhandled_exception_filter(
    pointers: *const ExceptionPointers,
) -> i32 {
    const EXCEPTION_CONTINUE_SEARCH: i32 = 0;
    const GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT: u32 = 0x0000_0002;
    const GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS: u32 = 0x0000_0004;
    const WINDOWS_TO_UNIX_EPOCH_100NS: u64 = 116_444_736_000_000_000;

    if pointers.is_null() {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    let rec = unsafe { (*pointers).exception_record };
    let ctx = unsafe { (*pointers).context_record };
    if rec.is_null() {
        return EXCEPTION_CONTINUE_SEARCH;
    }

    // Verified against Windows SDK x64 EXCEPTION_RECORD / CONTEXT layout.
    let code = unsafe { read_u32_at(rec, 0) };
    let addr = unsafe { read_u64_at(rec, 16) };
    let num_params = unsafe { read_u32_at(rec, 24) };
    let info0 = if num_params >= 1 {
        unsafe { read_u64_at(rec, 32) }
    } else {
        0
    };
    let info1 = if num_params >= 2 {
        unsafe { read_u64_at(rec, 40) }
    } else {
        0
    };

    let mut module_handle: *mut std::ffi::c_void = std::ptr::null_mut();
    let mut mod_buf = [0u16; 260];
    let mut rva = 0u64;
    let module_path = if unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            addr as *const std::ffi::c_void,
            &mut module_handle,
        )
    } != 0
        && !module_handle.is_null()
    {
        rva = addr.saturating_sub(module_handle as usize as u64);
        let len = unsafe {
            GetModuleFileNameW(module_handle, mod_buf.as_mut_ptr(), mod_buf.len() as u32)
        };
        let clamped = (len as usize).min(mod_buf.len());
        Some(&mod_buf[..clamped])
    } else {
        None
    };

    let regs = if cfg!(target_arch = "x86_64") && !ctx.is_null() {
        Some(SehRegisters {
            rax: unsafe { read_u64_at(ctx, 120) },
            rcx: unsafe { read_u64_at(ctx, 128) },
            rdx: unsafe { read_u64_at(ctx, 136) },
            rbx: unsafe { read_u64_at(ctx, 144) },
            rsp: unsafe { read_u64_at(ctx, 152) },
            rbp: unsafe { read_u64_at(ctx, 160) },
            rsi: unsafe { read_u64_at(ctx, 168) },
            rdi: unsafe { read_u64_at(ctx, 176) },
            r8: unsafe { read_u64_at(ctx, 184) },
            r9: unsafe { read_u64_at(ctx, 192) },
            rip: unsafe { read_u64_at(ctx, 248) },
        })
    } else {
        None
    };

    let mut ft = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    unsafe {
        GetSystemTimeAsFileTime(&mut ft);
    }
    let ticks = (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime);
    let ts = ticks.saturating_sub(WINDOWS_TO_UNIX_EPOCH_100NS) / 10_000_000;
    let pid = unsafe { GetCurrentProcessId() };
    let stage = current_connect_stage();

    let mut line = StackBuf::<768>::new();
    format_seh_crash_line(
        &mut line,
        &SehExceptionInfo {
            ts,
            pid,
            code,
            module_path,
            rva,
            addr,
            info0,
            info1,
            stage,
            regs,
        },
    );

    // Zero-allocation, lock-free direct append to the pre-computed crash path.
    if let Some(path) = SEH_CRASH_PATH
        .get()
        .or_else(|| SEH_FALLBACK_CRASH_PATH.get())
    {
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                FILE_APPEND_DATA,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        if handle != INVALID_HANDLE_VALUE && !handle.is_null() {
            let bytes = line.as_bytes();
            let mut written = 0u32;
            unsafe {
                WriteFile(
                    handle,
                    bytes.as_ptr(),
                    bytes.len() as u32,
                    &mut written,
                    std::ptr::null_mut(),
                );
                CloseHandle(handle);
            }
        }
    }
    EXCEPTION_CONTINUE_SEARCH
}

fn install_seh_crash_handler() {
    if let Some(path) = crash_log_path() {
        ensure_parent_dir(&path);
        let _ = SEH_FALLBACK_CRASH_PATH.set(encode_wide_nul(&path));
    }
    unsafe {
        SetUnhandledExceptionFilter(Some(seh_unhandled_exception_filter));
    }
}

fn crash_log_path() -> Option<PathBuf> {
    if let Some(dir) = CRASH_DIR.get() {
        return Some(dir.join("last-crash.txt"));
    }
    if let Some(program_data) = std::env::var_os("ProgramData") {
        return Some(
            PathBuf::from(program_data)
                .join("Yokaze")
                .join("last-crash.txt"),
        );
    }
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("last-crash.txt")))
}

fn write_crash_breadcrumb(path: &Path, line: &str) {
    ensure_parent_dir(path);
    let truncate = fs::metadata(path)
        .map(|meta| meta.len() >= MAX_CRASH_LOG_BYTES)
        .unwrap_or(false);
    if let Ok(mut file) = OpenOptions::new()
        .create(true)
        .write(true)
        .append(!truncate)
        .truncate(truncate)
        .open(path)
    {
        let _ = writeln!(file, "{line}");
    }
}

fn format_crash_breadcrumb(info: &std::panic::PanicHookInfo<'_>) -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let pid = std::process::id();
    let stage = current_connect_stage();
    let location = info
        .location()
        .map(|loc| format!("{}:{}", loc.file(), loc.line()))
        .unwrap_or_else(|| "unknown:0".to_owned());
    let raw_msg = if let Some(s) = info.payload().downcast_ref::<&str>() {
        *s
    } else if let Some(s) = info.payload().downcast_ref::<String>() {
        s.as_str()
    } else {
        "non-string panic payload"
    };
    let msg = redact_panic_message(raw_msg);
    format!("ts={ts} pid={pid} stage={stage} loc={location} msg={msg}")
}

fn redact_panic_message(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    if [
        "proxies:",
        "proxy-groups:",
        "nameserver",
        "privatekey",
        "[interface]",
        "[peer]",
        "\"inbounds\"",
        "\"outbounds\"",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
    {
        return "[redacted config payload]".to_owned();
    }

    let mut out = String::new();
    for part in raw.split_whitespace() {
        let cleaned: String = part
            .chars()
            .map(|ch| if ch.is_control() { ' ' } else { ch })
            .collect();
        let token = cleaned.trim_matches(|c| matches!(c, '"' | '\'' | ',' | ';' | '(' | ')'));
        if token.is_empty() {
            continue;
        }
        let lower_tok = token.to_ascii_lowercase();
        let scrubbed = if lower_tok.contains("://") {
            "[REDACTED_URL]"
        } else if [
            "token=", "token:", "key=", "key:", "secret", "password", "uuid", "private", "psk",
            "auth=", "auth:", "cookie", "bearer",
        ]
        .iter()
        .any(|k| lower_tok.contains(k))
            || (!token.contains(':')
                && token.len() >= 32
                && token.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_')
                }))
        {
            "[REDACTED]"
        } else if token.contains(":\\") || token.starts_with("\\\\") {
            "[REDACTED_PATH]"
        } else {
            token
        };
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(scrubbed);
        if out.chars().count() >= MAX_CRASH_MSG_CHARS {
            break;
        }
    }
    let truncated: String = out.chars().take(MAX_CRASH_MSG_CHARS).collect();
    if truncated.is_empty() {
        "panic".to_owned()
    } else {
        truncated
    }
}

define_windows_service!(ffi_service_main, service_main);

pub fn run_cli() -> Result<(), Box<dyn std::error::Error>> {
    run_from(std::env::args_os())
}

pub fn run_from<I, T>(args: I) -> Result<(), Box<dyn std::error::Error>>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    install_panic_hook();
    install_seh_crash_handler();
    let args = Args::parse_from(args);
    if let Some(dir) = args
        .network_config
        .as_deref()
        .and_then(Path::parent)
        .filter(|p| !p.as_os_str().is_empty())
    {
        set_crash_dir(dir.to_path_buf());
    }
    if let Some(path) = &args.verify_wintun {
        verify_wintun(path)?;
        println!("WINTUN_PACKAGE_VERIFIED");
        return Ok(());
    }
    if args.foreground {
        let (shutdown, stop) = watch::channel(false);
        let handle = std::thread::Builder::new()
            .name("yokaze-svc".into())
            .stack_size(8 * 1024 * 1024)
            .spawn(move || -> io::Result<()> {
                runtime(args.io_workers)?.block_on(async {
                    let listener = listen(&args.pipe, true)?;
                    let network = ServiceNetwork::prepare(&args).await?;
                    let shutdown_task = tokio::spawn(async move {
                        if tokio::signal::ctrl_c().await.is_ok() {
                            shutdown.send_replace(true);
                        }
                    });
                    println!("IPC_READY");
                    network.announce()?;
                    let result = run(
                        args.pipe,
                        listener,
                        ServiceMode::Foreground,
                        stop,
                        network,
                        args.control_sid,
                        None,
                    )
                    .await;
                    shutdown_task.abort();
                    result
                })
            })?;
        handle
            .join()
            .map_err(|_| io::Error::other("service thread panicked"))??;
    } else {
        SCM_OPTIONS
            .set(args)
            .map_err(|_| io::Error::other("service configuration already initialized"))?;
        service_dispatcher::start(SERVICE_NAME, ffi_service_main)?;
    }
    Ok(())
}

fn runtime(workers: u32) -> io::Result<tokio::runtime::Runtime> {
    let mut builder = if workers == 1 {
        tokio::runtime::Builder::new_current_thread()
    } else {
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        builder
            .worker_threads(workers as usize)
            .thread_stack_size(8 * 1024 * 1024)
            .thread_name("yokaze-io");
        builder
    };
    builder.enable_all().build()
}

fn service_main(args: Vec<OsString>) {
    let name = match args.first().and_then(|name| name.to_str()) {
        Some(name) if name.eq_ignore_ascii_case(LEGACY_SERVICE_NAME) => LEGACY_SERVICE_NAME,
        _ => SERVICE_NAME,
    };
    if let Err(err) = run_as_service(name) {
        crate::network::write_service_log("service_main", &format!("service {name} exited: {err}"));
    }
}

fn is_power_resume_event(param: &PowerEventParam) -> bool {
    matches!(
        param,
        PowerEventParam::ResumeAutomatic
            | PowerEventParam::ResumeSuspend
            | PowerEventParam::ResumeCritical
    )
}

fn run_as_service(name: &str) -> Result<(), Box<dyn std::error::Error>> {
    let (shutdown, stop) = watch::channel(false);
    let state = service_control_handler::register(name, move |event| match event {
        ServiceControl::Stop | ServiceControl::Shutdown | ServiceControl::Preshutdown => {
            shutdown.send_replace(true);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::PowerEvent(param) => {
            if is_power_resume_event(&param) {
                POWER_RESUME_SEQ.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                crate::network::write_service_log(
                    "power_event",
                    &format!("system power resume notified ({param:?})"),
                );
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    let status = |current_state, controls_accepted, code| ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state,
        controls_accepted,
        exit_code: ServiceExitCode::Win32(code),
        checkpoint: 0,
        wait_hint: Duration::ZERO,
        process_id: None,
    };
    state.set_service_status(status(
        ServiceState::StartPending,
        ServiceControlAccept::empty(),
        0,
    ))?;
    let workers = SCM_OPTIONS.get().map_or(4, |options| options.io_workers);
    // Run the service event loop and connect_inner future on a dedicated 8 MiB stack thread
    // instead of the 1 MiB Windows SCM dispatcher thread.
    let worker_handle = std::thread::Builder::new()
        .name("yokaze-svc".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || -> io::Result<()> {
            runtime(workers)?.block_on(async {
                let listener = listen(DEFAULT_PIPE, true)?;
                let legacy = listen(LEGACY_PIPE, true)?;
                let network = match SCM_OPTIONS.get() {
                    Some(options) => ServiceNetwork::prepare(options).await?,
                    None => ServiceNetwork::Idle,
                };
                let mut accepted = ServiceControlAccept::STOP
                    | ServiceControlAccept::SHUTDOWN
                    | ServiceControlAccept::POWER_EVENT;
                if matches!(&network, ServiceNetwork::Managed(manager) if manager.allows_preshutdown()) {
                    // Use the default OS budget to run the existing rollback
                    // while the network stack is still available.
                    accepted |= ServiceControlAccept::PRESHUTDOWN;
                }
                state
                    .set_service_status(status(ServiceState::Running, accepted, 0))
                    .map_err(io::Error::other)?;
                let control_sid = SCM_OPTIONS
                    .get()
                    .and_then(|options| options.control_sid.clone());
                if *stop.borrow() {
                    return Ok(());
                }
                let mut stopping = stop.clone();
                let lifetime = run(
                    DEFAULT_PIPE.into(),
                    listener,
                    ServiceMode::WindowsService,
                    stop,
                    network,
                    control_sid,
                    Some(legacy),
                );
                tokio::pin!(lifetime);
                tokio::select! {
                    biased;
                    request = stopping.wait_for(|requested| *requested) => {
                        if request.is_ok() {
                            let mut pending = status(ServiceState::StopPending, ServiceControlAccept::empty(), 0);
                            pending.checkpoint = 1;
                            pending.wait_hint = Duration::from_secs(8);
                            if state.set_service_status(pending).is_err() {
                                eprintln!("could not publish service stop pending");
                            }
                        }
                        lifetime.await
                    }
                    result = &mut lifetime => result,
                }
            })
        });
    let result = match worker_handle {
        Ok(handle) => match handle.join() {
            Ok(res) => res,
            Err(_) => Err(io::Error::other("service worker thread panicked")),
        },
        Err(err) => Err(err),
    };
    if let Err(err) = &result {
        crate::network::write_service_log(
            "service_exit",
            &format!("service stopped with error: {err}"),
        );
        eprintln!("service stopped with a listener or configuration error: {err}");
    }
    state.set_service_status(status(
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        if result.is_ok() { 0 } else { 1064 },
    ))?;
    result.map_err(Into::into)
}

async fn run(
    pipe_name: String,
    listener: NamedPipeServer,
    service_mode: ServiceMode,
    mut stop: watch::Receiver<bool>,
    network: ServiceNetwork,
    control_sid: Option<String>,
    legacy: Option<NamedPipeServer>,
) -> io::Result<()> {
    let journal = Arc::new(FlowJournal::default());
    let started = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let (state, _) = watch::channel(Snapshot {
        instance: format!("{}-{started}", std::process::id()),
        sequence: 1,
        service_mode,
        network: if matches!(network, ServiceNetwork::Managed(_)) {
            NetworkState::Disconnected
        } else {
            NetworkState::Unavailable
        },
        flows: Vec::new(),
    });
    if matches!(network, ServiceNetwork::Idle) {
        return run_pipes(pipe_name, listener, legacy, state, stop, journal, None).await;
    }
    let (control, commands) = if let Some(sid) = control_sid {
        let (sender, receiver) = mpsc::channel(8);
        (Some(Arc::new(Controller { sid, sender })), Some(receiver))
    } else {
        (None, None)
    };
    let (shutdown, backend_stop) = watch::channel(*stop.borrow());
    let shutdown_from_parent = shutdown.clone();
    let parent = tokio::spawn(async move {
        let _ = stop.wait_for(|requested| *requested).await;
        shutdown_from_parent.send_replace(true);
    });
    let (pipe, backend) = tokio::join!(
        async {
            let result = run_pipes(
                pipe_name,
                listener,
                legacy,
                state.clone(),
                backend_stop.clone(),
                journal.clone(),
                control,
            )
            .await;
            shutdown.send_replace(true);
            result
        },
        async {
            let result = match network {
                ServiceNetwork::Managed(manager) => {
                    manager
                        .run(backend_stop.clone(), commands, |network| {
                            publish_network(&state, network)
                        })
                        .await
                }
                #[cfg(feature = "experimental-wfp-redirect")]
                ServiceNetwork::Experimental(listener) => {
                    listener.run(backend_stop.clone(), journal.clone()).await
                }
                ServiceNetwork::Idle => Ok(()),
            };
            shutdown.send_replace(true);
            result
        }
    );
    parent.abort();
    pipe.and(backend)
}

async fn run_pipes(
    name: String,
    listener: NamedPipeServer,
    legacy: Option<NamedPipeServer>,
    state: watch::Sender<Snapshot>,
    stop: watch::Receiver<bool>,
    journal: Arc<FlowJournal>,
    control: Option<Arc<Controller>>,
) -> io::Result<()> {
    if let Some(legacy) = legacy {
        tokio::try_join!(
            run_pipe(
                name,
                listener,
                state.clone(),
                stop.clone(),
                journal.clone(),
                control.clone()
            ),
            run_pipe(LEGACY_PIPE.into(), legacy, state, stop, journal, control),
        )?;
        Ok(())
    } else {
        run_pipe(name, listener, state, stop, journal, control).await
    }
}

struct Controller {
    sid: String,
    sender: mpsc::Sender<ControlRequest>,
}

impl Controller {
    fn authorized(&self, sid: &str, operation: &Control) -> bool {
        match operation {
            Control::Connect { .. }
            | Control::Disconnect
            | Control::Select { .. }
            | Control::Profiles
            | Control::UseProfile { .. }
            | Control::Connections { .. }
            | Control::CloseConnection { .. }
            | Control::Groups { .. }
            | Control::SelectGroup { .. }
            | Control::Preferences { .. }
            | Control::SetAwgExperiments { .. }
            | Control::RefreshSubscription
            | Control::ApplySubscription
            | Control::Diagnostics
            | Control::SetMode { .. }
            | Control::SetRouteMode { .. }
            | Control::SetDomainRules { .. }
            | Control::SetAppRules { .. }
            | Control::CheckPrimary
            | Control::CancelCheck
            | Control::ProbeGroups
            | Control::ExplainRoute { .. } => sid == self.sid,
        }
    }
}

fn publish_network(state: &watch::Sender<Snapshot>, network: NetworkState) {
    state.send_if_modified(|snapshot| {
        if snapshot.network == network {
            return false;
        }
        snapshot.sequence += 1;
        snapshot.network = network;
        true
    });
}

fn refill_pipe_spares(pipe_name: &str, spares: &mut VecDeque<NamedPipeServer>) {
    while spares.len() < PIPE_SPARE_LISTENERS {
        match listen(pipe_name, false) {
            Ok(spare) => spares.push_back(spare),
            Err(err) => {
                crate::network::write_service_log(
                    "pipe",
                    &format!("spare_create_err pipe={pipe_name} err={err}"),
                );
                break;
            }
        }
    }
}

async fn next_pipe_listener(
    pipe_name: &str,
    spares: &mut VecDeque<NamedPipeServer>,
    stop: &mut watch::Receiver<bool>,
) -> Option<NamedPipeServer> {
    if let Some(spare) = spares.pop_front() {
        refill_pipe_spares(pipe_name, spares);
        return Some(spare);
    }
    loop {
        match listen(pipe_name, false) {
            Ok(fresh) => {
                refill_pipe_spares(pipe_name, spares);
                return Some(fresh);
            }
            Err(err) => {
                crate::network::write_service_log(
                    "pipe",
                    &format!("listen_recreate_err pipe={pipe_name} err={err}"),
                );
                tokio::select! {
                    biased;
                    _ = stop.wait_for(|requested| *requested) => return None,
                    _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                }
            }
        }
    }
}

async fn run_pipe(
    pipe_name: String,
    mut listener: NamedPipeServer,
    state: watch::Sender<Snapshot>,
    mut stop: watch::Receiver<bool>,
    journal: Arc<FlowJournal>,
    control: Option<Arc<Controller>>,
) -> io::Result<()> {
    let snapshots = state.subscribe();
    let clients = Arc::new(Semaphore::new(MAX_CLIENTS));
    let subscribers = Arc::new(Semaphore::new(MAX_SUBSCRIBERS));
    // Keep spare listening instances open in the kernel so concurrent clients never hit
    // ERROR_PIPE_BUSY during the handoff window after `connect()` completes.
    let mut spares = VecDeque::with_capacity(PIPE_SPARE_LISTENERS);
    refill_pipe_spares(&pipe_name, &mut spares);
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = async { let _ = stop.wait_for(|requested| *requested).await; } => break,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
            permit = Arc::clone(&clients).acquire_owned() => {
                let permit = permit.map_err(io::Error::other)?;
                let connect_result = tokio::select! {
                    biased;
                    _ = stop.wait_for(|requested| *requested) => break,
                    result = listener.connect() => result,
                };
                match connect_result {
                    Ok(()) => {
                        let Some(next) = next_pipe_listener(&pipe_name, &mut spares, &mut stop).await else {
                            break;
                        };
                        let pipe = std::mem::replace(&mut listener, next);
                        let snapshots = snapshots.clone();
                        let journal = journal.clone();
                        let control = control.clone();
                        let subscribers = Arc::clone(&subscribers);
                        tasks.spawn(async move {
                            let _permit = permit;
                            let _ = handle(pipe, snapshots, journal, control, subscribers).await;
                        });
                    }
                    Err(err) => {
                        crate::network::write_service_log(
                            "pipe",
                            &format!("accept_err pipe={pipe_name} err={err}"),
                        );
                        let Some(next) = next_pipe_listener(&pipe_name, &mut spares, &mut stop).await else {
                            break;
                        };
                        listener = next;
                    }
                }
            }
        }
    }
    drop(spares);
    publish_network(&state, NetworkState::Stopping);
    drop(state);
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}

async fn handle(
    mut pipe: NamedPipeServer,
    mut state: watch::Receiver<Snapshot>,
    journal: Arc<FlowJournal>,
    control: Option<Arc<Controller>>,
    subscribers: Arc<Semaphore>,
) -> io::Result<()> {
    local_client_pid(&pipe)?;
    let first = deadline(receive(&mut pipe)).await?;
    match first {
        Request::Hello { version: VERSION } => {
            deadline(send(&mut pipe, &Reply::Hello { version: VERSION })).await?
        }
        Request::Hello {
            version: CONTROL_VERSION,
        } => {
            deadline(send(
                &mut pipe,
                &Reply::Hello {
                    version: CONTROL_VERSION,
                },
            ))
            .await?;
            return handle_control(&mut pipe, control.as_deref()).await;
        }
        Request::Hello { .. } => {
            return deadline(send(&mut pipe, &Reply::Incompatible { supported: VERSION })).await;
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "version handshake required",
            ));
        }
    }
    let Request::Query { id, command } = deadline(receive(&mut pipe)).await? else {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "query required"));
    };
    let _sub_permit = if matches!(command, Command::Subscribe) {
        match subscribers.try_acquire_owned() {
            Ok(permit) => Some(permit),
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "subscriber limit reached",
                ));
            }
        }
    } else {
        None
    };
    let sid = pipe_sid(&pipe).ok();
    let mut changes = journal.subscribe();
    let mut snapshot = state.borrow_and_update().clone();
    snapshot.flows = journal.for_user(sid.as_deref());
    deadline(send(
        &mut pipe,
        &Reply::Status {
            id,
            snapshot: snapshot.clone(),
        },
    ))
    .await?;
    if matches!(command, Command::Subscribe) {
        loop {
            tokio::select! {
                changed = state.changed() => {
                    if changed.is_err() { break; }
                }
                _ = changes.changed() => {},
                _ = receive::<Request>(&mut pipe) => break,
            }
            let mut next = state.borrow_and_update().clone();
            next.sequence = snapshot.sequence;
            next.flows = journal.for_user(sid.as_deref());
            if next != snapshot {
                next.sequence += 1;
                deadline(send(
                    &mut pipe,
                    &Reply::Event {
                        snapshot: next.clone(),
                    },
                ))
                .await?;
                snapshot = next;
            }
        }
    }
    Ok(())
}

async fn handle_control(
    pipe: &mut NamedPipeServer,
    controller: Option<&Controller>,
) -> io::Result<()> {
    let Request::Control { id, command } = deadline(receive(pipe)).await? else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "control request required",
        ));
    };
    let sid = pipe_sid(pipe);
    let result = async {
        let controller = controller.ok_or("network control is disabled")?;
        let sid = sid.map_err(|_| "client identity could not be verified")?;
        if !controller.authorized(&sid, &command) {
            return Err("operation is not authorized for this Windows user");
        }
        let (reply, result) = oneshot::channel();
        controller
            .sender
            .try_send(ControlRequest { command, reply })
            .map_err(|_| "network controller unavailable or busy")?;
        tokio::time::timeout(Duration::from_secs(28), result)
            .await
            .map_err(|_| "operation did not complete before the response deadline")?
            .map_err(|_| "network controller stopped")?
    }
    .await;
    let reply = match result {
        Ok(status) => Reply::Controlled { id, status },
        Err(reason) => Reply::Denied {
            id,
            reason: reason.into(),
        },
    };
    deadline(send(pipe, &reply)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_workers_defaults_to_four() {
        let args = Args::try_parse_from(["yokaze-service"]).unwrap();
        assert_eq!(args.io_workers, 4);
    }

    #[test]
    fn redact_panic_message_scrubs_urls_tokens_paths_and_yaml() {
        let msg = redact_panic_message(
            "failed fetching https://sub.example.com/api?token=secret123 from C:\\Users\\alice\\cfg.json\nwith key=abcd",
        );
        assert!(!msg.contains("https://"));
        assert!(!msg.contains("secret123"));
        assert!(!msg.contains("C:\\Users"));
        assert!(!msg.contains("abcd"));
        assert!(msg.contains("[REDACTED_URL]"));
        assert!(msg.contains("[REDACTED_PATH]"));
        assert!(msg.contains("[REDACTED]"));

        let yaml = redact_panic_message("proxies:\n  - {name: node, uuid: 1234-5678}");
        assert_eq!(yaml, "[redacted config payload]");
    }

    #[test]
    fn write_crash_breadcrumb_creates_last_crash_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("last-crash.txt");
        write_crash_breadcrumb(
            &path,
            "ts=1 pid=42 stage=bridge_start loc=mod.rs:10 msg=test",
        );
        let content = fs::read_to_string(&path).unwrap();
        assert!(content.contains("stage=bridge_start"));
        assert!(content.contains("loc=mod.rs:10"));
    }

    #[test]
    fn controller_authorizes_explain_route_only_for_matching_sid() {
        let (sender, _receiver) = mpsc::channel(1);
        let controller = Controller {
            sid: "S-1-5-21-1000-2000-3000-1001".into(),
            sender,
        };
        let cmd = Control::ExplainRoute {
            host: Some("discord.com".into()),
            process: Some("discord.exe".into()),
            port: Some(443),
            tcp: true,
        };
        assert!(controller.authorized("S-1-5-21-1000-2000-3000-1001", &cmd));
        assert!(!controller.authorized("S-1-5-21-1000-2000-3000-9999", &cmd));
    }

    #[test]
    fn power_event_filter_only_triggers_on_actual_resume() {
        assert!(is_power_resume_event(&PowerEventParam::ResumeAutomatic));
        assert!(is_power_resume_event(&PowerEventParam::ResumeSuspend));
        assert!(is_power_resume_event(&PowerEventParam::ResumeCritical));
        assert!(!is_power_resume_event(&PowerEventParam::PowerStatusChange));
        assert!(!is_power_resume_event(&PowerEventParam::BatteryLow));
        assert!(!is_power_resume_event(&PowerEventParam::Suspend));
    }

    #[tokio::test]
    async fn subscribers_cannot_starve_control_or_status_clients() {
        let pipe_name = format!("yokaze-test-pipe-{}", std::process::id());
        let listener = listen(&pipe_name, true).unwrap();
        let (state, _) = watch::channel(Snapshot {
            instance: "test".into(),
            sequence: 1,
            service_mode: ServiceMode::Foreground,
            network: NetworkState::Disconnected,
            flows: Vec::new(),
        });
        let (stop_tx, stop_rx) = watch::channel(false);
        let journal = Arc::new(FlowJournal::default());
        let server = tokio::spawn(run_pipe(
            pipe_name.clone(),
            listener,
            state,
            stop_rx,
            journal,
            None,
        ));

        let mut active_subs = Vec::new();
        for _ in 0..MAX_SUBSCRIBERS {
            let mut client = vpn_ipc::pipe::Client::connect(&pipe_name).await.unwrap();
            let _ = client.request(Command::Subscribe).await.unwrap();
            active_subs.push(client);
        }

        // An extra subscriber above MAX_SUBSCRIBERS is rejected immediately rather than
        // consuming the remaining slots reserved for Control and Status requests.
        let mut extra_sub = vpn_ipc::pipe::Client::connect(&pipe_name).await.unwrap();
        assert!(extra_sub.request(Command::Subscribe).await.is_err());

        // Status queries and Control handshakes still succeed while subscriber slots are full.
        let mut status_client = vpn_ipc::pipe::Client::connect(&pipe_name).await.unwrap();
        let snap = status_client.request(Command::GetStatus).await.unwrap();
        assert_eq!(snap.instance, "test");

        stop_tx.send_replace(true);
        drop(active_subs);
        let _ = server.await.unwrap();
    }

    #[test]
    fn stack_buf_formats_seh_crash_line_and_truncates_safely() {
        let mod_path: Vec<u16> = "C:\\Program Files\\Yokaze\\yokaze-service.exe"
            .encode_utf16()
            .collect();
        let mut full = StackBuf::<768>::new();
        format_seh_crash_line(
            &mut full,
            &SehExceptionInfo {
                ts: 1_760_000_000,
                pid: 4242,
                code: 0xc000_0005,
                module_path: Some(&mod_path),
                rva: 0x1a2b,
                addr: 0x0000_7ff7_0000_1a2b,
                info0: 1,
                info1: 0xdead_beef,
                stage: "bridge_start",
                regs: Some(SehRegisters {
                    rip: 0x7ff7_0000_1a2b,
                    rsp: 0x0010_ff00,
                    rbp: 0x0010_ff80,
                    rax: 0,
                    rbx: 0x11,
                    rcx: 0x22,
                    rdx: 0x33,
                    rsi: 0x44,
                    rdi: 0x55,
                    r8: 0x66,
                    r9: 0x77,
                }),
            },
        );
        let text = full.as_str();
        assert_eq!(
            text,
            "ts=1760000000 pid=4242 seh code=0xc0000005 loc=yokaze-service.exe+0x1a2b \
             addr=0x7ff700001a2b op=1 target=0xdeadbeef stage=bridge_start \
             rip=0x7ff700001a2b rsp=0x10ff00 rbp=0x10ff80 rax=0x0 rbx=0x11 \
             rcx=0x22 rdx=0x33 rsi=0x44 rdi=0x55 r8=0x66 r9=0x77\n"
        );

        // Unknown / empty / non-ASCII module paths format cleanly without control chars.
        let mut unknown = StackBuf::<256>::new();
        format_seh_crash_line(
            &mut unknown,
            &SehExceptionInfo {
                ts: 0,
                pid: 0,
                code: 0x0000_00ab,
                module_path: None,
                rva: 0,
                addr: 0,
                info0: 0,
                info1: 0,
                stage: "idle",
                regs: None,
            },
        );
        assert_eq!(
            unknown.as_str(),
            "ts=0 pid=0 seh code=0x000000ab loc=unknown addr=0x0 op=0 target=0x0 stage=idle\n"
        );

        let weird_mod: Vec<u16> = vec![
            u16::from(b'C'),
            u16::from(b':'),
            u16::from(b'/'),
            u16::from(b'a'),
            0x000a,
            0x0416,
            u16::from(b'z'),
        ];
        let mut scrubbed = StackBuf::<256>::new();
        format_seh_crash_line(
            &mut scrubbed,
            &SehExceptionInfo {
                ts: 1,
                pid: 2,
                code: 1,
                module_path: Some(&weird_mod),
                rva: 0x10,
                addr: 0x20,
                info0: 0,
                info1: 0,
                stage: "idle",
                regs: None,
            },
        );
        assert!(scrubbed.as_str().contains("loc=a??z+0x10"));
        assert_eq!(scrubbed.as_str().matches('\n').count(), 1);

        // Tiny buffers truncate cleanly without panicking and preserve UTF-8 + trailing LF.
        let mut tiny = StackBuf::<32>::new();
        format_seh_crash_line(
            &mut tiny,
            &SehExceptionInfo {
                ts: 1_760_000_000,
                pid: 4242,
                code: 0xc000_0005,
                module_path: Some(&mod_path),
                rva: 0x1a2b,
                addr: 0x7ff7_0000_1a2b,
                info0: 1,
                info1: 0xdead_beef,
                stage: "bridge_start",
                regs: None,
            },
        );
        assert_eq!(tiny.as_bytes().len(), 32);
        assert!(tiny.as_str().ends_with('\n'));
        assert!(tiny.as_str().starts_with("ts=1760000000 pid=4242 seh "));

        let mut zero = StackBuf::<0>::new();
        zero.push_str("anything");
        zero.push_u32(u32::MAX);
        zero.push_hex_u64(u64::MAX);
        zero.push_hex_u32_padded(0x1234_5678);
        zero.push_utf16_ascii_lossy(&mod_path);
        assert!(zero.as_bytes().is_empty());
    }
}
