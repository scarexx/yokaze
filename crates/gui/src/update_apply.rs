//! Native Windows `ApplyBackend` + dedicated elevated helper + startup crash reconciliation.
//!
//! Security boundaries:
//! - Cross-session exclusive install maintenance lock (`Global\Yokaze-install-v1-<sha256>`),
//!   independent of Wintun and WinCred locks.
//! - Live SCM + PID-verified IPC v1/v2 check before any mutation; never disconnects VPN silently.
//! - 5-slot durable `WindowsJournalIo` transaction log (`Staged` -> `BackupVerified` ->
//!   `NoMutation` | `ReplacementStarted` -> `AwaitingHealth` -> `Committed` | `Restored`).
//! - Verified escrow backup before any mutation; byte-verified restore on failure or crash.
//! - Single UAC prompt strictly inside `authorize_pre_mutation()` via dedicated
//!   `--update-helper` mode (never routed through legacy `--admin` VPN service setup).

use crate::update_archive::{
    BUNDLE_FILES, WINTUN_SHA256, extract_and_verify_portable, sha256_hex, verify_amd64_pe,
};
use crate::update_host::{
    current_user_sid, detect_package_kind, ensure_protected_dir, ensure_real_dir, free_disk_bytes,
    is_reparse_point, updates_root_dir, wide,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Cursor, Read, Write};
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use vpn_ipc::pipe::{Client, DEFAULT_PIPE};
use vpn_ipc::{CONTROL_VERSION, Command as IpcCommand, Control, NetworkState, VERSION as IPC_V1};
use vpn_updater::install_journal::{
    ConfirmedHealth as JournalHealth, Hash as JournalHash, Identity as JournalIdentity, Journal,
    Kind as JournalKind, Recovery as JournalRecovery, WindowsJournalIo,
};
use vpn_updater::{
    ApplyBackend, ApplyOutcome, Checkpoint, ConfirmedHealth, HelperError, IPC_VERSION, LinkState,
    PackageKind, VerifiedManifest, Version,
};
use windows_service::service::{ServiceAccess, ServiceState};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_sys::Win32::Foundation::{
    ERROR_CANCELLED, GetLastError, HANDLE, SetLastError, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    SYNCHRONIZE,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateMutexW, EVENT_MODIFY_STATE, GetCurrentProcess, GetExitCodeProcess,
    OpenEventW, OpenProcessToken, ResetEvent, SetEvent, WaitForMultipleObjects,
    WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};

const SERVICE_NAME: &str = "yokaze";
const SERVICE_IPC_HEALTH_TIMEOUT: Duration = Duration::from_secs(12);
const SERVICE_IPC_HEALTH_POLL_INTERVAL: Duration = Duration::from_millis(250);
const INSTALL_RESERVE_BYTES: u64 = 256 * 1024 * 1024;
const MSI_MAGIC: [u8; 8] = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
const MAX_MSI_BYTES: u64 = 512 * 1024 * 1024;
const MAX_ESCROW_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct EscrowFile {
    name: String,
    size: u64,
    sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct EscrowDescriptor {
    schema: u32,
    kind: JournalKind,
    install_dir_sha256: String,
    from_version: String,
    files: Vec<EscrowFile>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum HelperCommand {
    Apply {
        kind: JournalKind,
        target_version: String,
        service_was_running: bool,
    },
    Restore {
        service_was_running: bool,
    },
    Exit,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HelperReply {
    ok: bool,
    detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TxMeta {
    tx_hex: String,
    install_dir: PathBuf,
    kind: JournalKind,
    from_version: String,
    target_version: String,
    manifest_sha256_hex: String,
}

pub(crate) struct MaintenanceLock {
    _handle: OwnedHandle,
}

fn sha256_bytes(data: &[u8]) -> JournalHash {
    Sha256::digest(data).into()
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn installed_identity_hash(kind: PackageKind, install_dir: &Path) -> JournalHash {
    let kind_label = match kind {
        PackageKind::Msi => "msi",
        PackageKind::Portable => "portable",
    };
    let norm = install_dir
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    let mut hasher = Sha256::new();
    hasher.update(b"yokaze-install-v1\0");
    hasher.update(kind_label.as_bytes());
    hasher.update(b"\0");
    hasher.update(norm.as_bytes());
    hasher.update(b"\0");
    hasher.update(SERVICE_NAME.as_bytes());
    hasher.finalize().into()
}

fn maintenance_lock_name(install_dir: &Path) -> Vec<u16> {
    let norm = install_dir
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    let suffix = hex_encode(&sha256_bytes(norm.as_bytes()));
    wide(format!("Global\\Yokaze-install-v1-{suffix}"))
}

fn acquire_maintenance_lock(install_dir: &Path) -> Result<Option<MaintenanceLock>, HelperError> {
    let name = maintenance_lock_name(install_dir);
    let (handle, last_error) = unsafe {
        SetLastError(0);
        let h = CreateMutexW(null(), 0, name.as_ptr());
        (h, GetLastError())
    };
    if handle.is_null() {
        return Err(HelperError::Interrupted);
    }
    let owned = unsafe { OwnedHandle::from_raw_handle(handle) };
    if last_error == 0 {
        Ok(Some(MaintenanceLock { _handle: owned }))
    } else if last_error == windows_sys::Win32::Foundation::ERROR_ALREADY_EXISTS {
        Ok(None)
    } else {
        Err(HelperError::Interrupted)
    }
}

fn is_process_elevated() -> bool {
    let mut token: HANDLE = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0
        || token.is_null()
    {
        return false;
    }
    let _owned = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut out_len = 0u32;
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut out_len,
        )
    };
    ok != 0 && elevation.TokenIsElevated != 0
}

fn scm_service_state() -> Option<ServiceState> {
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).ok()?;
    let svc = mgr
        .open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS)
        .ok()?;
    svc.query_status().ok().map(|s| s.current_state)
}

fn scm_stop_service_if_running() -> io::Result<bool> {
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))?;
    let Ok(svc) = mgr.open_service(
        SERVICE_NAME,
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP,
    ) else {
        return Ok(false);
    };
    let status = svc
        .query_status()
        .map_err(|e| io::Error::other(e.to_string()))?;
    if status.current_state == ServiceState::Stopped {
        return Ok(false);
    }
    let _ = svc.stop();
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if let Ok(st) = svc.query_status()
            && st.current_state == ServiceState::Stopped
        {
            return Ok(true);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "timed out waiting for yokaze service to stop",
    ))
}

fn scm_start_service_and_wait() -> io::Result<()> {
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))?;
    let svc = mgr
        .open_service(
            SERVICE_NAME,
            ServiceAccess::QUERY_STATUS | ServiceAccess::START,
        )
        .map_err(|e| io::Error::other(e.to_string()))?;
    let status = svc
        .query_status()
        .map_err(|e| io::Error::other(e.to_string()))?;
    if status.current_state != ServiceState::Running {
        svc.start(&[] as &[&str])
            .map_err(|e| io::Error::other(e.to_string()))?;
    }
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if let Ok(st) = svc.query_status()
            && st.current_state == ServiceState::Running
        {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "timed out waiting for yokaze service to start",
    ))
}

/// Queries live SCM + PID-verified IPC v1/v2 state. Never assumes disconnected
/// when the service is installed and unreachable.
fn query_live_link_state() -> LinkState {
    let Some(state) = scm_service_state() else {
        // Service is not installed in SCM. Verify no foreground service is holding the pipe.
        if crate::setup::pid().is_none() {
            return LinkState::ConfirmedDisconnected;
        }
        return LinkState::Unknown;
    };
    if state == ServiceState::Stopped {
        return LinkState::ConfirmedDisconnected;
    }
    if state != ServiceState::Running {
        return LinkState::Unknown;
    }
    let Some(pid) = crate::setup::pid() else {
        return LinkState::Unknown;
    };
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return LinkState::Unknown;
    };
    rt.block_on(async move {
        let Ok(mut client) = Client::connect_verified(DEFAULT_PIPE, pid).await else {
            return LinkState::Unknown;
        };
        let Ok(status) = client.control(Control::Diagnostics).await else {
            return LinkState::Unknown;
        };
        if status.rollback_pending {
            return LinkState::RecoveryPending;
        }
        match status.network {
            NetworkState::Disconnected => LinkState::ConfirmedDisconnected,
            NetworkState::Connected | NetworkState::Connecting | NetworkState::Stopping => {
                LinkState::Active
            }
            NetworkState::Unavailable => LinkState::Unknown,
        }
    })
}

/// Extracts the executable's parent directory from Windows SCM `lpBinaryPathName`.
/// `windows-service 0.8.1` returns the raw command line in `ServiceConfig::executable_path`
/// (e.g. `"C:\Program Files\Yokaze Alpha\yokaze-service.exe" --network-config "..."`),
/// so calling `.parent()` directly fails with `ERROR_INVALID_NAME` (os error 123).
fn parse_scm_binary_dir(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let exe = if let Some(rest) = trimmed.strip_prefix('"') {
        let end = rest.find('"')?;
        &rest[..end]
    } else {
        let lower = trimmed.to_ascii_lowercase();
        if let Some(pos) = lower.find(".exe") {
            let after = pos + 4;
            if after == trimmed.len() || trimmed.as_bytes()[after].is_ascii_whitespace() {
                &trimmed[..after]
            } else {
                trimmed.split_whitespace().next()?
            }
        } else {
            trimmed.split_whitespace().next()?
        }
    };
    let exe = exe.trim();
    if exe.is_empty() {
        return None;
    }
    Path::new(exe)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
}

fn scm_service_binary_dir() -> Option<PathBuf> {
    let mgr = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).ok()?;
    let svc = mgr
        .open_service(SERVICE_NAME, ServiceAccess::QUERY_CONFIG)
        .ok()?;
    let cfg = svc.query_config().ok()?;
    let raw = cfg.executable_path.to_string_lossy();
    parse_scm_binary_dir(&raw)
}

fn normalized_dir_key(dir: &Path) -> String {
    dir.to_string_lossy()
        .trim_start_matches(r"\\?\")
        .trim_end_matches(['\\', '/'])
        .to_ascii_lowercase()
}

fn installed_service_stamp_path() -> PathBuf {
    std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
        .join("Yokaze")
        .join("installed-service.sha256")
}

/// When the installed Windows service binary lives in a separate directory from a
/// portable GUI checkout (e.g. `C:\Program Files\Yokaze Alpha`), update its
/// `yokaze-service.exe`, `wintun.dll`, and SHA-256 stamp during the SAME UAC
/// elevation (with backup for atomic rollback).
fn sync_separate_scm_service_dir(
    extracted_dir: &Path,
    install_dir: &Path,
    scm_dir: &Path,
    scm_backup_dir: &Path,
    stamp_path: &Path,
) -> io::Result<()> {
    if normalized_dir_key(install_dir) == normalized_dir_key(scm_dir) {
        return Ok(());
    }
    let meta = match fs::symlink_metadata(scm_dir) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || !meta.is_dir() {
        return Ok(());
    }
    fs::create_dir_all(scm_backup_dir)?;
    for name in ["yokaze-service.exe", "wintun.dll"] {
        let existing = scm_dir.join(name);
        if existing.is_file() && !is_reparse_point(&existing)? {
            fs::copy(&existing, scm_backup_dir.join(name))?;
        }
    }
    if stamp_path.is_file() && !is_reparse_point(stamp_path)? {
        fs::copy(stamp_path, scm_backup_dir.join("installed-service.sha256"))?;
    }
    let new_svc = extracted_dir.join("yokaze-service.exe");
    let new_wintun = extracted_dir.join("wintun.dll");
    let new_svc_sha = sha256_hex(&fs::read(&new_svc)?);
    atomic_replace_file(&new_svc, &scm_dir.join("yokaze-service.exe"))?;
    if new_wintun.is_file() {
        atomic_replace_file(&new_wintun, &scm_dir.join("wintun.dll"))?;
    }
    if let Some(parent) = stamp_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(stamp_path, new_svc_sha.as_bytes());
    let _ = cleanup_stale_old_binaries(scm_dir);
    Ok(())
}

fn restore_separate_scm_service_dir(
    scm_dir: &Path,
    scm_backup_dir: &Path,
    stamp_path: &Path,
) -> io::Result<()> {
    if !scm_backup_dir.is_dir() || is_reparse_point(scm_dir).unwrap_or(true) {
        return Ok(());
    }
    for name in ["yokaze-service.exe", "wintun.dll"] {
        let backup = scm_backup_dir.join(name);
        if backup.is_file() {
            atomic_replace_file(&backup, &scm_dir.join(name))?;
        }
    }
    let stamp_backup = scm_backup_dir.join("installed-service.sha256");
    if stamp_backup.is_file() {
        let _ = fs::copy(&stamp_backup, stamp_path);
    }
    Ok(())
}

fn is_healthy_service_post_update(
    v1_network: NetworkState,
    v2_network: NetworkState,
    rollback_pending: bool,
) -> bool {
    v1_network != NetworkState::Unavailable
        && v2_network != NetworkState::Unavailable
        && !rollback_pending
}

/// Verifies live service responds to BOTH IPC v1 (GetStatus) and IPC v2 (Diagnostics)
/// without pending rollback. Retries up to [`SERVICE_IPC_HEALTH_TIMEOUT`] so a freshly
/// restarted Windows service has time to create its named pipe, and accepts
/// `Connecting`/`Connected` states when auto-connect is active on service boot.
fn verify_service_ipc_health() -> bool {
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return false;
    };
    let deadline = Instant::now() + SERVICE_IPC_HEALTH_TIMEOUT;
    loop {
        if let Some(pid) = crate::setup::pid() {
            let healthy = rt.block_on(async move {
                let Ok(mut v1) = Client::connect_verified(DEFAULT_PIPE, pid).await else {
                    return false;
                };
                let Ok(snap) = v1.request(IpcCommand::GetStatus).await else {
                    return false;
                };
                let Ok(mut v2) = Client::connect_verified(DEFAULT_PIPE, pid).await else {
                    return false;
                };
                let Ok(status) = v2.control(Control::Diagnostics).await else {
                    return false;
                };
                is_healthy_service_post_update(
                    snap.network,
                    status.network,
                    status.rollback_pending,
                )
            });
            if healthy {
                return true;
            }
        }
        if Instant::now() >= deadline {
            return false;
        }
        if scm_service_state() == Some(ServiceState::Stopped) {
            return false;
        }
        std::thread::sleep(SERVICE_IPC_HEALTH_POLL_INTERVAL);
    }
}

fn dir_is_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".yokaze-write-probe-{}", std::process::id()));
    match OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(file) => {
            drop(file);
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

fn build_escrow_descriptor(
    dir: &Path,
    kind: PackageKind,
    from_version: &str,
) -> io::Result<(EscrowDescriptor, Vec<u8>)> {
    let mut files = Vec::new();
    for name in BUNDLE_FILES {
        let path = dir.join(name);
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !meta.is_file() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("refusing non-regular file in install dir: {name}"),
                    ));
                }
                let bytes = fs::read(&path)?;
                files.push(EscrowFile {
                    name: name.to_owned(),
                    size: bytes.len() as u64,
                    sha256: sha256_hex(&bytes),
                });
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    if files.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no recognizable yokaze files found in install dir",
        ));
    }
    let norm_hash = hex_encode(&installed_identity_hash(kind, dir));
    let descriptor = EscrowDescriptor {
        schema: 1,
        kind: match kind {
            PackageKind::Msi => JournalKind::Msi,
            PackageKind::Portable => JournalKind::Portable,
        },
        install_dir_sha256: norm_hash,
        from_version: from_version.to_owned(),
        files,
    };
    let canonical = serde_json::to_vec(&descriptor)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if canonical.is_empty() || canonical.len() > MAX_ESCROW_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "escrow descriptor exceeds 64 KiB bound",
        ));
    }
    Ok((descriptor, canonical))
}

fn copy_and_verify_backup(
    install_dir: &Path,
    backup_dir: &Path,
    descriptor: &EscrowDescriptor,
) -> io::Result<()> {
    for entry in &descriptor.files {
        let src = install_dir.join(&entry.name);
        let dst = backup_dir.join(&entry.name);
        let data = fs::read(&src)?;
        if data.len() as u64 != entry.size || sha256_hex(&data) != entry.sha256 {
            return Err(io::Error::other(format!(
                "source file changed during backup: {}",
                entry.name
            )));
        }
        let mut out = OpenOptions::new().write(true).create_new(true).open(&dst)?;
        out.write_all(&data)?;
        out.sync_all()?;
    }
    // Independent readback of every escrowed backup blob.
    verify_backup_dir_against_descriptor(backup_dir, descriptor)
}

fn verify_backup_dir_against_descriptor(
    backup_dir: &Path,
    descriptor: &EscrowDescriptor,
) -> io::Result<()> {
    if is_reparse_point(backup_dir)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "backup dir is a reparse point",
        ));
    }
    for entry in &descriptor.files {
        let path = backup_dir.join(&entry.name);
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("backup entry is not a regular file: {}", entry.name),
            ));
        }
        let data = fs::read(&path)?;
        if data.len() as u64 != entry.size || sha256_hex(&data) != entry.sha256 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("backup integrity check failed for {}", entry.name),
            ));
        }
    }
    Ok(())
}

fn atomic_replace_file(src_file: &Path, dst_file: &Path) -> io::Result<()> {
    let parent = dst_file
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing parent dir"))?;
    let name = dst_file
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid file name"))?;

    // Copy to a same-volume sibling temp file first so MoveFileExW is atomic.
    let tmp = parent.join(format!(".{name}.upd.{}", std::process::id()));
    let data = fs::read(src_file)?;
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(&data)?;
        f.sync_all()?;
    }

    let moved = unsafe {
        MoveFileExW(
            wide(&tmp).as_ptr(),
            wide(dst_file).as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if moved != 0 {
        return Ok(());
    }
    // On Windows, a currently running `.exe` cannot be overwritten directly,
    // but it CAN be renamed aside on the same volume, then the new file moved in.
    let aside = parent.join(format!("{name}.old.{}", std::process::id()));
    let _ = fs::remove_file(&aside);
    let parked = unsafe {
        MoveFileExW(
            wide(dst_file).as_ptr(),
            wide(&aside).as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if parked == 0 {
        let err = io::Error::last_os_error();
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    let moved2 = unsafe {
        MoveFileExW(
            wide(&tmp).as_ptr(),
            wide(dst_file).as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if moved2 == 0 {
        let err = io::Error::last_os_error();
        // Best-effort put original back immediately if second move failed.
        let _ = unsafe {
            MoveFileExW(
                wide(&aside).as_ptr(),
                wide(dst_file).as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

fn replace_portable_dir(extracted_dir: &Path, install_dir: &Path) -> io::Result<()> {
    if is_reparse_point(install_dir)? || is_reparse_point(extracted_dir)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing reparse point during portable replacement",
        ));
    }
    for name in BUNDLE_FILES {
        atomic_replace_file(&extracted_dir.join(name), &install_dir.join(name))?;
    }
    Ok(())
}

fn restore_dir_from_verified_backup(
    backup_dir: &Path,
    install_dir: &Path,
    descriptor: &EscrowDescriptor,
) -> io::Result<()> {
    verify_backup_dir_against_descriptor(backup_dir, descriptor)?;
    if is_reparse_point(install_dir)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing reparse point during restore",
        ));
    }
    for entry in &descriptor.files {
        atomic_replace_file(
            &backup_dir.join(&entry.name),
            &install_dir.join(&entry.name),
        )?;
    }
    // Remove any optional bundle files added by the new release that were not present
    // before replacement (e.g. license/docs files in a dev directory) so the readback
    // escrow matches the original pre-update snapshot byte-for-byte.
    for name in BUNDLE_FILES {
        if !descriptor.files.iter().any(|entry| entry.name == name) {
            let extra = install_dir.join(name);
            if extra.is_file() && !is_reparse_point(&extra).unwrap_or(true) {
                let _ = fs::remove_file(&extra);
            }
        }
    }
    Ok(())
}

fn run_msiexec_install(msi_path: &Path, log_path: &Path) -> io::Result<()> {
    if is_reparse_point(msi_path)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing reparse point MSI",
        ));
    }
    let header = fs::File::open(msi_path).and_then(|mut f| {
        let mut buf = [0u8; 8];
        f.read_exact(&mut buf)?;
        Ok(buf)
    })?;
    if header != MSI_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "staged MSI magic mismatch",
        ));
    }
    let system_root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let msiexec = system_root.join("System32").join("msiexec.exe");
    let status = Command::new(msiexec)
        .arg("/i")
        .arg(msi_path)
        .arg("/qn")
        .arg("/norestart")
        .arg("/l*v")
        .arg(log_path)
        .status()?;
    if status.code() == Some(0) {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "msiexec exited with {:?}",
            status.code()
        )))
    }
}

fn verify_installed_bundle_health(
    install_dir: &Path,
    expected_hashes: Option<&BTreeMap<String, String>>,
    expected_wintun_sha: &str,
) -> io::Result<()> {
    let mut actual_hashes = BTreeMap::new();
    for name in BUNDLE_FILES {
        let path = install_dir.join(name);
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("installed file invalid: {name}"),
            ));
        }
        let bytes = fs::read(&path)?;
        if matches!(
            name,
            "yokaze.exe" | "yokaze-service.exe" | "yokaze-cli.exe" | "wintun.dll"
        ) {
            verify_amd64_pe(&bytes, name)?;
        }
        let digest = sha256_hex(&bytes);
        if let Some(expected) = expected_hashes
            && expected.get(name) != Some(&digest)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("installed file hash mismatch after replace: {name}"),
            ));
        }
        actual_hashes.insert(name.to_owned(), digest);
    }
    if actual_hashes.get("wintun.dll").map(String::as_str) != Some(expected_wintun_sha) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "installed wintun.dll hash mismatch",
        ));
    }
    let service_hash = actual_hashes
        .get("yokaze-service.exe")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing service"))?;
    let gui_bytes = fs::read(install_dir.join("yokaze.exe"))?;
    if !gui_bytes
        .windows(service_hash.len())
        .any(|w| w == service_hash.as_bytes())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "installed yokaze.exe service pin mismatch",
        ));
    }
    Ok(())
}

fn helper_event_names(tx_hex: &str) -> (Vec<u16>, Vec<u16>, Vec<u16>) {
    (
        wide(format!("Local\\Yokaze-uh-ready-{tx_hex}")),
        wide(format!("Local\\Yokaze-uh-go-{tx_hex}")),
        wide(format!("Local\\Yokaze-uh-done-{tx_hex}")),
    )
}

struct ElevatedHelperSession {
    tx_dir: PathBuf,
    proc_handle: OwnedHandle,
    go_event: OwnedHandle,
    done_event: OwnedHandle,
    exited: bool,
}

impl ElevatedHelperSession {
    fn launch(tx_dir: &Path, tx_hex: &str) -> Result<Self, HelperError> {
        let exe = std::env::current_exe().map_err(|_| HelperError::Interrupted)?;
        let (ready_name, go_name, done_name) = helper_event_names(tx_hex);

        let create_event = |name: &[u16]| -> Result<OwnedHandle, HelperError> {
            let (h, err) = unsafe {
                SetLastError(0);
                let h = CreateEventW(null(), 1, 0, name.as_ptr());
                (h, GetLastError())
            };
            if h.is_null() {
                return Err(HelperError::Interrupted);
            }
            let owned = unsafe { OwnedHandle::from_raw_handle(h) };
            if err != 0 {
                return Err(HelperError::Interrupted);
            }
            Ok(owned)
        };

        let ready_event = create_event(&ready_name)?;
        let go_event = create_event(&go_name)?;
        let done_event = create_event(&done_name)?;

        let verb = wide("runas");
        let file = wide(&exe);
        let params = wide(format!("--update-helper \"{}\"", tx_dir.display()));
        let mut sei = SHELLEXECUTEINFOW {
            cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS,
            lpVerb: verb.as_ptr(),
            lpFile: file.as_ptr(),
            lpParameters: params.as_ptr(),
            nShow: 0,
            ..Default::default()
        };
        let launched = unsafe { ShellExecuteExW(&mut sei) };
        if launched == 0 {
            let err = unsafe { GetLastError() };
            return if err == ERROR_CANCELLED {
                Err(HelperError::UacRejected)
            } else {
                Err(HelperError::Interrupted)
            };
        }
        if sei.hProcess.is_null() {
            return Err(HelperError::Interrupted);
        }
        let proc_handle = unsafe { OwnedHandle::from_raw_handle(sei.hProcess) };

        // Wait for either the elevated helper to confirm readiness or exit early.
        let handles = [
            std::os::windows::io::AsRawHandle::as_raw_handle(&ready_event),
            std::os::windows::io::AsRawHandle::as_raw_handle(&proc_handle),
        ];
        let wait = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, 15_000) };
        if wait != WAIT_OBJECT_0 {
            return Err(HelperError::Interrupted);
        }

        Ok(Self {
            tx_dir: tx_dir.to_path_buf(),
            proc_handle,
            go_event,
            done_event,
            exited: false,
        })
    }

    fn send(&mut self, cmd: &HelperCommand, timeout_ms: u32) -> Result<HelperReply, HelperError> {
        if self.exited {
            return Err(HelperError::Interrupted);
        }
        let cmd_path = self.tx_dir.join("helper-cmd.json");
        let reply_path = self.tx_dir.join("helper-reply.json");
        let _ = fs::remove_file(&reply_path);
        let bytes = serde_json::to_vec(cmd).map_err(|_| HelperError::Interrupted)?;
        fs::write(&cmd_path, bytes).map_err(|_| HelperError::Interrupted)?;

        unsafe {
            ResetEvent(std::os::windows::io::AsRawHandle::as_raw_handle(
                &self.done_event,
            ));
            SetEvent(std::os::windows::io::AsRawHandle::as_raw_handle(
                &self.go_event,
            ));
        }

        let handles = [
            std::os::windows::io::AsRawHandle::as_raw_handle(&self.done_event),
            std::os::windows::io::AsRawHandle::as_raw_handle(&self.proc_handle),
        ];
        let wait = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, timeout_ms) };
        if wait == WAIT_OBJECT_0 + 1 {
            self.exited = true;
            let mut code = 1u32;
            unsafe {
                GetExitCodeProcess(
                    std::os::windows::io::AsRawHandle::as_raw_handle(&self.proc_handle),
                    &mut code,
                );
            }
            return Ok(HelperReply {
                ok: code == 0,
                detail: format!("helper exited with code {code}"),
            });
        }
        if wait != WAIT_OBJECT_0 {
            return Err(HelperError::Interrupted);
        }
        let raw = fs::read(&reply_path).map_err(|_| HelperError::Interrupted)?;
        serde_json::from_slice(&raw).map_err(|_| HelperError::Interrupted)
    }

    fn shutdown(&mut self) {
        if !self.exited {
            let _ = self.send(&HelperCommand::Exit, 5_000);
            let _ = unsafe {
                WaitForSingleObject(
                    std::os::windows::io::AsRawHandle::as_raw_handle(&self.proc_handle),
                    5_000,
                )
            };
            self.exited = true;
        }
    }
}

impl Drop for ElevatedHelperSession {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Entrypoint for `yokaze.exe --update-helper <tx_dir>`.
/// Completely separate from legacy `--admin` VPN setup.
pub(crate) fn run_elevated_update_helper(tx_dir: &Path) -> io::Result<()> {
    if !is_process_elevated() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "update helper requires elevation",
        ));
    }
    if is_reparse_point(tx_dir)? || !tx_dir.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "invalid transaction directory",
        ));
    }
    // Independently resolve the real installation directory from our own executable.
    let exe = std::env::current_exe()?;
    let install_dir = exe
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "missing exe parent"))?
        .to_path_buf();
    let meta: TxMeta = serde_json::from_slice(&fs::read(tx_dir.join("tx-meta.json"))?)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

    let (ready_name, go_name, done_name) = helper_event_names(&meta.tx_hex);
    let open_ev = |name: &[u16]| -> io::Result<OwnedHandle> {
        let h = unsafe { OpenEventW(EVENT_MODIFY_STATE | SYNCHRONIZE, 0, name.as_ptr()) };
        if h.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { OwnedHandle::from_raw_handle(h) })
    };
    let ready_ev = open_ev(&ready_name)?;
    let go_ev = open_ev(&go_name)?;
    let done_ev = open_ev(&done_name)?;

    // Signal readiness before any mutation.
    unsafe {
        SetEvent(std::os::windows::io::AsRawHandle::as_raw_handle(&ready_ev));
    }

    loop {
        let wait = unsafe {
            WaitForSingleObject(
                std::os::windows::io::AsRawHandle::as_raw_handle(&go_ev),
                300_000,
            )
        };
        if wait != WAIT_OBJECT_0 {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "helper wait timeout",
            ));
        }
        unsafe {
            ResetEvent(std::os::windows::io::AsRawHandle::as_raw_handle(&go_ev));
        }
        let cmd: HelperCommand = serde_json::from_slice(&fs::read(tx_dir.join("helper-cmd.json"))?)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let reply = match cmd {
            HelperCommand::Exit => return Ok(()),
            HelperCommand::Apply {
                kind,
                service_was_running,
                ..
            } => {
                let res = (|| -> io::Result<()> {
                    if service_was_running {
                        let _ = scm_stop_service_if_running()?;
                    }
                    match kind {
                        JournalKind::Portable => {
                            replace_portable_dir(&tx_dir.join("extracted"), &install_dir)?;
                            if let Some(scm_dir) = scm_service_binary_dir() {
                                sync_separate_scm_service_dir(
                                    &tx_dir.join("extracted"),
                                    &install_dir,
                                    &scm_dir,
                                    &tx_dir.join("scm-backup"),
                                    &installed_service_stamp_path(),
                                )?;
                            }
                        }
                        JournalKind::Msi => {
                            run_msiexec_install(
                                &tx_dir.join("payload").join("update.msi"),
                                &tx_dir.join("msi-install.log"),
                            )?;
                        }
                    }
                    if service_was_running {
                        scm_start_service_and_wait()?;
                    }
                    Ok(())
                })();
                match res {
                    Ok(()) => HelperReply {
                        ok: true,
                        detail: "applied".into(),
                    },
                    Err(e) => {
                        let _ = fs::write(
                            tx_dir.join("helper-last-error.txt"),
                            format!("apply: {e}\n"),
                        );
                        HelperReply {
                            ok: false,
                            detail: e.to_string(),
                        }
                    }
                }
            }
            HelperCommand::Restore {
                service_was_running,
            } => {
                let res = (|| -> io::Result<()> {
                    let _ = scm_stop_service_if_running();
                    let raw = fs::read(tx_dir.join("backup").join("escrow.json"))?;
                    let desc: EscrowDescriptor = serde_json::from_slice(&raw)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    restore_dir_from_verified_backup(&tx_dir.join("backup"), &install_dir, &desc)?;
                    if let Some(scm_dir) = scm_service_binary_dir() {
                        let _ = restore_separate_scm_service_dir(
                            &scm_dir,
                            &tx_dir.join("scm-backup"),
                            &installed_service_stamp_path(),
                        );
                    }
                    if service_was_running {
                        scm_start_service_and_wait()?;
                    }
                    Ok(())
                })();
                match res {
                    Ok(()) => HelperReply {
                        ok: true,
                        detail: "restored".into(),
                    },
                    Err(e) => {
                        let _ = fs::write(
                            tx_dir.join("helper-last-error.txt"),
                            format!("apply: {e}\n"),
                        );
                        HelperReply {
                            ok: false,
                            detail: e.to_string(),
                        }
                    }
                }
            }
        };
        let _ = fs::write(
            tx_dir.join("helper-reply.json"),
            serde_json::to_vec(&reply).unwrap_or_default(),
        );
        unsafe {
            SetEvent(std::os::windows::io::AsRawHandle::as_raw_handle(&done_ev));
        }
    }
}

struct ActiveTransaction {
    tx_dir: PathBuf,
    tx_hex: String,
    identity: JournalIdentity,
    io: WindowsJournalIo,
    journal: Option<Journal>,
    escrow: EscrowDescriptor,
    escrow_bytes: Vec<u8>,
    service_was_running: bool,
    helper: Option<ElevatedHelperSession>,
    last_verified_hashes: Option<BTreeMap<String, String>>,
}

/// Native Windows `ApplyBackend` implementing both Portable and MSI updates
/// with durable 5-slot `WindowsJournalIo`, verified escrow backup, and rollback.
pub(crate) struct WindowsUpdateApplier {
    install_dir: PathBuf,
    updates_root: PathBuf,
    user_sid: String,
    kind: PackageKind,
    current_version: Version,
    expected_wintun_sha: String,
    tx: Option<ActiveTransaction>,
    // Optional overrides used only by deterministic unit tests.
    #[cfg(test)]
    test_link_state: Option<LinkState>,
    #[cfg(test)]
    test_fail_health: bool,
}

impl WindowsUpdateApplier {
    pub(crate) fn new() -> io::Result<Self> {
        let exe = std::env::current_exe()?;
        let install_dir = exe
            .parent()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "missing exe parent"))?
            .to_path_buf();
        let updates_root = updates_root_dir()?;
        let user_sid = current_user_sid()?;
        let kind = detect_package_kind();
        let current_version = Version::parse(env!("CARGO_PKG_VERSION"))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok(Self {
            install_dir,
            updates_root,
            user_sid,
            kind,
            current_version,
            expected_wintun_sha: WINTUN_SHA256.to_owned(),
            tx: None,
            #[cfg(test)]
            test_link_state: None,
            #[cfg(test)]
            test_fail_health: false,
        })
    }

    fn needs_elevation(&self) -> bool {
        if is_process_elevated() {
            return false;
        }
        if self.kind == PackageKind::Msi {
            return true;
        }
        if scm_service_state().is_some() {
            return true;
        }
        !dir_is_writable(&self.install_dir)
    }

    fn new_tx_id() -> [u8; 16] {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let mut hasher = Sha256::new();
        hasher.update(now.to_le_bytes());
        hasher.update(std::process::id().to_le_bytes());
        let digest = hasher.finalize();
        let mut id = [0u8; 16];
        id.copy_from_slice(&digest[..16]);
        if id == [0; 16] {
            id[0] = 1;
        }
        id
    }
}

impl ApplyBackend for WindowsUpdateApplier {
    type InstallLock = MaintenanceLock;

    fn acquire_exclusive(&mut self) -> Result<Option<Self::InstallLock>, HelperError> {
        acquire_maintenance_lock(&self.install_dir)
    }

    fn link_state(&mut self) -> LinkState {
        #[cfg(test)]
        if let Some(state) = self.test_link_state {
            return state;
        }
        query_live_link_state()
    }

    fn installed(&mut self) -> Result<(Version, PackageKind), HelperError> {
        Ok((self.current_version.clone(), self.kind))
    }

    fn available_space(&mut self) -> Result<(u64, u64), HelperError> {
        let free = free_disk_bytes(&self.install_dir).map_err(|_| HelperError::Interrupted)?;
        Ok((free, INSTALL_RESERVE_BYTES))
    }

    fn verify_backup(&mut self, target: &Version) -> Result<(), HelperError> {
        ensure_real_dir(&self.updates_root).map_err(|_| HelperError::Journal)?;
        let tx_id = Self::new_tx_id();
        let tx_hex = hex_encode(&tx_id);
        let tx_dir = self.updates_root.join(format!("tx-{tx_hex}"));
        ensure_protected_dir(&tx_dir, &self.user_sid).map_err(|_| HelperError::Journal)?;
        let journal_dir = tx_dir.join("journal");
        let backup_dir = tx_dir.join("backup");
        ensure_protected_dir(&journal_dir, &self.user_sid).map_err(|_| HelperError::Journal)?;
        ensure_protected_dir(&backup_dir, &self.user_sid).map_err(|_| HelperError::Journal)?;

        let (escrow, escrow_bytes) = build_escrow_descriptor(
            &self.install_dir,
            self.kind,
            &self.current_version.to_string(),
        )
        .map_err(|_| HelperError::Journal)?;
        copy_and_verify_backup(&self.install_dir, &backup_dir, &escrow)
            .map_err(|_| HelperError::Journal)?;
        fs::write(backup_dir.join("escrow.json"), &escrow_bytes)
            .map_err(|_| HelperError::Journal)?;

        // Bind a non-zero placeholder manifest hash until `replace()` provides the exact signed manifest;
        // when `replace()` verifies the manifest it must match the target version and kind.
        let pre_manifest_hash = sha256_bytes(
            format!(
                "yokaze-tx-v1:{}:{}:{}",
                self.current_version, target, tx_hex
            )
            .as_bytes(),
        );
        let identity = JournalIdentity {
            transaction: tx_id,
            installed_identity: installed_identity_hash(self.kind, &self.install_dir),
            manifest_sha256: pre_manifest_hash,
            kind: match self.kind {
                PackageKind::Msi => JournalKind::Msi,
                PackageKind::Portable => JournalKind::Portable,
            },
            from_version: self.current_version.to_string(),
            target_version: target.to_string(),
        };
        let meta = TxMeta {
            tx_hex: tx_hex.clone(),
            install_dir: self.install_dir.clone(),
            kind: identity.kind,
            from_version: identity.from_version.clone(),
            target_version: identity.target_version.clone(),
            manifest_sha256_hex: hex_encode(&identity.manifest_sha256),
        };
        let meta_bytes = serde_json::to_vec(&meta).map_err(|_| HelperError::Journal)?;
        fs::write(tx_dir.join("tx-meta.json"), meta_bytes).map_err(|_| HelperError::Journal)?;

        let mut io = WindowsJournalIo::open_dir(journal_dir).map_err(|_| HelperError::Journal)?;
        let journal =
            Journal::begin(&mut io, identity.clone()).map_err(|_| HelperError::Journal)?;
        let service_was_running = scm_service_state() == Some(ServiceState::Running);

        self.tx = Some(ActiveTransaction {
            tx_dir,
            tx_hex,
            identity,
            io,
            journal: Some(journal),
            escrow,
            escrow_bytes,
            service_was_running,
            helper: None,
            last_verified_hashes: None,
        });
        Ok(())
    }

    fn checkpoint(&mut self, phase: Checkpoint) -> Result<(), HelperError> {
        let tx = self.tx.as_mut().ok_or(HelperError::Journal)?;
        let current = tx.journal.take().ok_or(HelperError::Journal)?;
        let next = match phase {
            Checkpoint::Staged => Ok(current),
            Checkpoint::BackupVerified => {
                current.record_verified_backup(&mut tx.io, Cursor::new(&tx.escrow_bytes))
            }
            Checkpoint::NoMutation => {
                if let Some(mut helper) = tx.helper.take() {
                    helper.shutdown();
                }
                current.record_no_mutation(&mut tx.io)
            }
            Checkpoint::ReplacementStarted => current.before_replacement(&mut tx.io),
            Checkpoint::AwaitingHealth => current.await_health(&mut tx.io),
            Checkpoint::Committed => {
                let res = current.commit(
                    &mut tx.io,
                    JournalHealth {
                        installed_identity: tx.identity.installed_identity,
                        manifest_sha256: tx.identity.manifest_sha256,
                        client_version: &tx.identity.target_version,
                        service_version: &tx.identity.target_version,
                        read_only_ipc: IPC_V1,
                        verified_control_ipc: CONTROL_VERSION,
                        disconnected_without_recovery: true,
                    },
                );
                if let Some(mut helper) = tx.helper.take() {
                    helper.shutdown();
                }
                res
            }
            Checkpoint::Restored => {
                let (_, readback) = build_escrow_descriptor(
                    &self.install_dir,
                    self.kind,
                    &self.current_version.to_string(),
                )
                .map_err(|_| HelperError::Journal)?;
                let proof = current
                    .prepare_restore(&mut tx.io, &tx.identity, Cursor::new(&tx.escrow_bytes))
                    .map_err(|_| HelperError::Journal)?;
                let res = current.record_restored(&mut tx.io, proof, Cursor::new(&readback));
                if let Some(mut helper) = tx.helper.take() {
                    helper.shutdown();
                }
                res
            }
        };
        match next {
            Ok(updated) => {
                tx.journal = Some(updated);
                Ok(())
            }
            Err(_) => Err(HelperError::Journal),
        }
    }

    fn authorize_pre_mutation(&mut self) -> Result<(), HelperError> {
        if !self.needs_elevation() {
            return Ok(());
        }
        let tx = self.tx.as_mut().ok_or(HelperError::Journal)?;
        let helper = ElevatedHelperSession::launch(&tx.tx_dir, &tx.tx_hex)?;
        tx.helper = Some(helper);
        Ok(())
    }

    fn replace(
        &mut self,
        manifest: &VerifiedManifest,
        target: &Version,
        kind: PackageKind,
        verified_stream: &mut dyn Read,
    ) -> Result<ConfirmedHealth, HelperError> {
        let tx = self.tx.as_mut().ok_or(HelperError::Journal)?;
        if manifest.kind() != kind || manifest.version() != target {
            return Err(HelperError::InvalidPackage);
        }
        // Persist signed manifest + raw Ed25519 signature inside the protected tx dir for auditability.
        let payload_dir = tx.tx_dir.join("payload");
        ensure_protected_dir(&payload_dir, &self.user_sid).map_err(|_| HelperError::Interrupted)?;
        let (raw_manifest, raw_sig) = manifest.signed_bytes();
        fs::write(payload_dir.join("update-manifest.json"), raw_manifest)
            .map_err(|_| HelperError::Interrupted)?;
        fs::write(payload_dir.join("update-manifest.sig"), raw_sig)
            .map_err(|_| HelperError::Interrupted)?;

        let expected_hashes = match kind {
            PackageKind::Portable => {
                let extracted = tx.tx_dir.join("extracted");
                ensure_protected_dir(&extracted, &self.user_sid)
                    .map_err(|_| HelperError::Interrupted)?;
                let inv = if self.expected_wintun_sha == WINTUN_SHA256 {
                    extract_and_verify_portable(verified_stream, &extracted)
                } else {
                    // Only reachable in unit tests with synthetic PE stubs.
                    extract_portable_test_hook(
                        verified_stream,
                        &extracted,
                        &self.expected_wintun_sha,
                    )
                }
                .map_err(|_| HelperError::InvalidPackage)?;
                Some(inv.sha256)
            }
            PackageKind::Msi => {
                let msi_path = payload_dir.join("update.msi");
                let mut msi_bytes = Vec::new();
                verified_stream
                    .take(MAX_MSI_BYTES + 1)
                    .read_to_end(&mut msi_bytes)
                    .map_err(|_| HelperError::Interrupted)?;
                if msi_bytes.len() as u64 != manifest.size() || !msi_bytes.starts_with(&MSI_MAGIC) {
                    return Err(HelperError::InvalidPackage);
                }
                let mut out = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&msi_path)
                    .map_err(|_| HelperError::Interrupted)?;
                out.write_all(&msi_bytes)
                    .and_then(|()| out.sync_all())
                    .map_err(|_| HelperError::Interrupted)?;
                None
            }
        };
        tx.last_verified_hashes = expected_hashes.clone();

        // Execute replacement either via the already-authorized elevated helper or directly in-process.
        if let Some(helper) = tx.helper.as_mut() {
            let reply = helper.send(
                &HelperCommand::Apply {
                    kind: tx.identity.kind,
                    target_version: target.to_string(),
                    service_was_running: tx.service_was_running,
                },
                300_000,
            )?;
            if !reply.ok {
                return Err(HelperError::Interrupted);
            }
        } else {
            if tx.service_was_running {
                let _ = scm_stop_service_if_running().map_err(|_| HelperError::Interrupted)?;
            }
            match kind {
                PackageKind::Portable => {
                    replace_portable_dir(&tx.tx_dir.join("extracted"), &self.install_dir)
                        .map_err(|_| HelperError::Interrupted)?;
                    #[cfg(not(test))]
                    if let Some(scm_dir) = scm_service_binary_dir() {
                        sync_separate_scm_service_dir(
                            &tx.tx_dir.join("extracted"),
                            &self.install_dir,
                            &scm_dir,
                            &tx.tx_dir.join("scm-backup"),
                            &installed_service_stamp_path(),
                        )
                        .map_err(|_| HelperError::Interrupted)?;
                    }
                }
                PackageKind::Msi => {
                    run_msiexec_install(
                        &payload_dir.join("update.msi"),
                        &tx.tx_dir.join("msi-install.log"),
                    )
                    .map_err(|_| HelperError::Interrupted)?;
                }
            }
            if tx.service_was_running {
                scm_start_service_and_wait().map_err(|_| HelperError::Interrupted)?;
            }
        }

        #[cfg(test)]
        if self.test_fail_health {
            return Ok(ConfirmedHealth {
                outcome: ApplyOutcome::Interrupted,
                client: target.clone(),
                service: target.clone(),
                ipc: IPC_VERSION,
            });
        }

        // Independent post-replacement health verification on disk + live IPC if service is running.
        if let Err(err) = verify_installed_bundle_health(
            &self.install_dir,
            expected_hashes.as_ref(),
            &self.expected_wintun_sha,
        ) {
            let _ = fs::write(
                tx.tx_dir.join("helper-last-error.txt"),
                format!("bundle_health: {err}\n"),
            );
            return Err(HelperError::Interrupted);
        }

        if tx.service_was_running && !verify_service_ipc_health() {
            let _ = fs::write(
                tx.tx_dir.join("helper-last-error.txt"),
                "service_ipc_health: timed out waiting for healthy IPC v1/v2\n",
            );
            return Ok(ConfirmedHealth {
                outcome: ApplyOutcome::Interrupted,
                client: target.clone(),
                service: target.clone(),
                ipc: IPC_VERSION,
            });
        }

        Ok(ConfirmedHealth {
            outcome: ApplyOutcome::Confirmed,
            client: target.clone(),
            service: target.clone(),
            ipc: IPC_VERSION,
        })
    }

    fn restore_verified_backup(&mut self) -> Result<(), HelperError> {
        let tx = self.tx.as_mut().ok_or(HelperError::Journal)?;
        let current = tx.journal.as_ref().ok_or(HelperError::Journal)?;
        // Verify restore proof against sealed journal BEFORE mutating any file.
        let _proof = current
            .prepare_restore(&mut tx.io, &tx.identity, Cursor::new(&tx.escrow_bytes))
            .map_err(|_| HelperError::Journal)?;
        verify_backup_dir_against_descriptor(&tx.tx_dir.join("backup"), &tx.escrow)
            .map_err(|_| HelperError::Journal)?;

        if let Some(helper) = tx.helper.as_mut() {
            let reply = helper.send(
                &HelperCommand::Restore {
                    service_was_running: tx.service_was_running,
                },
                120_000,
            )?;
            if !reply.ok {
                return Err(HelperError::Interrupted);
            }
        } else {
            restore_dir_from_verified_backup(
                &tx.tx_dir.join("backup"),
                &self.install_dir,
                &tx.escrow,
            )
            .map_err(|_| HelperError::Interrupted)?;
            #[cfg(not(test))]
            if let Some(scm_dir) = scm_service_binary_dir() {
                let _ = restore_separate_scm_service_dir(
                    &scm_dir,
                    &tx.tx_dir.join("scm-backup"),
                    &installed_service_stamp_path(),
                );
            }
            if tx.service_was_running {
                let _ = scm_start_service_and_wait();
            }
        }

        // Verify live readback matches the original sealed escrow descriptor.
        let (_, readback) = build_escrow_descriptor(
            &self.install_dir,
            self.kind,
            &self.current_version.to_string(),
        )
        .map_err(|_| HelperError::Journal)?;
        if readback != tx.escrow_bytes {
            return Err(HelperError::Journal);
        }
        Ok(())
    }
}

#[cfg(not(test))]
fn extract_portable_test_hook(
    reader: &mut dyn Read,
    dest_dir: &Path,
    _expected_wintun_sha: &str,
) -> io::Result<crate::update_archive::VerifiedBundleInventory> {
    extract_and_verify_portable(reader, dest_dir)
}

#[cfg(test)]
fn extract_portable_test_hook(
    reader: &mut dyn Read,
    dest_dir: &Path,
    expected_wintun_sha: &str,
) -> io::Result<crate::update_archive::VerifiedBundleInventory> {
    // Allow unit tests to use synthetic PE stubs with matching Wintun hash.
    use crate::update_archive::{crc32_ieee, verify_amd64_pe};
    let mut zip = Vec::new();
    reader.read_to_end(&mut zip)?;
    // Reuse full verifier by checking expected_wintun_sha matches wintun.dll inside the archive.
    let mut cursor = Cursor::new(zip.as_slice());
    if expected_wintun_sha == WINTUN_SHA256 {
        return extract_and_verify_portable(&mut cursor, dest_dir);
    }
    // Simple test-only stored-entry extractor for synthetic PE stubs (real code always uses extract_and_verify_portable).
    let mut hashes = BTreeMap::new();
    let mut sizes = BTreeMap::new();
    let mut pos = 0usize;
    while pos + 30 <= zip.len() && &zip[pos..pos + 4] == b"PK\x03\x04" {
        let crc = u32::from_le_bytes(zip[pos + 14..pos + 18].try_into().unwrap());
        let comp_len = u32::from_le_bytes(zip[pos + 18..pos + 22].try_into().unwrap()) as usize;
        let name_len = u16::from_le_bytes(zip[pos + 26..pos + 28].try_into().unwrap()) as usize;
        let extra_len = u16::from_le_bytes(zip[pos + 28..pos + 30].try_into().unwrap()) as usize;
        let name = std::str::from_utf8(&zip[pos + 30..pos + 30 + name_len])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad utf8"))?;
        let data_start = pos + 30 + name_len + extra_len;
        let data = &zip[data_start..data_start + comp_len];
        if crc32_ieee(data) != crc {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad crc"));
        }
        if matches!(
            name,
            "yokaze.exe" | "yokaze-service.exe" | "yokaze-cli.exe" | "wintun.dll"
        ) {
            verify_amd64_pe(data, name)?;
        }
        fs::write(dest_dir.join(name), data)?;
        hashes.insert(name.to_owned(), sha256_hex(data));
        sizes.insert(name.to_owned(), data.len() as u64);
        pos = data_start + comp_len;
    }
    if hashes.get("wintun.dll").map(String::as_str) != Some(expected_wintun_sha) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad wintun"));
    }
    Ok(crate::update_archive::VerifiedBundleInventory {
        sha256: hashes,
        sizes,
    })
}

/// Removes stale `*.old.*` files left behind after in-place binary replacement.
/// Scans `dir` non-recursively and strictly touches regular files only (never
/// directories or symlinks/reparse points). Removal errors (e.g. locked files)
/// are ignored silently.
pub fn cleanup_stale_old_binaries(dir: &Path) -> usize {
    if is_reparse_point(dir).unwrap_or(true) {
        return 0;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.contains(".old.") {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        {
            continue;
        }
        if fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

const RECONNECT_MARKER_FILE: &str = "reconnect-after-update.json";
const RECONNECT_MARKER_TTL_SECS: u64 = 180;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReconnectAfterUpdateMarker {
    expires_unix: u64,
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn write_reconnect_marker_in(updates_root: &Path, now_unix: u64) -> io::Result<()> {
    ensure_real_dir(updates_root)?;
    let path = updates_root.join(RECONNECT_MARKER_FILE);
    if path.exists() && is_reparse_point(&path).unwrap_or(true) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing reparse point for reconnect marker",
        ));
    }
    let marker = ReconnectAfterUpdateMarker {
        expires_unix: now_unix.saturating_add(RECONNECT_MARKER_TTL_SECS),
    };
    let bytes = serde_json::to_vec(&marker).map_err(io::Error::other)?;
    fs::write(path, bytes)
}

fn clear_reconnect_marker_in(updates_root: &Path) {
    let path = updates_root.join(RECONNECT_MARKER_FILE);
    if let Ok(meta) = fs::symlink_metadata(&path)
        && meta.file_type().is_file()
        && (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) == 0
    {
        let _ = fs::remove_file(path);
    }
}

fn consume_reconnect_marker_in(updates_root: &Path, now_unix: u64) -> bool {
    let path = updates_root.join(RECONNECT_MARKER_FILE);
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return false;
    };
    if !meta.file_type().is_file() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return false;
    }
    let raw = fs::read(&path).ok();
    let _ = fs::remove_file(&path);
    raw.and_then(|bytes| serde_json::from_slice::<ReconnectAfterUpdateMarker>(&bytes).ok())
        .is_some_and(|marker| now_unix <= marker.expires_unix)
}

/// Persists a short-lived marker so the newly launched `yokaze.exe` reconnects
/// VPN automatically after a user-initiated 1-click update while VPN was active.
pub(crate) fn write_reconnect_after_update_marker() {
    if let Ok(root) = updates_root_dir() {
        let _ = write_reconnect_marker_in(&root, unix_now_secs());
    }
}

/// Removes any pending auto-reconnect marker (e.g. if update was cancelled or rolled back).
pub(crate) fn clear_reconnect_after_update_marker() {
    if let Ok(root) = updates_root_dir() {
        clear_reconnect_marker_in(&root);
    }
}

/// Atomically reads and deletes the auto-reconnect marker on GUI startup.
/// Returns `true` only if a fresh, unexpired marker was present.
pub(crate) fn consume_reconnect_after_update_marker() -> bool {
    let Ok(root) = updates_root_dir() else {
        return false;
    };
    consume_reconnect_marker_in(&root, unix_now_secs())
}

/// Removes old terminal `tx-*` directories (keeping at most `keep_latest` newest
/// terminal directories for diagnostics) and leftover `.tmp*` staging files.
/// Never removes transactions whose journal still requires backup verification.
pub(crate) fn prune_finished_transactions_in(updates_root: &Path, keep_latest: usize) -> usize {
    if is_reparse_point(updates_root).unwrap_or(true) {
        return 0;
    }
    let Ok(entries) = fs::read_dir(updates_root) else {
        return 0;
    };
    let mut terminal: Vec<(SystemTime, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with("tx-") {
            continue;
        }
        let tx_dir = entry.path();
        if is_reparse_point(&tx_dir).unwrap_or(true) || !tx_dir.is_dir() {
            continue;
        }
        let journal_dir = tx_dir.join("journal");
        let is_terminal = match WindowsJournalIo::open_dir(journal_dir)
            .ok()
            .and_then(|mut io| Journal::load(&mut io).ok().flatten())
        {
            Some(journal) => journal.recovery() != JournalRecovery::RequireBackupVerification,
            None => true,
        };
        if is_terminal {
            let modified = fs::metadata(&tx_dir)
                .and_then(|m| m.modified())
                .unwrap_or(UNIX_EPOCH);
            terminal.push((modified, tx_dir));
        }
    }
    terminal.sort_by(|a, b| b.0.cmp(&a.0));
    let mut removed = 0usize;
    for (_, tx_dir) in terminal.into_iter().skip(keep_latest) {
        if fs::remove_dir_all(&tx_dir).is_ok() {
            removed += 1;
        }
    }
    let staging = updates_root.join("staging");
    if !is_reparse_point(&staging).unwrap_or(true)
        && let Ok(files) = fs::read_dir(&staging)
    {
        for entry in files.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if !name_str.starts_with(".tmp") {
                continue;
            }
            let path = entry.path();
            if let Ok(meta) = fs::symlink_metadata(&path)
                && meta.file_type().is_file()
                && (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) == 0
                && fs::remove_file(&path).is_ok()
            {
                removed += 1;
            }
        }
    }
    removed
}

/// Spawns the current executable path detached so an updated binary launches
/// cleanly before the old GUI process exits.
pub fn relaunch_current_exe() -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    Command::new(&exe)
        .creation_flags(CREATE_NEW_PROCESS_GROUP)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// Scans `<updates_root>\tx-*` on updater startup for any transaction interrupted
/// during `ReplacementStarted` or `AwaitingHealth` and restores verified backups.
pub(crate) fn reconcile_incomplete_transactions() {
    let Ok(root) = updates_root_dir() else {
        return;
    };
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let Some(install_dir) = exe.parent() else {
        return;
    };
    let _ = reconcile_incomplete_transactions_in(&root, install_dir, detect_package_kind());
}

pub(crate) fn reconcile_incomplete_transactions_in(
    updates_root: &Path,
    install_dir: &Path,
    kind: PackageKind,
) -> io::Result<usize> {
    let Ok(Some(_lock)) = acquire_maintenance_lock(install_dir) else {
        return Ok(0);
    };
    let mut restored_count = 0usize;
    let Ok(entries) = fs::read_dir(updates_root) else {
        return Ok(0);
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with("tx-") {
            continue;
        }
        let tx_dir = entry.path();
        if is_reparse_point(&tx_dir).unwrap_or(true) || !tx_dir.is_dir() {
            continue;
        }
        let journal_dir = tx_dir.join("journal");
        let Ok(mut io) = WindowsJournalIo::open_dir(journal_dir) else {
            continue;
        };
        let Ok(Some(journal)) = Journal::load(&mut io) else {
            continue;
        };
        if journal.recovery() != JournalRecovery::RequireBackupVerification {
            continue;
        }
        let expected_id = installed_identity_hash(kind, install_dir);
        if journal.identity().installed_identity != expected_id {
            continue;
        }
        let backup_dir = tx_dir.join("backup");
        let Ok(escrow_bytes) = fs::read(backup_dir.join("escrow.json")) else {
            continue;
        };
        let Ok(desc) = serde_json::from_slice::<EscrowDescriptor>(&escrow_bytes) else {
            continue;
        };
        let Ok(proof) =
            journal.prepare_restore(&mut io, journal.identity(), Cursor::new(&escrow_bytes))
        else {
            continue;
        };
        if restore_dir_from_verified_backup(&backup_dir, install_dir, &desc).is_err() {
            continue;
        }
        let Ok((_, readback)) =
            build_escrow_descriptor(install_dir, kind, &journal.identity().from_version)
        else {
            continue;
        };
        if journal
            .record_restored(&mut io, proof, Cursor::new(&readback))
            .is_ok()
        {
            restored_count += 1;
        }
    }
    let _ = prune_finished_transactions_in(updates_root, 1);
    Ok(restored_count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::update_archive::crc32_ieee;

    fn pe_stub(tag: &[u8]) -> Vec<u8> {
        let mut code = vec![0u8; 128];
        code[0] = b'M';
        code[1] = b'Z';
        code[60..64].copy_from_slice(&64u32.to_le_bytes());
        code[64..68].copy_from_slice(b"PE\0\0");
        code[68..70].copy_from_slice(&0x8664u16.to_le_bytes());
        code[84..86].copy_from_slice(&2u16.to_le_bytes());
        code[88..90].copy_from_slice(&0x020Bu16.to_le_bytes());
        code.extend_from_slice(tag);
        code
    }

    fn stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for &(name, raw) in entries {
            let local_off = out.len() as u32;
            let crc = crc32_ieee(raw);
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(raw);

            cd.extend_from_slice(b"PK\x01\x02");
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&local_off.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
        }
        let cd_off = out.len() as u32;
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn write_bundle(dir: &Path, label: &[u8], wintun: &[u8]) {
        fs::create_dir_all(dir).unwrap();
        let svc = pe_stub(label);
        let svc_sha = sha256_hex(&svc);
        let mut gui = pe_stub(label);
        gui.extend_from_slice(svc_sha.as_bytes());
        fs::write(dir.join("yokaze.exe"), gui).unwrap();
        fs::write(dir.join("yokaze-service.exe"), svc).unwrap();
        fs::write(dir.join("yokaze-cli.exe"), pe_stub(label)).unwrap();
        fs::write(dir.join("wintun.dll"), wintun).unwrap();
        fs::write(dir.join("WINTUN-LICENSE.txt"), b"license").unwrap();
        fs::write(dir.join("THIRD_PARTY.md"), label).unwrap();
    }

    #[test]
    fn maintenance_lock_serializes_concurrent_install_attempts() {
        let dir = std::env::temp_dir().join(format!("yokaze-lock-test-{}", std::process::id()));
        let first = acquire_maintenance_lock(&dir).unwrap();
        assert!(first.is_some());
        let second = acquire_maintenance_lock(&dir).unwrap();
        assert!(second.is_none());
        drop(first);
        let third = acquire_maintenance_lock(&dir).unwrap();
        assert!(third.is_some());
    }

    #[test]
    fn portable_backup_replace_rollback_and_crash_reconciliation() {
        let root = std::env::temp_dir().join(format!("yokaze-apply-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let install_dir = root.join("install");
        let updates_root = root.join("updates");
        fs::create_dir_all(&updates_root).unwrap();

        let wintun = pe_stub(b"wintun-fixture");
        let wintun_sha = sha256_hex(&wintun);
        write_bundle(&install_dir, b"v-old", &wintun);
        let old_third_party = fs::read(install_dir.join("THIRD_PARTY.md")).unwrap();

        // Build new portable ZIP payload
        let new_svc = pe_stub(b"v-new");
        let new_svc_sha = sha256_hex(&new_svc);
        let mut new_gui = pe_stub(b"v-new");
        new_gui.extend_from_slice(new_svc_sha.as_bytes());
        let new_cli = pe_stub(b"v-new");
        let new_zip = stored_zip(&[
            ("yokaze.exe", &new_gui),
            ("yokaze-service.exe", &new_svc),
            ("yokaze-cli.exe", &new_cli),
            ("wintun.dll", &wintun),
            ("WINTUN-LICENSE.txt", b"license"),
            ("THIRD_PARTY.md", b"v-new"),
        ]);

        // 1. Test Escrow + Replacement + Crash Reconciliation
        let mut applier = WindowsUpdateApplier {
            install_dir: install_dir.clone(),
            updates_root: updates_root.clone(),
            user_sid: current_user_sid().unwrap(),
            kind: PackageKind::Portable,
            current_version: Version::parse("0.2.0-rc.2").unwrap(),
            expected_wintun_sha: wintun_sha.clone(),
            tx: None,
            test_link_state: Some(LinkState::ConfirmedDisconnected),
            test_fail_health: false,
        };

        let target = Version::parse("0.2.0-rc.3").unwrap();
        applier.verify_backup(&target).unwrap();
        applier.checkpoint(Checkpoint::BackupVerified).unwrap();
        applier.checkpoint(Checkpoint::ReplacementStarted).unwrap();

        // Simulate crash mid-replacement: corrupt THIRD_PARTY.md in install_dir and drop applier.
        fs::write(install_dir.join("THIRD_PARTY.md"), b"CORRUPTED-HALF-WRITE").unwrap();
        drop(applier);

        // Startup reconciliation must find the interrupted tx, verify escrow, restore old files, and record Restored.
        let count = reconcile_incomplete_transactions_in(
            &updates_root,
            &install_dir,
            PackageKind::Portable,
        )
        .unwrap();
        assert_eq!(count, 1);
        assert_eq!(
            fs::read(install_dir.join("THIRD_PARTY.md")).unwrap(),
            old_third_party
        );
        // Running reconciliation again is a no-op (journal is now Restored -> KeepOriginal).
        assert_eq!(
            reconcile_incomplete_transactions_in(
                &updates_root,
                &install_dir,
                PackageKind::Portable
            )
            .unwrap(),
            0
        );

        // 2. Test full portable replace + health check + commit on real disk
        let extracted_dir = root.join("extracted-new");
        fs::create_dir_all(&extracted_dir).unwrap();
        let inv =
            extract_portable_test_hook(&mut Cursor::new(&new_zip), &extracted_dir, &wintun_sha)
                .unwrap();
        let mut applier_ok = WindowsUpdateApplier {
            install_dir: install_dir.clone(),
            updates_root: updates_root.clone(),
            user_sid: current_user_sid().unwrap(),
            kind: PackageKind::Portable,
            current_version: Version::parse("0.2.0-rc.2").unwrap(),
            expected_wintun_sha: wintun_sha.clone(),
            tx: None,
            test_link_state: Some(LinkState::ConfirmedDisconnected),
            test_fail_health: false,
        };
        applier_ok.verify_backup(&target).unwrap();
        applier_ok.checkpoint(Checkpoint::BackupVerified).unwrap();
        applier_ok
            .checkpoint(Checkpoint::ReplacementStarted)
            .unwrap();
        replace_portable_dir(&extracted_dir, &install_dir).unwrap();
        verify_installed_bundle_health(&install_dir, Some(&inv.sha256), &wintun_sha).unwrap();
        applier_ok.checkpoint(Checkpoint::AwaitingHealth).unwrap();
        applier_ok.checkpoint(Checkpoint::Committed).unwrap();
        assert_eq!(
            fs::read(install_dir.join("THIRD_PARTY.md")).unwrap(),
            b"v-new"
        );

        // 3. Test rollback from AwaitingHealth restores original bytes and records Restored
        write_bundle(&install_dir, b"v-old", &wintun);
        let mut applier_rb = WindowsUpdateApplier {
            install_dir: install_dir.clone(),
            updates_root: updates_root.clone(),
            user_sid: current_user_sid().unwrap(),
            kind: PackageKind::Portable,
            current_version: Version::parse("0.2.0-rc.2").unwrap(),
            expected_wintun_sha: wintun_sha.clone(),
            tx: None,
            test_link_state: Some(LinkState::ConfirmedDisconnected),
            test_fail_health: true,
        };
        applier_rb.verify_backup(&target).unwrap();
        applier_rb.checkpoint(Checkpoint::BackupVerified).unwrap();
        applier_rb
            .checkpoint(Checkpoint::ReplacementStarted)
            .unwrap();
        replace_portable_dir(&extracted_dir, &install_dir).unwrap();
        applier_rb.checkpoint(Checkpoint::AwaitingHealth).unwrap();
        applier_rb.restore_verified_backup().unwrap();
        applier_rb.checkpoint(Checkpoint::Restored).unwrap();
        assert_eq!(
            fs::read(install_dir.join("THIRD_PARTY.md")).unwrap(),
            old_third_party
        );

        // 4. Test DeferVpn reports Active
        let mut applier_vpn = WindowsUpdateApplier {
            install_dir: install_dir.clone(),
            updates_root: updates_root.clone(),
            user_sid: current_user_sid().unwrap(),
            kind: PackageKind::Portable,
            current_version: Version::parse("0.2.0-rc.2").unwrap(),
            expected_wintun_sha: wintun_sha,
            tx: None,
            test_link_state: Some(LinkState::Active),
            test_fail_health: false,
        };
        assert_eq!(applier_vpn.link_state(), LinkState::Active);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cleanup_stale_old_binaries_removes_only_regular_old_files() {
        let root =
            std::env::temp_dir().join(format!("yokaze-old-cleanup-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let old_gui = root.join("yokaze.exe.old.1234");
        let old_svc = root.join("yokaze-service.exe.old.99");
        let keep_exe = root.join("yokaze.exe");
        let keep_cfg = root.join("settings.json");
        let nested_dir = root.join("nested.old.dir");
        let nested_file = nested_dir.join("inner.exe.old.1");

        fs::write(&old_gui, b"old-gui").unwrap();
        fs::write(&old_svc, b"old-svc").unwrap();
        fs::write(&keep_exe, b"new-gui").unwrap();
        fs::write(&keep_cfg, b"{}").unwrap();
        fs::create_dir_all(&nested_dir).unwrap();
        fs::write(&nested_file, b"nested").unwrap();

        let removed = cleanup_stale_old_binaries(&root);
        assert_eq!(removed, 2);
        assert!(!old_gui.exists());
        assert!(!old_svc.exists());
        assert!(keep_exe.is_file());
        assert!(keep_cfg.is_file());
        assert!(nested_dir.is_dir());
        assert!(nested_file.is_file());

        // Second pass is a clean no-op, and missing dirs safely return 0.
        assert_eq!(cleanup_stale_old_binaries(&root), 0);
        assert_eq!(cleanup_stale_old_binaries(&root.join("missing")), 0);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn post_update_health_accepts_autoconnect_and_rejects_unavailable_or_rollback() {
        assert!(is_healthy_service_post_update(
            NetworkState::Disconnected,
            NetworkState::Disconnected,
            false
        ));
        assert!(is_healthy_service_post_update(
            NetworkState::Connecting,
            NetworkState::Connected,
            false
        ));
        assert!(is_healthy_service_post_update(
            NetworkState::Connected,
            NetworkState::Connected,
            false
        ));
        assert!(!is_healthy_service_post_update(
            NetworkState::Unavailable,
            NetworkState::Disconnected,
            false
        ));
        assert!(!is_healthy_service_post_update(
            NetworkState::Disconnected,
            NetworkState::Unavailable,
            false
        ));
        assert!(!is_healthy_service_post_update(
            NetworkState::Disconnected,
            NetworkState::Disconnected,
            true
        ));
    }

    #[test]
    fn restore_removes_newly_added_optional_bundle_files_and_matches_original_escrow() {
        let root = std::env::temp_dir().join(format!(
            "yokaze-restore-extra-files-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let install_dir = root.join("install");
        let backup_dir = root.join("backup");
        fs::create_dir_all(&install_dir).unwrap();
        fs::create_dir_all(&backup_dir).unwrap();

        // Simulate a dev/portable install dir that initially has only the 4 binaries.
        for name in [
            "yokaze.exe",
            "yokaze-service.exe",
            "yokaze-cli.exe",
            "wintun.dll",
        ] {
            let data = format!("old-{name}");
            fs::write(install_dir.join(name), &data).unwrap();
            fs::write(backup_dir.join(name), &data).unwrap();
        }
        let (desc, escrow_bytes) =
            build_escrow_descriptor(&install_dir, PackageKind::Portable, "0.2.0-rc.2").unwrap();
        assert_eq!(desc.files.len(), 4);

        // Simulate replacement adding the 2 extra license/docs files from portable ZIP.
        for name in BUNDLE_FILES {
            fs::write(install_dir.join(name), format!("new-{name}")).unwrap();
        }

        restore_dir_from_verified_backup(&backup_dir, &install_dir, &desc).unwrap();
        assert!(!install_dir.join("THIRD_PARTY.md").exists());
        assert!(!install_dir.join("WINTUN-LICENSE.txt").exists());
        let (_, readback) =
            build_escrow_descriptor(&install_dir, PackageKind::Portable, "0.2.0-rc.2").unwrap();
        assert_eq!(readback, escrow_bytes);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sync_and_restore_separate_scm_service_dir_updates_binaries_and_stamp() {
        let root =
            std::env::temp_dir().join(format!("yokaze-scm-sync-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let install_dir = root.join("portable");
        let extracted_dir = root.join("extracted");
        let scm_dir = root.join("program-files-yokaze");
        let scm_backup = root.join("scm-backup");
        let stamp_path = root.join("ProgramData").join("installed-service.sha256");
        fs::create_dir_all(&install_dir).unwrap();
        fs::create_dir_all(&extracted_dir).unwrap();
        fs::create_dir_all(&scm_dir).unwrap();
        fs::create_dir_all(stamp_path.parent().unwrap()).unwrap();

        fs::write(scm_dir.join("yokaze-service.exe"), b"old-service-bin").unwrap();
        fs::write(scm_dir.join("wintun.dll"), b"old-wintun").unwrap();
        let old_sha = sha256_hex(b"old-service-bin");
        fs::write(&stamp_path, &old_sha).unwrap();

        fs::write(extracted_dir.join("yokaze-service.exe"), b"new-service-bin").unwrap();
        fs::write(extracted_dir.join("wintun.dll"), b"new-wintun").unwrap();
        let new_sha = sha256_hex(b"new-service-bin");

        sync_separate_scm_service_dir(
            &extracted_dir,
            &install_dir,
            &scm_dir,
            &scm_backup,
            &stamp_path,
        )
        .unwrap();
        assert_eq!(
            fs::read(scm_dir.join("yokaze-service.exe")).unwrap(),
            b"new-service-bin"
        );
        assert_eq!(fs::read(scm_dir.join("wintun.dll")).unwrap(), b"new-wintun");
        assert_eq!(fs::read_to_string(&stamp_path).unwrap(), new_sha);

        restore_separate_scm_service_dir(&scm_dir, &scm_backup, &stamp_path).unwrap();
        assert_eq!(
            fs::read(scm_dir.join("yokaze-service.exe")).unwrap(),
            b"old-service-bin"
        );
        assert_eq!(fs::read(scm_dir.join("wintun.dll")).unwrap(), b"old-wintun");
        assert_eq!(fs::read_to_string(&stamp_path).unwrap(), old_sha);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn reconnect_marker_round_trip_respects_ttl_and_clears_once() {
        let root = std::env::temp_dir().join(format!("yokaze-reconn-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        // Fresh marker consumes once and returns true, then false on second read.
        write_reconnect_marker_in(&root, 1_000).unwrap();
        assert!(consume_reconnect_marker_in(&root, 1_060));
        assert!(!consume_reconnect_marker_in(&root, 1_061));

        // Expired marker returns false and is deleted.
        write_reconnect_marker_in(&root, 1_000).unwrap();
        assert!(!consume_reconnect_marker_in(
            &root,
            1_000 + RECONNECT_MARKER_TTL_SECS + 1
        ));
        assert!(!root.join(RECONNECT_MARKER_FILE).exists());

        // Clear removes marker before consumption.
        write_reconnect_marker_in(&root, 2_000).unwrap();
        clear_reconnect_marker_in(&root);
        assert!(!consume_reconnect_marker_in(&root, 2_010));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn prune_finished_transactions_removes_old_terminal_dirs_and_stale_tmp_files() {
        let root = std::env::temp_dir().join(format!("yokaze-prune-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("staging")).unwrap();
        fs::write(root.join("staging").join(".tmpLeftover"), b"partial").unwrap();
        fs::write(root.join("staging").join("verified.zip"), b"keep-me").unwrap();

        let tx_a = root.join("tx-aaaa");
        let tx_b = root.join("tx-bbbb");
        let tx_c = root.join("tx-cccc");
        for dir in [&tx_a, &tx_b, &tx_c] {
            fs::create_dir_all(dir).unwrap();
            fs::write(dir.join("tx-meta.json"), b"{}").unwrap();
        }

        let removed = prune_finished_transactions_in(&root, 1);
        assert_eq!(removed, 3); // 2 old tx-* dirs + 1 .tmp* file
        let remaining_tx: Vec<_> = fs::read_dir(&root)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("tx-"))
            .collect();
        assert_eq!(remaining_tx.len(), 1);
        assert!(!root.join("staging").join(".tmpLeftover").exists());
        assert!(root.join("staging").join("verified.zip").exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parse_scm_binary_dir_strips_quotes_and_launch_arguments() {
        assert_eq!(
            parse_scm_binary_dir(
                r#""C:\Program Files\Yokaze Alpha\yokaze-service.exe" --network-config "C:\Program Files\Yokaze Alpha\1797816381541\network.json" --control-sid S-1-5-21-1-2-3-1001"#
            ),
            Some(PathBuf::from(r"C:\Program Files\Yokaze Alpha"))
        );
        assert_eq!(
            parse_scm_binary_dir(
                r#"C:\Program Files\Yokaze Alpha\yokaze-service.exe --network-config C:\cfg.json"#
            ),
            Some(PathBuf::from(r"C:\Program Files\Yokaze Alpha"))
        );
        assert_eq!(
            parse_scm_binary_dir(r#"C:\yokaze\yokaze-service.exe --flag"#),
            Some(PathBuf::from(r"C:\yokaze"))
        );
        assert_eq!(
            parse_scm_binary_dir(r#""C:\Program Files\Yokaze\yokaze-service.exe""#),
            Some(PathBuf::from(r"C:\Program Files\Yokaze"))
        );
        assert_eq!(parse_scm_binary_dir(""), None);
        assert_eq!(parse_scm_binary_dir(r#""C:\unclosed\path.exe"#), None);
    }
}
