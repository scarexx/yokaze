//! Windows host integration for the capability-gated updater:
//! - detects installed package kind (`msi` vs `portable`) from real Windows paths;
//! - creates and verifies a private current-user staging directory (ACL + no reparse points);
//! - queries real per-user free disk space and reserves conservative backup/expansion headroom;
//! - persists non-operational `UpdateSettings` locally.
//!
//! Never passes arbitrary paths or tokens to privileged code and never enables installation.

use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use vpn_updater::{
    BackgroundPolicy, PackageKind, ProtectedStaging, ReleasePortConfig, StagingBudget,
    UpdateSettings,
};
use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_SUCCESS, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    ConvertStringSidToSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT, SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, EqualSid, GetSecurityDescriptorDacl,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_ATTRIBUTES,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT, GetDiskFreeSpaceExW,
};
use windows_sys::Win32::UI::Shell::{CSIDL_LOCAL_APPDATA, CSIDL_PROGRAM_FILES, SHGetFolderPathW};

const MAX_SETTINGS_BYTES: u64 = 4096;
/// Conservative reserve on top of staged package bytes for backup and expansion.
const STAGING_RESERVE_BYTES: u64 = 256 * 1024 * 1024;
const SDDL_REVISION_1: u32 = 1;

pub(crate) fn wide(path: impl AsRef<OsStr>) -> Vec<u16> {
    path.as_ref().encode_wide().chain([0]).collect()
}

fn known_folder(csidl: u32) -> io::Result<PathBuf> {
    let mut buf = [0u16; 260];
    // Resolve shell folders via Win32 API rather than trusting inherited env vars.
    let hr = unsafe { SHGetFolderPathW(null_mut(), csidl as i32, null_mut(), 0, buf.as_mut_ptr()) };
    if hr != 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("SHGetFolderPathW({csidl}) failed: 0x{hr:08x}"),
        ));
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let text = String::from_utf16(&buf[..len])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-16 folder path"))?;
    if text.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "empty known folder path",
        ));
    }
    Ok(PathBuf::from(text))
}

pub(crate) fn is_reparse_point(path: &Path) -> io::Result<bool> {
    let meta = fs::symlink_metadata(path)?;
    Ok(meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

pub(crate) fn ensure_real_dir(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "refusing reparse point in update path",
                ));
            }
            if !meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "expected directory in update path",
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir(path)?;
            if is_reparse_point(path)? {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "refusing reparse point after create",
                ));
            }
            Ok(())
        }
        Err(e) => Err(e),
    }
}

fn validate_sid_string(sid: &str) -> io::Result<&str> {
    let rest = sid.strip_prefix("S-1-").ok_or_else(|| {
        io::Error::new(io::ErrorKind::PermissionDenied, "invalid current user SID")
    })?;
    if rest.is_empty()
        || sid.len() > 184
        || !rest
            .split('-')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "invalid current user SID",
        ));
    }
    Ok(sid)
}

pub(crate) fn current_user_sid() -> io::Result<String> {
    let sid = vpn_host::identity::ProcessIdentity::from_pid(std::process::id() as u64)
        .sid
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "could not resolve current process SID",
            )
        })?;
    validate_sid_string(&sid)?;
    Ok(sid)
}

fn parse_sddl(sddl: &str) -> io::Result<PSECURITY_DESCRIPTOR> {
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide(sddl).as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(sd)
}

fn verify_owner_and_apply_dacl(path: &Path, user_sid: &str, sddl: &str) -> io::Result<()> {
    let mut expected_sid: PSID = null_mut();
    if unsafe { ConvertStringSidToSidW(wide(user_sid).as_ptr(), &mut expected_sid) } == 0
        || expected_sid.is_null()
    {
        return Err(io::Error::last_os_error());
    }

    let mut owner_sid: PSID = null_mut();
    let mut owner_sd: PSECURITY_DESCRIPTOR = null_mut();
    let path_w = wide(path);
    let rc = unsafe {
        GetNamedSecurityInfoW(
            path_w.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner_sid,
            null_mut(),
            null_mut(),
            null_mut(),
            &mut owner_sd,
        )
    };
    let owner_matches = if rc == ERROR_SUCCESS && !owner_sid.is_null() {
        let mut owner_str = null_mut();
        let same_user = unsafe { EqualSid(owner_sid, expected_sid) } != 0;
        let known_admin = if !same_user
            && unsafe { ConvertSidToStringSidW(owner_sid, &mut owner_str) } != 0
            && !owner_str.is_null()
        {
            let mut len = 0usize;
            while unsafe { *owner_str.add(len) } != 0 {
                len += 1;
            }
            let s = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(owner_str, len) });
            unsafe { LocalFree(owner_str.cast()) };
            s == "S-1-5-32-544" || s == "S-1-5-18"
        } else {
            false
        };
        same_user || known_admin
    } else {
        false
    };
    unsafe {
        if !owner_sd.is_null() {
            LocalFree(owner_sd);
        }
        LocalFree(expected_sid);
    }
    if rc != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(rc as i32));
    }
    if !owner_matches {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "staging directory is not owned by the current user",
        ));
    }

    let sd = parse_sddl(sddl)?;
    let mut dacl_present = 0i32;
    let mut dacl_defaulted = 0i32;
    let mut dacl: *mut ACL = null_mut();
    let got_dacl =
        unsafe { GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted) };
    let apply_rc = if got_dacl != 0 && dacl_present != 0 && !dacl.is_null() {
        unsafe {
            SetNamedSecurityInfoW(
                path_w.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl,
                null_mut(),
            )
        }
    } else {
        u32::MAX
    };
    unsafe { LocalFree(sd) };
    if apply_rc != ERROR_SUCCESS {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("failed to enforce protected DACL on staging dir (code {apply_rc})"),
        ));
    }
    Ok(())
}

pub(crate) fn ensure_protected_dir(path: &Path, user_sid: &str) -> io::Result<()> {
    let valid_sid = validate_sid_string(user_sid)?;
    let sddl = format!("D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FA;;;{valid_sid})");
    let sd = parse_sddl(&sddl)?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let created = unsafe { CreateDirectoryW(wide(path).as_ptr(), &sa) };
    let err = io::Error::last_os_error();
    unsafe { LocalFree(sd) };

    if created == 0 && err.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32) {
        return Err(err);
    }

    let meta = fs::symlink_metadata(path)?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "staging path is not a regular directory",
        ));
    }
    verify_owner_and_apply_dacl(path, valid_sid, &sddl)?;
    if is_reparse_point(path)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "staging directory became a reparse point",
        ));
    }
    Ok(())
}

pub(crate) fn free_disk_bytes(dir: &Path) -> io::Result<u64> {
    let mut available: u64 = 0;
    let ok =
        unsafe { GetDiskFreeSpaceExW(wide(dir).as_ptr(), &mut available, null_mut(), null_mut()) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(available)
}

fn normalize_win_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    stripped
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

/// Pure, testable package kind detection. Matches `packaging/windows.wxs`,
/// which installs the MSI into `<ProgramFiles>\yokaze`.
pub(crate) fn detect_package_kind_for(exe_path: &Path, program_files: &Path) -> PackageKind {
    let Some(parent) = exe_path.parent() else {
        return PackageKind::Portable;
    };
    let expected_msi_dir = program_files.join("yokaze");
    if normalize_win_path(parent) == normalize_win_path(&expected_msi_dir) {
        PackageKind::Msi
    } else {
        PackageKind::Portable
    }
}

pub(crate) fn detect_package_kind() -> PackageKind {
    let Ok(exe) = std::env::current_exe() else {
        return PackageKind::Portable;
    };
    let Ok(program_files) = known_folder(CSIDL_PROGRAM_FILES) else {
        return PackageKind::Portable;
    };
    detect_package_kind_for(&exe, &program_files)
}

pub(crate) fn load_settings_from(path: &Path) -> UpdateSettings {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return UpdateSettings::default();
    };
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || !meta.is_file()
        || meta.len() > MAX_SETTINGS_BYTES
    {
        return UpdateSettings::default();
    }
    fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

pub(crate) fn save_settings_to(dir: &Path, settings: &UpdateSettings) -> io::Result<()> {
    ensure_real_dir(dir)?;
    let target = dir.join("settings.json");
    if let Ok(meta) = fs::symlink_metadata(&target)
        && (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !meta.is_file())
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing non-regular settings target",
        ));
    }
    let bytes =
        serde_json::to_vec(settings).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if bytes.len() as u64 > MAX_SETTINGS_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "serialized update settings exceed limit",
        ));
    }
    let tmp = dir.join(format!("settings.json.tmp.{}", std::process::id()));
    let write_res = (|| -> io::Result<()> {
        fs::write(&tmp, &bytes)?;
        fs::rename(&tmp, &target)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res
}

pub(crate) fn updates_root_dir() -> io::Result<PathBuf> {
    let local = known_folder(CSIDL_LOCAL_APPDATA)?;
    if is_reparse_point(&local)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing reparse point on LocalAppData",
        ));
    }
    let yokaze = local.join("yokaze");
    ensure_real_dir(&yokaze)?;
    let updates = yokaze.join("updates");
    ensure_real_dir(&updates)?;
    Ok(updates)
}

pub(crate) fn load_update_settings() -> UpdateSettings {
    let Ok(dir) = updates_root_dir() else {
        return UpdateSettings::default();
    };
    load_settings_from(&dir.join("settings.json"))
}

pub(crate) fn save_update_settings(settings: &UpdateSettings) -> io::Result<()> {
    let dir = updates_root_dir()?;
    save_settings_to(&dir, settings)
}

/// Current-user Windows staging directory with verified owner, protected DACL,
/// reparse-point checks, and real per-user free disk budget.
pub(crate) struct WindowsProtectedStaging {
    base_parent: PathBuf,
    user_sid: String,
    reserve_bytes: u64,
}

impl WindowsProtectedStaging {
    pub(crate) fn new() -> io::Result<Self> {
        let base_parent = updates_root_dir()?;
        let user_sid = current_user_sid()?;
        Self::in_parent(base_parent, user_sid, STAGING_RESERVE_BYTES)
    }

    fn in_parent(base_parent: PathBuf, user_sid: String, reserve_bytes: u64) -> io::Result<Self> {
        ensure_real_dir(&base_parent)?;
        let staging = base_parent.join("staging");
        ensure_protected_dir(&staging, &user_sid)?;
        let _ = free_disk_bytes(&staging)?;
        Ok(Self {
            base_parent,
            user_sid,
            reserve_bytes,
        })
    }
}

impl ProtectedStaging for WindowsProtectedStaging {
    fn download_budget(&mut self, _kind: PackageKind) -> io::Result<StagingBudget> {
        ensure_real_dir(&self.base_parent)?;
        let staging = self.base_parent.join("staging");
        ensure_protected_dir(&staging, &self.user_sid)?;
        let free_bytes = free_disk_bytes(&staging)?;
        Ok(StagingBudget {
            verified_private_dir: staging,
            free_bytes,
            reserve_bytes: self.reserve_bytes,
        })
    }
}

/// Build an operational `ReleasePortConfig` for a provisioned Windows client.
/// If `Provisioning::release()` is `None`, the caller must stay offline.
pub(crate) fn build_release_port_config() -> ReleasePortConfig {
    let settings = load_update_settings();
    let package_kind = detect_package_kind();
    let staging = WindowsProtectedStaging::new()
        .ok()
        .map(|s| Box::new(s) as Box<dyn ProtectedStaging>);
    let apply = crate::update_apply::WindowsUpdateApplier::new()
        .ok()
        .map(|a| Box::new(a) as Box<dyn vpn_updater::UpdateApplier>);
    ReleasePortConfig {
        settings,
        background: BackgroundPolicy {
            allow_checks: true,
            allow_downloads: staging.is_some(),
        },
        package_kind,
        staging,
        apply,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vpn_updater::Channel;

    #[test]
    fn detects_msi_vs_portable_from_program_files_path() {
        let pf = Path::new(r"C:\Program Files");
        assert_eq!(
            detect_package_kind_for(Path::new(r"C:\Program Files\yokaze\yokaze.exe"), pf),
            PackageKind::Msi
        );
        assert_eq!(
            detect_package_kind_for(Path::new(r"\\?\c:\program files\Yokaze\yokaze.exe"), pf),
            PackageKind::Msi
        );
        assert_eq!(
            detect_package_kind_for(
                Path::new(r"C:\Program Files\yokaze-portable\yokaze.exe"),
                pf
            ),
            PackageKind::Portable
        );
        assert_eq!(
            detect_package_kind_for(Path::new(r"D:\Apps\yokaze\yokaze.exe"), pf),
            PackageKind::Portable
        );
    }

    #[test]
    fn persists_and_reloads_update_settings_safely() {
        let dir = std::env::temp_dir().join(format!(
            "yokaze-update-settings-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let desired = UpdateSettings {
            auto_check: false,
            background_download: false,
            install_on_startup: false,
            channel: Channel::Stable,
        };
        save_settings_to(&dir, &desired).unwrap();
        assert_eq!(load_settings_from(&dir.join("settings.json")), desired);

        fs::write(dir.join("settings.json"), b"not-json").unwrap();
        assert_eq!(
            load_settings_from(&dir.join("settings.json")),
            UpdateSettings::default()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn windows_protected_staging_creates_acl_dir_and_reports_free_space() {
        let dir =
            std::env::temp_dir().join(format!("yokaze-update-staging-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let sid = current_user_sid().unwrap();
        let mut staging = WindowsProtectedStaging::in_parent(dir.clone(), sid, 1024).unwrap();
        let budget = staging.download_budget(PackageKind::Portable).unwrap();
        assert_eq!(budget.verified_private_dir, dir.join("staging"));
        assert!(budget.verified_private_dir.is_dir());
        assert!(budget.free_bytes > 0);
        assert_eq!(budget.reserve_bytes, 1024);

        // Replacing staging with a regular file must fail closed.
        fs::remove_dir_all(&budget.verified_private_dir).unwrap();
        fs::write(&budget.verified_private_dir, b"not-a-dir").unwrap();
        assert!(staging.download_budget(PackageKind::Portable).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
