use std::{
    collections::HashMap,
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr::null_mut,
    sync::{Mutex, OnceLock, RwLock},
    time::{Duration, Instant},
};

use tokio::net::windows::named_pipe::NamedPipeServer;
use windows_sys::Win32::{
    Foundation::{FILETIME, HANDLE, LocalFree},
    Security::{
        Authorization::ConvertSidToStringSidW, GetTokenInformation, RevertToSelf, TOKEN_QUERY,
        TOKEN_USER, TokenUser,
    },
    System::{
        Pipes::ImpersonateNamedPipeClient,
        Threading::{
            GetCurrentThread, GetProcessTimes, OpenProcess, OpenProcessToken, OpenThreadToken,
            PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
        },
    },
};

#[derive(Clone, Default)]
pub struct ProcessIdentity {
    pub image: Option<String>,
    pub sid: Option<String>,
}

struct CachedImage {
    created_at: u64,
    image: String,
    seen: Instant,
}

const IMAGE_CACHE_MAX: usize = 512;
const IMAGE_CACHE_TTL: Duration = Duration::from_secs(30);
const IMAGE_FAST_TTL: Duration = Duration::from_secs(2);
const IDENTITY_CACHE_MAX: usize = 512;
const IDENTITY_CACHE_TTL: Duration = Duration::from_secs(2);

fn image_cache() -> &'static RwLock<HashMap<u32, CachedImage>> {
    static CACHE: OnceLock<RwLock<HashMap<u32, CachedImage>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn identity_cache() -> &'static Mutex<HashMap<u32, (Instant, ProcessIdentity)>> {
    static CACHE: OnceLock<Mutex<HashMap<u32, (Instant, ProcessIdentity)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn process_creation_time(handle: HANDLE) -> Option<u64> {
    let mut created = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut exit = created;
    let mut kernel = created;
    let mut user = created;
    // SAFETY: All four FILETIME pointers are valid writable stack slots.
    if unsafe { GetProcessTimes(handle, &mut created, &mut exit, &mut kernel, &mut user) } == 0 {
        return None;
    }
    Some((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
}

fn query_image(handle: HANDLE) -> Option<String> {
    // A capped path keeps snapshots bounded even for extended Win32 paths.
    let mut path = [0u16; 1024];
    let mut len = path.len() as u32;
    // SAFETY: Buffer is writable and the process handle remains live.
    (unsafe { QueryFullProcessImageNameW(handle, 0, path.as_mut_ptr(), &mut len) } != 0)
        .then(|| String::from_utf16_lossy(&path[..len as usize]))
}

impl ProcessIdentity {
    /// Zero-syscall cache probe for hot-path routing / UI metadata when a recent
    /// PID entry is already known. Falls back to `image_from_pid` on miss.
    pub fn image_from_pid_cached_fast(pid: u64) -> Option<Self> {
        let pid = u32::try_from(pid).ok()?;
        if pid == 0 {
            return Some(Self::default());
        }
        let cache = image_cache().read().ok()?;
        let entry = cache.get(&pid)?;
        (entry.seen.elapsed() < IMAGE_FAST_TTL).then(|| Self {
            image: Some(entry.image.clone()),
            sid: None,
        })
    }

    /// Fast path that avoids Win32 handle opens on recently seen live PIDs.
    pub fn image_from_pid_fast(pid: u64) -> Self {
        Self::image_from_pid_cached_fast(pid).unwrap_or_else(|| Self::image_from_pid(pid))
    }

    /// Fast path for flow attribution: reads only the process image path (cached by
    /// PID + creation timestamp) and skips token/SID lookups entirely.
    pub fn image_from_pid(pid: u64) -> Self {
        let Ok(pid) = u32::try_from(pid) else {
            return Self::default();
        };
        if pid == 0 {
            return Self::default();
        }
        // SAFETY: OpenProcess returns a new process handle on success.
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if process.is_null() {
            return Self::default();
        }
        let process = unsafe { OwnedHandle::from_raw_handle(process) };
        let created = process_creation_time(process.as_raw_handle());
        if let Some(created_at) = created
            && let Ok(cache) = image_cache().read()
            && let Some(entry) = cache.get(&pid)
            && entry.created_at == created_at
            && entry.seen.elapsed() < IMAGE_CACHE_TTL
        {
            return Self {
                image: Some(entry.image.clone()),
                sid: None,
            };
        }
        let image = query_image(process.as_raw_handle());
        if let (Some(created_at), Some(path)) = (created, &image)
            && let Ok(mut cache) = image_cache().write()
        {
            if cache.len() >= IMAGE_CACHE_MAX {
                let now = Instant::now();
                cache.retain(|_, v| now.duration_since(v.seen) < IMAGE_CACHE_TTL);
                if cache.len() >= IMAGE_CACHE_MAX {
                    cache.clear();
                }
            }
            cache.insert(
                pid,
                CachedImage {
                    created_at,
                    image: path.clone(),
                    seen: Instant::now(),
                },
            );
        }
        Self { image, sid: None }
    }

    pub fn from_pid(pid: u64) -> Self {
        let Ok(pid) = u32::try_from(pid) else {
            return Self::default();
        };
        if pid == 0 {
            return Self::default();
        }
        if let Ok(cache) = identity_cache().lock()
            && let Some((seen, cached)) = cache.get(&pid)
            && seen.elapsed() < IDENTITY_CACHE_TTL
        {
            return cached.clone();
        }
        // SAFETY: OpenProcess returns a new process handle on success.
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if process.is_null() {
            return Self::default();
        }
        let process = unsafe { OwnedHandle::from_raw_handle(process) };
        let image = query_image(process.as_raw_handle());
        let mut token = null_mut();
        let sid =
            if unsafe { OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &mut token) } == 0 {
                None
            } else {
                let token = unsafe { OwnedHandle::from_raw_handle(token) };
                token_sid(token.as_raw_handle()).ok()
            };
        let identity = Self { image, sid };
        if (identity.image.is_some() || identity.sid.is_some())
            && let Ok(mut cache) = identity_cache().lock()
        {
            if cache.len() >= IDENTITY_CACHE_MAX {
                let now = Instant::now();
                cache.retain(|_, (seen, _)| now.duration_since(*seen) < IDENTITY_CACHE_TTL);
                if cache.len() >= IDENTITY_CACHE_MAX {
                    cache.clear();
                }
            }
            cache.insert(pid, (Instant::now(), identity.clone()));
        }
        identity
    }

    pub fn name(&self) -> Option<&str> {
        self.image.as_deref()?.rsplit(['\\', '/']).next()
    }
}

pub fn pipe_sid(pipe: &NamedPipeServer) -> io::Result<String> {
    // Must run synchronously after reading the query. No async task runs under impersonation.
    if unsafe { ImpersonateNamedPipeClient(pipe.as_raw_handle()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut token = null_mut();
    let opened = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) };
    let error = io::Error::last_os_error();
    if unsafe { RevertToSelf() } == 0 {
        // Continuing would leave the service thread under the client's identity.
        std::process::abort();
    }
    if opened == 0 {
        return Err(error);
    }
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    token_sid(token.as_raw_handle())
}

fn token_sid(token: HANDLE) -> io::Result<String> {
    // A TOKEN_USER plus the largest SID supported by Windows fits in this aligned stack buffer.
    let mut buffer = [0usize; 32];
    let mut size = 0;
    if unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer) as u32,
            &mut size,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let info = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    let mut string = null_mut();
    if unsafe { ConvertSidToStringSidW(info.User.Sid, &mut string) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: The Windows conversion returns a valid NUL-terminated allocation.
    let result = unsafe {
        let mut len = 0;
        while *string.add(len) != 0 {
            len += 1;
        }
        let value = String::from_utf16_lossy(std::slice::from_raw_parts(string, len));
        LocalFree(string.cast());
        value
    };
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_pid_caches_valid_identity_and_skips_pid_zero() {
        let zero = ProcessIdentity::from_pid(0);
        assert!(zero.image.is_none());
        assert!(zero.sid.is_none());
        assert!(!identity_cache().lock().unwrap().contains_key(&0));

        let pid = std::process::id();
        let first = ProcessIdentity::from_pid(u64::from(pid));
        assert!(first.image.is_some());
        assert!(first.sid.is_some());
        assert!(identity_cache().lock().unwrap().contains_key(&pid));

        let second = ProcessIdentity::from_pid(u64::from(pid));
        assert_eq!(second.image, first.image);
        assert_eq!(second.sid, first.sid);
    }
}
