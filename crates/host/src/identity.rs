use std::{
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr::null_mut,
};

use tokio::net::windows::named_pipe::NamedPipeServer;
use windows_sys::Win32::{
    Foundation::{HANDLE, LocalFree},
    Security::{
        Authorization::ConvertSidToStringSidW, GetTokenInformation, RevertToSelf, TOKEN_QUERY,
        TOKEN_USER, TokenUser,
    },
    System::{
        Pipes::ImpersonateNamedPipeClient,
        Threading::{
            GetCurrentThread, OpenProcess, OpenProcessToken, OpenThreadToken,
            PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
        },
    },
};

#[derive(Default)]
pub struct ProcessIdentity {
    pub image: Option<String>,
    pub sid: Option<String>,
}

impl ProcessIdentity {
    pub fn from_pid(pid: u64) -> Self {
        let Ok(pid) = u32::try_from(pid) else {
            return Self::default();
        };
        // SAFETY: OpenProcess returns a new process handle on success.
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if process.is_null() {
            return Self::default();
        }
        let process = unsafe { OwnedHandle::from_raw_handle(process) };
        // A capped path keeps snapshots bounded even for extended Win32 paths.
        let mut path = [0u16; 1024];
        let mut len = path.len() as u32;
        // SAFETY: Buffer is writable and the process handle remains live.
        let image = (unsafe {
            QueryFullProcessImageNameW(process.as_raw_handle(), 0, path.as_mut_ptr(), &mut len)
        } != 0)
            .then(|| String::from_utf16_lossy(&path[..len as usize]));
        let mut token = null_mut();
        let sid =
            if unsafe { OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &mut token) } == 0 {
                None
            } else {
                let token = unsafe { OwnedHandle::from_raw_handle(token) };
                token_sid(token.as_raw_handle()).ok()
            };
        Self { image, sid }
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
