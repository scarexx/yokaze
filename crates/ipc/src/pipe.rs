use std::{
    io,
    os::windows::io::AsRawHandle,
    sync::OnceLock,
    time::{Duration, Instant},
};

use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer, ServerOptions};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_PIPE_BUSY, ERROR_SUCCESS, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
    },
    Security::{
        Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SE_KERNEL_OBJECT,
        },
        EqualSid, GetTokenInformation, IsWellKnownSid, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
        WinBuiltinAdministratorsSid, WinLocalSystemSid,
    },
    Storage::FileSystem::{
        CreateFileW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT,
    },
    System::{
        Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId},
        Threading::{GetCurrentProcess, OpenProcessToken},
    },
};

use crate::{
    CONTROL_VERSION, Command, Control, ControlStatus, Reply, Request, Snapshot, VERSION, deadline,
    receive, send,
};

pub const DEFAULT_PIPE: &str = "yokaze-vpn";
pub const LEGACY_PIPE: &str = "nexus-vpn-v1";
// Read/write data, attributes, control and synchronize. Excludes FILE_CREATE_PIPE_INSTANCE.
const CLIENT_RIGHTS: u32 = 0x0012_019b;
const PIPE_DACL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;0x12019b;;;IU)";
const PIPE_BUSY_RETRY_BUDGET: Duration = Duration::from_secs(2);
const PIPE_BUSY_INITIAL_BACKOFF: Duration = Duration::from_millis(10);
const PIPE_BUSY_MAX_BACKOFF: Duration = Duration::from_millis(50);

fn pipe_security_descriptor() -> io::Result<&'static [usize]> {
    static CACHED: OnceLock<Result<Box<[usize]>, i32>> = OnceLock::new();
    match CACHED.get_or_init(|| {
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let mut size = 0u32;
        // The UTF-16 SDDL is NUL-terminated. Windows allocates a self-relative descriptor
        // whose byte size is written into `size`.
        let success = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide(PIPE_DACL).as_ptr(),
                1,
                &mut descriptor,
                &mut size,
            )
        };
        if success == 0 || descriptor.is_null() || size == 0 {
            let code = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if !descriptor.is_null() {
                unsafe {
                    LocalFree(descriptor);
                }
            }
            return Err(code);
        }
        let byte_len = size as usize;
        let word_len = byte_len.div_ceil(size_of::<usize>());
        let mut words = vec![0usize; word_len].into_boxed_slice();
        // Copy the self-relative security descriptor into a usize-aligned Rust allocation so
        // it is safely Send + Sync without leaking the Win32 LocalAlloc buffer.
        unsafe {
            std::ptr::copy_nonoverlapping(
                descriptor.cast::<u8>(),
                words.as_mut_ptr().cast::<u8>(),
                byte_len,
            );
            LocalFree(descriptor);
        }
        Ok(words)
    }) {
        Ok(words) => Ok(words),
        Err(code) => Err(io::Error::from_raw_os_error(*code)),
    }
}

fn current_user_sid_matches(owner: PSID) -> io::Result<bool> {
    let mut token: HANDLE = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut needed = 0u32;
    let _ = unsafe { GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed) };
    if needed < size_of::<TOKEN_USER>() as u32 {
        unsafe {
            CloseHandle(token);
        }
        return Ok(false);
    }
    let mut buf = vec![0u8; needed as usize];
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    unsafe {
        CloseHandle(token);
    }
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
    Ok(!user.User.Sid.is_null() && unsafe { EqualSid(owner, user.User.Sid) != 0 })
}

fn pipe_owner_is_trusted(handle: HANDLE, allow_current_user: bool) -> io::Result<bool> {
    let mut owner: PSID = std::ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // `handle` is an open named-pipe handle with READ_CONTROL. `GetSecurityInfo` returns an
    // owned security descriptor in `descriptor` and an interior owner SID pointer in `owner`.
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        if !descriptor.is_null() {
            unsafe {
                LocalFree(descriptor);
            }
        }
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let mut trusted = !owner.is_null()
        && unsafe {
            IsWellKnownSid(owner, WinLocalSystemSid) != 0
                || IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0
        };
    if !trusted && allow_current_user && !owner.is_null() {
        trusted = current_user_sid_matches(owner).unwrap_or(false);
    }
    if !descriptor.is_null() {
        unsafe {
            LocalFree(descriptor);
        }
    }
    Ok(trusted)
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn path(name: &str) -> io::Result<String> {
    if name.is_empty()
        || name.len() > 80
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid local pipe name",
        ));
    }
    Ok(format!(r"\\.\pipe\{name}"))
}

pub fn listen(name: &str, first_instance: bool) -> io::Result<NamedPipeServer> {
    let name = path(name)?;
    let descriptor = pipe_security_descriptor()?;
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.as_ptr().cast_mut().cast(),
        bInheritHandle: 0,
    };
    // CreateNamedPipe reads the self-relative descriptor synchronously. The handle is not inheritable.
    unsafe {
        ServerOptions::new()
            .first_pipe_instance(first_instance)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(
                name,
                (&mut attributes as *mut SECURITY_ATTRIBUTES).cast(),
            )
    }
}

pub fn local_client_pid(pipe: &NamedPipeServer) -> io::Result<u32> {
    let mut pid = 0;
    // The pipe handle is borrowed from a live, accepted server instance.
    if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &mut pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(pid)
}

pub struct Client(NamedPipeClient);

impl Client {
    pub async fn connect(name: &str) -> io::Result<Self> {
        let result = Self::open(name, VERSION, None).await;
        if name == DEFAULT_PIPE
            && result
                .as_ref()
                .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
        {
            return Self::open(LEGACY_PIPE, VERSION, None).await;
        }
        result
    }

    pub async fn connect_verified(name: &str, expected_pid: u32) -> io::Result<Self> {
        Self::open(name, CONTROL_VERSION, Some(expected_pid)).await
    }

    async fn open(name: &str, version: u16, expected_pid: Option<u32>) -> io::Result<Self> {
        let is_production_pipe = name == DEFAULT_PIPE || name == LEGACY_PIPE;
        let name = wide(&path(name)?);
        let open_deadline = Instant::now() + PIPE_BUSY_RETRY_BUDGET;
        let mut backoff = PIPE_BUSY_INITIAL_BACKOFF;
        let raw = loop {
            // The NUL-terminated path is locally scoped. Tokio requires an overlapped handle.
            let handle = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    CLIENT_RIGHTS,
                    0,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                    std::ptr::null_mut(),
                )
            };
            if handle != INVALID_HANDLE_VALUE {
                break handle;
            }
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_PIPE_BUSY as i32) {
                return Err(error);
            }
            let Some(remaining) = open_deadline.checked_duration_since(Instant::now()) else {
                return Err(error);
            };
            if remaining.is_zero() {
                return Err(error);
            }
            tokio::time::sleep(backoff.min(remaining)).await;
            backoff = (backoff + PIPE_BUSY_INITIAL_BACKOFF).min(PIPE_BUSY_MAX_BACKOFF);
        };
        // CreateFileW returned a new overlapped named-pipe handle. Ownership transfers to Tokio.
        let mut pipe = unsafe { NamedPipeClient::from_raw_handle(raw) }?;
        let mut observed = 0u32;
        if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut observed) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if let Some(expected) = expected_pid {
            if observed == 0 || observed != expected {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "pipe server PID does not match the trusted service",
                ));
            }
        } else if observed == 0
            || (observed != std::process::id()
                && !pipe_owner_is_trusted(pipe.as_raw_handle(), !is_production_pipe)?)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "pipe server is not owned by the local trusted service",
            ));
        }
        deadline(async {
            send(&mut pipe, &Request::Hello { version }).await?;
            match receive(&mut pipe).await? {
                Reply::Hello { version: confirmed } if confirmed == version => Ok(()),
                Reply::Incompatible { supported } => Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("service IPC version {supported}, client {version}"),
                )),
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected handshake reply",
                )),
            }
        })
        .await?;
        Ok(Self(pipe))
    }

    pub async fn control(&mut self, command: Control) -> io::Result<ControlStatus> {
        deadline(send(&mut self.0, &Request::Control { id: 1, command })).await?;
        match tokio::time::timeout(Duration::from_secs(30), receive(&mut self.0)).await?? {
            Reply::Controlled { id: 1, status } => Ok(status),
            Reply::Denied { id: 1, reason } => Err(io::Error::other(reason)),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected control reply",
            )),
        }
    }

    pub async fn request(&mut self, command: Command) -> io::Result<Snapshot> {
        deadline(async {
            send(&mut self.0, &Request::Query { id: 1, command }).await?;
            match receive(&mut self.0).await? {
                Reply::Status { id: 1, snapshot } => Ok(snapshot),
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected status reply",
                )),
            }
        })
        .await
    }

    pub async fn next_event(&mut self) -> io::Result<Snapshot> {
        match receive(&mut self.0).await? {
            Reply::Event { snapshot } => Ok(snapshot),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected subscription reply",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::{NetworkState, ServiceMode};

    fn test_pipe_name(tag: &str) -> String {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        format!("yokaze-ipc-{tag}-{pid}-{seq}")
    }

    async fn serve_hello_and_status(mut server: NamedPipeServer, version: u16) {
        server.connect().await.unwrap();
        let req: Request = receive(&mut server).await.unwrap();
        assert!(matches!(req, Request::Hello { version: v } if v == version));
        send(&mut server, &Reply::Hello { version }).await.unwrap();
        if let Ok(Request::Query { id, .. }) = receive::<Request>(&mut server).await {
            let snapshot = Snapshot {
                instance: "test".into(),
                sequence: 1,
                service_mode: ServiceMode::Foreground,
                network: NetworkState::Disconnected,
                flows: Vec::new(),
            };
            let _ = send(&mut server, &Reply::Status { id, snapshot }).await;
        }
    }

    #[tokio::test]
    async fn listen_caches_security_descriptor_and_verifies_server_identity() {
        let first_ptr = pipe_security_descriptor().unwrap().as_ptr();
        let second_ptr = pipe_security_descriptor().unwrap().as_ptr();
        assert_eq!(first_ptr, second_ptr);

        let name = test_pipe_name("verify-a");
        let server = listen(&name, true).unwrap();
        let task = tokio::spawn(serve_hello_and_status(server, VERSION));
        let mut client = Client::connect(&name).await.unwrap();
        let snap = client.request(Command::GetStatus).await.unwrap();
        assert_eq!(snap.instance, "test");
        drop(client);
        task.await.unwrap();

        let verified_name = test_pipe_name("verify-b");
        let server_verified = listen(&verified_name, true).unwrap();
        let task_verified = tokio::spawn(serve_hello_and_status(server_verified, CONTROL_VERSION));
        let mut verified = Client::connect_verified(&verified_name, std::process::id())
            .await
            .unwrap();
        let snap = verified.request(Command::GetStatus).await.unwrap();
        assert_eq!(snap.sequence, 1);
        drop(verified);
        task_verified.await.unwrap();

        let mismatch_name = test_pipe_name("verify-c");
        let server_mismatch = listen(&mismatch_name, true).unwrap();
        let mismatch_task = tokio::spawn(async move {
            let _ = server_mismatch.connect().await;
        });
        let wrong_pid = std::process::id().wrapping_add(1).max(1);
        let err = match Client::connect_verified(&mismatch_name, wrong_pid).await {
            Ok(_) => panic!("expected mismatched server PID to be rejected"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        let _ = mismatch_task.await;
    }

    #[tokio::test]
    async fn client_retries_on_pipe_busy_during_server_handoff() {
        let name = test_pipe_name("busy");
        let first_server = listen(&name, true).unwrap();
        let (hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();
        let first_task = tokio::spawn(async move {
            let mut server = first_server;
            server.connect().await.unwrap();
            let req: Request = receive(&mut server).await.unwrap();
            assert!(matches!(req, Request::Hello { version: VERSION }));
            send(&mut server, &Reply::Hello { version: VERSION })
                .await
                .unwrap();
            let _ = hold_rx.await;
        });

        let first_client = Client::connect(&name).await.unwrap();

        let handoff_name = name.clone();
        let second_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let second_server = listen(&handoff_name, false).unwrap();
            serve_hello_and_status(second_server, VERSION).await;
        });

        // No listening instance exists yet; Client::connect must retry ERROR_PIPE_BUSY until
        // `second_server` is created instead of failing immediately.
        let mut second_client = Client::connect(&name).await.unwrap();
        let snap = second_client.request(Command::GetStatus).await.unwrap();
        assert_eq!(snap.instance, "test");

        drop(second_client);
        second_task.await.unwrap();
        let _ = hold_tx.send(());
        drop(first_client);
        first_task.await.unwrap();
    }
}
