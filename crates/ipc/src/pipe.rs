use std::{io, os::windows::io::AsRawHandle, time::Duration};

use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer, ServerOptions};
use windows_sys::Win32::{
    Foundation::{INVALID_HANDLE_VALUE, LocalFree},
    Security::{
        Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW, SECURITY_ATTRIBUTES,
    },
    Storage::FileSystem::{
        CreateFileW, FILE_FLAG_OVERLAPPED, OPEN_EXISTING, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT,
    },
    System::Pipes::{GetNamedPipeClientProcessId, GetNamedPipeServerProcessId},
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
    let mut descriptor = std::ptr::null_mut();
    // The UTF-16 SDDL is NUL-terminated. Windows allocates the returned descriptor.
    let success = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide(PIPE_DACL).as_ptr(),
            1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    };
    if success == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    // CreateNamedPipe reads the descriptor synchronously. The handle is not inheritable.
    let result = unsafe {
        ServerOptions::new()
            .first_pipe_instance(first_instance)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(
                name,
                (&mut attributes as *mut SECURITY_ATTRIBUTES).cast(),
            )
    };
    // This pointer came from ConvertStringSecurityDescriptorToSecurityDescriptorW.
    unsafe {
        LocalFree(descriptor);
    }
    result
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
        let name = wide(&path(name)?);
        // The NUL-terminated path is locally scoped. Tokio requires an overlapped handle.
        let raw = unsafe {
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
        if raw == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        // CreateFileW returned a new overlapped named-pipe handle. Ownership transfers to Tokio.
        let mut pipe = unsafe { NamedPipeClient::from_raw_handle(raw) }?;
        if let Some(expected) = expected_pid {
            let mut observed = 0;
            if unsafe { GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut observed) } == 0 {
                return Err(io::Error::last_os_error());
            }
            if observed == 0 || observed != expected {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "pipe server PID does not match the trusted service",
                ));
            }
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
