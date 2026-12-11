use std::{io, os::windows::io::AsRawHandle};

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
    System::Pipes::GetNamedPipeClientProcessId,
};

use crate::{Command, Reply, Request, Snapshot, VERSION, deadline, receive, send};

pub const DEFAULT_PIPE: &str = "nexus-vpn-v1";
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
        deadline(async {
            send(&mut pipe, &Request::Hello { version: VERSION }).await?;
            match receive(&mut pipe).await? {
                Reply::Hello { version: VERSION } => Ok(()),
                Reply::Incompatible { supported } => Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("service IPC version {supported}, client {VERSION}"),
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
