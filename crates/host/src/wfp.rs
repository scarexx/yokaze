//! Winsock bridge for the service side of WFP TCP redirection.

use std::{
    io,
    os::windows::io::{AsRawSocket, AsSocket},
    ptr::{null, null_mut},
};

use vpn_driver_contract::{REDIRECT_CONTEXT_LEN, RedirectContext};
use vpn_vless::{SocketHandle, SocketProtector};
use windows_sys::Win32::Networking::WinSock::{
    SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT, SIO_QUERY_WFP_CONNECTION_REDIRECT_RECORDS,
    SIO_SET_WFP_CONNECTION_REDIRECT_RECORDS, SOCKET_ERROR, WSAGetLastError, WSAIoctl,
};

// Bound allocations even if multiple callouts have supplied records.
const MAX_REDIRECT_RECORDS: usize = 4096;

pub struct TcpRedirect {
    context: RedirectContext,
    records: Vec<u8>,
}

impl TcpRedirect {
    /// Reads Windows-owned metadata from a socket already accepted by the service.
    pub fn from_accepted_socket(socket: &impl AsSocket) -> io::Result<Self> {
        let socket = socket.as_socket().as_raw_socket() as usize;
        let mut bytes = [0; REDIRECT_CONTEXT_LEN];
        let len = query(
            socket,
            SIO_QUERY_WFP_CONNECTION_REDIRECT_CONTEXT,
            &mut bytes,
        )?;
        let context = RedirectContext::decode(&bytes[..len]).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid WFP redirect context")
        })?;
        if context.original_destination.port() == 0
            || context.original_destination.ip().is_unspecified()
            || context.application_pid == 0
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "incomplete WFP redirect context",
            ));
        }
        let mut bytes = [0; MAX_REDIRECT_RECORDS];
        let len = query(
            socket,
            SIO_QUERY_WFP_CONNECTION_REDIRECT_RECORDS,
            &mut bytes,
        )?;
        if len == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "empty WFP redirect records",
            ));
        }
        Ok(Self {
            context,
            records: bytes[..len].to_vec(),
        })
    }

    pub fn context(&self) -> RedirectContext {
        self.context
    }
}

impl SocketProtector for TcpRedirect {
    // The pinned transport calls this synchronously before connecting the socket.
    fn protect(&self, socket: SocketHandle) -> io::Result<()> {
        let mut copied = 0;
        // SAFETY: The call is synchronous. The borrowed socket, record data and
        // byte-count pointer are valid for its duration.
        let status = unsafe {
            WSAIoctl(
                socket.raw() as usize,
                SIO_SET_WFP_CONNECTION_REDIRECT_RECORDS,
                self.records.as_ptr().cast(),
                self.records.len() as u32,
                null_mut(),
                0,
                &mut copied,
                null_mut(),
                None,
            )
        };
        check_status(status)
    }
}

fn query(socket: usize, code: u32, buffer: &mut [u8]) -> io::Result<usize> {
    let mut copied = 0;
    // SAFETY: The caller holds the borrowed socket. Buffer and byte count are
    // valid until this synchronous call finishes.
    let status = unsafe {
        WSAIoctl(
            socket,
            code,
            null(),
            0,
            buffer.as_mut_ptr().cast(),
            buffer.len() as u32,
            &mut copied,
            null_mut(),
            None,
        )
    };
    check_status(status)?;
    let copied = copied as usize;
    if copied > buffer.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid WFP metadata length",
        ));
    }
    Ok(copied)
}

fn check_status(status: i32) -> io::Result<()> {
    if status == SOCKET_ERROR {
        // SAFETY: The last Winsock error is read on the issuing thread.
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, TcpListener, TcpStream};

    use super::*;

    #[test]
    fn ordinary_loopback_socket_has_no_trusted_redirect_metadata() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        assert!(TcpRedirect::from_accepted_socket(&accepted).is_err());
    }
}
