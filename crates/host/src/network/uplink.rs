use std::io;

use vpn_vless::{SocketHandle, SocketProtector};
use windows_sys::Win32::{
    NetworkManagement::{IpHelper::ConvertInterfaceIndexToLuid, Ndis::NET_LUID_LH},
    Networking::WinSock::{
        AF_INET, AF_INET6, IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF,
        SO_PROTOCOL_INFOW, SOCKET_ERROR, SOL_SOCKET, WSAGetLastError, WSAPROTOCOL_INFOW,
        getsockopt, setsockopt,
    },
};

pub struct PhysicalEgress(u32);

impl PhysicalEgress {
    pub fn new(index: u32, virtual_luid: u64) -> io::Result<Self> {
        let mut luid = NET_LUID_LH::default();
        let status = unsafe { ConvertInterfaceIndexToLuid(index, &mut luid) };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        if index == 0 || unsafe { luid.Value } == virtual_luid {
            return Err(io::Error::other(
                "uplink index cannot identify the Nexus adapter",
            ));
        }
        Ok(Self(index))
    }
}

impl SocketProtector for PhysicalEgress {
    fn protect(&self, socket: SocketHandle) -> io::Result<()> {
        let socket = socket.raw() as usize;
        let mut info = WSAPROTOCOL_INFOW::default();
        let mut size = size_of::<WSAPROTOCOL_INFOW>() as i32;
        if unsafe {
            getsockopt(
                socket,
                SOL_SOCKET,
                SO_PROTOCOL_INFOW,
                (&raw mut info).cast(),
                &mut size,
            )
        } == SOCKET_ERROR
        {
            return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
        }
        let (level, option, bytes) = match info.iAddressFamily {
            family if family == i32::from(AF_INET) => {
                (IPPROTO_IP, IP_UNICAST_IF, self.0.to_be_bytes())
            }
            family if family == i32::from(AF_INET6) => {
                (IPPROTO_IPV6, IPV6_UNICAST_IF, self.0.to_ne_bytes())
            }
            _ => {
                return Err(io::Error::other(
                    "socket family cannot be bound to the uplink",
                ));
            }
        };
        if unsafe { setsockopt(socket, level, option, bytes.as_ptr(), bytes.len() as i32) }
            == SOCKET_ERROR
        {
            return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
        }
        Ok(())
    }
}
