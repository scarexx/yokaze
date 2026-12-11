use std::{
    io,
    sync::Mutex,
    time::{Duration, Instant},
};

use vpn_vless::{SocketHandle, SocketProtector};
use windows_sys::{
    Win32::{
        NetworkManagement::{
            IpHelper::{
                ConvertInterfaceGuidToLuid, ConvertInterfaceIndexToLuid,
                ConvertInterfaceLuidToGuid, GetIfEntry2, MIB_IF_ROW2,
            },
            Ndis::{IfOperStatusUp, NET_LUID_LH},
        },
        Networking::WinSock::{
            AF_INET, AF_INET6, IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF,
            SO_PROTOCOL_INFOW, SOCKET_ERROR, SOL_SOCKET, WSAGetLastError, WSAPROTOCOL_INFOW,
            getsockopt, setsockopt,
        },
    },
    core::GUID,
};

pub struct PhysicalEgress {
    approved: Vec<GUID>,
    virtual_luid: u64,
    observation: Mutex<Option<(Instant, Option<u32>)>>,
}

impl PhysicalEgress {
    pub fn new(index: u32, fallback: &[u32], virtual_luid: u64) -> io::Result<Self> {
        if fallback.len() > 8 {
            return Err(io::Error::other("too many approved uplinks"));
        }
        let mut approved = Vec::new();
        for index in std::iter::once(index).chain(fallback.iter().copied()) {
            let mut luid = NET_LUID_LH::default();
            let mut guid = GUID::default();
            let status = unsafe { ConvertInterfaceIndexToLuid(index, &mut luid) };
            if status != 0 {
                return Err(io::Error::from_raw_os_error(status as i32));
            }
            if index == 0 || unsafe { luid.Value } == virtual_luid {
                return Err(io::Error::other(
                    "uplink cannot identify the Yokaze adapter",
                ));
            }
            let status = unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) };
            if status != 0 {
                return Err(io::Error::from_raw_os_error(status as i32));
            }
            approved.push(guid);
        }
        Ok(Self {
            approved,
            virtual_luid,
            observation: Mutex::new(None),
        })
    }

    pub fn current_index(&self) -> Option<u32> {
        let mut observation = self.observation.lock().ok()?;
        if let Some((observed, index)) = *observation
            && observed.elapsed() < Duration::from_secs(1)
        {
            return index;
        }
        let index = self.approved.iter().find_map(|guid| {
            let mut row = MIB_IF_ROW2::default();
            if unsafe { ConvertInterfaceGuidToLuid(guid, &mut row.InterfaceLuid) } != 0
                || unsafe { row.InterfaceLuid.Value } == self.virtual_luid
                || unsafe { GetIfEntry2(&mut row) } != 0
                || row.OperStatus != IfOperStatusUp
                || row.InterfaceIndex == 0
            {
                return None;
            }
            Some(row.InterfaceIndex)
        });
        *observation = Some((Instant::now(), index));
        index
    }
}

impl SocketProtector for PhysicalEgress {
    fn protect(&self, socket: SocketHandle) -> io::Result<()> {
        let index = self
            .current_index()
            .ok_or_else(|| io::Error::other("no approved uplink is available"))?;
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
                (IPPROTO_IP, IP_UNICAST_IF, index.to_be_bytes())
            }
            family if family == i32::from(AF_INET6) => {
                (IPPROTO_IPV6, IPV6_UNICAST_IF, index.to_ne_bytes())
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
