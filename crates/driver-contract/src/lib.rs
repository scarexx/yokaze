#![no_std]

use core::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

pub const REDIRECT_CONTEXT_LEN: usize = 44;
const MAGIC: [u8; 4] = *b"NXRC";
const VERSION: u16 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RedirectContext {
    pub original_destination: SocketAddr,
    pub application_pid: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecodeError {
    Length,
    Magic,
    Version,
    Address,
    Reserved,
}

impl RedirectContext {
    /// The kernel/user boundary uses explicitly encoded bytes and never a Rust memory layout.
    pub fn encode(self) -> [u8; REDIRECT_CONTEXT_LEN] {
        let mut bytes = [0; REDIRECT_CONTEXT_LEN];
        bytes[..4].copy_from_slice(&MAGIC);
        bytes[4..6].copy_from_slice(&VERSION.to_le_bytes());
        bytes[8..10].copy_from_slice(&self.original_destination.port().to_le_bytes());
        bytes[16..24].copy_from_slice(&self.application_pid.to_le_bytes());
        match self.original_destination {
            SocketAddr::V4(address) => {
                bytes[6] = 4;
                bytes[24..28].copy_from_slice(&address.ip().octets());
            }
            SocketAddr::V6(address) => {
                bytes[6] = 6;
                bytes[12..16].copy_from_slice(&address.scope_id().to_le_bytes());
                bytes[24..40].copy_from_slice(&address.ip().octets());
                bytes[40..44].copy_from_slice(&address.flowinfo().to_le_bytes());
            }
        }
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let bytes: &[u8; REDIRECT_CONTEXT_LEN] =
            bytes.try_into().map_err(|_| DecodeError::Length)?;
        if bytes[..4] != MAGIC {
            return Err(DecodeError::Magic);
        }
        if u16::from_le_bytes([bytes[4], bytes[5]]) != VERSION {
            return Err(DecodeError::Version);
        }
        if bytes[7] | bytes[10] | bytes[11] != 0 {
            return Err(DecodeError::Reserved);
        }
        let port = u16::from_le_bytes([bytes[8], bytes[9]]);
        let scope = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
        let ip: [u8; 16] = bytes[24..40].try_into().unwrap();
        let flow = u32::from_le_bytes(bytes[40..44].try_into().unwrap());
        let destination = match bytes[6] {
            4 if ip[4..].iter().all(|byte| *byte == 0) && scope == 0 && flow == 0 => {
                SocketAddr::V4(SocketAddrV4::new(
                    Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]),
                    port,
                ))
            }
            6 => SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(ip), port, flow, scope)),
            _ => return Err(DecodeError::Address),
        };
        let application_pid = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
        Ok(Self {
            original_destination: destination,
            application_pid,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_v4_and_v6_scope() {
        for destination in [
            "192.0.2.42:443".parse().unwrap(),
            SocketAddr::V6(SocketAddrV6::new("fe80::ab".parse().unwrap(), 443, 132, 27)),
        ] {
            let context = RedirectContext {
                original_destination: destination,
                application_pid: 6_000,
            };
            assert_eq!(RedirectContext::decode(&context.encode()), Ok(context));
        }
    }

    #[test]
    fn rejects_truncated_version_mismatched_and_unknown_family_contexts() {
        let mut bytes = RedirectContext {
            original_destination: "127.0.0.1:8080".parse().unwrap(),
            application_pid: 1,
        }
        .encode();
        assert_eq!(
            RedirectContext::decode(&bytes[..39]),
            Err(DecodeError::Length)
        );
        bytes[6] = 5;
        assert_eq!(RedirectContext::decode(&bytes), Err(DecodeError::Address));
        bytes[4] = 2;
        assert_eq!(RedirectContext::decode(&bytes), Err(DecodeError::Version));
    }
}
