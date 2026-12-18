//! WireGuard client transport and an independently bounded userspace IP interface.
mod client;
mod config;
mod io;
mod netstack;
mod stack;
pub use stack::udp_queue_drops;

pub use client::{Client, Error, TcpSlot, TcpStream, UdpSession};
pub use config::{Config, FlowLimits, PeerConfig};
pub use netstack::{Netstack, NetstackPackets};
