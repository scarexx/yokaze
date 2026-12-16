use std::{fmt, io, net::SocketAddr, sync::Arc};

use async_trait::async_trait;
use bytes::Bytes;
use xray_routing::Target;
use xray_transport::{BoxedTransportStream, DnsResolver, TransportDialer};

use crate::CoreError;

#[async_trait]
pub trait ExternalUdpSession: Send + Sync + 'static {
    fn peer_addr(&self) -> SocketAddr;
    fn max_payload(&self) -> usize;
    async fn send(&self, payload: &[u8]) -> io::Result<()>;
    async fn recv(&self) -> io::Result<Bytes>;

    /// Move a payload returned by this session into the datagram relay.
    /// The default compacts arbitrary shared or sliced backing storage.
    /// Override only when the receive path yields its own tightly sized buffer.
    fn datagram_payload(&self, payload: Bytes) -> Vec<u8> {
        payload.to_vec()
    }
}

#[async_trait]
pub trait ExternalOutbound: Send + Sync + 'static {
    fn protocol_label(&self) -> &'static str {
        "external"
    }

    async fn open_tcp(
        &self,
        target: &Target,
        destination: &dyn DnsResolver,
        bootstrap: &dyn DnsResolver,
        dialer: &TransportDialer,
    ) -> Result<BoxedTransportStream, CoreError>;

    async fn open_udp(
        &self,
        target: &Target,
        destination: &dyn DnsResolver,
        bootstrap: &dyn DnsResolver,
        dialer: &TransportDialer,
    ) -> Result<Box<dyn ExternalUdpSession>, CoreError>;

    /// Drop or rebind cached carrier sockets after a host uplink change or power resume.
    /// Returns whether a live carrier accepted the coalesced rebind request.
    fn rebind(&self) -> bool {
        false
    }

    fn close(&self) {}
}

#[derive(Clone)]
pub struct ExternalOutboundHandle {
    inner: Arc<dyn ExternalOutbound>,
}

impl ExternalOutboundHandle {
    pub fn new(inner: Arc<dyn ExternalOutbound>) -> Self {
        Self { inner }
    }

    pub fn protocol_label(&self) -> &'static str {
        self.inner.protocol_label()
    }

    pub async fn open_tcp(
        &self,
        target: &Target,
        destination: &dyn DnsResolver,
        bootstrap: &dyn DnsResolver,
        dialer: &TransportDialer,
    ) -> Result<BoxedTransportStream, CoreError> {
        self.inner
            .open_tcp(target, destination, bootstrap, dialer)
            .await
    }

    pub async fn open_udp(
        &self,
        target: &Target,
        destination: &dyn DnsResolver,
        bootstrap: &dyn DnsResolver,
        dialer: &TransportDialer,
    ) -> Result<Box<dyn ExternalUdpSession>, CoreError> {
        self.inner
            .open_udp(target, destination, bootstrap, dialer)
            .await
    }

    pub fn rebind(&self) -> bool {
        self.inner.rebind()
    }

    pub fn close(&self) {
        self.inner.close();
    }
}

impl fmt::Debug for ExternalOutboundHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ExternalOutbound")
            .field(&self.inner.protocol_label())
            .finish()
    }
}
