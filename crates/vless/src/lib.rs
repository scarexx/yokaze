//! In-process VLESS outbound for TCP streams.

use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use serde_json::{Value, json};
use xray_config::{CoreConfig, StreamSecurity, StreamTransport, XhttpMode};
use xray_core_rs::{OutboundRouter, TcpOutbound, VlessTcpOutbound};
use xray_routing::{Network, Target, TargetAddr};
use xray_transport::stream::TransportLayer;
pub use xray_transport::{BoxedTransportStream, SocketHandle, SocketProtector};
use xray_transport::{DnsResolver, SystemDnsResolver, TransportDialer};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid or unsupported VLESS outbound")]
    Configuration,
    #[error("failed to initialize the VLESS transport")]
    Initialization,
    #[error("failed to open the VLESS stream")]
    Open,
    #[error("invalid VLESS destination")]
    Destination,
    #[error("redirected flows require a dedicated TCP carrier")]
    SharedCarrier,
    #[error("the carrier did not use a protected socket")]
    Unprotected,
}

/// One compiled outbound selected by Nexus. Compile once per policy revision.
pub struct TcpRelay {
    outbound: VlessTcpOutbound,
    dialer: TransportDialer,
    dedicated_tcp: bool,
    isolated_xhttp: Option<Arc<CoreConfig>>,
    transport: &'static str,
}

impl TcpRelay {
    /// Accepts one Xray outbound object. Upstream diagnostics can contain secrets.
    pub fn from_outbound(outbound: &Value) -> Result<Self, Error> {
        let config = json!({"outbounds": [outbound]}).to_string();
        let parsed = xray_config::parse_xray_json(&config).map_err(|_| Error::Configuration)?;
        if !parsed.diagnostics.is_empty() || parsed.config.outbounds.len() != 1 {
            return Err(Error::Configuration);
        }
        let config = &parsed.config.outbounds[0];
        let may_share = config.mux.is_some() || config.proxy_settings.is_some();
        let transport = match (&config.stream.transport, &config.stream.security) {
            (StreamTransport::Xhttp(settings), _) => match settings.mode {
                XhttpMode::StreamOne => "XHTTP stream-one",
                XhttpMode::StreamUp => "XHTTP stream-up",
                XhttpMode::PacketUp => "XHTTP packet-up",
                XhttpMode::Auto => "XHTTP auto",
            },
            (_, StreamSecurity::Reality(_)) => "VLESS REALITY",
            (_, StreamSecurity::Tls(_)) => "VLESS TLS",
            _ => "VLESS RAW",
        };
        let xhttp_tcp = matches!(&config.stream.transport, StreamTransport::Xhttp(settings) if settings.download.is_none())
            && !matches!(&config.stream.security, StreamSecurity::Tls(settings) if settings.alpn.iter().any(|alpn| alpn == "h3"));
        let config = Arc::new(parsed.config);
        let outbound = select_outbound(config.clone())?;
        let dialer = TransportDialer::system().map_err(|_| Error::Initialization)?;
        let eligible = !may_share && outbound.user().pre_connections == 0;
        let dedicated_tcp = eligible && matches!(outbound.transport_layer(), TransportLayer::Raw);
        let isolated_xhttp = (eligible && xhttp_tcp).then_some(config);
        Ok(Self {
            outbound,
            dialer,
            dedicated_tcp,
            isolated_xhttp,
            transport,
        })
    }

    pub fn require_dedicated_tcp(&self) -> Result<(), Error> {
        if self.dedicated_tcp {
            Ok(())
        } else {
            Err(Error::SharedCarrier)
        }
    }

    pub fn transport(&self) -> &'static str {
        self.transport
    }

    pub fn supports_redirect(&self) -> bool {
        self.dedicated_tcp || self.isolated_xhttp.is_some()
    }

    pub async fn connect_ip(&self, destination: SocketAddr) -> Result<BoxedTransportStream, Error> {
        let target = ip_target(destination)?;
        self.open(&target, &SystemDnsResolver, &self.dialer).await
    }

    /// Keep a redirected flow's socket setup local to its carrier.
    pub async fn connect_protected_ip(
        &self,
        destination: SocketAddr,
        protector: impl SocketProtector + 'static,
    ) -> Result<BoxedTransportStream, Error> {
        let target = ip_target(destination)?;
        self.connect_protected(target, protector).await
    }

    pub async fn connect_protected_host(
        &self,
        host: &str,
        port: u16,
        protector: impl SocketProtector + 'static,
    ) -> Result<BoxedTransportStream, Error> {
        if host.is_empty() || host.len() > 255 || !host.is_ascii() || port == 0 {
            return Err(Error::Destination);
        }
        self.connect_protected(
            Target::new(TargetAddr::Domain(host.to_owned()), port, Network::Tcp),
            protector,
        )
        .await
    }

    /// Dedicated to service-owned sockets that share the same physical uplink.
    pub async fn connect_host_on(
        &self,
        host: &str,
        port: u16,
        protector: Arc<dyn SocketProtector>,
        bootstrap: Option<&dyn DnsResolver>,
    ) -> Result<BoxedTransportStream, Error> {
        if host.is_empty() || host.len() > 255 || !host.is_ascii() || port == 0 {
            return Err(Error::Destination);
        }
        let target = Target::new(TargetAddr::Domain(host.to_owned()), port, Network::Tcp);
        let dialer = self.dialer.clone().with_socket_protector(protector);
        self.open(&target, bootstrap.unwrap_or(&SystemDnsResolver), &dialer)
            .await
    }

    async fn connect_protected(
        &self,
        target: Target,
        protector: impl SocketProtector + 'static,
    ) -> Result<BoxedTransportStream, Error> {
        if !self.supports_redirect() {
            return Err(Error::SharedCarrier);
        }
        // Per-flow XHTTP pools cannot lend a carrier tagged with another application's records.
        let isolated = self
            .isolated_xhttp
            .as_ref()
            .map(|config| select_outbound(config.clone()))
            .transpose()?;
        let outbound = isolated.as_ref().unwrap_or(&self.outbound);
        let protector = Arc::new(RequiredProtection {
            inner: protector,
            installed: AtomicBool::new(false),
        });
        let dialer = self.dialer.clone().with_socket_protector(protector.clone());
        let stream = xray_core_rs::open_vless_tcp_stream_with_resolver_and_dialer(
            outbound,
            &target,
            &SystemDnsResolver,
            &dialer,
        )
        .await
        .map_err(|_| Error::Open)?;
        if !protector.installed.load(Ordering::Relaxed) {
            return Err(Error::Unprotected);
        }
        Ok(stream)
    }

    pub async fn connect_host(&self, host: &str, port: u16) -> Result<BoxedTransportStream, Error> {
        let address = match host.parse::<IpAddr>() {
            Ok(ip) => TargetAddr::Ip(ip),
            Err(_) if !host.is_empty() && host.len() <= 255 && host.is_ascii() => {
                TargetAddr::Domain(host.to_owned())
            }
            Err(_) => return Err(Error::Destination),
        };
        self.connect(address, port, &SystemDnsResolver).await
    }

    pub async fn connect(
        &self,
        address: TargetAddr,
        port: u16,
        carrier_resolver: &dyn DnsResolver,
    ) -> Result<BoxedTransportStream, Error> {
        if port == 0 {
            return Err(Error::Destination);
        }
        self.open(
            &Target::new(address, port, Network::Tcp),
            carrier_resolver,
            &self.dialer,
        )
        .await
    }

    async fn open(
        &self,
        target: &Target,
        resolver: &dyn DnsResolver,
        dialer: &TransportDialer,
    ) -> Result<BoxedTransportStream, Error> {
        xray_core_rs::open_vless_tcp_stream_with_resolver_and_dialer(
            &self.outbound,
            target,
            resolver,
            dialer,
        )
        .await
        .map_err(|_| Error::Open)
    }
}

fn select_outbound(config: Arc<CoreConfig>) -> Result<VlessTcpOutbound, Error> {
    let router = OutboundRouter::new(config);
    match router
        .select_tcp_outbound()
        .map_err(|_| Error::Configuration)?
    {
        TcpOutbound::Vless(outbound) => Ok(*outbound),
        _ => Err(Error::Configuration),
    }
}

pub async fn connect_direct(
    destination: SocketAddr,
    protector: &dyn SocketProtector,
) -> Result<BoxedTransportStream, Error> {
    let stream = xray_transport::connect_tcp_stream(destination, Some(protector))
        .await
        .map_err(|_| Error::Open)?;
    Ok(Box::new(stream))
}

fn ip_target(destination: SocketAddr) -> Result<Target, Error> {
    if destination.port() == 0
        || matches!(destination, SocketAddr::V6(address) if address.scope_id() != 0)
    {
        return Err(Error::Destination);
    }
    Ok(Target::new(
        TargetAddr::Ip(destination.ip()),
        destination.port(),
        Network::Tcp,
    ))
}

struct RequiredProtection<T> {
    inner: T,
    installed: AtomicBool,
}

impl<T: SocketProtector> SocketProtector for RequiredProtection<T> {
    fn protect(&self, socket: SocketHandle) -> io::Result<()> {
        self.inner.protect(socket)?;
        self.installed.store(true, Ordering::Relaxed);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::{net::Ipv4Addr, time::Duration};

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::timeout,
    };

    use super::*;

    #[tokio::test]
    async fn opens_vless_to_a_local_peer_and_preserves_every_byte() {
        timeout(Duration::from_secs(8), async {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let address = listener.local_addr().unwrap();
            let id = uuid::Uuid::new_v4();
            let client = TcpRelay::from_outbound(&json!({
                "protocol": "vless",
                "settings": {
                    "address": address.ip().to_string(),
                    "port": address.port(),
                    "id": id.to_string(),
                    "encryption": "none"
                },
                "streamSettings": {"network": "raw", "security": "none"}
            }))
            .unwrap();
            let peer = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut header = [0; 26];
                stream.read_exact(&mut header).await.unwrap();
                assert_eq!(header[0], 0);
                assert_eq!(&header[1..17], id.as_bytes());
                assert_eq!(&header[17..], &[0, 1, 0x1f, 0x90, 1, 192, 0, 2, 33]);
                let mut payload = [0; 8192];
                stream.read_exact(&mut payload).await.unwrap();
                stream.write_all(&[0, 0]).await.unwrap();
                stream.write_all(&payload).await.unwrap();
                stream.shutdown().await.unwrap();
            });
            let mut stream = client
                .connect_ip("192.0.2.33:8080".parse().unwrap())
                .await
                .unwrap();
            let payload: Vec<u8> = (0..8192).map(|i| (i % 251) as u8).collect();
            stream.write_all(&payload).await.unwrap();
            let mut echoed = Vec::new();
            stream.read_to_end(&mut echoed).await.unwrap();
            assert_eq!(echoed, payload);
            peer.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[test]
    fn refuses_direct_outbound_instead_of_falling_back() {
        assert!(matches!(
            TcpRelay::from_outbound(&json!({"protocol": "freedom"})),
            Err(Error::Configuration)
        ));
    }
}
