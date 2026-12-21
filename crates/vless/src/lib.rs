//! In-process multi-protocol outbound relay for TCP streams.

use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use serde_json::{Value, json};
use xray_config::{
    CoreConfig, OutboundSettings, SocketOptions as ConfigSocketOptions, StreamSecurity,
    StreamTransport, TproxyMode, XhttpMode,
};
use xray_core_rs::{ExternalOutbound, ExternalOutboundHandle, OutboundRouter, TcpOutbound};
use xray_routing::{Network, Target, TargetAddr};
use xray_transport::stream::TransportLayer;
pub use xray_transport::{BoxedTransportStream, SocketHandle, SocketProtector};
use xray_transport::{
    CustomSocketOption, DEFAULT_MAX_WARM_CARRIERS, DEFAULT_WARM_CARRIER_TTL, DnsResolver,
    RecordingDnsResolver, SocketOptions, SystemDnsResolver, TransportDialer, WarmCarrierPool,
};

/// Maximum idle pre-warmed transport carriers kept per compiled outbound.
pub const MAX_WARM_CARRIERS: usize = DEFAULT_MAX_WARM_CARRIERS;
/// Maximum lifetime of an idle pre-warmed transport carrier before expiry.
pub const WARM_TTL: Duration = DEFAULT_WARM_CARRIER_TTL;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid or unsupported outbound")]
    Configuration,
    #[error("failed to initialize the outbound transport")]
    Initialization,
    #[error("failed to open the outbound stream")]
    Open,
    #[error("invalid outbound destination")]
    Destination,
    #[error("redirected flows require a dedicated TCP carrier")]
    SharedCarrier,
    #[error("the carrier did not use a protected socket")]
    Unprotected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WarmCarrierKind {
    Tcp,
    Reality,
}

struct WarmCarrierState {
    pool: WarmCarrierPool,
    kind: WarmCarrierKind,
    socket_options: Option<Arc<SocketOptions>>,
}

/// One compiled outbound selected by Yokaze. Compile once per policy revision.
pub struct TcpRelay {
    outbound: TcpOutbound,
    dialer: TransportDialer,
    dedicated_tcp: bool,
    isolated_config: Option<Arc<CoreConfig>>,
    warm_pool: Option<WarmCarrierState>,
    transport: &'static str,
}

impl TcpRelay {
    /// Accepts one Xray outbound object. Upstream diagnostics can contain secrets.
    pub fn from_outbound(outbound: &Value) -> Result<Self, Error> {
        Self::from_outbounds_inner(std::slice::from_ref(outbound), None)
    }

    /// Accepts a slice of Xray outbound objects (such as a `dialerProxy` chain)
    /// and compiles the outbound identified by `target_tag`. Upstream diagnostics
    /// can contain secrets.
    pub fn from_outbounds(target_tag: &str, outbounds: &[Value]) -> Result<Self, Error> {
        Self::from_outbounds_inner(outbounds, Some(target_tag))
    }

    fn from_outbounds_inner(outbounds: &[Value], target_tag: Option<&str>) -> Result<Self, Error> {
        if outbounds.is_empty() {
            return Err(Error::Configuration);
        }
        let config = json!({"outbounds": outbounds}).to_string();
        let mut parsed = xray_config::parse_xray_json(&config).map_err(|_| Error::Configuration)?;
        if !parsed.diagnostics.is_empty() {
            return Err(Error::Configuration);
        }
        let target_index = match target_tag {
            Some(tag) => {
                if tag.is_empty() {
                    return Err(Error::Configuration);
                }
                let index = parsed
                    .config
                    .outbounds
                    .iter()
                    .position(|outbound| outbound.tag.as_deref() == Some(tag))
                    .ok_or(Error::Configuration)?;
                parsed.config.default_outbound_tag = Some(tag.to_owned());
                index
            }
            None => {
                if parsed.config.outbounds.len() != 1 {
                    return Err(Error::Configuration);
                }
                0
            }
        };
        let item = &parsed.config.outbounds[target_index];
        let may_share = item.mux.is_some() || item.proxy_settings.is_some();
        let raw_transport = matches!(item.stream.transport, StreamTransport::Raw);
        let no_tcp_masks = item.stream.tcp_fragment.is_none()
            && item.stream.tcp_header_custom.is_none()
            && item.stream.tcp_sudoku.is_none()
            && item.stream.tcp_xmc.is_none();
        let compiled_sockopt = item
            .stream
            .socket_options
            .as_ref()
            .and_then(compile_socket_options);
        let warm_kind = match item.stream.security {
            StreamSecurity::Reality(_) => WarmCarrierKind::Reality,
            StreamSecurity::Tls(_) | StreamSecurity::None => WarmCarrierKind::Tcp,
        };
        let transport = transport_label(
            &item.settings,
            &item.stream.transport,
            &item.stream.security,
        );
        let xhttp_tcp = matches!(&item.stream.transport, StreamTransport::Xhttp(settings) if settings.download.is_none())
            && !matches!(&item.stream.security, StreamSecurity::Tls(settings) if settings.alpn.iter().any(|alpn| alpn == "h3"));
        let config = Arc::new(parsed.config);
        let outbound = select_outbound(config.clone())?;
        let dialer = TransportDialer::system().map_err(|_| Error::Initialization)?;
        let (dedicated_tcp, isolated_config, warm_eligible) = match &outbound {
            TcpOutbound::Vless(vless) => {
                let eligible = !may_share && vless.user().pre_connections == 0;
                let dedicated = eligible && matches!(vless.transport_layer(), TransportLayer::Raw);
                let isolated = (eligible && xhttp_tcp).then_some(config);
                (dedicated, isolated, dedicated && no_tcp_masks)
            }
            TcpOutbound::Trojan(_) => {
                let dedicated = !may_share && raw_transport;
                let isolated = (!may_share && !dedicated && xhttp_tcp).then_some(config);
                (dedicated, isolated, dedicated && no_tcp_masks)
            }
            TcpOutbound::Vmess(_)
            | TcpOutbound::Shadowsocks2022(_)
            | TcpOutbound::Socks(_)
            | TcpOutbound::Http(_) => {
                let dedicated = !may_share && raw_transport;
                let isolated = (!may_share && !dedicated && xhttp_tcp).then_some(config);
                (dedicated, isolated, false)
            }
            TcpOutbound::Hysteria(_)
            | TcpOutbound::Wireguard(_)
            | TcpOutbound::Masque(_)
            | TcpOutbound::Chained { .. } => (false, None, false),
            TcpOutbound::Freedom(_) | TcpOutbound::External(_) => {
                return Err(Error::Configuration);
            }
        };
        let warm_pool = warm_eligible.then(|| WarmCarrierState {
            pool: WarmCarrierPool::with_config(MAX_WARM_CARRIERS, WARM_TTL),
            kind: warm_kind,
            socket_options: compiled_sockopt,
        });
        Ok(Self {
            outbound,
            dialer,
            dedicated_tcp,
            isolated_config,
            warm_pool,
            transport,
        })
    }

    /// Wraps an external outbound implementation (such as inline AmneziaWG).
    pub fn from_external(
        outbound: Arc<dyn ExternalOutbound>,
        transport: &'static str,
    ) -> Result<Self, Error> {
        let dialer = TransportDialer::system().map_err(|_| Error::Initialization)?;
        Ok(Self {
            outbound: TcpOutbound::External(ExternalOutboundHandle::new(outbound)),
            dialer,
            dedicated_tcp: false,
            isolated_config: None,
            warm_pool: None,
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
        self.dedicated_tcp || self.isolated_config.is_some()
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

    /// One-shot variant of [`Self::connect_host_on`] for latency probes and single fetches:
    /// never populates or consumes the background pre-warm carrier pool.
    pub async fn connect_host_on_cold(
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
        self.open_cold(&target, bootstrap.unwrap_or(&SystemDnsResolver), &dialer)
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
            .isolated_config
            .as_ref()
            .map(|config| select_outbound(config.clone()))
            .transpose()?;
        let outbound = isolated.as_ref().unwrap_or(&self.outbound);
        let protector = Arc::new(RequiredProtection {
            inner: protector,
            installed: AtomicBool::new(false),
        });
        let dialer = self.dialer.clone().with_socket_protector(protector.clone());
        let stream = xray_core_rs::open_tcp_stream_with_resolver_and_dialer(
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

    /// One-shot variant of [`Self::connect_host`] for latency probes and single fetches:
    /// never populates or consumes the background pre-warm carrier pool.
    pub async fn connect_host_cold(
        &self,
        host: &str,
        port: u16,
    ) -> Result<BoxedTransportStream, Error> {
        let address = match host.parse::<IpAddr>() {
            Ok(ip) => TargetAddr::Ip(ip),
            Err(_) if !host.is_empty() && host.len() <= 255 && host.is_ascii() => {
                TargetAddr::Domain(host.to_owned())
            }
            Err(_) => return Err(Error::Destination),
        };
        if port == 0 {
            return Err(Error::Destination);
        }
        self.open_cold(
            &Target::new(address, port, Network::Tcp),
            &SystemDnsResolver,
            &self.dialer,
        )
        .await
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

    async fn open_cold(
        &self,
        target: &Target,
        resolver: &dyn DnsResolver,
        dialer: &TransportDialer,
    ) -> Result<BoxedTransportStream, Error> {
        xray_core_rs::open_tcp_stream_with_resolver_and_dialer(
            &self.outbound,
            target,
            resolver,
            dialer,
        )
        .await
        .map_err(|_| Error::Open)
    }

    async fn open(
        &self,
        target: &Target,
        resolver: &dyn DnsResolver,
        dialer: &TransportDialer,
    ) -> Result<BoxedTransportStream, Error> {
        let Some(warm) = &self.warm_pool else {
            return self.open_cold(target, resolver, dialer).await;
        };

        let base_dialer = match &warm.socket_options {
            Some(options) => dialer.clone().with_socket_options(Arc::clone(options)),
            None => dialer.clone(),
        };

        let stream = match warm.kind {
            WarmCarrierKind::Tcp => {
                let warm_dialer = warm.pool.dialer_for_tcp(&base_dialer);
                xray_core_rs::open_tcp_stream_with_resolver_and_dialer(
                    &self.outbound,
                    target,
                    resolver,
                    &warm_dialer,
                )
                .await
            }
            WarmCarrierKind::Reality => {
                let (recording_resolver, candidates) = RecordingDnsResolver::new(resolver);
                let warm_dialer = warm.pool.dialer_for_reality(&base_dialer, candidates);
                xray_core_rs::open_tcp_stream_with_resolver_and_dialer(
                    &self.outbound,
                    target,
                    &recording_resolver,
                    &warm_dialer,
                )
                .await
            }
        }
        .map_err(|_| Error::Open)?;

        warm.pool.on_flow_succeeded();
        Ok(stream)
    }

    #[cfg(test)]
    fn with_warm_pool_config(mut self, max_carriers: usize, ttl: Duration) -> Self {
        if let Some(warm) = &mut self.warm_pool {
            warm.pool = WarmCarrierPool::with_config(max_carriers, ttl);
        }
        self
    }

    #[cfg(test)]
    fn warm_pool(&self) -> Option<&WarmCarrierPool> {
        self.warm_pool.as_ref().map(|warm| &warm.pool)
    }
}

fn compile_socket_options(options: &ConfigSocketOptions) -> Option<Arc<SocketOptions>> {
    let compiled = SocketOptions {
        mark: options.mark,
        tcp_fast_open: options.tcp_fast_open,
        transparent: options.tproxy != TproxyMode::Off,
        tcp_keep_alive_idle: options.tcp_keep_alive_idle,
        tcp_keep_alive_interval: options.tcp_keep_alive_interval,
        tcp_congestion: options.tcp_congestion.clone(),
        tcp_window_clamp: options.tcp_window_clamp,
        tcp_max_seg: options.tcp_max_seg,
        tcp_user_timeout: options.tcp_user_timeout,
        interface: options.interface.clone(),
        multipath_tcp: options.tcp_mptcp,
        custom: options
            .custom
            .iter()
            .map(|custom| CustomSocketOption {
                system: custom.system.clone(),
                network: custom.network.clone(),
                level: custom.level.clone(),
                opt: custom.opt.clone(),
                value: custom.value.clone(),
                kind: custom.kind.clone(),
            })
            .collect(),
    };
    (compiled != SocketOptions::default()).then(|| Arc::new(compiled))
}

fn transport_label(
    settings: &OutboundSettings,
    transport: &StreamTransport,
    security: &StreamSecurity,
) -> &'static str {
    match settings {
        OutboundSettings::Vless(_) => match (transport, security) {
            (StreamTransport::Xhttp(s), _) => match s.mode {
                XhttpMode::StreamOne => "XHTTP stream-one",
                XhttpMode::StreamUp => "XHTTP stream-up",
                XhttpMode::PacketUp => "XHTTP packet-up",
                XhttpMode::Auto => "XHTTP auto",
            },
            (StreamTransport::WebSocket(_), _) => "VLESS WS",
            (StreamTransport::Grpc(_), _) => "VLESS gRPC",
            (StreamTransport::HttpUpgrade(_), _) => "VLESS HTTPUpgrade",
            (_, StreamSecurity::Reality(_)) => "VLESS REALITY",
            (_, StreamSecurity::Tls(_)) => "VLESS TLS",
            _ => "VLESS RAW",
        },
        OutboundSettings::Trojan(_) => match (transport, security) {
            (StreamTransport::WebSocket(_), _) => "Trojan WS",
            (StreamTransport::Xhttp(_), _) => "Trojan XHTTP",
            (StreamTransport::Grpc(_), _) => "Trojan gRPC",
            (StreamTransport::HttpUpgrade(_), _) => "Trojan HTTPUpgrade",
            (_, StreamSecurity::Reality(_)) => "Trojan REALITY",
            (_, StreamSecurity::Tls(_)) => "Trojan TLS",
            _ => "Trojan",
        },
        OutboundSettings::Vmess(_) => match transport {
            StreamTransport::WebSocket(_) => "VMess WS",
            StreamTransport::Xhttp(_) => "VMess XHTTP",
            StreamTransport::Grpc(_) => "VMess gRPC",
            StreamTransport::HttpUpgrade(_) => "VMess HTTPUpgrade",
            _ => "VMess",
        },
        OutboundSettings::Shadowsocks2022(_) => "Shadowsocks",
        OutboundSettings::Hysteria(_) => "Hysteria2",
        OutboundSettings::Wireguard(_) => "WireGuard",
        OutboundSettings::Socks(_) => "SOCKS5",
        OutboundSettings::Http(_) => "HTTP",
        _ => "Proxy",
    }
}

fn select_outbound(config: Arc<CoreConfig>) -> Result<TcpOutbound, Error> {
    let router = OutboundRouter::new(config);
    match router
        .select_tcp_outbound()
        .map_err(|_| Error::Configuration)?
    {
        TcpOutbound::Freedom(_) | TcpOutbound::External(_) => Err(Error::Configuration),
        TcpOutbound::Chained { outbound, .. }
            if matches!(
                outbound.as_ref(),
                TcpOutbound::Freedom(_) | TcpOutbound::External(_)
            ) =>
        {
            Err(Error::Configuration)
        }
        other => Ok(other),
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

    #[test]
    fn compiles_trojan_ws_outbound_and_reports_transport_label() {
        let relay = TcpRelay::from_outbound(&json!({
            "protocol": "trojan",
            "settings": {
                "address": "node.example",
                "port": 8443,
                "password": "fixture-password"
            },
            "streamSettings": {
                "network": "ws",
                "security": "tls",
                "tlsSettings": {"serverName": "node.example", "alpn": ["http/1.1"]},
                "wsSettings": {"path": "/live", "host": "node.example"}
            }
        }))
        .unwrap();
        assert_eq!(relay.transport(), "Trojan WS");
    }

    fn parse_client_hello_parts(record: &[u8]) -> ([u8; 32], Vec<(u16, Vec<u8>)>) {
        assert!(record.len() > 5 + 4 + 2 + 32 + 1, "truncated TLS record");
        assert_eq!(record[0], 0x16, "expected TLS handshake record");
        let hs = &record[5..];
        assert_eq!(hs[0], 0x01, "expected ClientHello");
        let mut pos = 4 + 2 + 32; // handshake header + legacy_version + random
        let sid_len = hs[pos] as usize;
        assert_eq!(sid_len, 32, "expected 32-byte REALITY session_id");
        pos += 1;
        let mut session_id = [0u8; 32];
        session_id.copy_from_slice(&hs[pos..pos + 32]);
        pos += sid_len;
        let cs_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
        pos += 2 + cs_len;
        let comp_len = hs[pos] as usize;
        pos += 1 + comp_len;
        let ext_total = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
        pos += 2;
        let ext_end = pos + ext_total;
        let mut key_shares = Vec::new();
        while pos + 4 <= ext_end {
            let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
            let ext_len = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
            pos += 4;
            let body = &hs[pos..pos + ext_len];
            pos += ext_len;
            if ext_type == 0x0033 {
                let list_len = u16::from_be_bytes([body[0], body[1]]) as usize;
                let mut kp = 2;
                let kend = 2 + list_len;
                while kp + 4 <= kend {
                    let group = u16::from_be_bytes([body[kp], body[kp + 1]]);
                    let klen = u16::from_be_bytes([body[kp + 2], body[kp + 3]]) as usize;
                    kp += 4;
                    key_shares.push((group, body[kp..kp + klen].to_vec()));
                    kp += klen;
                }
            }
        }
        (session_id, key_shares)
    }

    async fn read_tls_record(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
        let mut hdr = [0u8; 5];
        stream.read_exact(&mut hdr).await.unwrap();
        let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        let mut body = vec![0u8; len];
        stream.read_exact(&mut body).await.unwrap();
        let mut out = Vec::with_capacity(5 + len);
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&body);
        out
    }

    fn build_tls13_hrr(session_id: &[u8; 32]) -> Vec<u8> {
        // RFC 8446 HelloRetryRequest magic random
        const HRR_RANDOM: [u8; 32] = [
            0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65,
            0xB8, 0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2,
            0xC8, 0xA8, 0x33, 0x9C,
        ];
        // Extensions: supported_versions (0x002b -> TLS 1.3 0x0304) + key_share (0x0033 -> secp256r1 0x0017)
        let exts: [u8; 12] = [
            0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 0x02, 0x00, 0x17,
        ];
        let mut sh = Vec::new();
        sh.extend_from_slice(&[0x03, 0x03]); // legacy_version
        sh.extend_from_slice(&HRR_RANDOM);
        sh.push(32);
        sh.extend_from_slice(session_id);
        sh.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        sh.push(0x00); // legacy_compression_method
        sh.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        sh.extend_from_slice(&exts);

        let hs_len = sh.len();
        let mut rec = Vec::with_capacity(5 + 4 + hs_len);
        rec.extend_from_slice(&[0x16, 0x03, 0x03]);
        rec.extend_from_slice(&((4 + hs_len) as u16).to_be_bytes());
        rec.push(0x02); // ServerHello
        rec.extend_from_slice(&[
            ((hs_len >> 16) & 0xff) as u8,
            ((hs_len >> 8) & 0xff) as u8,
            (hs_len & 0xff) as u8,
        ]);
        rec.extend_from_slice(&sh);
        rec
    }

    #[tokio::test]
    async fn reality_chrome_emits_distinct_hybrid_and_x25519_keys_and_survives_hrr() {
        timeout(Duration::from_secs(8), async {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let address = listener.local_addr().unwrap();
            let id = uuid::Uuid::new_v4();
            // Valid 32-byte X25519 public key (RFC 7748 generator u=9, base64url no-pad)
            let pbk = "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
            let client = TcpRelay::from_outbound(&json!({
                "protocol": "vless",
                "settings": {
                    "address": address.ip().to_string(),
                    "port": address.port(),
                    "id": id.to_string(),
                    "encryption": "none"
                },
                "streamSettings": {
                    "network": "raw",
                    "security": "reality",
                    "realitySettings": {
                        "serverName": "example.com",
                        "fingerprint": "chrome",
                        "publicKey": pbk,
                        "shortId": "01020304"
                    }
                }
            }))
            .unwrap();

            let peer = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let ch1 = read_tls_record(&mut stream).await;
                let (sid1, shares1) = parse_client_hello_parts(&ch1);

                // CRIT-26: X25519MLKEM768 (0x11ec) and X25519 (0x001d) must carry DISTINCT X25519 keys.
                let mlkem = shares1
                    .iter()
                    .find(|(g, _)| *g == 0x11ec)
                    .expect("chrome profile must offer X25519MLKEM768");
                let x25519 = shares1
                    .iter()
                    .find(|(g, _)| *g == 0x001d)
                    .expect("chrome profile must offer standalone X25519");
                assert_eq!(mlkem.1.len(), 1216);
                assert_eq!(x25519.1.len(), 32);
                assert_ne!(
                    &mlkem.1[1184..1216],
                    &x25519.1[..],
                    "CRIT-26 regression: hybrid and standalone X25519 key shares reused the same key"
                );

                // CRIT-27: Reply with valid TLS 1.3 HelloRetryRequest requesting secp256r1 (0x0017)
                // and verify the client sends ClientHello2 with the exact same 32-byte session_id.
                stream.write_all(&build_tls13_hrr(&sid1)).await.unwrap();
                let mut ch2 = read_tls_record(&mut stream).await;
                // Skip optional middlebox-compat ChangeCipherSpec (0x14) record if sent before CH2.
                if ch2[0] == 0x14 {
                    ch2 = read_tls_record(&mut stream).await;
                }
                let (sid2, shares2) = parse_client_hello_parts(&ch2);
                assert_eq!(
                    sid2, sid1,
                    "CRIT-27 regression: ClientHello2 after HRR must preserve legacy_session_id"
                );
                assert!(
                    shares2.iter().any(|(g, _)| *g == 0x0017),
                    "ClientHello2 after HRR must carry requested secp256r1 key_share"
                );
            });

            let _ = client.connect_ip("192.0.2.33:443".parse().unwrap()).await;
            peer.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[test]
    fn prewarm_pool_applies_only_to_standalone_raw_vless_and_trojan_carriers() {
        let id = uuid::Uuid::new_v4().to_string();
        let pbk = "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

        // VLESS-RAW, VLESS-REALITY-Vision, Trojan-TLS -> eligible for pre-warm pool (lazy, unactivated).
        let vless_vision_reality = TcpRelay::from_outbound(&json!({
            "protocol": "vless",
            "settings": {
                "address": "node.example",
                "port": 443,
                "id": id,
                "encryption": "none",
                "flow": "xtls-rprx-vision"
            },
            "streamSettings": {
                "network": "raw",
                "security": "reality",
                "realitySettings": {
                    "serverName": "example.com",
                    "fingerprint": "chrome",
                    "publicKey": pbk,
                    "shortId": "01020304"
                }
            }
        }))
        .unwrap();
        assert_eq!(vless_vision_reality.transport(), "VLESS REALITY");
        let pool = vless_vision_reality
            .warm_pool()
            .expect("VLESS REALITY Vision must have pre-warm carrier pool");
        assert!(!pool.is_activated());
        assert_eq!(pool.warm_count(), 0);

        let trojan_tls = TcpRelay::from_outbound(&json!({
            "protocol": "trojan",
            "settings": {
                "address": "node.example",
                "port": 443,
                "password": "fixture-password"
            },
            "streamSettings": {
                "network": "raw",
                "security": "tls",
                "tlsSettings": {"serverName": "node.example"}
            }
        }))
        .unwrap();
        assert_eq!(trojan_tls.transport(), "Trojan TLS");
        assert!(trojan_tls.warm_pool().is_some());

        // XHTTP, WebSocket, and gRPC must NOT enable standalone pre-warm carrier pool.
        let vless_xhttp = TcpRelay::from_outbound(&json!({
            "protocol": "vless",
            "settings": {
                "address": "node.example",
                "port": 443,
                "id": id,
                "encryption": "none"
            },
            "streamSettings": {
                "network": "xhttp",
                "security": "tls",
                "tlsSettings": {"serverName": "node.example"},
                "xhttpSettings": {"path": "/xhttp", "mode": "stream-one"}
            }
        }))
        .unwrap();
        assert_eq!(vless_xhttp.transport(), "XHTTP stream-one");
        assert!(vless_xhttp.warm_pool().is_none());

        let vless_grpc = TcpRelay::from_outbound(&json!({
            "protocol": "vless",
            "settings": {
                "address": "node.example",
                "port": 443,
                "id": id,
                "encryption": "none"
            },
            "streamSettings": {
                "network": "grpc",
                "security": "tls",
                "tlsSettings": {"serverName": "node.example"},
                "grpcSettings": {"serviceName": "tun"}
            }
        }))
        .unwrap();
        assert_eq!(vless_grpc.transport(), "VLESS gRPC");
        assert!(vless_grpc.warm_pool().is_none());

        let trojan_ws = TcpRelay::from_outbound(&json!({
            "protocol": "trojan",
            "settings": {
                "address": "node.example",
                "port": 8443,
                "password": "fixture-password"
            },
            "streamSettings": {
                "network": "ws",
                "security": "tls",
                "tlsSettings": {"serverName": "node.example", "alpn": ["http/1.1"]},
                "wsSettings": {"path": "/live", "host": "node.example"}
            }
        }))
        .unwrap();
        assert_eq!(trojan_ws.transport(), "Trojan WS");
        assert!(trojan_ws.warm_pool().is_none());
    }

    #[tokio::test]
    async fn prewarm_carrier_pool_lazy_activation_warm_hit_ttl_expiry_and_drop_cleanup() {
        use std::sync::atomic::AtomicUsize;

        timeout(Duration::from_secs(8), async {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let address = listener.local_addr().unwrap();
            let id = uuid::Uuid::new_v4();
            let accepted_count = Arc::new(AtomicUsize::new(0));
            let active_server_peers = Arc::new(AtomicUsize::new(0));

            let accepted_ref = Arc::clone(&accepted_count);
            let active_ref = Arc::clone(&active_server_peers);
            let server_task = tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    accepted_ref.fetch_add(1, Ordering::SeqCst);
                    let active_peer = Arc::clone(&active_ref);
                    active_peer.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        let mut header = [0u8; 26];
                        if stream.read_exact(&mut header).await.is_ok() {
                            let mut payload = [0u8; 4];
                            if stream.read_exact(&mut payload).await.is_ok() {
                                let _ = stream.write_all(&[0, 0]).await;
                                let _ = stream.write_all(&payload).await;
                                let _ = stream.shutdown().await;
                            }
                        }
                        active_peer.fetch_sub(1, Ordering::SeqCst);
                    });
                }
            });

            let relay = TcpRelay::from_outbound(&json!({
                "protocol": "vless",
                "settings": {
                    "address": address.ip().to_string(),
                    "port": address.port(),
                    "id": id.to_string(),
                    "encryption": "none"
                },
                "streamSettings": {"network": "raw", "security": "none"}
            }))
            .unwrap()
            .with_warm_pool_config(MAX_WARM_CARRIERS, Duration::from_millis(120));

            // 1. Lazy activation: idle outbound must NOT probe or pre-warm before first flow.
            tokio::time::sleep(Duration::from_millis(30)).await;
            let pool = relay.warm_pool().expect("warm pool installed");
            assert!(!pool.is_activated());
            assert_eq!(pool.warm_count(), 0);
            assert_eq!(accepted_count.load(Ordering::SeqCst), 0);

            // 2. First real flow runs cold and triggers lazy background warming up to MAX_WARM_CARRIERS (2).
            let mut s1 = relay
                .connect_ip("192.0.2.33:8080".parse().unwrap())
                .await
                .unwrap();
            s1.write_all(b"one!").await.unwrap();
            let mut out1 = Vec::new();
            s1.read_to_end(&mut out1).await.unwrap();
            assert_eq!(out1, b"one!");
            assert!(pool.is_activated());
            assert_eq!(pool.cold_dials(), 1);
            assert_eq!(pool.warm_hits(), 0);

            // Wait briefly for bounded background pre-warm to populate 2 warm carriers.
            for _ in 0..40 {
                if pool.warm_count() == MAX_WARM_CARRIERS {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(
                pool.warm_count(),
                MAX_WARM_CARRIERS,
                "pool should pre-warm up to MAX_WARM_CARRIERS (2)"
            );
            let accepted_before_hit = accepted_count.load(Ordering::SeqCst);
            assert_eq!(accepted_before_hit, 1 + MAX_WARM_CARRIERS);

            // 3. Second real flow hits a warm carrier immediately with zero cold dial!
            let mut s2 = relay
                .connect_ip("192.0.2.33:8080".parse().unwrap())
                .await
                .unwrap();
            assert_eq!(pool.warm_hits(), 1);
            assert_eq!(pool.cold_dials(), 1);
            s2.write_all(b"two!").await.unwrap();
            let mut out2 = Vec::new();
            s2.read_to_end(&mut out2).await.unwrap();
            assert_eq!(out2, b"two!");

            // Wait for background replenish to top back up to 2 carriers.
            for _ in 0..40 {
                if pool.warm_count() == MAX_WARM_CARRIERS && !pool.is_replenishing() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(pool.warm_count(), MAX_WARM_CARRIERS);

            // 4. TTL expiry: after waiting past 120ms TTL, stale carriers are evicted
            // and the next flow falls back cleanly to a fresh cold dial.
            tokio::time::sleep(Duration::from_millis(150)).await;
            let mut s3 = relay
                .connect_ip("192.0.2.33:8080".parse().unwrap())
                .await
                .unwrap();
            assert_eq!(
                pool.warm_hits(),
                1,
                "expired warm carriers must not be served"
            );
            assert_eq!(
                pool.cold_dials(),
                2,
                "expired warm pool must dial a fresh carrier"
            );
            s3.write_all(b"thr!").await.unwrap();
            let mut out3 = Vec::new();
            s3.read_to_end(&mut out3).await.unwrap();
            assert_eq!(out3, b"thr!");

            // Let replenish populate carriers again, then drop TcpRelay and verify
            // every pooled warm socket closes cleanly on server side (zero leak!).
            for _ in 0..40 {
                if pool.warm_count() > 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert!(active_server_peers.load(Ordering::SeqCst) > 0);
            let maybe_in_flight = pool.in_flight_abort_handle();

            drop(relay);
            for _ in 0..40 {
                if active_server_peers.load(Ordering::SeqCst) == 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(
                active_server_peers.load(Ordering::SeqCst),
                0,
                "dropping TcpRelay must close all pooled warm carriers immediately"
            );
            if let Some(handle) = maybe_in_flight {
                assert!(
                    handle.is_finished(),
                    "dropping TcpRelay must cancel any in-flight replenish task"
                );
            }

            server_task.abort();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn prewarm_pool_discards_peer_closed_carriers_and_bypasses_redirected_flows() {
        use std::sync::atomic::AtomicUsize;

        struct RecordingProtector(Arc<AtomicUsize>);
        impl SocketProtector for RecordingProtector {
            fn protect(&self, _socket: SocketHandle) -> io::Result<()> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        }

        timeout(Duration::from_secs(8), async {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let address = listener.local_addr().unwrap();
            let id = uuid::Uuid::new_v4();
            let accept_index = Arc::new(AtomicUsize::new(0));
            let dropped_warm = Arc::new(AtomicBool::new(false));

            let accept_index_ref = Arc::clone(&accept_index);
            let dropped_ref = Arc::clone(&dropped_warm);
            let server_task = tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let idx = accept_index_ref.fetch_add(1, Ordering::SeqCst);
                    if idx == 2 {
                        // Connection #2 is the background warm carrier after flow 1:
                        // close it immediately (FIN) to simulate peer idle timeout.
                        drop(stream);
                        dropped_ref.store(true, Ordering::SeqCst);
                        continue;
                    }
                    tokio::spawn(async move {
                        let mut header = [0u8; 26];
                        if stream.read_exact(&mut header).await.is_ok() {
                            let mut payload = [0u8; 4];
                            if stream.read_exact(&mut payload).await.is_ok() {
                                let _ = stream.write_all(&[0, 0]).await;
                                let _ = stream.write_all(&payload).await;
                                let _ = stream.shutdown().await;
                            }
                        }
                    });
                }
            });

            let relay = TcpRelay::from_outbound(&json!({
                "protocol": "vless",
                "settings": {
                    "address": address.ip().to_string(),
                    "port": address.port(),
                    "id": id.to_string(),
                    "encryption": "none"
                },
                "streamSettings": {"network": "raw", "security": "none"}
            }))
            .unwrap()
            .with_warm_pool_config(1, Duration::from_secs(45));

            // 1. Redirected per-app flow (conn #0) must bypass warm pool and invoke its protector.
            let protected_calls = Arc::new(AtomicUsize::new(0));
            let mut redirected = relay
                .connect_protected_ip(
                    "192.0.2.33:8080".parse().unwrap(),
                    RecordingProtector(Arc::clone(&protected_calls)),
                )
                .await
                .unwrap();
            assert_eq!(protected_calls.load(Ordering::SeqCst), 1);
            assert!(
                !relay.warm_pool().unwrap().is_activated(),
                "redirected protected flows must not activate or share the warm pool"
            );
            redirected.write_all(b"red!").await.unwrap();
            let mut red_out = Vec::new();
            redirected.read_to_end(&mut red_out).await.unwrap();
            assert_eq!(red_out, b"red!");

            // 2. First normal flow (conn #1) activates pool; conn #2 (warm carrier) is
            // immediately closed by server (FIN) so it is dead when flow 2 arrives.
            let mut flow1 = relay
                .connect_ip("192.0.2.33:8080".parse().unwrap())
                .await
                .unwrap();
            flow1.write_all(b"ok1!").await.unwrap();
            let mut out1 = Vec::new();
            flow1.read_to_end(&mut out1).await.unwrap();
            assert_eq!(out1, b"ok1!");

            let pool = relay.warm_pool().unwrap();
            for _ in 0..40 {
                if pool.warm_count() == 1 && dropped_warm.load(Ordering::SeqCst) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            // Give loopback FIN a moment to arrive at the pooled client socket.
            tokio::time::sleep(Duration::from_millis(20)).await;

            // Flow 2 must probe & discard the peer-closed warm carrier and dial fresh cleanly.
            let mut flow2 = relay
                .connect_ip("192.0.2.33:8080".parse().unwrap())
                .await
                .unwrap();
            flow2.write_all(b"ok2!").await.unwrap();
            let mut out2 = Vec::new();
            flow2.read_to_end(&mut out2).await.unwrap();
            assert_eq!(out2, b"ok2!");
            assert_eq!(
                pool.warm_hits(),
                0,
                "peer-closed warm carrier must be discarded instead of served"
            );
            assert_eq!(pool.cold_dials(), 2);

            // 3. Direct non-blocking liveness probe verification (open, EOF, unexpected bytes).
            let (a, b) = tokio::io::duplex(64);
            let mut boxed: BoxedTransportStream = Box::new(a);
            assert!(xray_transport::probe_warm_stream_alive(&mut boxed));
            drop(b);
            assert!(!xray_transport::probe_warm_stream_alive(&mut boxed));

            let (a2, mut b2) = tokio::io::duplex(64);
            b2.write_all(b"unexpected").await.unwrap();
            let mut boxed2: BoxedTransportStream = Box::new(a2);
            assert!(!xray_transport::probe_warm_stream_alive(&mut boxed2));

            drop(relay);
            server_task.abort();
        })
        .await
        .unwrap();
    }

    #[test]
    fn from_outbounds_compiles_reality_over_vless_and_vless_over_socks5_chains() {
        let id = uuid::Uuid::new_v4().to_string();
        let pbk = "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

        let entry_vless = json!({
            "tag": "entry",
            "protocol": "vless",
            "settings": {
                "address": "entry.example",
                "port": 443,
                "id": id,
                "encryption": "none"
            },
            "streamSettings": {
                "network": "raw",
                "security": "tls",
                "tlsSettings": {"serverName": "entry.example"}
            }
        });
        let exit_reality = json!({
            "tag": "exit-reality",
            "protocol": "vless",
            "settings": {
                "address": "exit.example",
                "port": 443,
                "id": id,
                "encryption": "none",
                "flow": "xtls-rprx-vision"
            },
            "streamSettings": {
                "network": "raw",
                "security": "reality",
                "realitySettings": {
                    "serverName": "example.com",
                    "fingerprint": "chrome",
                    "publicKey": pbk,
                    "shortId": "01020304"
                },
                "sockopt": {
                    "dialerProxy": "entry"
                }
            }
        });

        // Target tag is placed second to prove selection targets `target_tag` rather than index 0.
        let reality_chain =
            TcpRelay::from_outbounds("exit-reality", &[entry_vless, exit_reality]).unwrap();
        assert_eq!(reality_chain.transport(), "VLESS REALITY");
        assert!(!reality_chain.supports_redirect());
        assert!(matches!(
            reality_chain.require_dedicated_tcp(),
            Err(Error::SharedCarrier)
        ));
        assert!(reality_chain.warm_pool().is_none());
        assert!(matches!(
            reality_chain.outbound,
            TcpOutbound::Chained { .. }
        ));

        let socks_hop = json!({
            "tag": "socks-hop",
            "protocol": "socks",
            "settings": {
                "address": "127.0.0.1",
                "port": 1080
            }
        });
        let vless_over_socks = json!({
            "tag": "vless-over-socks",
            "protocol": "vless",
            "settings": {
                "address": "exit.example",
                "port": 443,
                "id": id,
                "encryption": "none"
            },
            "streamSettings": {
                "network": "raw",
                "security": "tls",
                "tlsSettings": {"serverName": "exit.example"},
                "sockopt": {
                    "dialerProxy": "socks-hop"
                }
            }
        });

        let socks_chain =
            TcpRelay::from_outbounds("vless-over-socks", &[socks_hop, vless_over_socks]).unwrap();
        assert_eq!(socks_chain.transport(), "VLESS TLS");
        assert!(!socks_chain.supports_redirect());
        assert!(socks_chain.warm_pool().is_none());
        assert!(matches!(socks_chain.outbound, TcpOutbound::Chained { .. }));
    }

    #[test]
    fn from_outbounds_rejects_empty_missing_target_and_missing_hop() {
        let id = uuid::Uuid::new_v4().to_string();
        let entry = json!({
            "tag": "entry",
            "protocol": "vless",
            "settings": {
                "address": "entry.example",
                "port": 443,
                "id": id,
                "encryption": "none"
            },
            "streamSettings": {
                "network": "raw",
                "security": "tls",
                "tlsSettings": {"serverName": "entry.example"}
            }
        });
        let chained_missing_hop = json!({
            "tag": "exit",
            "protocol": "vless",
            "settings": {
                "address": "exit.example",
                "port": 443,
                "id": id,
                "encryption": "none"
            },
            "streamSettings": {
                "network": "raw",
                "security": "tls",
                "tlsSettings": {"serverName": "exit.example"},
                "sockopt": {
                    "dialerProxy": "missing-hop"
                }
            }
        });

        assert!(matches!(
            TcpRelay::from_outbounds("entry", &[]),
            Err(Error::Configuration)
        ));
        assert!(matches!(
            TcpRelay::from_outbounds("missing-target", std::slice::from_ref(&entry)),
            Err(Error::Configuration)
        ));
        assert!(matches!(
            TcpRelay::from_outbounds("exit", &[chained_missing_hop]),
            Err(Error::Configuration)
        ));
        assert!(matches!(
            TcpRelay::from_outbounds("direct", &[json!({"tag": "direct", "protocol": "freedom"})]),
            Err(Error::Configuration)
        ));
    }
}
