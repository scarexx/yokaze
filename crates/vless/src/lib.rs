//! In-process multi-protocol outbound relay for TCP streams.

use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use serde_json::{Value, json};
use xray_config::{CoreConfig, OutboundSettings, StreamSecurity, StreamTransport, XhttpMode};
use xray_core_rs::{ExternalOutbound, ExternalOutboundHandle, OutboundRouter, TcpOutbound};
use xray_routing::{Network, Target, TargetAddr};
use xray_transport::stream::TransportLayer;
pub use xray_transport::{BoxedTransportStream, SocketHandle, SocketProtector};
use xray_transport::{DnsResolver, SystemDnsResolver, TransportDialer};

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

/// One compiled outbound selected by Yokaze. Compile once per policy revision.
pub struct TcpRelay {
    outbound: TcpOutbound,
    dialer: TransportDialer,
    dedicated_tcp: bool,
    isolated_config: Option<Arc<CoreConfig>>,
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
        let item = &parsed.config.outbounds[0];
        let may_share = item.mux.is_some() || item.proxy_settings.is_some();
        let raw_transport = matches!(item.stream.transport, StreamTransport::Raw);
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
        let (dedicated_tcp, isolated_config) = match &outbound {
            TcpOutbound::Vless(vless) => {
                let eligible = !may_share && vless.user().pre_connections == 0;
                let dedicated = eligible && matches!(vless.transport_layer(), TransportLayer::Raw);
                let isolated = (eligible && xhttp_tcp).then_some(config);
                (dedicated, isolated)
            }
            TcpOutbound::Trojan(_)
            | TcpOutbound::Vmess(_)
            | TcpOutbound::Shadowsocks2022(_)
            | TcpOutbound::Socks(_)
            | TcpOutbound::Http(_) => {
                let dedicated = !may_share && raw_transport;
                let isolated = (!may_share && !dedicated && xhttp_tcp).then_some(config);
                (dedicated, isolated)
            }
            TcpOutbound::Hysteria(_) | TcpOutbound::Wireguard(_) | TcpOutbound::Masque(_) => {
                (false, None)
            }
            TcpOutbound::Freedom(_) | TcpOutbound::External(_) | TcpOutbound::Chained { .. } => {
                return Err(Error::Configuration);
            }
        };
        Ok(Self {
            outbound,
            dialer,
            dedicated_tcp,
            isolated_config,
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
        xray_core_rs::open_tcp_stream_with_resolver_and_dialer(
            &self.outbound,
            target,
            resolver,
            dialer,
        )
        .await
        .map_err(|_| Error::Open)
    }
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
        TcpOutbound::Freedom(_) | TcpOutbound::Chained { .. } => Err(Error::Configuration),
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
}
