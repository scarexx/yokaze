use async_trait::async_trait;
use std::collections::HashMap;
use std::net::{SocketAddr, SocketAddrV4, UdpSocket as StdUdpSocket};
use std::pin::Pin;
use std::sync::{Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use std::{fmt, io, sync::Arc};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use xray_routing::{Target, TargetAddr};
use zeroize::Zeroize;

#[cfg(unix)]
use std::os::fd::AsRawFd;

#[cfg(windows)]
use std::os::windows::io::AsRawSocket;

mod chrome_parrot;
#[cfg(target_os = "macos")]
mod connected_quic;

mod dialer;
mod fragment;
pub use fragment::{FragmentPackets, TcpFragmentConfig};
mod dns;
mod dns_pool;
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing;
mod happy_eyeballs;
pub mod header_custom;
pub mod hysteria;
pub mod kcp;
pub mod masque;
mod memory_class;
mod network_change;
pub mod realm;
pub mod sudoku;
pub mod xdns;
pub mod xdrive;
pub mod xicmp;
pub mod xmc;

/// Validate a TLS DNS/IP verification name without performing network I/O.
pub fn validate_tls_server_name(server_name: &str) -> Result<(), TransportError> {
    tls::parse_tls_server_name(server_name).map(|_| ())
}
mod penetrating_tls;
mod quic_congestion;
mod quic_receive_batch;
pub mod reality;
pub mod reality_connector;
pub mod reality_runtime;
mod reality_rustls;
mod reality_spider;
mod route_probe;
mod socket_options;
pub mod stream;
mod system_records;
mod tls;
mod tls_stream;
mod utls_profiles;
mod utls_shaping;
mod utls_tls;

pub use dialer::TransportDialer;
pub use dns::{
    dns_response_matches_query, exchange_dns_https_h2, exchange_dns_https_pooled,
    exchange_dns_quic_candidates, exchange_system_dns_query, select_name_server_indices,
    CachingDnsResolver, CompiledNameServerPolicies, ConfiguredDnsResolver, DnsConnectionPools,
    DnsHttpsDialer, DnsLookup, DnsQueryDispatch, DnsQueryMetadata, DnsQueryStrategy,
    DnsQueryTransport, DnsQueryTransportKind, DnsResolver, NameServer, NameServerPolicy,
    NameServerTransport, SystemDnsResolver, SystemRouteDnsResolver,
};
pub use dns_pool::{DnsConnectionKey, DnsConnectionRoute};
pub use happy_eyeballs::{
    connect_tcp_dual_stack, HappyEyeballsConfig, RFC8305_CONNECTION_ATTEMPT_DELAY,
};
/// RFC 8305 §5 stagger delay (`250ms`) between Happy Eyeballs connection attempts.
pub const HAPPY_EYEBALLS_DELAY: Duration = RFC8305_CONNECTION_ATTEMPT_DELAY;
pub use memory_class::{memory_class, set_memory_class, MemoryClass};
pub use network_change::NetworkChanges;
pub(crate) use penetrating_tls::{Carrier, PenetratingTlsStream};
pub use reality_connector::{RealityTlsSession, RealityTlsSessionProvider};
pub use reality_runtime::{
    RealityHandshakeContextProvider, RealityRuntimeEngine, SystemRealityHandshakeContextProvider,
};
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub use reality_rustls::extract_server_hello_for_fuzzing;
pub use reality_rustls::RustlsRealityTlsSessionProvider;
pub use route_probe::{RouteFamilies, RouteProbe, SystemRouteProbe};
pub use socket_options::{
    CustomSocketOption, SocketOptions, SocketOptionsProtector, SocketOptionsReport,
    DEFAULT_TCP_KEEPALIVE_IDLE_SECS, DEFAULT_TCP_KEEPALIVE_INTERVAL_SECS,
    DEFAULT_TCP_KEEPALIVE_SECS,
};
pub use system_records::{
    is_domain_name, ConfiguredRecordResolver, RecordResolver, RecordResolverSlot, RecordServer,
    SrvRecord, SystemRecordResolver,
};
pub use tls::{plain_tls_client_hello_bytes, TlsConnector, WarpTls};
pub(crate) use tls_stream::{ClientTlsStream, ServerReadLog};
pub use utls_profiles::draw_modern_fingerprint;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectorConfig {
    Tcp,
    Tls(TlsClientConfig),
    Reality(RealityClientConfig),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsClientConfig {
    pub server_name: String,
    pub allow_insecure: bool,
    /// SHA-256 hashes of complete DER-encoded peer certificates. A matching
    /// leaf is accepted directly; a matching presented CA becomes the sole
    /// trust anchor and still verifies the leaf chain, time, and server name.
    pub pinned_peer_cert_sha256: Vec<[u8; 32]>,
    /// Alternative certificate verification names. Verification succeeds
    /// when any DNS or IP SAN matches; the handshake still sends
    /// `server_name` as SNI independently.
    pub verify_peer_cert_by_name: Vec<String>,
    /// `tlsSettings.alpn`. The TLS dial combines this list with the stream
    /// transport's handshake policy: RAW follows Xray's exact-list gate,
    /// WebSocket/HTTPUpgrade force HTTP/1.1 except for Xray's h2/http1
    /// compatibility pair, and gRPC forces h2. An unshaped `unsafe` hello uses
    /// the same transport policy through stock rustls ALPN configuration.
    pub alpn: Vec<String>,
    /// Normalized `tlsSettings.fingerprint`. `None` and `Some("unsafe")` both
    /// mean no shaping; `None` is the value used by call sites that predate
    /// fingerprint support.
    pub fingerprint: Option<String>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct RealityClientConfig {
    pub server_name: String,
    pub fingerprint: String,
    pub public_key: [u8; 32],
    pub short_id: Vec<u8>,
    pub spider_x: String,
    pub mldsa65_verify: Option<Vec<u8>>,
}

impl fmt::Debug for RealityClientConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RealityClientConfig")
            .field("server_name", &self.server_name)
            .field("fingerprint", &self.fingerprint)
            .field("public_key", &self.public_key)
            .field("short_id", &"<redacted>")
            .field("spider_x", &self.spider_x)
            .field(
                "mldsa65_verify_len",
                &self.mldsa65_verify.as_ref().map(Vec::len),
            )
            .finish()
    }
}

impl Drop for RealityClientConfig {
    fn drop(&mut self) {
        self.short_id.zeroize();
    }
}

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("domain resolution is required for {0}")]
    NeedsDns(String),
    #[error("dns lookup failed for {domain}:{port}: {source}")]
    Dns {
        domain: String,
        port: u16,
        source: std::io::Error,
    },
    #[error("dns server reports that {0}:{1} does not exist")]
    DnsNameError(String, u16),
    #[error("dns server returned no A or AAAA records for {0}:{1}")]
    DnsNoData(String, u16),
    /// A DNS answer with an RCODE other than NOERROR or NXDOMAIN, such as a
    /// `dns.hosts` `"#N"` target.
    #[error("dns answered {0}:{1} with rcode {2}")]
    DnsRcode(String, u16, u8),
    #[error("dns lookup returned no addresses for {0}:{1}")]
    NoResolvedAddress(String, u16),
    #[error("tcp connect failed: {0}")]
    Tcp(std::io::Error),
    #[error("socket protection failed: {0}")]
    SocketProtection(std::io::Error),
    #[error("tls connect failed: {0}")]
    Tls(std::io::Error),
    #[error("tls configuration failed: {0}")]
    TlsConfig(String),
    #[error("invalid tls server name `{0}`")]
    InvalidTlsServerName(String),
    #[error("{0} connector config is not supported by TcpConnector")]
    UnsupportedConnectorConfig(&'static str),
    #[error("HTTP/3 requires stock TLS and cannot use the {0} security connector")]
    UnsupportedHttp3Security(&'static str),
    #[error("{0} cannot use a chained TCP carrier")]
    UnsupportedChainedTransport(&'static str),
    #[error("chained outbound failed: {0}")]
    ChainedOutbound(String),
    #[error("unsupported REALITY fingerprint {0}")]
    UnsupportedRealityFingerprint(String),
    #[error("unsupported TLS fingerprint {0}")]
    UnsupportedTlsFingerprint(String),
    /// A fingerprint this client knows but cannot use: every cipher suite its
    /// ClientHello advertises is one rustls does not implement, so whichever
    /// the server picks is one we cannot speak. Distinct from
    /// `UnsupportedTlsFingerprint`, which means the name itself is unknown.
    #[error("TLS fingerprint {0} advertises no cipher suite this client implements")]
    UnnegotiableTlsFingerprint(String),
    #[error("httpupgrade handshake rejected: {0}")]
    HttpUpgradeRejected(String),
    #[error("websocket protocol error: {0}")]
    WebSocketProtocol(String),
    #[error("grpc transport error: {0}")]
    Grpc(String),
    #[error("xhttp transport error: {0}")]
    Xhttp(String),
    #[error("xdrive transport error: {0}")]
    Xdrive(String),
    #[error("mKCP dial failed: {0}")]
    Kcp(std::io::Error),
    #[error("realm socket failed: {0}")]
    RealmSocket(std::io::Error),
    #[error(transparent)]
    Http2Connect(#[from] stream::Http2ConnectError),
    #[error("reality handshake failed: {0}")]
    Reality(#[from] reality::RealityError),
    #[error("REALITY live TLS completion is not implemented")]
    RealityTlsCompletionUnsupported,
}

#[cfg(target_os = "linux")]
pub use xray_proxy::vless::RawRead;

pub type ParallelRead = Box<dyn AsyncRead + Send + Unpin>;
pub type ParallelWrite = Box<dyn AsyncWrite + Send + Unpin>;

pub trait TransportStream: AsyncRead + AsyncWrite + Send + Unpin {
    /// Consume the underlying carrier without a codec-wide lock. Raw TCP
    /// overrides the generic split with Tokio's independent owned halves.
    fn into_io_halves(self: Box<Self>) -> (ParallelRead, ParallelWrite)
    where
        Self: 'static,
    {
        let (read, write) = tokio::io::split(self);
        (Box::new(read), Box::new(write))
    }

    /// Notify the transport that no consumer will ever switch this stream
    /// into Vision direct mode, so any record-boundary read alignment kept
    /// for a lossless direct-mode unwrap can be dropped. Default: no-op.
    fn release_record_alignment(&mut self) {}

    /// The application protocol that this stream's own TLS handshake
    /// negotiated (ALPN). Only the raw transport's TLS reports one, the
    /// session Xray-core's HTTP outbound reads it from; any other stream,
    /// including TLS under an HTTP-based transport, reports `None`.
    fn negotiated_alpn(&self) -> Option<&[u8]> {
        None
    }

    /// Consuming capability for independently owned protocol directions.
    fn take_parallel_halves(&mut self) -> Option<(ParallelRead, ParallelWrite)> {
        None
    }

    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>>;

    /// Whether what `poll_read` has yet to return is a TCP socket's bytes
    /// unchanged, so that a relay may move them in the kernel instead. Only
    /// a stream that reads a bare socket, or one that has become such a
    /// stream for good, answers anything but [`RawRead::Never`].
    #[cfg(target_os = "linux")]
    fn raw_read(&mut self) -> RawRead<'_> {
        RawRead::Never
    }

    /// [`raw_read`](Self::raw_read) for what `poll_read_direct` returns.
    /// Asking commits the stream to direct reads, as the first
    /// `poll_read_direct` does.
    #[cfg(target_os = "linux")]
    fn raw_read_direct(&mut self) -> RawRead<'_> {
        RawRead::Never
    }

    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>>;

    fn poll_flush_direct(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(self, cx)
    }

    fn poll_shutdown_direct(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(self, cx)
    }
}

impl TransportStream for TcpStream {
    fn into_io_halves(self: Box<Self>) -> (ParallelRead, ParallelWrite) {
        let (read, write) = (*self).into_split();
        (Box::new(read), Box::new(write))
    }

    #[cfg(target_os = "linux")]
    fn raw_read(&mut self) -> RawRead<'_> {
        RawRead::Socket(self)
    }

    #[cfg(target_os = "linux")]
    fn raw_read_direct(&mut self) -> RawRead<'_> {
        RawRead::Socket(self)
    }

    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(self, cx, output)
    }

    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(self, cx, input)
    }
}

impl TransportStream for tokio::io::DuplexStream {
    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(self, cx, output)
    }

    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(self, cx, input)
    }
}

pub type BoxedTransportStream = Box<dyn TransportStream>;

/// Opens the raw TCP carrier used by [`TransportDialer`].
///
/// The default dialer opens and protects a platform socket. A core may replace
/// that one operation with a validated outbound chain; TLS and stream
/// transports are still applied by `TransportDialer` above the returned
/// carrier, so they cannot bypass the chain accidentally. `candidates` may be
/// empty when the replacement is expected to forward `original_target` as a
/// domain without local resolution.
#[async_trait]
pub trait ResolvedTcpConnector: Send + Sync {
    async fn connect_resolved(
        &self,
        original_target: &Target,
        candidates: &[SocketAddr],
        happy_eyeballs: Option<&HappyEyeballsConfig>,
    ) -> Result<BoxedTransportStream, TransportError>;

    /// Looks the next server's name up for a dial through this connector as
    /// the hop it leads to would: no addresses when the far end looks the
    /// name up itself, `None` to leave the lookup to the caller.
    async fn lookup_server(
        &self,
        _domain: &str,
        _port: u16,
        _resolver: &dyn DnsResolver,
    ) -> Option<Result<Vec<SocketAddr>, TransportError>> {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketHandle {
    raw: i64,
}

impl SocketHandle {
    pub fn raw(self) -> i64 {
        self.raw
    }

    #[cfg(unix)]
    fn from_tcp_socket(socket: &TcpSocket) -> Self {
        Self {
            raw: socket.as_raw_fd() as i64,
        }
    }

    #[cfg(unix)]
    fn from_udp_socket(socket: &UdpSocket) -> Self {
        Self {
            raw: socket.as_raw_fd() as i64,
        }
    }

    #[cfg(unix)]
    fn from_std_udp_socket(socket: &StdUdpSocket) -> Self {
        Self {
            raw: socket.as_raw_fd() as i64,
        }
    }

    #[cfg(windows)]
    fn from_tcp_socket(socket: &TcpSocket) -> Self {
        Self {
            raw: socket.as_raw_socket() as i64,
        }
    }

    #[cfg(windows)]
    fn from_udp_socket(socket: &UdpSocket) -> Self {
        Self {
            raw: socket.as_raw_socket() as i64,
        }
    }

    #[cfg(windows)]
    fn from_std_udp_socket(socket: &StdUdpSocket) -> Self {
        Self {
            raw: socket.as_raw_socket() as i64,
        }
    }
}

pub trait SocketProtector: Send + Sync {
    fn protect(&self, socket: SocketHandle) -> io::Result<()>;

    /// Whether TCP sockets ask for Multipath TCP, as Go's
    /// `Dialer.SetMultipathTCP(true)` does for `sockopt.tcpMptcp`.
    fn multipath_tcp(&self) -> bool {
        false
    }

    /// Whether this protector already configures or explicitly disables
    /// OS-level TCP keepalive on TCP sockets passed to [`Self::protect`].
    fn manages_tcp_keepalive(&self) -> bool {
        false
    }
}

#[async_trait]
pub trait PreparedRealityTlsConnection: Send {
    /// Completes the one-shot REALITY handshake over an already connected TCP stream.
    async fn complete(
        self: Box<Self>,
        tcp_stream: TcpStream,
    ) -> Result<BoxedTransportStream, TransportError>;

    /// Optional one-shot record transform. Legacy engines fail explicitly.
    async fn complete_fragmented(
        self: Box<Self>,
        _tcp_stream: TcpStream,
        _fragment: Arc<TcpFragmentConfig>,
    ) -> Result<BoxedTransportStream, TransportError> {
        Err(TransportError::UnsupportedConnectorConfig(
            "REALITY tlshello fragmentation",
        ))
    }

    /// Completes the handshake over a carrier that TCP masks already wrap,
    /// such as `sudoku`. Legacy engines fail explicitly.
    async fn complete_over_stream(
        self: Box<Self>,
        _stream: BoxedTransportStream,
    ) -> Result<BoxedTransportStream, TransportError> {
        Err(TransportError::UnsupportedConnectorConfig(
            "REALITY over a masked carrier",
        ))
    }
}

#[async_trait]
pub trait RealityTlsEngine: Send + Sync {
    async fn connect(
        &self,
        config: &RealityClientConfig,
        target: &Target,
    ) -> Result<BoxedTransportStream, TransportError>;

    /// Connects one already resolved socket candidate.
    ///
    /// Engines that need IPv6 scope or flow metadata can override this method.
    /// The compatibility default maps the address into the legacy [`Target`]
    /// representation, which cannot carry those two IPv6 fields.
    async fn connect_socket_addr(
        &self,
        config: &RealityClientConfig,
        original_target: &Target,
        candidate: SocketAddr,
    ) -> Result<BoxedTransportStream, TransportError> {
        self.connect(
            config,
            &Target::new(
                TargetAddr::Ip(candidate.ip()),
                candidate.port(),
                original_target.network,
            ),
        )
        .await
    }

    /// Prepares a one-shot REALITY handshake for a caller-managed TCP connection.
    ///
    /// The default keeps existing third-party engines source-compatible. Returning
    /// `None` means that the engine cannot accept a preconnected stream, so callers
    /// must use [`RealityTlsEngine::connect`] with a single target.
    fn prepare_preconnected(
        &self,
        _config: &RealityClientConfig,
        _target: &Target,
    ) -> Result<Option<Box<dyn PreparedRealityTlsConnection>>, TransportError> {
        Ok(None)
    }
}

#[async_trait]
pub trait TransportConnector: Send + Sync {
    async fn connect(&self, target: &Target) -> Result<BoxedTransportStream, TransportError>;

    fn describe_target(&self, target: &Target) -> String {
        match &target.addr {
            TargetAddr::Ip(ip) => format!("{ip}:{}", target.port),
            TargetAddr::Domain(domain) => format!("{domain}:{}", target.port),
        }
    }
}

pub struct TcpConnector {
    config: ConnectorConfig,
    socket_protector: Option<Arc<dyn SocketProtector>>,
}

impl fmt::Debug for TcpConnector {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TcpConnector")
            .field("config", &self.config)
            .field("socket_protector", &self.socket_protector.is_some())
            .finish()
    }
}

impl Clone for TcpConnector {
    fn clone(&self) -> Self {
        Self {
            config: self.config.clone(),
            socket_protector: self.socket_protector.clone(),
        }
    }
}

impl TcpConnector {
    pub fn new(config: ConnectorConfig) -> Self {
        Self {
            config,
            socket_protector: None,
        }
    }

    pub fn with_socket_protector(mut self, protector: Arc<dyn SocketProtector>) -> Self {
        self.socket_protector = Some(protector);
        self
    }
}

#[async_trait]
impl TransportConnector for TcpConnector {
    async fn connect(&self, target: &Target) -> Result<BoxedTransportStream, TransportError> {
        match &self.config {
            ConnectorConfig::Tcp => {}
            ConnectorConfig::Tls(_) => {
                return Err(TransportError::UnsupportedConnectorConfig("tls"));
            }
            ConnectorConfig::Reality(_) => {
                return Err(TransportError::UnsupportedConnectorConfig("reality"));
            }
        }

        let stream = connect_tcp_target(target, self.socket_protector.as_deref()).await?;
        Ok(Box::new(stream))
    }
}

pub async fn connect_tcp_target(
    target: &Target,
    socket_protector: Option<&dyn SocketProtector>,
) -> Result<TcpStream, TransportError> {
    let addr = match &target.addr {
        TargetAddr::Ip(ip) => SocketAddr::new(*ip, target.port),
        TargetAddr::Domain(domain) => return Err(TransportError::NeedsDns(domain.clone())),
    };

    connect_tcp_stream(addr, socket_protector).await
}

pub async fn connect_tcp_stream(
    addr: SocketAddr,
    socket_protector: Option<&dyn SocketProtector>,
) -> Result<TcpStream, TransportError> {
    let addr = canonicalize_socket_addr(addr);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(protector) = socket_protector.filter(|protector| protector.multipath_tcp()) {
        // Go's `dialMPTCP` dials plain TCP after any Multipath TCP failure.
        if let Ok(stream) = connect_multipath_tcp_stream(addr, protector).await {
            return Ok(stream);
        }
    }
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()
    } else {
        TcpSocket::new_v6()
    }
    .map_err(TransportError::Tcp)?;

    if let Some(socket_protector) = socket_protector {
        socket_protector
            .protect(SocketHandle::from_tcp_socket(&socket))
            .map_err(TransportError::SocketProtection)?;
    }

    #[cfg(windows)]
    {
        // Best-effort Win32 SIO_TCP_INITIAL_RTO (300 ms / 3 SYN retransmissions)
        // applied before connect() so a dropped first SYN recovers in < 1s
        // instead of Windows' 5-21s exponential backoff.
        let _ = socket_options::apply_windows_tcp_initial_rto(&socket);
    }

    let stream = socket.connect(addr).await.map_err(TransportError::Tcp)?;

    // The relay carries many latency-sensitive small frames (VLESS headers,
    // Vision blocks, TLS records); Nagle would delay them behind ACKs.
    stream.set_nodelay(true).map_err(TransportError::Tcp)?;
    // Apply conservative OS-level TCP keepalive (30s idle / 10s interval)
    // unless a `SocketOptionsProtector` already applied explicit settings
    // (including an explicit negative disable).
    if !socket_protector.is_some_and(SocketProtector::manages_tcp_keepalive) {
        socket_options::apply_default_tcp_keepalive(&stream);
    }
    Ok(stream)
}

/// Opens a protected Multipath TCP socket to `addr`.
#[cfg(any(target_os = "linux", target_os = "android"))]
async fn connect_multipath_tcp_stream(
    addr: SocketAddr,
    socket_protector: &dyn SocketProtector,
) -> io::Result<TcpStream> {
    const IPPROTO_MPTCP: i32 = 262;
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::STREAM,
        Some(socket2::Protocol::from(IPPROTO_MPTCP)),
    )?;
    socket.set_nonblocking(true)?;
    let socket = TcpSocket::from_std_stream(std::net::TcpStream::from(socket));
    socket_protector.protect(SocketHandle::from_tcp_socket(&socket))?;
    let stream = socket.connect(addr).await?;
    stream.set_nodelay(true)?;
    if !socket_protector.manages_tcp_keepalive() {
        socket_options::apply_default_tcp_keepalive(&stream);
    }
    Ok(stream)
}

/// Maximum number of entries retained in the fast-address cache.
const FAST_ADDR_CACHE_MAX_ENTRIES: usize = 128;
/// TTL for cached fast outbound socket addresses (5 minutes).
const FAST_ADDR_CACHE_TTL: Duration = Duration::from_secs(5 * 60);

#[derive(Debug, Default)]
struct FastAddrCacheState {
    entries: HashMap<SocketAddr, (Instant, u64)>,
    next_seq: u64,
}

/// Bounded in-memory cache of recently-fast outbound TCP addresses used by
/// Happy Eyeballs (RFC 8305) to prioritize known-good addresses ahead of
/// slower or unreachable candidates.
#[derive(Debug, Default)]
struct FastAddrCache {
    state: Mutex<FastAddrCacheState>,
}

impl FastAddrCache {
    fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, FastAddrCacheState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn record_at(&self, addr: SocketAddr, now: Instant) {
        let addr = canonicalize_socket_addr(addr);
        let mut state = self.lock();
        state.entries.retain(|_, (recorded, _)| {
            now.saturating_duration_since(*recorded) < FAST_ADDR_CACHE_TTL
        });
        if !state.entries.contains_key(&addr) && state.entries.len() >= FAST_ADDR_CACHE_MAX_ENTRIES
        {
            if let Some(evict_addr) = state
                .entries
                .iter()
                .min_by_key(|(_, (recorded, seq))| (*recorded, *seq))
                .map(|(addr, _)| *addr)
            {
                state.entries.remove(&evict_addr);
            }
        }
        state.next_seq = state.next_seq.wrapping_add(1);
        let seq = state.next_seq;
        state.entries.insert(addr, (now, seq));
    }

    fn evict(&self, addr: SocketAddr) {
        let addr = canonicalize_socket_addr(addr);
        self.lock().entries.remove(&addr);
    }

    fn evict_all(&self, candidates: &[SocketAddr]) {
        let mut state = self.lock();
        for candidate in candidates {
            state.entries.remove(&canonicalize_socket_addr(*candidate));
        }
    }

    fn prepare_candidates_at(
        &self,
        candidates: &[SocketAddr],
        config: &HappyEyeballsConfig,
        now: Instant,
    ) -> (Vec<SocketAddr>, HappyEyeballsConfig, Option<SocketAddr>) {
        let mut canonical: Vec<SocketAddr> = candidates
            .iter()
            .map(|candidate| canonicalize_socket_addr(*candidate))
            .collect();

        let cached_winner = {
            let mut state = self.lock();
            state.entries.retain(|_, (recorded, _)| {
                now.saturating_duration_since(*recorded) < FAST_ADDR_CACHE_TTL
            });
            canonical
                .iter()
                .filter_map(|addr| {
                    state
                        .entries
                        .get(addr)
                        .map(|(recorded, seq)| (*addr, *recorded, *seq))
                })
                .max_by_key(|(_, recorded, seq)| (*recorded, *seq))
                .map(|(addr, _, _)| addr)
        };

        let Some(winner) = cached_winner else {
            return (canonical, *config, None);
        };

        if let Some(pos) = canonical.iter().position(|addr| *addr == winner) {
            canonical.remove(pos);
            canonical.insert(0, winner);
        }
        let mut effective = *config;
        effective.prioritize_ipv6 = winner.is_ipv6();
        (canonical, effective, Some(winner))
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.lock().entries.len()
    }
}

fn fast_addr_cache() -> &'static FastAddrCache {
    static CACHE: OnceLock<FastAddrCache> = OnceLock::new();
    CACHE.get_or_init(FastAddrCache::new)
}

/// Connects to the first successful raw TCP candidate using RFC 8305 Happy
/// Eyeballs (staggered concurrent attempts with IPv6/IPv4 interleaving) backed
/// by a bounded fast-address cache (`<= 128` entries, 5-minute TTL).
///
/// Recently-fast addresses are prioritized on subsequent dials; losing connect
/// futures are dropped immediately once the first socket connects.
pub async fn connect_tcp_happy_eyeballs(
    candidates: &[SocketAddr],
    socket_protector: Option<&dyn SocketProtector>,
    config: &HappyEyeballsConfig,
) -> Result<TcpStream, TransportError> {
    connect_tcp_happy_eyeballs_with_cache(candidates, socket_protector, config, fast_addr_cache())
        .await
}

/// Connects to resolved TCP candidates using default RFC 8305 Happy Eyeballs
/// (`250ms` stagger delay, IPv6/IPv4 interleaving, bounded concurrency of 4)
/// and the bounded fast-address cache.
pub async fn connect_tcp_candidates(
    candidates: &[SocketAddr],
    socket_protector: Option<&dyn SocketProtector>,
) -> Result<TcpStream, TransportError> {
    let config = HappyEyeballsConfig::rfc8305();
    connect_tcp_happy_eyeballs(candidates, socket_protector, &config).await
}

async fn connect_tcp_happy_eyeballs_with_cache(
    candidates: &[SocketAddr],
    socket_protector: Option<&dyn SocketProtector>,
    config: &HappyEyeballsConfig,
    cache: &FastAddrCache,
) -> Result<TcpStream, TransportError> {
    let now = Instant::now();
    let (reordered, effective_config, cached_winner) =
        cache.prepare_candidates_at(candidates, config, now);
    let result =
        happy_eyeballs::connect_tcp_happy_eyeballs(&reordered, socket_protector, &effective_config)
            .await;
    match result {
        Ok(stream) => {
            if let Ok(peer) = stream.peer_addr() {
                let winner = canonicalize_socket_addr(peer);
                if let Some(prior) = cached_winner {
                    if prior != winner {
                        cache.evict(prior);
                    }
                }
                cache.record_at(winner, Instant::now());
            }
            Ok(stream)
        }
        Err(error) => {
            cache.evict_all(&reordered);
            Err(error)
        }
    }
}

pub(crate) fn canonicalize_socket_addr(addr: SocketAddr) -> SocketAddr {
    let SocketAddr::V6(ipv6) = addr else {
        return addr;
    };
    match ipv6.ip().to_ipv4_mapped() {
        Some(ipv4) => SocketAddr::V4(SocketAddrV4::new(ipv4, ipv6.port())),
        None => addr,
    }
}

/// Protect a bound UDP socket before async registration or any network I/O.
pub fn protect_std_udp_socket(
    socket: &StdUdpSocket,
    socket_protector: Option<&dyn SocketProtector>,
) -> Result<(), TransportError> {
    if let Some(protector) = socket_protector {
        protector
            .protect(SocketHandle::from_std_udp_socket(socket))
            .map_err(TransportError::SocketProtection)?;
    }
    Ok(())
}

pub fn protect_udp_socket(
    socket: &UdpSocket,
    socket_protector: Option<&dyn SocketProtector>,
) -> Result<(), TransportError> {
    if let Some(protector) = socket_protector {
        protector
            .protect(SocketHandle::from_udp_socket(socket))
            .map_err(TransportError::SocketProtection)?;
    }

    Ok(())
}

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

mod warm_carrier {
    use std::collections::VecDeque;
    use std::net::SocketAddr;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, MutexGuard, Weak};
    use std::task::{Context, Poll, Waker};
    use std::time::{Duration, Instant};

    use async_trait::async_trait;
    use tokio::io::ReadBuf;
    use tokio::task::AbortHandle;
    use xray_routing::Target;

    use crate::{
        canonicalize_socket_addr, BoxedTransportStream, ConnectorConfig, DnsLookup, DnsResolver,
        HappyEyeballsConfig, RealityClientConfig, RealityTlsEngine, ResolvedTcpConnector,
        SocketProtector, TransportDialer, TransportError,
    };

    /// Maximum number of idle pre-warmed transport carriers kept per compiled outbound.
    pub const DEFAULT_MAX_WARM_CARRIERS: usize = 2;
    /// Maximum age of an idle pre-warmed transport carrier before expiry.
    pub const DEFAULT_WARM_CARRIER_TTL: Duration = Duration::from_secs(45);

    fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
        mutex
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Probes whether an idle outer carrier (TCP or handshaken TLS/REALITY) is
    /// still open without consuming any application payload bytes.
    ///
    /// Returns `true` only when a non-blocking read reports `Poll::Pending`
    /// (alive, zero bytes read). Clean EOF, transport errors, or unexpected
    /// early application bytes before a protocol header has been sent mark the
    /// carrier unhealthy so it is discarded.
    pub fn probe_warm_stream_alive(stream: &mut BoxedTransportStream) -> bool {
        let mut byte = [0u8; 1];
        let mut buf = ReadBuf::new(&mut byte);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        matches!(
            Pin::new(&mut **stream).poll_read(&mut cx, &mut buf),
            Poll::Pending
        )
    }

    #[derive(Clone)]
    struct WarmCarrierScope {
        protector: Option<Weak<dyn SocketProtector>>,
        network_id: u64,
        network_generation: u64,
        candidates: Vec<SocketAddr>,
    }

    impl WarmCarrierScope {
        fn capture(dialer: &TransportDialer, candidates: &[SocketAddr]) -> Self {
            Self {
                protector: dialer
                    .socket_protector_arc()
                    .map(|arc| Arc::downgrade(&arc)),
                network_id: dialer.network_changes().id(),
                network_generation: dialer.network_changes().generation(),
                candidates: candidates
                    .iter()
                    .map(|addr| canonicalize_socket_addr(*addr))
                    .collect(),
            }
        }

        fn matches(&self, other: &Self) -> bool {
            if self.network_id != other.network_id
                || self.network_generation != other.network_generation
                || self.candidates != other.candidates
            {
                return false;
            }
            match (&self.protector, &other.protector) {
                (None, None) => true,
                (Some(left), Some(right)) => left.upgrade().is_some() && Weak::ptr_eq(left, right),
                _ => false,
            }
        }
    }

    struct WarmCarrier {
        stream: BoxedTransportStream,
        created_at: Instant,
        scope: WarmCarrierScope,
    }

    #[derive(Clone)]
    enum ReplenishSpec {
        Tcp {
            base_dialer: TransportDialer,
            target: Target,
            candidates: Vec<SocketAddr>,
            happy_eyeballs: Option<HappyEyeballsConfig>,
            scope: WarmCarrierScope,
        },
        Reality {
            base_dialer: TransportDialer,
            config: RealityClientConfig,
            target: Target,
            candidates: Vec<SocketAddr>,
            scope: WarmCarrierScope,
        },
    }

    impl ReplenishSpec {
        fn scope(&self) -> &WarmCarrierScope {
            match self {
                Self::Tcp { scope, .. } | Self::Reality { scope, .. } => scope,
            }
        }

        async fn dial(&self) -> Result<BoxedTransportStream, TransportError> {
            match self {
                Self::Tcp {
                    base_dialer,
                    target,
                    candidates,
                    happy_eyeballs,
                    ..
                } => {
                    base_dialer
                        .connect_resolved(
                            &ConnectorConfig::Tcp,
                            target,
                            candidates,
                            happy_eyeballs.as_ref(),
                        )
                        .await
                }
                Self::Reality {
                    base_dialer,
                    config,
                    target,
                    candidates,
                    ..
                } => {
                    base_dialer
                        .connect_resolved(
                            &ConnectorConfig::Reality(config.clone()),
                            target,
                            candidates,
                            None,
                        )
                        .await
                }
            }
        }
    }

    struct WarmCarrierPoolInner {
        max_carriers: usize,
        ttl: Duration,
        carriers: Mutex<VecDeque<WarmCarrier>>,
        last_spec: Mutex<Option<ReplenishSpec>>,
        activated: AtomicBool,
        replenishing: AtomicBool,
        closed: AtomicBool,
        in_flight_abort: Mutex<Option<AbortHandle>>,
        warm_hits: AtomicUsize,
        cold_dials: AtomicUsize,
    }

    struct ReplenishGuard {
        inner: Arc<WarmCarrierPoolInner>,
    }

    impl Drop for ReplenishGuard {
        fn drop(&mut self) {
            let _ = lock_unpoisoned(&self.inner.in_flight_abort).take();
            self.inner.replenishing.store(false, Ordering::Release);
        }
    }

    impl WarmCarrierPoolInner {
        fn close(&self) {
            self.closed.store(true, Ordering::Release);
            if let Some(handle) = lock_unpoisoned(&self.in_flight_abort).take() {
                handle.abort();
            }
            let dropped: Vec<WarmCarrier> = lock_unpoisoned(&self.carriers).drain(..).collect();
            drop(dropped);
            *lock_unpoisoned(&self.last_spec) = None;
        }

        fn record_spec(&self, spec: ReplenishSpec) {
            if self.closed.load(Ordering::Acquire) {
                return;
            }
            let scope_changed = {
                let mut last = lock_unpoisoned(&self.last_spec);
                let changed = last
                    .as_ref()
                    .is_some_and(|prev| !prev.scope().matches(spec.scope()));
                *last = Some(spec);
                changed
            };
            if scope_changed {
                if let Some(handle) = lock_unpoisoned(&self.in_flight_abort).take() {
                    handle.abort();
                }
                let dropped: Vec<WarmCarrier> = lock_unpoisoned(&self.carriers).drain(..).collect();
                drop(dropped);
            }
        }

        fn pop_live_warm(&self, scope: &WarmCarrierScope) -> Option<BoxedTransportStream> {
            if self.closed.load(Ordering::Acquire) || self.max_carriers == 0 {
                return None;
            }
            loop {
                let mut discarded = Vec::new();
                let popped = {
                    let mut carriers = lock_unpoisoned(&self.carriers);
                    if carriers.iter().any(|entry| !entry.scope.matches(scope)) {
                        discarded.extend(carriers.drain(..));
                        None
                    } else {
                        let now = Instant::now();
                        let mut found = None;
                        while let Some(entry) = carriers.pop_back() {
                            if now.saturating_duration_since(entry.created_at) < self.ttl {
                                found = Some(entry);
                                break;
                            }
                            discarded.push(entry);
                        }
                        while let Some(front) = carriers.front() {
                            if now.saturating_duration_since(front.created_at) >= self.ttl {
                                if let Some(expired) = carriers.pop_front() {
                                    discarded.push(expired);
                                }
                            } else {
                                break;
                            }
                        }
                        found
                    }
                };
                drop(discarded);

                let mut entry = popped?;
                if probe_warm_stream_alive(&mut entry.stream) {
                    self.warm_hits.fetch_add(1, Ordering::Relaxed);
                    return Some(entry.stream);
                }
                drop(entry);
            }
        }

        fn live_unexpired_count(&self, scope: &WarmCarrierScope) -> usize {
            let now = Instant::now();
            let mut discarded = Vec::new();
            let count = {
                let mut carriers = lock_unpoisoned(&self.carriers);
                if carriers.iter().any(|entry| !entry.scope.matches(scope)) {
                    discarded.extend(carriers.drain(..));
                    0
                } else {
                    while let Some(front) = carriers.front() {
                        if now.saturating_duration_since(front.created_at) >= self.ttl {
                            if let Some(expired) = carriers.pop_front() {
                                discarded.push(expired);
                            }
                        } else {
                            break;
                        }
                    }
                    carriers.len()
                }
            };
            drop(discarded);
            count
        }

        fn maybe_spawn_replenish(self: &Arc<Self>) -> bool {
            if self.max_carriers == 0
                || self.closed.load(Ordering::Acquire)
                || !self.activated.load(Ordering::Acquire)
            {
                return false;
            }
            let Some(spec) = lock_unpoisoned(&self.last_spec).clone() else {
                return false;
            };
            if self.live_unexpired_count(spec.scope()) >= self.max_carriers {
                return false;
            }
            let Ok(handle) = tokio::runtime::Handle::try_current() else {
                return false;
            };
            if self
                .replenishing
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return false;
            }
            let mut abort_slot = lock_unpoisoned(&self.in_flight_abort);
            if self.closed.load(Ordering::Acquire) {
                self.replenishing.store(false, Ordering::Release);
                return false;
            }
            let inner = Arc::clone(self);
            let task = handle.spawn(async move {
                let _guard = ReplenishGuard {
                    inner: Arc::clone(&inner),
                };
                for _ in 0..inner.max_carriers {
                    if inner.closed.load(Ordering::Acquire) {
                        return;
                    }
                    let Some(spec) = lock_unpoisoned(&inner.last_spec).clone() else {
                        return;
                    };
                    if inner.live_unexpired_count(spec.scope()) >= inner.max_carriers {
                        return;
                    }
                    let Ok(stream) = spec.dial().await else {
                        // Stop replenishing on dial failure; wait for a future real flow.
                        return;
                    };
                    if inner.closed.load(Ordering::Acquire) {
                        drop(stream);
                        return;
                    }
                    let scope_still_current = lock_unpoisoned(&inner.last_spec)
                        .as_ref()
                        .is_some_and(|current| current.scope().matches(spec.scope()));
                    if !scope_still_current {
                        drop(stream);
                        return;
                    }
                    let mut dropped = None;
                    {
                        let mut carriers = lock_unpoisoned(&inner.carriers);
                        if inner.closed.load(Ordering::Acquire)
                            || carriers.len() >= inner.max_carriers
                        {
                            dropped = Some(stream);
                        } else {
                            carriers.push_back(WarmCarrier {
                                stream,
                                created_at: Instant::now(),
                                scope: spec.scope().clone(),
                            });
                        }
                    }
                    drop(dropped);
                }
            });
            *abort_slot = Some(task.abort_handle());
            true
        }
    }

    /// Bounded, lazily-activated pre-warm carrier pool for standalone raw
    /// TCP / TLS / REALITY outbounds.
    ///
    /// Dropping this handle immediately cancels any in-flight warm dial task
    /// and closes every pooled carrier socket so proxy switches, disconnects,
    /// and config reloads leak zero tasks and zero sockets.
    pub struct WarmCarrierPool {
        inner: Arc<WarmCarrierPoolInner>,
    }

    impl std::fmt::Debug for WarmCarrierPool {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("WarmCarrierPool")
                .field("max_carriers", &self.inner.max_carriers)
                .field("ttl", &self.inner.ttl)
                .field("activated", &self.inner.activated.load(Ordering::Relaxed))
                .field("warm_count", &self.warm_count())
                .finish()
        }
    }

    impl Default for WarmCarrierPool {
        fn default() -> Self {
            Self::new()
        }
    }

    impl WarmCarrierPool {
        pub fn new() -> Self {
            Self::with_config(DEFAULT_MAX_WARM_CARRIERS, DEFAULT_WARM_CARRIER_TTL)
        }

        pub fn with_config(max_carriers: usize, ttl: Duration) -> Self {
            Self {
                inner: Arc::new(WarmCarrierPoolInner {
                    max_carriers,
                    ttl,
                    carriers: Mutex::new(VecDeque::with_capacity(max_carriers)),
                    last_spec: Mutex::new(None),
                    activated: AtomicBool::new(false),
                    replenishing: AtomicBool::new(false),
                    closed: AtomicBool::new(false),
                    in_flight_abort: Mutex::new(None),
                    warm_hits: AtomicUsize::new(0),
                    cold_dials: AtomicUsize::new(0),
                }),
            }
        }

        /// Returns a derived dialer backed by this pool for raw TCP / TLS
        /// carriers without mutating `base_dialer`.
        pub fn dialer_for_tcp(&self, base_dialer: &TransportDialer) -> TransportDialer {
            let connector = Arc::new(PreWarmTcpConnector {
                pool: Arc::clone(&self.inner),
                base_dialer: base_dialer.clone().without_resolved_tcp_connector(),
            });
            base_dialer.clone().with_resolved_tcp_connector(connector)
        }

        /// Returns a derived dialer backed by this pool for standalone REALITY
        /// carriers, preserving multi-address Happy Eyeballs via `candidates`.
        pub fn dialer_for_reality(
            &self,
            base_dialer: &TransportDialer,
            candidates: Arc<Mutex<Vec<SocketAddr>>>,
        ) -> TransportDialer {
            let engine = Arc::new(PreWarmRealityEngine {
                pool: Arc::clone(&self.inner),
                base_dialer: base_dialer.clone(),
                candidates,
            });
            base_dialer.clone().with_reality_engine(engine)
        }

        /// Lazily activates background pre-warming after a real flow succeeds
        /// and triggers at most one bounded background replenish task.
        pub fn on_flow_succeeded(&self) {
            if self.inner.closed.load(Ordering::Acquire) {
                return;
            }
            self.inner.activated.store(true, Ordering::Release);
            self.inner.maybe_spawn_replenish();
        }

        /// Immediately cancels any in-flight warm dial task and drops all
        /// pooled carriers.
        pub fn close(&self) {
            self.inner.close();
        }

        pub fn is_activated(&self) -> bool {
            self.inner.activated.load(Ordering::Acquire)
        }

        pub fn warm_count(&self) -> usize {
            lock_unpoisoned(&self.inner.carriers).len()
        }

        pub fn warm_hits(&self) -> usize {
            self.inner.warm_hits.load(Ordering::Relaxed)
        }

        pub fn cold_dials(&self) -> usize {
            self.inner.cold_dials.load(Ordering::Relaxed)
        }

        pub fn is_replenishing(&self) -> bool {
            self.inner.replenishing.load(Ordering::Acquire)
        }

        pub fn in_flight_abort_handle(&self) -> Option<AbortHandle> {
            lock_unpoisoned(&self.inner.in_flight_abort).clone()
        }
    }

    impl Drop for WarmCarrierPool {
        fn drop(&mut self) {
            self.inner.close();
        }
    }

    struct PreWarmTcpConnector {
        pool: Arc<WarmCarrierPoolInner>,
        base_dialer: TransportDialer,
    }

    #[async_trait]
    impl ResolvedTcpConnector for PreWarmTcpConnector {
        async fn connect_resolved(
            &self,
            original_target: &Target,
            candidates: &[SocketAddr],
            happy_eyeballs: Option<&HappyEyeballsConfig>,
        ) -> Result<BoxedTransportStream, TransportError> {
            let scope = WarmCarrierScope::capture(&self.base_dialer, candidates);
            let spec = ReplenishSpec::Tcp {
                base_dialer: self.base_dialer.clone(),
                target: original_target.clone(),
                candidates: candidates.to_vec(),
                happy_eyeballs: happy_eyeballs.copied(),
                scope: scope.clone(),
            };
            self.pool.record_spec(spec.clone());
            if let Some(stream) = self.pool.pop_live_warm(&scope) {
                return Ok(stream);
            }
            self.pool.cold_dials.fetch_add(1, Ordering::Relaxed);
            spec.dial().await
        }
    }

    struct PreWarmRealityEngine {
        pool: Arc<WarmCarrierPoolInner>,
        base_dialer: TransportDialer,
        candidates: Arc<Mutex<Vec<SocketAddr>>>,
    }

    #[async_trait]
    impl RealityTlsEngine for PreWarmRealityEngine {
        async fn connect(
            &self,
            config: &RealityClientConfig,
            target: &Target,
        ) -> Result<BoxedTransportStream, TransportError> {
            self.base_dialer
                .connect(&ConnectorConfig::Reality(config.clone()), target)
                .await
        }

        async fn connect_socket_addr(
            &self,
            config: &RealityClientConfig,
            original_target: &Target,
            candidate: SocketAddr,
        ) -> Result<BoxedTransportStream, TransportError> {
            let recorded = lock_unpoisoned(&self.candidates).clone();
            let candidates = if recorded.is_empty() {
                vec![candidate]
            } else {
                recorded
            };
            let scope = WarmCarrierScope::capture(&self.base_dialer, &candidates);
            let spec = ReplenishSpec::Reality {
                base_dialer: self.base_dialer.clone(),
                config: config.clone(),
                target: original_target.clone(),
                candidates,
                scope: scope.clone(),
            };
            self.pool.record_spec(spec.clone());
            if let Some(stream) = self.pool.pop_live_warm(&scope) {
                return Ok(stream);
            }
            self.pool.cold_dials.fetch_add(1, Ordering::Relaxed);
            spec.dial().await
        }
    }

    /// Pass-through [`DnsResolver`] wrapper that captures the resolved server
    /// candidates for [`WarmCarrierPool::dialer_for_reality`] without issuing
    /// duplicate DNS queries.
    pub struct RecordingDnsResolver<'a> {
        inner: &'a dyn DnsResolver,
        recorded: Arc<Mutex<Vec<SocketAddr>>>,
    }

    impl<'a> RecordingDnsResolver<'a> {
        pub fn new(inner: &'a dyn DnsResolver) -> (Self, Arc<Mutex<Vec<SocketAddr>>>) {
            let recorded = Arc::new(Mutex::new(Vec::new()));
            (
                Self {
                    inner,
                    recorded: Arc::clone(&recorded),
                },
                recorded,
            )
        }
    }

    #[async_trait]
    impl DnsResolver for RecordingDnsResolver<'_> {
        async fn resolve(&self, domain: &str, port: u16) -> Result<SocketAddr, TransportError> {
            let addr = self.inner.resolve(domain, port).await?;
            *lock_unpoisoned(&self.recorded) = vec![addr];
            Ok(addr)
        }

        async fn resolve_all(&self, domain: &str, port: u16) -> Result<DnsLookup, TransportError> {
            let lookup = self.inner.resolve_all(domain, port).await?;
            *lock_unpoisoned(&self.recorded) = lookup.socket_addrs().to_vec();
            Ok(lookup)
        }
    }
}

pub use warm_carrier::{
    probe_warm_stream_alive, RecordingDnsResolver, WarmCarrierPool, DEFAULT_MAX_WARM_CARRIERS,
    DEFAULT_WARM_CARRIER_TTL,
};

mod udp_mask;
pub use udp_mask::MaskedUdpSocket;
pub mod udp_noise;

#[cfg(test)]
mod tcp_dial_tests {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn fast_addr_cache_bounds_entries_expires_ttl_and_prioritizes_winner() {
        let cache = FastAddrCache::new();
        let base = Instant::now();

        for idx in 0..200u16 {
            let addr = SocketAddr::from((
                Ipv4Addr::new(10, 0, (idx / 256) as u8, (idx % 256) as u8),
                443,
            ));
            cache.record_at(addr, base + Duration::from_millis(u64::from(idx)));
        }
        assert_eq!(cache.len(), FAST_ADDR_CACHE_MAX_ENTRIES);

        let v6_slow = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 443));
        let v4_fast = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 7), 443));
        let v4_other = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 8), 443));
        let rfc = HappyEyeballsConfig::rfc8305();

        // Cold cache preserves RFC 8305 IPv6-first preference.
        let (ordered, effective, cached) = cache.prepare_candidates_at(
            &[v4_other, v4_fast, v6_slow],
            &rfc,
            base + Duration::from_secs(1),
        );
        assert!(cached.is_none());
        assert!(effective.prioritize_ipv6);
        assert_eq!(
            effective.order_candidates(&ordered),
            [v6_slow, v4_other, v4_fast]
        );

        // Recording IPv4 winner promotes it to index 0 ahead of IPv6.
        let recorded_at = base + Duration::from_secs(2);
        cache.record_at(v4_fast, recorded_at);
        let (ordered, effective, cached) = cache.prepare_candidates_at(
            &[v4_other, v4_fast, v6_slow],
            &rfc,
            recorded_at + Duration::from_secs(30),
        );
        assert_eq!(cached, Some(v4_fast));
        assert!(!effective.prioritize_ipv6);
        assert_eq!(
            effective.order_candidates(&ordered),
            [v4_fast, v6_slow, v4_other]
        );

        // Past the 5-minute TTL the entry expires and RFC 8305 IPv6 preference returns.
        let expired_at = recorded_at + FAST_ADDR_CACHE_TTL + Duration::from_secs(1);
        let (ordered, effective, cached) =
            cache.prepare_candidates_at(&[v4_other, v4_fast, v6_slow], &rfc, expired_at);
        assert!(cached.is_none());
        assert!(effective.prioritize_ipv6);
        assert_eq!(
            effective.order_candidates(&ordered),
            [v6_slow, v4_other, v4_fast]
        );
    }

    struct CountingProtector(AtomicUsize);

    impl SocketProtector for CountingProtector {
        fn protect(&self, _socket: SocketHandle) -> io::Result<()> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[tokio::test]
    async fn happy_eyeballs_beats_unreachable_first_candidate_and_caches_fast_loopback() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind loopback listener");
        let fast_addr = listener.local_addr().unwrap();

        // Reserve a closed localhost port (on Windows a SYN to a closed loopback
        // port stalls ~1-2s before ECONNREFUSED; Happy Eyeballs staggers the
        // second candidate after 250ms instead of waiting serially).
        let closed = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("reserve closed port");
        let slow_or_closed = closed.local_addr().unwrap();
        drop(closed);

        let accept_task = tokio::spawn(async move {
            let mut accepted = Vec::new();
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.expect("accept connection");
                accepted.push(stream);
            }
            accepted
        });

        let cache = FastAddrCache::new();
        let protector = CountingProtector(AtomicUsize::new(0));
        let config = HappyEyeballsConfig::rfc8305();
        let candidates = [slow_or_closed, fast_addr];

        // Dial 1 (cold cache): tries slow_or_closed first, staggers fast_addr at 250ms,
        // wins quickly and records fast_addr in the cache.
        let started = Instant::now();
        let stream1 =
            connect_tcp_happy_eyeballs_with_cache(&candidates, Some(&protector), &config, &cache)
                .await
                .expect("first happy eyeballs dial succeeds");
        let elapsed1 = started.elapsed();
        assert_eq!(stream1.peer_addr().unwrap(), fast_addr);
        assert!(
            elapsed1 < Duration::from_millis(900),
            "Happy Eyeballs should beat multi-second sequential timeout (took {elapsed1:?})"
        );
        assert_eq!(cache.len(), 1);

        // Dial 2 (warm cache): fast_addr is prioritized first at t=0ms with a single socket.
        let calls_before_second = protector.0.load(Ordering::SeqCst);
        let started2 = Instant::now();
        let stream2 =
            connect_tcp_happy_eyeballs_with_cache(&candidates, Some(&protector), &config, &cache)
                .await
                .expect("cached fast-addr dial succeeds");
        let elapsed2 = started2.elapsed();
        assert_eq!(stream2.peer_addr().unwrap(), fast_addr);
        assert_eq!(
            protector.0.load(Ordering::SeqCst) - calls_before_second,
            1,
            "warm fast-address cache must dial the cached address first without starting the slow candidate"
        );
        assert!(
            elapsed2 < HAPPY_EYEBALLS_DELAY,
            "cached fast-address dial should complete well before the 250ms stagger (took {elapsed2:?})"
        );

        drop((stream1, stream2));
        let _ = accept_task.await.unwrap();
    }

    #[tokio::test]
    async fn connect_tcp_stream_enables_default_keepalive_and_respects_explicit_disable() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind loopback listener");
        let addr = listener.local_addr().unwrap();

        let accept_task = tokio::spawn(async move {
            let mut accepted = Vec::new();
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.expect("accept");
                accepted.push(stream);
            }
            accepted
        });

        // Default outbound TCP stream enables OS-level TCP keepalive.
        let default_stream = connect_tcp_stream(addr, None)
            .await
            .expect("default TCP connect");
        assert!(
            socket2::SockRef::from(&default_stream).keepalive().unwrap(),
            "outbound TCP stream without SocketOptions must enable OS TCP keepalive"
        );

        // Explicit negative keepalive via SocketOptionsProtector disables keepalive.
        let disabled = SocketOptionsProtector::new(
            None,
            Arc::new(SocketOptions {
                tcp_keep_alive_idle: -1,
                ..SocketOptions::default()
            }),
            None,
        );
        let disabled_stream = connect_tcp_stream(addr, Some(&disabled))
            .await
            .expect("TCP connect with disabled keepalive");
        assert!(
            !socket2::SockRef::from(&disabled_stream)
                .keepalive()
                .unwrap(),
            "explicit negative tcp_keep_alive_idle must keep OS TCP keepalive disabled"
        );

        drop((default_stream, disabled_stream));
        let _ = accept_task.await.unwrap();
    }
}
