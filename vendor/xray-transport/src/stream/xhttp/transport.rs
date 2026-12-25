//! XHTTP mode orchestration over the HTTP/1.1, HTTP/2, and HTTP/3 wire engines.
//!
//! Every network stream comes from [`XhttpDial`]. The closure is supplied by
//! the outer transport dialer so Android socket protection, Happy Eyeballs,
//! TLS, and REALITY stay on their existing path instead of being bypassed by
//! an eager `TcpStream::connect` hidden in this module.
//!
//! Xmux is a client-slot manager, not one transport-wide connection pool.
//! Every slot owns its HTTP/2 connection and safe HTTP/1.1 packet pool; the
//! logical stream owns an open-usage lease. That distinction is load-bearing
//! because Xray's default `maxConnections = 3` bounds the shared HTTP-client
//! pool while still allowing simultaneous logical flows to reuse connections.

use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard as StdMutexGuard};
use std::task::{Context, Poll};
use std::time::Duration;

use async_compression::tokio::bufread::GzipDecoder;
use bytes::Bytes;
use futures_util::task::AtomicWaker;
use http::{header, HeaderName, HeaderValue, Method, Request, Version};
use rand::{rngs::OsRng, RngCore};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::sync::{oneshot, watch, Mutex as AsyncMutex};
use tokio::task::{AbortHandle, JoinHandle, JoinSet};
use tokio::time::Instant;
use xray_routing::Target;

use super::super::http_headers::HeaderMap as XhttpHeaderMap;
use super::config::{XhttpConfig, XhttpEndpoint, XhttpMode, XhttpRange};
use super::h1::{start_chunked_request, start_fixed_request, H1Error, H1Request, H1ResponseBody};
use super::h2::{
    connect_h2_with_window, H2Client, H2Error, H2PendingResponse, H2ReceiveWindow, H2ResponseBody,
    H2Upload,
};
use super::h3::{
    connect_h3_candidates, H3Client, H3ConnectConfig, H3Error, H3QuicConfig, H3ResponseBody,
};
use super::padding::draw_range;
use super::request::{
    compose_packet_request, compose_stream_request, XhttpRequest, XhttpRequestBody,
    XhttpRequestError, XhttpStreamBody,
};
use super::session::{generate_session_id, XhttpSessionIdError};
use super::uplink_pipe::{packet_pipe, PacketPipeReader};
use crate::{
    utls_tls::TlsAlpnPolicy, BoxedTransportStream, ConnectorConfig, HappyEyeballsConfig,
    NetworkChanges, TransportDialer, TransportError, TransportStream,
};

const PACKET_RESPONSE_CAP_FALLBACK: usize = 1;
const MAX_PACKET_RESPONSE_TASKS: usize = 256;
const MAX_H1_IDLE_UPLOAD_STREAMS: usize = 256;
/// Default HTTP/2 read-idle PING cadence when `xmux.hKeepAlivePeriod` is zero.
/// Many NAT gateways, CDNs, and reverse proxies cut idle HTTP/2 streams after
/// 30-45 seconds; probing at 30 seconds keeps long-lived SSE/gRPC flows alive
/// while still retiring dead peers after `PING_TIMEOUT` (15s).
const DEFAULT_H2_KEEP_ALIVE_PERIOD: Duration = Duration::from_secs(30);
const HTTP_MULTIPLEXED_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
// Quinn 0.11 exposes a blocking `open_bi` future but no public getter or
// non-consuming probe for the peer's remaining outbound stream budget. Until
// that capacity can be reserved without consuming an HTTP request stream, one
// active request per pooled H3 connection is the only fail-safe policy: a
// peer advertising MAX_STREAMS_BIDI=1 must not deadlock stream-up's persistent
// downlink against its upload. The H3 engine itself remains concurrent; this
// conservative transport-pool bound trades extra QUIC connections for
// progress against low-limit peers.
const H3_REQUESTS_PER_CONNECTION: usize = 1;

/// Delay before launching a parallel HTTP/2 fallback dial while HTTP/3 is still
/// handshaking on a cold (uncached) endpoint.
pub const H3_FALLBACK_STAGGER: Duration = Duration::from_millis(300);
/// Extended HTTP/3 preference window before launching a safety HTTP/2 fallback
/// on an endpoint already proven to support HTTP/3 in the positive cache.
pub const H3_POSITIVE_FALLBACK_STAGGER: Duration = Duration::from_secs(2);
/// Time-to-live for negative HTTP/3 capability cache entries (5 minutes).
pub const H3_NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(300);
/// Hard upper bound on negatively cached endpoint keys (oldest entry evicted first).
pub const H3_NEGATIVE_CACHE_MAX_ENTRIES: usize = 128;
/// Time-to-live for positive HTTP/3 capability cache entries (5 minutes).
pub const H3_POSITIVE_CACHE_TTL: Duration = Duration::from_secs(300);
/// Hard upper bound on positively cached endpoint keys (oldest entry evicted first).
pub const H3_POSITIVE_CACHE_MAX_ENTRIES: usize = 128;

/// Transferred byte threshold on an active XMUX client slot above which the
/// slot is classified as bulk-loaded so interactive flows prefer lighter slots.
const XMUX_BULK_SLOT_BYTES_THRESHOLD: u64 = 256 * 1024;
/// Load score penalty added to a bulk-loaded slot when selecting the
/// least-loaded XMUX slot (isolates interactive streams away from bulk HoL).
const XMUX_BULK_SLOT_LOAD_PENALTY: i32 = 4;

#[derive(Debug, Default)]
struct H3CapabilityCacheState {
    negative: VecDeque<(String, Instant)>,
    positive: VecDeque<(String, Instant)>,
}

/// Bounded positive & negative HTTP/3 capability cache.
///
/// - Negative entries track endpoints where HTTP/3 (QUIC) failed or timed out
///   so subsequent dials skip straight to HTTP/2 for [`H3_NEGATIVE_CACHE_TTL`].
/// - Positive entries track endpoints where HTTP/3 succeeded cleanly so
///   subsequent dials prefer HTTP/3 immediately without the cold 300 ms HTTP/2
///   stagger race, while any failure immediately evicts the positive entry.
#[derive(Debug, Default)]
pub struct H3CapabilityCache {
    state: StdMutex<H3CapabilityCacheState>,
}

impl H3CapabilityCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_h3_negatively_cached(&self, key: &str, now: Instant) -> bool {
        let mut state = lock_unpoisoned(&self.state);
        let Some(index) = state.negative.iter().position(|(cached, _)| cached == key) else {
            return false;
        };
        let recorded_at = state.negative[index].1;
        let valid = recorded_at
            .checked_add(H3_NEGATIVE_CACHE_TTL)
            .is_some_and(|expires_at| now < expires_at);
        if !valid {
            state.negative.remove(index);
        }
        valid
    }

    pub fn is_h3_positively_cached(&self, key: &str, now: Instant) -> bool {
        let mut state = lock_unpoisoned(&self.state);
        let Some(index) = state.positive.iter().position(|(cached, _)| cached == key) else {
            return false;
        };
        let recorded_at = state.positive[index].1;
        let valid = recorded_at
            .checked_add(H3_POSITIVE_CACHE_TTL)
            .is_some_and(|expires_at| now < expires_at);
        if !valid {
            state.positive.remove(index);
        }
        valid
    }

    pub fn record_h3_failure(&self, key: &str, now: Instant) {
        let mut state = lock_unpoisoned(&self.state);
        state.positive.retain(|(cached, _)| cached != key);
        state.negative.retain(|(cached, recorded_at)| {
            cached != key
                && recorded_at
                    .checked_add(H3_NEGATIVE_CACHE_TTL)
                    .is_some_and(|expires_at| now < expires_at)
        });
        while state.negative.len() >= H3_NEGATIVE_CACHE_MAX_ENTRIES {
            state.negative.pop_front();
        }
        state.negative.push_back((key.to_owned(), now));
    }

    pub fn evict_h3_positive(&self, key: &str) {
        let mut state = lock_unpoisoned(&self.state);
        state.positive.retain(|(cached, _)| cached != key);
    }

    pub fn record_h3_success(&self, key: &str) {
        self.record_h3_success_at(key, Instant::now());
    }

    pub fn record_h3_success_at(&self, key: &str, now: Instant) {
        let mut state = lock_unpoisoned(&self.state);
        state.negative.retain(|(cached, _)| cached != key);
        state.positive.retain(|(cached, recorded_at)| {
            cached != key
                && recorded_at
                    .checked_add(H3_POSITIVE_CACHE_TTL)
                    .is_some_and(|expires_at| now < expires_at)
        });
        while state.positive.len() >= H3_POSITIVE_CACHE_MAX_ENTRIES {
            state.positive.pop_front();
        }
        state.positive.push_back((key.to_owned(), now));
    }

    /// Number of negatively cached endpoints currently held.
    pub fn len(&self) -> usize {
        lock_unpoisoned(&self.state).negative.len()
    }

    /// Whether no negatively cached endpoints are currently held.
    pub fn is_empty(&self) -> bool {
        lock_unpoisoned(&self.state).negative.is_empty()
    }

    /// Number of positively cached endpoints currently held.
    pub fn positive_len(&self) -> usize {
        lock_unpoisoned(&self.state).positive.len()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum H3FallbackOutcome<H3, H2> {
    Http3(H3),
    Http2(H2),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum H3FallbackError<E3, E2> {
    /// HTTP/3 was skipped via the negative capability cache and HTTP/2 failed.
    Http2(E2),
    /// Both HTTP/3 and HTTP/2 dials failed.
    Both { h3: E3, h2: E2 },
}

impl<E3: fmt::Display, E2: fmt::Display> fmt::Display for H3FallbackError<E3, E2> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http2(error) => {
                write!(
                    formatter,
                    "HTTP/2 fallback dial failed (HTTP/3 skipped via negative cache): {error}"
                )
            }
            Self::Both { h3, h2 } => {
                write!(
                    formatter,
                    "HTTP/3 and HTTP/2 fallback dials both failed (h3: {h3}, h2: {h2})"
                )
            }
        }
    }
}

impl<E3, E2> std::error::Error for H3FallbackError<E3, E2>
where
    E3: std::error::Error + 'static,
    E2: std::error::Error + 'static,
{
}

/// Races an HTTP/3 dial against an HTTP/2 fallback with a staggered start and
/// bounded negative capability cache.
pub async fn race_h3_with_h2_fallback<H3, H2, E3, E2, F3, Fut3, F2, Fut2>(
    cache: &H3CapabilityCache,
    key: &str,
    clock: impl Fn() -> Instant,
    dial_h3: F3,
    dial_h2: F2,
) -> Result<H3FallbackOutcome<H3, H2>, H3FallbackError<E3, E2>>
where
    F3: FnOnce() -> Fut3,
    Fut3: Future<Output = Result<H3, E3>>,
    F2: FnOnce() -> Fut2,
    Fut2: Future<Output = Result<H2, E2>>,
{
    let now = clock();
    if cache.is_h3_negatively_cached(key, now) {
        return dial_h2()
            .await
            .map(H3FallbackOutcome::Http2)
            .map_err(H3FallbackError::Http2);
    }

    // Positively cached endpoints already proved HTTP/3 connectivity, so prefer
    // H3 directly without launching a speculative H2 race at 300ms. Keep a
    // bounded safety fallback window in case UDP becomes blackholed later.
    let stagger_delay = if cache.is_h3_positively_cached(key, now) {
        H3_POSITIVE_FALLBACK_STAGGER
    } else {
        H3_FALLBACK_STAGGER
    };

    let h3_fut = dial_h3();
    tokio::pin!(h3_fut);
    let stagger = tokio::time::sleep(stagger_delay);
    tokio::pin!(stagger);

    tokio::select! {
        biased;
        h3_result = &mut h3_fut => {
            match h3_result {
                Ok(h3) => {
                    cache.record_h3_success_at(key, clock());
                    return Ok(H3FallbackOutcome::Http3(h3));
                }
                Err(h3_err) => {
                    cache.evict_h3_positive(key);
                    return match dial_h2().await {
                        Ok(h2) => {
                            cache.record_h3_failure(key, clock());
                            Ok(H3FallbackOutcome::Http2(h2))
                        }
                        Err(h2_err) => Err(H3FallbackError::Both {
                            h3: h3_err,
                            h2: h2_err,
                        }),
                    };
                }
            }
        }
        () = &mut stagger => {}
    }

    let h2_fut = dial_h2();
    tokio::pin!(h2_fut);
    let mut h3_failed: Option<E3> = None;
    let mut h2_failed: Option<E2> = None;

    loop {
        tokio::select! {
            h3_result = &mut h3_fut, if h3_failed.is_none() => match h3_result {
                Ok(h3) => {
                    cache.record_h3_success_at(key, clock());
                    return Ok(H3FallbackOutcome::Http3(h3));
                }
                Err(h3_err) => {
                    cache.evict_h3_positive(key);
                    if let Some(h2_err) = h2_failed.take() {
                        return Err(H3FallbackError::Both {
                            h3: h3_err,
                            h2: h2_err,
                        });
                    }
                    h3_failed = Some(h3_err);
                }
            },
            h2_result = &mut h2_fut, if h2_failed.is_none() => match h2_result {
                Ok(h2) => {
                    cache.record_h3_failure(key, clock());
                    return Ok(H3FallbackOutcome::Http2(h2));
                }
                Err(h2_err) => {
                    if let Some(h3_err) = h3_failed.take() {
                        return Err(H3FallbackError::Both {
                            h3: h3_err,
                            h2: h2_err,
                        });
                    }
                    h2_failed = Some(h2_err);
                }
            },
        }
    }
}

pub type XhttpDialFuture =
    Pin<Box<dyn Future<Output = Result<BoxedTransportStream, TransportError>> + Send + 'static>>;
pub type XhttpDial = Arc<dyn Fn() -> XhttpDialFuture + Send + Sync + 'static>;
pub type XhttpH3DialFuture =
    Pin<Box<dyn Future<Output = Result<H3Client, H3Error>> + Send + 'static>>;
pub type XhttpH3Dial = Arc<dyn Fn() -> XhttpH3DialFuture + Send + Sync + 'static>;
#[doc(hidden)]
pub type XhttpClock = Arc<dyn Fn() -> Instant + Send + Sync + 'static>;

type BoxedRead = Box<dyn AsyncRead + Send + Unpin + 'static>;
type BoxedWrite = Box<dyn AsyncWrite + Send + Unpin + 'static>;
type OpenReadFuture =
    Pin<Box<dyn Future<Output = Result<BoxedRead, XhttpTransportError>> + Send + 'static>>;

#[derive(Debug)]
struct PreparedRequest {
    request: XhttpRequest,
    /// True only when this transport inserted `Accept-Encoding: gzip`.
    /// Keeping this separate from the headers is security- and parity-
    /// relevant: an explicit non-empty caller header must never trigger
    /// transparent response decoding.
    auto_gzip: bool,
}

struct PacketWorkerContext {
    input: PacketPipeReader,
    session: String,
    response_cap: usize,
    upload_client: Arc<XmuxClient>,
    upload_network: Option<NetworkChanges>,
    dial: XhttpModeDial,
    failure: Arc<SharedFailure>,
}

#[derive(Clone)]
pub enum XhttpModeDial {
    Stream(XhttpDial),
    Http3(XhttpH3Dial),
}

impl XhttpModeDial {
    fn stream(&self) -> Result<XhttpDial, XhttpTransportError> {
        match self {
            Self::Stream(dial) => Ok(Arc::clone(dial)),
            Self::Http3(_) => Err(XhttpTransportError::MissingProtocolDial("TCP")),
        }
    }

    fn http3(&self) -> Result<XhttpH3Dial, XhttpTransportError> {
        match self {
            Self::Http3(dial) => Ok(Arc::clone(dial)),
            Self::Stream(_) => Err(XhttpTransportError::MissingProtocolDial("UDP")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XhttpHttpVersion {
    Http1,
    Http2,
    Http3,
}

/// Xray's signed, config-build-normalized xmux policy.
///
/// The ranges deliberately remain signed: a value selected as zero or less
/// disables that bound upstream. An entirely omitted/all-zero JSON object is
/// converted by the config parser to [`Self::default`], matching Xray's
/// `SplitHTTPConfig.Build`; explicit non-default negative values must not be
/// silently reinterpreted as defaults here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XhttpXmuxPolicy {
    pub max_concurrency: XhttpRange,
    pub max_connections: XhttpRange,
    pub c_max_reuse_times: XhttpRange,
    pub h_max_request_times: XhttpRange,
    pub h_max_reusable_secs: XhttpRange,
    pub h_keep_alive_period_secs: i64,
}

impl Default for XhttpXmuxPolicy {
    fn default() -> Self {
        Self {
            max_concurrency: XhttpRange::default(),
            max_connections: XhttpRange::exact(3),
            c_max_reuse_times: XhttpRange::default(),
            h_max_request_times: XhttpRange { from: 600, to: 900 },
            h_max_reusable_secs: XhttpRange {
                from: 1_800,
                to: 3_000,
            },
            h_keep_alive_period_secs: 0,
        }
    }
}

#[derive(Debug, Error)]
pub enum XhttpTransportError {
    #[error("XHTTP stream-one cannot use an independent download transport")]
    SplitStreamOne,
    #[error("XHTTP dial failed: {0}")]
    Dial(#[source] TransportError),
    #[error(transparent)]
    Compose(#[from] XhttpRequestError),
    #[error(transparent)]
    Http1(#[from] H1Error),
    #[error(transparent)]
    Http2(#[from] H2Error),
    #[error(transparent)]
    Http3(#[from] H3Error),
    #[error("XHTTP request could not be represented as HTTP/2: {0}")]
    InvalidHttp2Request(String),
    #[error("XHTTP request could not be represented as HTTP/3: {0}")]
    InvalidHttp3Request(String),
    #[error("XHTTP random source failed: {0}")]
    Random(#[source] rand::Error),
    #[error("XHTTP random source lock is poisoned")]
    RandomStatePoisoned,
    #[error(transparent)]
    SessionId(#[from] XhttpSessionIdError),
    #[error("XHTTP xmux range has descending bounds")]
    DescendingXmuxRange,
    #[error("XHTTP xmux maxConnections cannot be enabled with maxConcurrency")]
    ConflictingXmuxConnectionLimits,
    #[error("XHTTP xmux candidate count does not fit the random selector")]
    XmuxCandidateCountTooLarge,
    #[error("XHTTP xmux reusable deadline is outside the platform clock range")]
    XmuxReusableDeadlineOverflow,
    #[error("XHTTP packet size does not fit this platform")]
    PacketSizeTooLarge,
    #[error("XHTTP packet worker limit does not fit this platform")]
    WorkerLimitTooLarge,
    #[error("XHTTP shared HTTP/2 dial failed: {0}")]
    SharedHttp2Dial(Arc<str>),
    #[error("XHTTP shared HTTP/3 dial failed: {0}")]
    SharedHttp3Dial(Arc<str>),
    #[error("XHTTP {0} connection source is unavailable for the selected HTTP version")]
    MissingProtocolDial(&'static str),
    #[error("XHTTP packet worker stopped before reporting upload completion")]
    UploadCompletionLost,
    #[error("XHTTP background task failed: {0}")]
    BackgroundTask(String),
    #[error("XHTTP I/O failed: {0}")]
    Io(#[source] io::Error),
}

impl XhttpTransportError {
    fn retires_client(&self) -> bool {
        !matches!(self, Self::Io(error) if is_gzip_decode_error(error))
    }
}

/// Independently resolved endpoint used when opening a split XHTTP flow.
pub struct XhttpConnectTarget<'a> {
    pub connector: &'a ConnectorConfig,
    pub target: &'a Target,
    pub candidates: &'a [SocketAddr],
    pub happy_eyeballs: Option<&'a HappyEyeballsConfig>,
}

struct DownloadContext<'a> {
    transport: &'a XhttpTransport,
    client: Arc<XmuxClient>,
    dial: XhttpModeDial,
}

/// A dial-ready XHTTP transport shared by every logical stream of one
/// outbound.
#[derive(Clone)]
pub struct XhttpTransport {
    config: Arc<XhttpConfig>,
    endpoint: XhttpEndpoint,
    http_version: XhttpHttpVersion,
    /// Shared: every H3 dial takes its own copy.
    h3_quic: Arc<H3QuicConfig>,
    h3_capability_cache: Arc<H3CapabilityCache>,
    rng: Arc<StdMutex<Box<dyn RngCore + Send>>>,
    xmux: Arc<XmuxManager>,
}

impl fmt::Debug for XhttpTransport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("XhttpTransport")
            .field("config", &self.config)
            .field("endpoint", &self.endpoint)
            .field("http_version", &self.http_version)
            .field("h3_quic", &self.h3_quic)
            .finish_non_exhaustive()
    }
}

impl XhttpTransport {
    pub fn new(
        config: XhttpConfig,
        endpoint: XhttpEndpoint,
        http_version: XhttpHttpVersion,
        xmux_policy: XhttpXmuxPolicy,
    ) -> Result<Self, XhttpTransportError> {
        Self::new_with_h3_quic(
            config,
            endpoint,
            http_version,
            xmux_policy,
            H3QuicConfig::default(),
        )
    }

    pub fn new_with_h3_quic(
        config: XhttpConfig,
        endpoint: XhttpEndpoint,
        http_version: XhttpHttpVersion,
        xmux_policy: XhttpXmuxPolicy,
        mut h3_quic: H3QuicConfig,
    ) -> Result<Self, XhttpTransportError> {
        if http_version == XhttpHttpVersion::Http3
            && h3_quic.keep_alive_interval.is_none()
            && xmux_policy.h_keep_alive_period_secs == 0
        {
            h3_quic.keep_alive_interval = Some(Duration::from_secs(10));
        }
        if http_version == XhttpHttpVersion::Http3 {
            h3_quic.diagnostics()?;
            // Xray's XHTTP dialer has no case for it and panics on dial.
            if matches!(h3_quic.congestion, super::H3Congestion::Brutal { .. }) {
                return Err(super::H3Error::BrutalNeedsHysteria.into());
            }
        }
        let rng: Arc<StdMutex<Box<dyn RngCore + Send>>> = Arc::new(StdMutex::new(Box::new(OsRng)));
        let clock: XhttpClock = Arc::new(Instant::now);
        let idle_limit = usize::try_from(config.max_buffered_posts)
            .unwrap_or(PACKET_RESPONSE_CAP_FALLBACK)
            .clamp(PACKET_RESPONSE_CAP_FALLBACK, MAX_H1_IDLE_UPLOAD_STREAMS);
        let xmux = Arc::new(XmuxManager::new(
            xmux_policy,
            H2ReceiveWindow::for_config(&config, crate::memory_class()),
            idle_limit,
            Arc::clone(&rng),
            clock,
            HTTP_MULTIPLEXED_IDLE_TIMEOUT,
        )?);
        Ok(Self {
            config: Arc::new(config),
            endpoint,
            http_version,
            h3_quic: Arc::new(h3_quic),
            h3_capability_cache: Arc::new(H3CapabilityCache::new()),
            rng,
            xmux,
        })
    }

    #[doc(hidden)]
    pub fn with_rng(mut self, rng: Box<dyn RngCore + Send>) -> Result<Self, XhttpTransportError> {
        let rng = Arc::new(StdMutex::new(rng));
        self.xmux = Arc::new(XmuxManager::new(
            self.xmux.policy,
            self.xmux.h2_window,
            self.xmux.h1_idle_limit,
            Arc::clone(&rng),
            Arc::clone(&self.xmux.clock),
            self.xmux.h2_idle_timeout,
        )?);
        self.rng = rng;
        Ok(self)
    }

    #[doc(hidden)]
    pub fn with_clock(mut self, clock: XhttpClock) -> Result<Self, XhttpTransportError> {
        self.xmux = Arc::new(XmuxManager::new(
            self.xmux.policy,
            self.xmux.h2_window,
            self.xmux.h1_idle_limit,
            Arc::clone(&self.rng),
            clock,
            self.xmux.h2_idle_timeout,
        )?);
        Ok(self)
    }

    #[doc(hidden)]
    pub fn with_h2_idle_timeout(mut self, timeout: Duration) -> Result<Self, XhttpTransportError> {
        self.xmux = Arc::new(XmuxManager::new(
            self.xmux.policy,
            self.xmux.h2_window,
            self.xmux.h1_idle_limit,
            Arc::clone(&self.rng),
            Arc::clone(&self.xmux.clock),
            timeout,
        )?);
        Ok(self)
    }

    #[doc(hidden)]
    pub fn with_h3_idle_timeout(self, timeout: Duration) -> Result<Self, XhttpTransportError> {
        self.with_h2_idle_timeout(timeout)
    }

    #[doc(hidden)]
    pub fn config(&self) -> &XhttpConfig {
        &self.config
    }

    /// Read-only seam for parser-to-runtime compatibility tests. The HTTP
    /// engine is selected while the outbound is compiled, before any socket
    /// exists, so exposing that decision avoids inferring it from network I/O.
    #[doc(hidden)]
    pub fn http_version(&self) -> XhttpHttpVersion {
        self.http_version
    }

    /// Read-only seam for verifying the effective scheme and authority after
    /// XHTTP host, TLS/REALITY SNI, and destination fallbacks are resolved.
    #[doc(hidden)]
    pub fn endpoint(&self) -> &XhttpEndpoint {
        &self.endpoint
    }

    #[doc(hidden)]
    pub fn shares_xmux_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.xmux, &other.xmux)
    }

    #[doc(hidden)]
    pub async fn xmux_client_count(&self) -> usize {
        self.xmux.evict_stale_network_clients().await;
        self.xmux.clients.lock().await.len()
    }

    #[doc(hidden)]
    pub async fn xmux_open_usages(&self) -> Vec<i32> {
        self.xmux.evict_stale_network_clients().await;
        self.xmux
            .clients
            .lock()
            .await
            .iter()
            .map(|client| client.open_usage.load(Ordering::Acquire))
            .collect()
    }

    /// Active request reservations on every pooled HTTP/2 connection.
    ///
    /// This is a deterministic lifecycle seam for integration tests: aborting
    /// a Tokio response monitor is asynchronous, so tests which assert later
    /// connection reuse must first observe its reservation being released.
    #[doc(hidden)]
    pub async fn h2_connection_activity_counts(&self) -> Vec<usize> {
        let clients = self.xmux.clients.lock().await.clone();
        let mut counts = Vec::new();
        for client in clients {
            counts.extend(client.h2_pool.connection_activity_counts().await);
        }
        counts
    }

    /// Effective HTTP/2 read-idle/PING cadence retained for the H2 lifecycle
    /// layer. `None` is the explicit negative-value disable sentinel; zero in
    /// config becomes the 30-second default.
    #[doc(hidden)]
    pub fn h2_keep_alive_period(&self) -> Option<Duration> {
        self.xmux.h2_keep_alive_period
    }

    #[doc(hidden)]
    pub fn h3_quic_config(&self) -> &H3QuicConfig {
        &self.h3_quic
    }

    #[doc(hidden)]
    pub fn h3_capability_cache(&self) -> &Arc<H3CapabilityCache> {
        &self.h3_capability_cache
    }

    #[doc(hidden)]
    pub fn with_h3_capability_cache(mut self, cache: Arc<H3CapabilityCache>) -> Self {
        self.h3_capability_cache = cache;
        self
    }

    #[doc(hidden)]
    pub async fn race_h3_with_h2_fallback<H3, H2, E3, E2, F3, Fut3, F2, Fut2>(
        &self,
        dial_h3: F3,
        dial_h2: F2,
    ) -> Result<H3FallbackOutcome<H3, H2>, H3FallbackError<E3, E2>>
    where
        F3: FnOnce() -> Fut3,
        Fut3: Future<Output = Result<H3, E3>>,
        F2: FnOnce() -> Fut2,
        Fut2: Future<Output = Result<H2, E2>>,
    {
        race_h3_with_h2_fallback(
            &self.h3_capability_cache,
            &self.endpoint.authority,
            &*self.xmux.clock,
            dial_h3,
            dial_h2,
        )
        .await
    }

    /// Opens a logical flow through the existing protected/resolved dial path.
    ///
    /// Arguments are cloned only when a client slot actually needs a new
    /// socket. Keeping them out of [`Self::new`] lets the outbound retain this
    /// transport (and its xmux state) before DNS candidates and a per-attempt
    /// connector are available.
    pub(crate) async fn open_stream(
        &self,
        dialer: &TransportDialer,
        connector: &ConnectorConfig,
        original_target: &Target,
        candidates: &[SocketAddr],
        happy_eyeballs: Option<&HappyEyeballsConfig>,
    ) -> Result<BoxedTransportStream, XhttpTransportError> {
        let up_dial = self.mode_dial(
            dialer,
            connector,
            original_target,
            candidates,
            happy_eyeballs,
        )?;
        self.open_with_download_and_network(up_dial, Some(dialer.network_changes().clone()), None)
            .await
    }

    /// Opens a logical flow whose GET uses an independently configured pool
    /// and carrier. Both resolved targets retain the same host dialer.
    /// Opens the upload leg through `dialer` and the download leg, with its
    /// own transport, through `down_dialer`.
    pub async fn open_split_stream(
        &self,
        dialer: &TransportDialer,
        upload: XhttpConnectTarget<'_>,
        download: &Self,
        down_dialer: &TransportDialer,
        down: XhttpConnectTarget<'_>,
    ) -> Result<BoxedTransportStream, XhttpTransportError> {
        let up_dial = self.mode_dial(
            dialer,
            upload.connector,
            upload.target,
            upload.candidates,
            upload.happy_eyeballs,
        )?;
        let down_dial = download.mode_dial(
            down_dialer,
            down.connector,
            down.target,
            down.candidates,
            down.happy_eyeballs,
        )?;
        self.open_with_download_and_network(
            up_dial,
            Some(dialer.network_changes().clone()),
            Some((
                download,
                down_dial,
                Some(down_dialer.network_changes().clone()),
            )),
        )
        .await
    }

    #[doc(hidden)]
    pub async fn open_split_stream_with_dials(
        &self,
        upload: XhttpModeDial,
        download: &Self,
        down: XhttpModeDial,
    ) -> Result<BoxedTransportStream, XhttpTransportError> {
        self.open_with_download(upload, Some((download, down)))
            .await
    }

    fn mode_dial(
        &self,
        dialer: &TransportDialer,
        connector: &ConnectorConfig,
        original_target: &Target,
        candidates: &[SocketAddr],
        happy_eyeballs: Option<&HappyEyeballsConfig>,
    ) -> Result<XhttpModeDial, XhttpTransportError> {
        if self.http_version == XhttpHttpVersion::Http3 {
            let material = dialer
                .h3_dial_material(connector, self.h3_quic.chrome_parrot)
                .map_err(XhttpTransportError::Dial)?;
            let candidates = candidates.to_vec();
            let happy_eyeballs = happy_eyeballs.copied();
            let quic = self.h3_quic.clone();
            let realm = quic.udp_realm.as_ref().map(|_| dialer.realm_env());
            let dial: XhttpH3Dial = Arc::new(move || {
                let candidates = candidates.clone();
                let material = material.clone();
                let quic = H3QuicConfig::clone(&quic);
                let realm = realm.clone();
                Box::pin(async move {
                    let remote_addr = candidates
                        .first()
                        .copied()
                        .ok_or(H3Error::NoResolvedCandidate)?;
                    connect_h3_candidates(
                        H3ConnectConfig {
                            remote_addr,
                            server_name: material.server_name,
                            tls_config: material.tls_config,
                            socket_protector: material.socket_protector,
                            quic,
                            realm,
                            network_changes: Some(material.network_changes),
                        },
                        &candidates,
                        happy_eyeballs.as_ref(),
                    )
                    .await
                })
            });
            return Ok(XhttpModeDial::Http3(dial));
        }

        let dialer = dialer.clone();
        let connector = connector.clone();
        let original_target = original_target.clone();
        let candidates = candidates.to_vec();
        let happy_eyeballs = happy_eyeballs.copied();
        let alpn_policy = match self.http_version {
            XhttpHttpVersion::Http1 => TlsAlpnPolicy::Http1Upgrade,
            XhttpHttpVersion::Http2 => TlsAlpnPolicy::HttpClient,
            XhttpHttpVersion::Http3 => return Err(XhttpTransportError::MissingProtocolDial("UDP")),
        };
        let dial: XhttpDial = Arc::new(move || {
            let dialer = dialer.clone();
            let connector = connector.clone();
            let original_target = original_target.clone();
            let candidates = candidates.clone();
            Box::pin(async move {
                dialer
                    .connect_resolved_with_alpn_policy(
                        &connector,
                        &original_target,
                        &candidates,
                        happy_eyeballs.as_ref(),
                        alpn_policy,
                    )
                    .await
            })
        });
        Ok(XhttpModeDial::Stream(dial))
    }

    #[doc(hidden)]
    pub async fn open_stream_with_dial(
        &self,
        dial: XhttpDial,
    ) -> Result<BoxedTransportStream, XhttpTransportError> {
        self.open_stream_with_mode_dial(XhttpModeDial::Stream(dial))
            .await
    }

    #[doc(hidden)]
    pub async fn open_stream_with_h3_dial(
        &self,
        dial: XhttpH3Dial,
    ) -> Result<BoxedTransportStream, XhttpTransportError> {
        self.open_stream_with_mode_dial(XhttpModeDial::Http3(dial))
            .await
    }

    async fn open_stream_with_mode_dial(
        &self,
        dial: XhttpModeDial,
    ) -> Result<BoxedTransportStream, XhttpTransportError> {
        self.open_with_download(dial, None).await
    }

    async fn open_with_download(
        &self,
        dial: XhttpModeDial,
        download: Option<(&Self, XhttpModeDial)>,
    ) -> Result<BoxedTransportStream, XhttpTransportError> {
        self.open_with_download_and_network(
            dial,
            None,
            download.map(|(transport, down_dial)| (transport, down_dial, None)),
        )
        .await
    }

    async fn open_with_download_and_network(
        &self,
        dial: XhttpModeDial,
        upload_network: Option<NetworkChanges>,
        download: Option<(&Self, XhttpModeDial, Option<NetworkChanges>)>,
    ) -> Result<BoxedTransportStream, XhttpTransportError> {
        if download.is_some() && self.config.mode == XhttpMode::StreamOne {
            return Err(XhttpTransportError::SplitStreamOne);
        }
        let (client, usage) = self
            .xmux
            .select_client_for_network(upload_network.as_ref())
            .await?;
        let selected = Arc::clone(&client);
        let mut usages = FlowUsage {
            upload: usage,
            download: None,
        };
        let down = match download {
            Some((transport, dial, down_network)) => {
                let (client, usage) = transport
                    .xmux
                    .select_client_for_network(down_network.as_ref())
                    .await?;
                usages.download = Some(usage);
                DownloadContext {
                    transport,
                    client,
                    dial,
                }
            }
            None => DownloadContext {
                transport: self,
                client: Arc::clone(&client),
                dial: dial.clone(),
            },
        };
        let result = match self.config.mode {
            XhttpMode::StreamOne => self.open_stream_one(client, usages, dial).await,
            XhttpMode::StreamUp => self.open_stream_up(client, usages, dial, &down).await,
            XhttpMode::PacketUp => {
                self.open_packet_up(client, usages, dial, upload_network, &down)
                    .await
            }
        };
        if result.is_err() {
            selected.mark_closed();
            down.client.mark_closed();
        }
        result
    }

    async fn open_stream_one(
        &self,
        client: Arc<XmuxClient>,
        usage: FlowUsage,
        dial: XhttpModeDial,
    ) -> Result<BoxedTransportStream, XhttpTransportError> {
        client.consume_request();
        let prepared = self.compose_stream("", XhttpStreamBody::Streaming)?;
        let auto_gzip = prepared.auto_gzip;
        let failure = Arc::new(SharedFailure::new());
        let (uplink, opening, connection_activity) = match self.http_version {
            XhttpHttpVersion::Http1 => {
                let stream = dial_one(&dial.stream()?).await?;
                let head = h1_request(&prepared.request, &self.endpoint);
                let (upload, pending) = start_chunked_request(stream, &head).await?;
                let opening: OpenReadFuture = Box::pin(async move {
                    let response = pending.open().await?;
                    Ok(h1_response_reader(response, auto_gzip))
                });
                (Box::new(upload) as BoxedWrite, opening, Vec::new())
            }
            XhttpHttpVersion::Http2 => {
                let (checkout, upload, pending) = self
                    .start_h2_streaming_with_retry(&client, dial.stream()?, &prepared)
                    .await?;
                let h2_client = checkout.client.clone();
                let lifecycle = Arc::clone(&checkout.activity.lifecycle);
                let opening: OpenReadFuture = Box::pin(async move {
                    match pending.open().await {
                        Ok(response) => Ok(h2_response_reader(response, auto_gzip)),
                        Err(error) => {
                            if !h2_client.is_live()
                                || error.is_stale_connection_before_response(&h2_client)
                            {
                                lifecycle.retire();
                            }
                            Err(XhttpTransportError::Http2(error))
                        }
                    }
                });
                (
                    Box::new(upload) as BoxedWrite,
                    opening,
                    vec![checkout.activity],
                )
            }
            XhttpHttpVersion::Http3 => {
                let checkout = client.h3_client(dial.http3()?).await?;
                let request = h3_request(&prepared.request, &self.endpoint, None)?;
                let (upload, pending) = checkout.client.start_streaming(request).await?;
                let opening: OpenReadFuture = Box::pin(async move {
                    let response = pending.open().await?;
                    Ok(h3_response_reader(response, auto_gzip))
                });
                (
                    Box::new(upload) as BoxedWrite,
                    opening,
                    vec![checkout.activity],
                )
            }
        };
        let (downlink, opener) =
            spawn_deferred_reader(opening, Arc::clone(&failure), Arc::clone(&client));

        Ok(Box::new(XhttpLogicalStream::new(
            downlink,
            uplink,
            failure,
            vec![opener],
            connection_activity,
            usage,
        )))
    }

    async fn open_stream_up(
        &self,
        client: Arc<XmuxClient>,
        usage: FlowUsage,
        dial: XhttpModeDial,
        down: &DownloadContext<'_>,
    ) -> Result<BoxedTransportStream, XhttpTransportError> {
        let session = self.new_session_id()?;
        let failure = Arc::new(SharedFailure::new());
        let (downlink, connection_activity, downlink_opener) = down
            .transport
            .open_download(
                &down.client,
                &session,
                down.dial.clone(),
                Arc::clone(&failure),
            )
            .await?;
        client.consume_request();
        let prepared = self.compose_stream(&session, XhttpStreamBody::Streaming)?;
        let auto_gzip = prepared.auto_gzip;

        let (uplink, monitor): (BoxedWrite, JoinHandle<()>) = match self.http_version {
            XhttpHttpVersion::Http1 => {
                let stream = dial_one(&dial.stream()?).await?;
                let head = h1_request(&prepared.request, &self.endpoint);
                let (upload, pending) = start_chunked_request(stream, &head).await?;
                let monitor_failure = Arc::clone(&failure);
                let monitor_client = Arc::clone(&client);
                let monitor = tokio::spawn(async move {
                    let result = async {
                        let response = pending.open().await?;
                        drain_h1_response(response, auto_gzip).await?;
                        Ok::<(), XhttpTransportError>(())
                    }
                    .await;
                    if let Err(error) = result {
                        if error.retires_client() {
                            monitor_client.mark_closed();
                        }
                        monitor_failure.record_error(&error);
                    }
                });
                (Box::new(upload), monitor)
            }
            XhttpHttpVersion::Http2 => {
                let monitor_client = Arc::clone(&client);
                let h2_dial = dial.stream()?;
                let (checkout, upload, pending) = self
                    .start_h2_streaming_with_retry(&client, Arc::clone(&h2_dial), &prepared)
                    .await?;
                let monitor_h2 = checkout.client.clone();
                let monitor_lifecycle = Arc::clone(&checkout.activity.lifecycle);
                let monitor_failure = Arc::clone(&failure);
                let monitor = tokio::spawn(async move {
                    let _activity = checkout.activity;
                    let result = async {
                        let response = pending.open().await?;
                        drain_h2_response(response, auto_gzip).await?;
                        Ok::<(), XhttpTransportError>(())
                    }
                    .await;
                    match result {
                        Ok(()) => {
                            if !monitor_h2.is_live()
                                && !monitor_client.is_closed()
                                && monitor_client.has_active_usage()
                            {
                                let _ = monitor_client.prewarm_h2(h2_dial).await;
                            }
                        }
                        Err(error) => {
                            if !monitor_h2.is_live()
                                || matches!(
                                    &error,
                                    XhttpTransportError::Http2(h2_err)
                                        if h2_err.is_stale_connection_before_response(&monitor_h2)
                                )
                            {
                                monitor_lifecycle.retire();
                            }
                            if error.retires_client() {
                                monitor_client.mark_closed();
                            }
                            monitor_failure.record_error(&error);
                        }
                    }
                });
                (Box::new(upload), monitor)
            }
            XhttpHttpVersion::Http3 => {
                let monitor_client = Arc::clone(&client);
                let checkout = client.h3_client(dial.http3()?).await?;
                let request = h3_request(&prepared.request, &self.endpoint, None)?;
                let (upload, pending) = checkout.client.start_streaming(request).await?;
                let monitor_failure = Arc::clone(&failure);
                let monitor = tokio::spawn(async move {
                    let _activity = checkout.activity;
                    let result = async {
                        let response = pending.open().await?;
                        drain_h3_response(response, auto_gzip).await?;
                        Ok::<(), XhttpTransportError>(())
                    }
                    .await;
                    if let Err(error) = result {
                        if error.retires_client() {
                            monitor_client.mark_closed();
                        }
                        monitor_failure.record_error(&error);
                    }
                });
                (Box::new(upload), monitor)
            }
        };

        Ok(Box::new(XhttpLogicalStream::new(
            downlink,
            uplink,
            failure,
            vec![downlink_opener.into_handle(), monitor],
            connection_activity,
            usage,
        )))
    }

    async fn open_packet_up(
        &self,
        client: Arc<XmuxClient>,
        usage: FlowUsage,
        dial: XhttpModeDial,
        upload_network: Option<NetworkChanges>,
        down: &DownloadContext<'_>,
    ) -> Result<BoxedTransportStream, XhttpTransportError> {
        let session = self.new_session_id()?;
        let failure = Arc::new(SharedFailure::new());
        let (downlink, connection_activity, downlink_opener) = down
            .transport
            .open_download(
                &down.client,
                &session,
                down.dial.clone(),
                Arc::clone(&failure),
            )
            .await?;
        // The pipe's capacity is the largest POST: the worker sends whatever
        // has gathered in it as one body.
        let max_packet = usize::try_from(self.draw(self.config.max_each_post_bytes)?)
            .map_err(|_| XhttpTransportError::PacketSizeTooLarge)?;
        let response_cap = usize::try_from(self.config.max_buffered_posts)
            .map_err(|_| XhttpTransportError::WorkerLimitTooLarge)?
            .clamp(PACKET_RESPONSE_CAP_FALLBACK, MAX_PACKET_RESPONSE_TASKS);
        let (uplink, worker_input) = packet_pipe(max_packet);
        let worker_failure = Arc::clone(&failure);
        let response_failure = Arc::clone(&failure);
        let transport = self.clone();
        let worker = tokio::spawn(async move {
            if let Err(error) = transport
                .run_packet_worker(PacketWorkerContext {
                    input: worker_input,
                    session,
                    response_cap,
                    upload_client: client,
                    upload_network,
                    dial,
                    failure: response_failure,
                })
                .await
            {
                worker_failure.record_error(&error);
            }
        });

        Ok(Box::new(XhttpLogicalStream::new(
            downlink,
            Box::new(uplink),
            failure,
            vec![downlink_opener.into_handle(), worker],
            connection_activity,
            usage,
        )))
    }

    async fn open_download(
        &self,
        client: &Arc<XmuxClient>,
        session: &str,
        dial: XhttpModeDial,
        failure: Arc<SharedFailure>,
    ) -> Result<(BoxedRead, Vec<ConnectionActivityLease>, AbortTaskGuard), XhttpTransportError>
    {
        client.consume_request();
        let prepared = self.compose_stream(session, XhttpStreamBody::None)?;
        let auto_gzip = prepared.auto_gzip;
        let (opening, activity) = match self.http_version {
            XhttpHttpVersion::Http1 => {
                let stream = dial_one(&dial.stream()?).await?;
                let head = h1_request(&prepared.request, &self.endpoint);
                let pending = start_fixed_request(stream, &head, &[]).await?;
                let opening: OpenReadFuture = Box::pin(async move {
                    let response = pending.open().await?;
                    Ok(h1_response_reader(response, auto_gzip))
                });
                (opening, Vec::new())
            }
            XhttpHttpVersion::Http2 => {
                let h2_dial = dial.stream()?;
                let (checkout, pending) = self
                    .start_h2_download_with_retry(client, Arc::clone(&h2_dial), &prepared)
                    .await?;
                let was_pooled = checkout.was_pooled;
                let h2_client = checkout.client.clone();
                let lifecycle = Arc::clone(&checkout.activity.lifecycle);
                let retry_client = Arc::clone(client);
                let retry_endpoint = self.endpoint.clone();
                let opening: OpenReadFuture = Box::pin(async move {
                    match pending.open().await {
                        Ok(response) => Ok(h2_response_reader(response, auto_gzip)),
                        Err(error)
                            if was_pooled
                                && error.is_stale_connection_before_response(&h2_client) =>
                        {
                            lifecycle.retire();
                            let _ = retry_client.prewarm_h2(Arc::clone(&h2_dial)).await;
                            let checkout2 = retry_client.h2_client(h2_dial).await?;
                            let request = h2_request(&prepared.request, &retry_endpoint, None)?;
                            let pending2 =
                                checkout2.client.start_fixed(request, Bytes::new()).await?;
                            let response = pending2.open().await?;
                            let reader = h2_response_reader(response, auto_gzip);
                            Ok(Box::new(LeasedRead {
                                inner: reader,
                                _lease: checkout2.activity,
                            }) as BoxedRead)
                        }
                        Err(error) => {
                            if !h2_client.is_live()
                                || error.is_stale_connection_before_response(&h2_client)
                            {
                                lifecycle.retire();
                            }
                            Err(XhttpTransportError::Http2(error))
                        }
                    }
                });
                (opening, vec![checkout.activity])
            }
            XhttpHttpVersion::Http3 => {
                let checkout = client.h3_client(dial.http3()?).await?;
                let request = h3_request(&prepared.request, &self.endpoint, None)?;
                let pending = checkout.client.start_fixed(request, Bytes::new()).await?;
                let opening: OpenReadFuture = Box::pin(async move {
                    let response = pending.open().await?;
                    Ok(h3_response_reader(response, auto_gzip))
                });
                (opening, vec![checkout.activity])
            }
        };
        let (reader, opener) = spawn_deferred_reader(opening, failure, Arc::clone(client));
        Ok((reader, activity, AbortTaskGuard::new(opener)))
    }

    async fn run_packet_worker(
        &self,
        context: PacketWorkerContext,
    ) -> Result<(), XhttpTransportError> {
        let PacketWorkerContext {
            mut input,
            session,
            response_cap,
            mut upload_client,
            upload_network,
            dial,
            failure,
        } = context;

        let mut sequence = 0_i64;
        let mut last_request = None;
        // The logical stream's main lease continues to cover its original
        // downlink client. Packet rotation can move the uplink to another
        // client, which needs an independent reservation until that uploader
        // rotates again or all of its response tasks have completed.
        let mut rotated_upload_usage = None;
        match self.http_version {
            XhttpHttpVersion::Http1 => loop {
                let Some(body) = input.take().await else {
                    return Ok(());
                };
                self.wait_packet_interval(&mut last_request).await?;
                self.rotate_packet_client_if_needed(
                    &mut upload_client,
                    &mut rotated_upload_usage,
                    upload_network.as_ref(),
                )
                .await?;
                let request = self.compose_packet(&session, &sequence.to_string(), body)?;
                sequence = sequence.wrapping_add(1);
                // The upstream H1 raw pool writes one request, then consumes
                // its response before that same connection can be checked out
                // again. Waiting here preserves that ordering and is what
                // makes returning a socket to our safe pool possible.
                let sent = self
                    .send_h1_packet(&upload_client, dial.stream()?, request)
                    .await?;
                // The answered POST's buffer carries the body after the one
                // gathering now, for as long as the flow keeps uploading.
                if let XhttpRequestBody::Bytes(spent) = sent.request.body {
                    input.recycle(spent);
                }
            },
            XhttpHttpVersion::Http2 | XhttpHttpVersion::Http3 => {
                // `scMaxBufferedPosts` is an inbound reassembly bound in Xray,
                // not an explicit client concurrency setting. Using it here
                // is a defensive cap on response monitors until normalized
                // xmux policy supplies the real client-side limit. Crucially,
                // the next request is released after its upload completes,
                // not after its response body drains.
                let mut responses = JoinSet::new();
                loop {
                    while responses.len() >= response_cap {
                        join_packet_response(&mut responses).await?;
                    }
                    while let Some(completed) = responses.try_join_next() {
                        packet_response_result(completed)?;
                    }

                    let Some(body) = take_packet_input(&mut input, &mut responses).await? else {
                        while !responses.is_empty() {
                            join_packet_response(&mut responses).await?;
                        }
                        return Ok(());
                    };

                    self.wait_packet_interval(&mut last_request).await?;
                    self.rotate_packet_client_if_needed(
                        &mut upload_client,
                        &mut rotated_upload_usage,
                        upload_network.as_ref(),
                    )
                    .await?;
                    let request = self.compose_packet(&session, &sequence.to_string(), body)?;
                    sequence = sequence.wrapping_add(1);
                    let (uploaded, uploaded_rx) = oneshot::channel();
                    let transport = self.clone();
                    let packet_client = Arc::clone(&upload_client);
                    let packet_dial = dial.clone();
                    let response_failure = Arc::clone(&failure);
                    responses.spawn(async move {
                        let result = transport
                            .send_multiplexed_packet(packet_client, packet_dial, request, uploaded)
                            .await;
                        // A completed POST can fail while the packet worker is
                        // blocked waiting for more uplink bytes. Publish that
                        // failure from the response task itself so a pending
                        // downlink read is woken immediately; the worker still
                        // joins the task to own cancellation and cleanup.
                        if let Err(error) = &result {
                            response_failure.record(error.clone());
                        }
                        result
                    });

                    match uploaded_rx.await {
                        Ok(Ok(())) => {}
                        Ok(Err(failure)) => {
                            responses.abort_all();
                            return Err(failure.into_transport_error());
                        }
                        Err(_) => {
                            let result = responses
                                .join_next()
                                .await
                                .ok_or(XhttpTransportError::UploadCompletionLost)?;
                            packet_response_result(result)?;
                            return Err(XhttpTransportError::UploadCompletionLost);
                        }
                    }
                }
            }
        }
    }

    async fn rotate_packet_client_if_needed(
        &self,
        client: &mut Arc<XmuxClient>,
        rotated_usage: &mut Option<XmuxUsageLease>,
        upload_network: Option<&NetworkChanges>,
    ) -> Result<(), XhttpTransportError> {
        let remaining = client.consume_request();
        if remaining <= 0 || client.is_expired((self.xmux.clock)()) || client.is_network_stale() {
            // Xray decrements the retiring client's budget before selecting a
            // replacement, and the request which triggers rotation does not
            // decrement the replacement. Preserve that slightly surprising
            // accounting so hMaxRequestTimes has the same observable cadence.
            let (replacement, usage) = self.xmux.select_client_for_network(upload_network).await?;
            *client = replacement;
            *rotated_usage = Some(usage);
        }
        Ok(())
    }

    async fn wait_packet_interval(
        &self,
        last_request: &mut Option<Instant>,
    ) -> Result<(), XhttpTransportError> {
        // Upstream gates on the lower bound before drawing. A mixed `0-N`
        // range therefore disables pacing entirely; drawing and sleeping for
        // its positive outcomes would be a wire-timing divergence.
        if self.config.min_posts_interval_ms.from > 0 {
            let delay_ms = self.draw(self.config.min_posts_interval_ms)?;
            if let Some(last) = *last_request {
                let deadline = last + Duration::from_millis(u64::from(delay_ms));
                tokio::time::sleep_until(deadline).await;
            }
        }
        *last_request = Some(Instant::now());
        Ok(())
    }

    async fn send_h1_packet(
        &self,
        client: &Arc<XmuxClient>,
        dial: XhttpDial,
        prepared: PreparedRequest,
    ) -> Result<PreparedRequest, XhttpTransportError> {
        debug_assert!(!prepared.auto_gzip);
        let body = fixed_packet_body(&prepared.request)?;
        let mut retry_stale_pool_entry = true;
        loop {
            let pooled = client.h1_pool.take().await;
            let was_pooled = pooled.is_some();
            let stream = match pooled {
                Some(stream) => stream,
                None => dial_one(&dial).await?,
            };
            let head = h1_request(&prepared.request, &self.endpoint);
            let pending = match start_fixed_request(stream, &head, body).await {
                Ok(pending) => pending,
                Err(error)
                    if was_pooled
                        && retry_stale_pool_entry
                        && matches!(
                            &error,
                            H1Error::RequestWrite {
                                bytes_written: 0,
                                ..
                            }
                        ) =>
                {
                    retry_stale_pool_entry = false;
                    continue;
                }
                Err(error) => {
                    client.mark_closed();
                    return Err(error.into());
                }
            };
            // Once the complete request is on the wire, a response/status
            // failure is authoritative. Retrying here would duplicate a POST
            // which the server may already have accepted; only a stale pooled
            // socket rejected during request delivery gets the one retry
            // above.
            let response = pending.open().await.map_err(|error| {
                client.mark_closed();
                XhttpTransportError::Http1(error)
            })?;
            let reusable = reusable_h1_stream(response)
                .await
                .inspect_err(|_| client.mark_closed())?;
            if let Some(stream) = reusable {
                client.h1_pool.put(stream).await;
            }
            return Ok(prepared);
        }
    }

    async fn send_multiplexed_packet(
        &self,
        client: Arc<XmuxClient>,
        dial: XhttpModeDial,
        request: PreparedRequest,
        uploaded: oneshot::Sender<Result<(), StoredFailure>>,
    ) -> Result<(), StoredFailure> {
        match self.http_version {
            XhttpHttpVersion::Http2 => {
                let dial = dial
                    .stream()
                    .map_err(|error| StoredFailure::from_error(&error))?;
                self.send_h2_packet(client, dial, request, uploaded).await
            }
            XhttpHttpVersion::Http3 => {
                let dial = dial
                    .http3()
                    .map_err(|error| StoredFailure::from_error(&error))?;
                self.send_h3_packet(client, dial, request, uploaded).await
            }
            XhttpHttpVersion::Http1 => Err(StoredFailure::from_error(
                &XhttpTransportError::MissingProtocolDial("multiplexed HTTP"),
            )),
        }
    }

    async fn send_h2_packet(
        &self,
        client: Arc<XmuxClient>,
        dial: XhttpDial,
        request: PreparedRequest,
        uploaded: oneshot::Sender<Result<(), StoredFailure>>,
    ) -> Result<(), StoredFailure> {
        let result = self
            .send_h2_packet_inner(Arc::clone(&client), dial, request, uploaded)
            .await;
        if result
            .as_ref()
            .is_err_and(XhttpTransportError::retires_client)
        {
            client.mark_closed();
        }
        result.map_err(|error| StoredFailure::from_error(&error))
    }

    async fn send_h2_packet_inner(
        &self,
        client: Arc<XmuxClient>,
        dial: XhttpDial,
        mut prepared: PreparedRequest,
        uploaded: oneshot::Sender<Result<(), StoredFailure>>,
    ) -> Result<(), XhttpTransportError> {
        let mut body = take_fixed_packet_body(&mut prepared.request)?;
        let auto_gzip = prepared.auto_gzip;
        let mut retried_stale = false;
        let mut uploaded = Some(uploaded);
        loop {
            let checkout = match client.h2_client(Arc::clone(&dial)).await {
                Ok(checkout) => checkout,
                Err(error) => {
                    if let Some(sender) = uploaded.take() {
                        let _ = sender.send(Err(StoredFailure::from_error(&error)));
                    }
                    return Err(error);
                }
            };
            let request = match h2_request(&prepared.request, &self.endpoint, Some(body.len())) {
                Ok(request) => request,
                Err(error) => {
                    if let Some(sender) = uploaded.take() {
                        let _ = sender.send(Err(StoredFailure::from_error(&error)));
                    }
                    return Err(error);
                }
            };
            // Go's HTTP/2 client ends a bodyless request on its HEADERS
            // frame; header/cookie data placement has no body at all.
            let opened = if body.is_empty() {
                checkout
                    .client
                    .start_fixed(request, Bytes::new())
                    .await
                    .map(|pending| (None, pending))
            } else {
                checkout
                    .client
                    .start_streaming(request)
                    .await
                    .map(|(upload, pending)| (Some(upload), pending))
            };
            let (upload, pending) = match opened {
                Ok(pair) => pair,
                Err(error)
                    if !retried_stale
                        && checkout.was_pooled
                        && error.is_stale_connection_before_request_commit(&checkout.client) =>
                {
                    client
                        .retire_h2_and_prewarm(&checkout, Arc::clone(&dial))
                        .await;
                    retried_stale = true;
                    continue;
                }
                Err(error) => {
                    if !checkout.client.is_live() {
                        checkout.retire();
                    }
                    let error = XhttpTransportError::Http2(error);
                    if let Some(sender) = uploaded.take() {
                        let _ = sender.send(Err(StoredFailure::from_error(&error)));
                    }
                    return Err(error);
                }
            };

            let h2_client = checkout.client.clone();
            let was_pooled = checkout.was_pooled;
            let Some(mut upload) = upload else {
                match pending.open().await {
                    Ok(response) => {
                        drop(prepared);
                        if let Some(sender) = uploaded.take() {
                            let _ = sender.send(Ok(()));
                        }
                        let _activity = checkout.activity;
                        let result = drain_h2_response(response, auto_gzip).await;
                        if result.is_ok()
                            && !h2_client.is_live()
                            && !client.is_closed()
                            && client.has_active_usage()
                        {
                            let _ = client.prewarm_h2(dial).await;
                        }
                        return result;
                    }
                    Err(error)
                        if !retried_stale
                            && was_pooled
                            && error.is_stale_connection_before_response(&h2_client) =>
                    {
                        client
                            .retire_h2_and_prewarm(&checkout, Arc::clone(&dial))
                            .await;
                        retried_stale = true;
                        continue;
                    }
                    Err(error) => {
                        if !h2_client.is_live()
                            || error.is_stale_connection_before_response(&h2_client)
                        {
                            checkout.retire();
                        }
                        let error = XhttpTransportError::Http2(error);
                        if let Some(sender) = uploaded.take() {
                            let _ = sender.send(Err(StoredFailure::from_error(&error)));
                        }
                        return Err(error);
                    }
                }
            };

            let attempt_body = if !retried_stale && was_pooled {
                body.clone()
            } else {
                std::mem::take(&mut body)
            };
            let mut upload_future = Box::pin(async move {
                upload
                    .send_owned(attempt_body)
                    .await
                    .map_err(XhttpTransportError::Http2)
            });
            let mut response_future = Box::pin(pending.open());
            let mut response = None;
            let mut retry_attempt = false;

            loop {
                tokio::select! {
                    upload_result = &mut upload_future => {
                        match upload_result {
                            Ok(()) => {
                                if let Some(sender) = uploaded.take() {
                                    let _ = sender.send(Ok(()));
                                }
                                break;
                            }
                            Err(error) => {
                                let stale_before_ack = !retried_stale
                                    && was_pooled
                                    && uploaded.is_some()
                                    && matches!(
                                        &error,
                                        XhttpTransportError::Http2(h2_err)
                                            if h2_err.is_stale_connection_before_response(&h2_client)
                                                || !h2_client.is_live()
                                    );
                                if stale_before_ack {
                                    retry_attempt = true;
                                    break;
                                }
                                if !h2_client.is_live() {
                                    checkout.retire();
                                }
                                if let Some(sender) = uploaded.take() {
                                    let _ = sender.send(Err(StoredFailure::from_error(&error)));
                                }
                                return Err(error);
                            }
                        }
                    }
                    response_result = &mut response_future, if response.is_none() => {
                        match response_result {
                            Ok(body) => response = Some(body),
                            Err(error) => {
                                let stale_before_ack = !retried_stale
                                    && was_pooled
                                    && uploaded.is_some()
                                    && error.is_stale_connection_before_response(&h2_client);
                                if stale_before_ack {
                                    retry_attempt = true;
                                    break;
                                }
                                if !h2_client.is_live()
                                    || error.is_stale_connection_before_response(&h2_client)
                                {
                                    checkout.retire();
                                }
                                let error = XhttpTransportError::Http2(error);
                                if let Some(sender) = uploaded.take() {
                                    let _ = sender.send(Err(StoredFailure::from_error(&error)));
                                }
                                return Err(error);
                            }
                        }
                    }
                }
            }
            drop(upload_future);

            if retry_attempt {
                drop(response_future);
                client
                    .retire_h2_and_prewarm(&checkout, Arc::clone(&dial))
                    .await;
                retried_stale = true;
                continue;
            }

            // Headers and any header/cookie padding in `prepared` are no longer
            // needed once the request body and/or response head succeeded.
            drop(prepared);
            let _activity = checkout.activity;
            let response = match response {
                Some(response) => response,
                None => match response_future.await {
                    Ok(response) => response,
                    Err(error) => {
                        if !h2_client.is_live()
                            || error.is_stale_connection_before_response(&h2_client)
                        {
                            _activity.lifecycle.retire();
                        }
                        return Err(XhttpTransportError::Http2(error));
                    }
                },
            };
            let result = drain_h2_response(response, auto_gzip).await;
            if result.is_ok()
                && !h2_client.is_live()
                && !client.is_closed()
                && client.has_active_usage()
            {
                let _ = client.prewarm_h2(dial).await;
            }
            return result;
        }
    }

    async fn send_h3_packet(
        &self,
        client: Arc<XmuxClient>,
        dial: XhttpH3Dial,
        request: PreparedRequest,
        uploaded: oneshot::Sender<Result<(), StoredFailure>>,
    ) -> Result<(), StoredFailure> {
        let result = self
            .send_h3_packet_inner(Arc::clone(&client), dial, request, uploaded)
            .await;
        if result
            .as_ref()
            .is_err_and(XhttpTransportError::retires_client)
        {
            client.mark_closed();
        }
        result.map_err(|error| StoredFailure::from_error(&error))
    }

    async fn send_h3_packet_inner(
        &self,
        client: Arc<XmuxClient>,
        dial: XhttpH3Dial,
        mut prepared: PreparedRequest,
        uploaded: oneshot::Sender<Result<(), StoredFailure>>,
    ) -> Result<(), XhttpTransportError> {
        let body = take_fixed_packet_body(&mut prepared.request)?;
        let auto_gzip = prepared.auto_gzip;
        let checkout = match client.h3_client(dial).await {
            Ok(checkout) => checkout,
            Err(error) => {
                let _ = uploaded.send(Err(StoredFailure::from_error(&error)));
                return Err(error);
            }
        };
        let request = match h3_request(&prepared.request, &self.endpoint, Some(body.len())) {
            Ok(request) => request,
            Err(error) => {
                let _ = uploaded.send(Err(StoredFailure::from_error(&error)));
                return Err(error);
            }
        };
        drop(prepared);
        let (mut upload, pending) = match checkout.client.start_streaming(request).await {
            Ok(exchange) => exchange,
            Err(error) => {
                let error = XhttpTransportError::Http3(error);
                let _ = uploaded.send(Err(StoredFailure::from_error(&error)));
                return Err(error);
            }
        };

        let mut uploaded = Some(uploaded);
        let mut upload_future = Box::pin(async move {
            upload
                .write_all(&body)
                .await
                .map_err(XhttpTransportError::Io)?;
            drop(body);
            upload.shutdown().await.map_err(XhttpTransportError::Io)
        });
        let mut response_future = Box::pin(pending.open());
        let mut response = None;

        loop {
            tokio::select! {
                upload_result = &mut upload_future => {
                    match upload_result {
                        Ok(()) => {
                            if let Some(sender) = uploaded.take() {
                                let _ = sender.send(Ok(()));
                            }
                            break;
                        }
                        Err(error) => {
                            if let Some(sender) = uploaded.take() {
                                let _ = sender.send(Err(StoredFailure::from_error(&error)));
                            }
                            return Err(error);
                        }
                    }
                }
                response_result = &mut response_future, if response.is_none() => {
                    match response_result {
                        Ok(body) => response = Some(body),
                        Err(error) => {
                            let error = XhttpTransportError::Http3(error);
                            if let Some(sender) = uploaded.take() {
                                let _ = sender.send(Err(StoredFailure::from_error(&error)));
                            }
                            return Err(error);
                        }
                    }
                }
            }
        }
        drop(upload_future);

        let response = match response {
            Some(response) => response,
            None => response_future.await?,
        };
        drain_h3_response(response, auto_gzip).await
    }

    async fn start_h2_streaming_with_retry(
        &self,
        client: &XmuxClient,
        dial: XhttpDial,
        prepared: &PreparedRequest,
    ) -> Result<(H2Checkout, H2Upload, H2PendingResponse), XhttpTransportError> {
        let mut retried_stale = false;
        loop {
            let checkout = client.h2_client(Arc::clone(&dial)).await?;
            let request = h2_request(&prepared.request, &self.endpoint, None)?;
            match checkout.client.start_streaming(request).await {
                Ok((upload, pending)) => return Ok((checkout, upload, pending)),
                Err(error)
                    if !retried_stale
                        && checkout.was_pooled
                        && error.is_stale_connection_before_request_commit(&checkout.client) =>
                {
                    client
                        .retire_h2_and_prewarm(&checkout, Arc::clone(&dial))
                        .await;
                    retried_stale = true;
                }
                Err(error) => {
                    if !checkout.client.is_live() {
                        checkout.retire();
                    }
                    return Err(XhttpTransportError::Http2(error));
                }
            }
        }
    }

    async fn start_h2_download_with_retry(
        &self,
        client: &XmuxClient,
        dial: XhttpDial,
        prepared: &PreparedRequest,
    ) -> Result<(H2Checkout, H2PendingResponse), XhttpTransportError> {
        let mut retried_stale = false;
        loop {
            let checkout = client.h2_client(Arc::clone(&dial)).await?;
            let request = h2_request(&prepared.request, &self.endpoint, None)?;
            match checkout.client.start_fixed(request, Bytes::new()).await {
                Ok(pending) => return Ok((checkout, pending)),
                Err(error)
                    if !retried_stale
                        && checkout.was_pooled
                        && error.is_stale_connection_before_request_commit(&checkout.client) =>
                {
                    client
                        .retire_h2_and_prewarm(&checkout, Arc::clone(&dial))
                        .await;
                    retried_stale = true;
                }
                Err(error) => {
                    if !checkout.client.is_live() {
                        checkout.retire();
                    }
                    return Err(XhttpTransportError::Http2(error));
                }
            }
        }
    }

    fn compose_stream(
        &self,
        session: &str,
        body: XhttpStreamBody,
    ) -> Result<PreparedRequest, XhttpTransportError> {
        let mut rng = self.rng_guard()?;
        let mut request =
            compose_stream_request(&self.config, &self.endpoint, session, body, &mut **rng)?;
        if self.http_version == XhttpHttpVersion::Http1 {
            request.headers.set("Connection", "close");
        }
        let auto_gzip = prepare_auto_gzip(&mut request, true);
        Ok(PreparedRequest { request, auto_gzip })
    }

    fn compose_packet(
        &self,
        session: &str,
        sequence: &str,
        payload: Vec<u8>,
    ) -> Result<PreparedRequest, XhttpTransportError> {
        let mut rng = self.rng_guard()?;
        let mut request = compose_packet_request(
            &self.config,
            &self.endpoint,
            session,
            sequence,
            payload,
            &mut **rng,
        )?;
        // Xray's H1 packet uploader calls Request.Write directly, bypassing
        // net/http.Transport's compression policy. H2/H3 packet requests do
        // pass through their transports and therefore receive auto-gzip.
        let auto_gzip =
            prepare_auto_gzip(&mut request, self.http_version != XhttpHttpVersion::Http1);
        Ok(PreparedRequest { request, auto_gzip })
    }

    fn draw(&self, range: super::config::NormalizedRange) -> Result<u32, XhttpTransportError> {
        let mut rng = self.rng_guard()?;
        draw_range(range, &mut **rng)
            .map_err(XhttpRequestError::from)
            .map_err(XhttpTransportError::from)
    }

    fn new_session_id(&self) -> Result<String, XhttpTransportError> {
        generate_session_id(&self.config.session_id, &mut **self.rng_guard()?)
            .map_err(XhttpTransportError::from)
    }

    fn rng_guard(&self) -> Result<StdMutexGuard<'_, Box<dyn RngCore + Send>>, XhttpTransportError> {
        self.rng
            .lock()
            .map_err(|_| XhttpTransportError::RandomStatePoisoned)
    }
}

async fn dial_one(dial: &XhttpDial) -> Result<BoxedTransportStream, XhttpTransportError> {
    dial().await.map_err(XhttpTransportError::Dial)
}

fn prepare_auto_gzip(request: &mut XhttpRequest, enabled: bool) -> bool {
    if !enabled
        || request.method == "HEAD"
        || header_value_ci(&request.headers, "Accept-Encoding")
            .is_some_and(|value| !value.is_empty())
        || header_value_ci(&request.headers, "Range").is_some_and(|value| !value.is_empty())
    {
        return false;
    }

    // An explicit empty Accept-Encoding has the same `Header.Get == ""`
    // result as an absent field in Go, so Transport replaces it with gzip.
    set_header_ci(&mut request.headers, "Accept-Encoding", "gzip");
    true
}

fn header_value_ci<'a>(headers: &'a XhttpHeaderMap, name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
        .map(|(_, value)| value)
}

fn set_header_ci(headers: &mut XhttpHeaderMap, name: &str, value: &str) {
    let mut rebuilt = XhttpHeaderMap::new();
    let mut replaced = false;
    for (candidate, candidate_value) in headers.iter() {
        if candidate.eq_ignore_ascii_case(name) {
            if !replaced {
                rebuilt.set(name, value);
                replaced = true;
            }
        } else {
            rebuilt.add(candidate, candidate_value);
        }
    }
    if !replaced {
        rebuilt.set(name, value);
    }
    *headers = rebuilt;
}

fn spawn_deferred_reader(
    opening: OpenReadFuture,
    failure: Arc<SharedFailure>,
    client: Arc<XmuxClient>,
) -> (BoxedRead, JoinHandle<()>) {
    let (opened, receiver) = oneshot::channel::<Result<BoxedRead, StoredFailure>>();
    let opener = tokio::spawn(async move {
        let result = match opening.await {
            Ok(reader) => Ok(reader),
            Err(error) => {
                let stored = StoredFailure::from_error(&error);
                client.mark_closed();
                failure.record(stored.clone());
                Err(stored)
            }
        };
        let _ = opened.send(result);
    });
    let receiving: OpenReadFuture = Box::pin(async move {
        match receiver.await {
            Ok(Ok(reader)) => Ok(reader),
            Ok(Err(failure)) => Err(failure.into_transport_error()),
            Err(_) => Err(XhttpTransportError::BackgroundTask(
                "deferred XHTTP response opener stopped".to_owned(),
            )),
        }
    });
    (Box::new(DeferredReader::new(receiving)), opener)
}

fn fixed_packet_body(request: &XhttpRequest) -> Result<&[u8], XhttpTransportError> {
    match &request.body {
        XhttpRequestBody::None => Ok(&[]),
        XhttpRequestBody::Bytes(body) => Ok(body),
        XhttpRequestBody::Streaming => Err(XhttpTransportError::BackgroundTask(
            "packet composer returned a streaming body".to_owned(),
        )),
    }
}

fn take_fixed_packet_body(request: &mut XhttpRequest) -> Result<Bytes, XhttpTransportError> {
    match std::mem::replace(&mut request.body, XhttpRequestBody::None) {
        XhttpRequestBody::None => Ok(Bytes::new()),
        XhttpRequestBody::Bytes(body) => Ok(Bytes::from(body)),
        XhttpRequestBody::Streaming => Err(XhttpTransportError::BackgroundTask(
            "packet composer returned a streaming body".to_owned(),
        )),
    }
}

fn gzip_response_reader<R>(reader: R) -> BoxedRead
where
    R: AsyncRead + Send + Unpin + 'static,
{
    let mut decoder = GzipDecoder::new(BufReader::new(ResponseBodyReader(reader)));
    // Go's compress/gzip reader transparently concatenates gzip members.
    decoder.multiple_members(true);
    Box::new(GzipResponseReader { decoder })
}

/// Marks transport-body errors before they enter the gzip decoder, allowing
/// the outer adapter to distinguish a connection/stream failure from a gzip
/// format failure. Only the latter is request-local and must not retire the
/// multiplexed xmux client.
struct ResponseBodyReader<R>(R);

impl<R> AsyncRead for ResponseBodyReader<R>
where
    R: AsyncRead + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.0).poll_read(cx, output) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(io::Error::new(
                error.kind(),
                ResponseBodyIoError(error),
            ))),
            result => result,
        }
    }
}

struct GzipResponseReader<R> {
    decoder: GzipDecoder<BufReader<ResponseBodyReader<R>>>,
}

impl<R> AsyncRead for GzipResponseReader<R>
where
    R: AsyncRead + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.decoder).poll_read(cx, output) {
            Poll::Ready(Err(error))
                if error
                    .get_ref()
                    .is_some_and(|source| source.is::<ResponseBodyIoError>()) =>
            {
                Poll::Ready(Err(error))
            }
            Poll::Ready(Err(error)) => {
                Poll::Ready(Err(io::Error::new(error.kind(), GzipDecodeError(error))))
            }
            result => result,
        }
    }
}

#[derive(Debug)]
struct ResponseBodyIoError(io::Error);

impl fmt::Display for ResponseBodyIoError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl std::error::Error for ResponseBodyIoError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        std::error::Error::source(&self.0)
    }
}

#[derive(Debug)]
struct GzipDecodeError(io::Error);

impl fmt::Display for GzipDecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "gzip response decode failed: {}", self.0)
    }
}

impl std::error::Error for GzipDecodeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

fn is_gzip_decode_error(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|source| {
        source.is::<GzipDecodeError>() || source.is::<StoredGzipDecodeError>()
    })
}

#[derive(Debug)]
struct StoredGzipDecodeError(Arc<str>);

impl fmt::Display for StoredGzipDecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

impl std::error::Error for StoredGzipDecodeError {}

fn h1_response_reader<R>(response: H1ResponseBody<R>, auto_gzip: bool) -> BoxedRead
where
    R: AsyncRead + Send + Unpin + 'static,
{
    let decode = auto_gzip
        && response
            .content_encoding()
            .is_some_and(|value| value.eq_ignore_ascii_case(b"gzip"));
    if decode {
        gzip_response_reader(response)
    } else {
        Box::new(response)
    }
}

fn h2_response_reader(response: H2ResponseBody, auto_gzip: bool) -> BoxedRead {
    let decode = auto_gzip
        && response
            .headers()
            .get(header::CONTENT_ENCODING)
            .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"gzip"));
    if decode {
        gzip_response_reader(response)
    } else {
        Box::new(response)
    }
}

fn h3_response_reader(response: H3ResponseBody, auto_gzip: bool) -> BoxedRead {
    let decode = auto_gzip
        && response
            .headers()
            .get(header::CONTENT_ENCODING)
            .is_some_and(|value| value.as_bytes() == b"gzip");
    if decode {
        gzip_response_reader(response)
    } else {
        Box::new(response)
    }
}

fn h1_request<'a>(request: &'a XhttpRequest, endpoint: &'a XhttpEndpoint) -> H1Request<'a> {
    H1Request {
        method: &request.method,
        target: &request.target,
        host: &endpoint.authority,
        headers: &request.headers,
    }
}

fn h2_request(
    request: &XhttpRequest,
    endpoint: &XhttpEndpoint,
    content_length: Option<usize>,
) -> Result<Request<()>, XhttpTransportError> {
    multiplexed_request(
        request,
        endpoint,
        content_length,
        Version::HTTP_2,
        "Go-http-client/2.0",
    )
    .map_err(XhttpTransportError::InvalidHttp2Request)
}

fn h3_request(
    request: &XhttpRequest,
    endpoint: &XhttpEndpoint,
    content_length: Option<usize>,
) -> Result<Request<()>, XhttpTransportError> {
    multiplexed_request(
        request,
        endpoint,
        content_length,
        Version::HTTP_3,
        "quic-go HTTP/3",
    )
    .map_err(XhttpTransportError::InvalidHttp3Request)
}

fn multiplexed_request(
    request: &XhttpRequest,
    endpoint: &XhttpEndpoint,
    content_length: Option<usize>,
    version: Version,
    default_user_agent: &'static str,
) -> Result<Request<()>, String> {
    let method =
        Method::from_bytes(request.method.as_bytes()).map_err(|error| error.to_string())?;
    let uri = format!(
        "{}://{}{}",
        endpoint.scheme.as_str(),
        endpoint.authority,
        request.target
    );
    let mut output = Request::builder()
        .version(version)
        .method(method.clone())
        .uri(uri)
        .body(())
        .map_err(|error| error.to_string())?;

    let mut saw_user_agent = false;
    for (name, value) in request.headers.iter() {
        if name.eq_ignore_ascii_case("host")
            || name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case("proxy-connection")
            || name.eq_ignore_ascii_case("transfer-encoding")
            || name.eq_ignore_ascii_case("upgrade")
            || name.eq_ignore_ascii_case("keep-alive")
        {
            continue;
        }
        if name.eq_ignore_ascii_case("user-agent") {
            if saw_user_agent {
                continue;
            }
            saw_user_agent = true;
            if value.is_empty() {
                continue;
            }
        }
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|error| error.to_string())?;
        if name == header::COOKIE {
            for cookie in split_cookie_header(value) {
                let value = HeaderValue::from_bytes(cookie.as_bytes())
                    .map_err(|error| error.to_string())?;
                output.headers_mut().append(header::COOKIE, value);
            }
        } else {
            let value =
                HeaderValue::from_bytes(value.as_bytes()).map_err(|error| error.to_string())?;
            output.headers_mut().append(name, value);
        }
    }
    if !saw_user_agent {
        output.headers_mut().insert(
            header::USER_AGENT,
            HeaderValue::from_static(default_user_agent),
        );
    }
    if let Some(content_length) =
        content_length.filter(|length| should_send_content_length(&method, *length))
    {
        let value = HeaderValue::from_bytes(content_length.to_string().as_bytes())
            .map_err(|error| error.to_string())?;
        output.headers_mut().insert(header::CONTENT_LENGTH, value);
    }
    Ok(output)
}

fn should_send_content_length(method: &Method, content_length: usize) -> bool {
    content_length > 0 || matches!(method.as_str(), "POST" | "PUT" | "PATCH")
}

fn split_cookie_header(mut value: &str) -> Vec<&str> {
    let mut cookies = Vec::new();
    while let Some(index) = value.find(';') {
        cookies.push(&value[..index]);
        value = value[index + 1..].trim_start_matches(' ');
    }
    if !value.is_empty() {
        cookies.push(value);
    }
    cookies
}

async fn drain_h1_response<R>(
    response: H1ResponseBody<R>,
    auto_gzip: bool,
) -> Result<(), XhttpTransportError>
where
    R: AsyncRead + Send + Unpin + 'static,
{
    let mut response = h1_response_reader(response, auto_gzip);
    tokio::io::copy(&mut response, &mut tokio::io::sink())
        .await
        .map_err(XhttpTransportError::Io)?;
    Ok(())
}

async fn reusable_h1_stream(
    mut response: H1ResponseBody<BoxedTransportStream>,
) -> Result<Option<BoxedTransportStream>, XhttpTransportError> {
    tokio::io::copy(&mut response, &mut tokio::io::sink())
        .await
        .map_err(XhttpTransportError::Io)?;
    match response.into_reusable() {
        Ok((stream, overread)) if overread.is_empty() => Ok(Some(stream)),
        Ok(_) | Err(_) => Ok(None),
    }
}

async fn drain_h2_response(
    response: H2ResponseBody,
    auto_gzip: bool,
) -> Result<(), XhttpTransportError> {
    let mut response = h2_response_reader(response, auto_gzip);
    tokio::io::copy(&mut response, &mut tokio::io::sink())
        .await
        .map_err(XhttpTransportError::Io)?;
    Ok(())
}

async fn drain_h3_response(
    response: H3ResponseBody,
    auto_gzip: bool,
) -> Result<(), XhttpTransportError> {
    let mut response = h3_response_reader(response, auto_gzip);
    tokio::io::copy(&mut response, &mut tokio::io::sink())
        .await
        .map_err(XhttpTransportError::Io)?;
    Ok(())
}

async fn join_packet_response(
    responses: &mut JoinSet<Result<(), StoredFailure>>,
) -> Result<(), XhttpTransportError> {
    let result = responses.join_next().await.ok_or_else(|| {
        XhttpTransportError::BackgroundTask("packet response set is empty".into())
    })?;
    packet_response_result(result)
}

/// The next POST body, while the POSTs still awaiting their responses are
/// watched for a failure. `None` once the flow has closed its uplink.
async fn take_packet_input(
    input: &mut PacketPipeReader,
    responses: &mut JoinSet<Result<(), StoredFailure>>,
) -> Result<Option<Vec<u8>>, XhttpTransportError> {
    loop {
        if responses.is_empty() {
            return Ok(input.take().await);
        }
        tokio::select! {
            response = responses.join_next() => {
                let response = response.ok_or_else(|| {
                    XhttpTransportError::BackgroundTask(
                        "packet response set became empty while awaiting completion".to_owned(),
                    )
                })?;
                packet_response_result(response)?;
            }
            body = input.take() => {
                return Ok(body);
            }
        }
    }
}

fn packet_response_result(
    result: Result<Result<(), StoredFailure>, tokio::task::JoinError>,
) -> Result<(), XhttpTransportError> {
    match result {
        Ok(Ok(())) => Ok(()),
        Ok(Err(failure)) => Err(failure.into_transport_error()),
        Err(error) => Err(XhttpTransportError::BackgroundTask(error.to_string())),
    }
}

#[derive(Clone, Debug)]
struct StoredFailure {
    kind: io::ErrorKind,
    message: Arc<str>,
    retires_client: bool,
}

impl StoredFailure {
    fn from_error(error: &(dyn std::error::Error + 'static)) -> Self {
        let retires_client = if let Some(error) = error.downcast_ref::<XhttpTransportError>() {
            error.retires_client()
        } else if let Some(error) = error.downcast_ref::<io::Error>() {
            !is_gzip_decode_error(error)
        } else {
            true
        };
        Self {
            kind: io::ErrorKind::ConnectionReset,
            message: Arc::from(error.to_string()),
            retires_client,
        }
    }

    fn from_io(error: &io::Error) -> Self {
        Self {
            kind: error.kind(),
            message: Arc::from(error.to_string()),
            retires_client: !is_gzip_decode_error(error),
        }
    }

    fn to_io_error(&self) -> io::Error {
        if self.retires_client {
            io::Error::new(self.kind, self.message.to_string())
        } else {
            io::Error::new(self.kind, StoredGzipDecodeError(Arc::clone(&self.message)))
        }
    }

    fn into_transport_error(self) -> XhttpTransportError {
        XhttpTransportError::Io(self.to_io_error())
    }
}

struct SharedFailure {
    failure: StdMutex<Option<StoredFailure>>,
    read_waker: AtomicWaker,
    write_waker: AtomicWaker,
}

impl SharedFailure {
    fn new() -> Self {
        Self {
            failure: StdMutex::new(None),
            read_waker: AtomicWaker::new(),
            write_waker: AtomicWaker::new(),
        }
    }

    fn record_error(&self, error: &(dyn std::error::Error + 'static)) {
        self.record(StoredFailure::from_error(error));
    }

    fn record_io(&self, error: &io::Error) {
        self.record(StoredFailure::from_io(error));
    }

    fn record(&self, failure: StoredFailure) {
        let mut stored = lock_unpoisoned(&self.failure);
        if stored.is_none() {
            *stored = Some(failure);
        }
        drop(stored);
        self.read_waker.wake();
        self.write_waker.wake();
    }

    fn read_error(&self, cx: &mut Context<'_>) -> Option<(io::Error, bool)> {
        self.error_after_register(cx, &self.read_waker)
    }

    fn write_error(&self, cx: &mut Context<'_>) -> Option<(io::Error, bool)> {
        self.error_after_register(cx, &self.write_waker)
    }

    fn error_after_register(
        &self,
        cx: &mut Context<'_>,
        waker: &AtomicWaker,
    ) -> Option<(io::Error, bool)> {
        if let Some(error) = lock_unpoisoned(&self.failure).as_ref() {
            return Some((error.to_io_error(), error.retires_client));
        }
        waker.register(cx.waker());
        lock_unpoisoned(&self.failure)
            .as_ref()
            .map(|error| (error.to_io_error(), error.retires_client))
    }
}

fn lock_unpoisoned<T>(mutex: &StdMutex<T>) -> StdMutexGuard<'_, T> {
    match mutex.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

// A split flow adds one optional lease without allocating a Vec for every
// existing non-split stream. Both slots are released by ordinary RAII.
struct FlowUsage {
    upload: XmuxUsageLease,
    download: Option<XmuxUsageLease>,
}

struct XhttpLogicalStream {
    downlink: BoxedRead,
    uplink: BoxedWrite,
    failure: Arc<SharedFailure>,
    background: Vec<JoinHandle<()>>,
    _connection_activity: Vec<ConnectionActivityLease>,
    _usage: FlowUsage,
}

struct AbortTaskGuard {
    task: Option<JoinHandle<()>>,
}

impl AbortTaskGuard {
    fn new(task: JoinHandle<()>) -> Self {
        Self { task: Some(task) }
    }

    fn into_handle(mut self) -> JoinHandle<()> {
        self.task
            .take()
            .expect("an XHTTP task guard is consumed only once")
    }
}

impl Drop for AbortTaskGuard {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

impl XhttpLogicalStream {
    fn retire_clients(&self) {
        self._usage.upload.client.mark_closed();
        if let Some(usage) = &self._usage.download {
            usage.client.mark_closed();
        }
    }
    fn new(
        downlink: BoxedRead,
        uplink: BoxedWrite,
        failure: Arc<SharedFailure>,
        background: Vec<JoinHandle<()>>,
        connection_activity: Vec<ConnectionActivityLease>,
        usage: FlowUsage,
    ) -> Self {
        Self {
            downlink,
            uplink,
            failure,
            background,
            _connection_activity: connection_activity,
            _usage: usage,
        }
    }
}

impl Drop for XhttpLogicalStream {
    fn drop(&mut self) {
        for task in &self.background {
            task.abort();
        }
    }
}

impl AsyncRead for XhttpLogicalStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some((error, retires_client)) = this.failure.read_error(cx) {
            if retires_client {
                this.retire_clients();
            }
            return Poll::Ready(Err(error));
        }
        // A chunk encoder can fail after `poll_write` accepted bytes. Polling
        // flush with the downlink's waker links that asynchronous uploader
        // failure to a reader which may otherwise sleep forever waiting for
        // the server. Pending does not gate the response read; it only
        // registers this same task to be woken when delivery or failure moves.
        if let Poll::Ready(Err(error)) = Pin::new(&mut this.uplink).poll_flush(cx) {
            this.retire_clients();
            this.failure.record_io(&error);
            return Poll::Ready(Err(error));
        }
        let before = output.filled().len();
        match Pin::new(&mut this.downlink).poll_read(cx, output) {
            Poll::Ready(Ok(())) => {
                let read = output.filled().len().saturating_sub(before);
                if read > 0 {
                    let client = this
                        ._usage
                        .download
                        .as_ref()
                        .map_or(&this._usage.upload.client, |usage| &usage.client);
                    client.record_transfer_bytes(read);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => {
                if !is_gzip_decode_error(&error) {
                    this.retire_clients();
                }
                this.failure.record_io(&error);
                Poll::Ready(Err(error))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for XhttpLogicalStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some((error, retires_client)) = this.failure.write_error(cx) {
            if retires_client {
                this.retire_clients();
            }
            return Poll::Ready(Err(error));
        }
        match Pin::new(&mut this.uplink).poll_write(cx, input) {
            Poll::Ready(Ok(written)) => {
                if written > 0 {
                    this._usage.upload.client.record_transfer_bytes(written);
                }
                Poll::Ready(Ok(written))
            }
            Poll::Ready(Err(error)) => {
                this.retire_clients();
                this.failure.record_io(&error);
                Poll::Ready(Err(error))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some((error, retires_client)) = this.failure.write_error(cx) {
            if retires_client {
                this.retire_clients();
            }
            return Poll::Ready(Err(error));
        }
        match Pin::new(&mut this.uplink).poll_flush(cx) {
            Poll::Ready(Err(error)) => {
                this.retire_clients();
                this.failure.record_io(&error);
                Poll::Ready(Err(error))
            }
            result => result,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if let Some((error, retires_client)) = this.failure.write_error(cx) {
            if retires_client {
                this.retire_clients();
            }
            return Poll::Ready(Err(error));
        }
        match Pin::new(&mut this.uplink).poll_shutdown(cx) {
            Poll::Ready(Err(error)) => {
                this.retire_clients();
                this.failure.record_io(&error);
                Poll::Ready(Err(error))
            }
            result => result,
        }
    }
}

impl TransportStream for XhttpLogicalStream {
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

enum DeferredReaderState {
    Opening(OpenReadFuture),
    Reading(BoxedRead),
    Failed(StoredFailure),
}

struct DeferredReader {
    state: DeferredReaderState,
}

impl DeferredReader {
    fn new(opening: OpenReadFuture) -> Self {
        Self {
            state: DeferredReaderState::Opening(opening),
        }
    }
}

impl AsyncRead for DeferredReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match &mut this.state {
                DeferredReaderState::Opening(opening) => match opening.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(reader)) => {
                        this.state = DeferredReaderState::Reading(reader);
                    }
                    Poll::Ready(Err(error)) => {
                        let failure = StoredFailure::from_error(&error);
                        let io_error = failure.to_io_error();
                        this.state = DeferredReaderState::Failed(failure);
                        return Poll::Ready(Err(io_error));
                    }
                },
                DeferredReaderState::Reading(reader) => {
                    return Pin::new(reader).poll_read(cx, output);
                }
                DeferredReaderState::Failed(failure) => {
                    return Poll::Ready(Err(failure.to_io_error()));
                }
            }
        }
    }
}

/// One selection domain matching Xray's `XmuxManager`.
///
/// Manager-level max concurrency/connections are sampled exactly once. The
/// other three ranges are sampled for every new client slot. A slot owns its
/// HTTP/2 connection pool and HTTP/1.1 raw upload pool; moving either pool to
/// the transport would collapse distinct XMUX client slots into one shared
/// pool, bypassing limits such as the v26.7.28 default `maxConnections == 3`.
struct XmuxManager {
    policy: XhttpXmuxPolicy,
    h2_window: H2ReceiveWindow,
    concurrency: i32,
    connections: i32,
    h1_idle_limit: usize,
    h2_keep_alive_period: Option<Duration>,
    h2_idle_timeout: Duration,
    rng: Arc<StdMutex<Box<dyn RngCore + Send>>>,
    clock: XhttpClock,
    clients: AsyncMutex<Vec<Arc<XmuxClient>>>,
}

impl XmuxManager {
    fn new(
        policy: XhttpXmuxPolicy,
        h2_window: H2ReceiveWindow,
        h1_idle_limit: usize,
        rng: Arc<StdMutex<Box<dyn RngCore + Send>>>,
        clock: XhttpClock,
        h2_idle_timeout: Duration,
    ) -> Result<Self, XhttpTransportError> {
        for range in [
            policy.max_concurrency,
            policy.max_connections,
            policy.c_max_reuse_times,
            policy.h_max_request_times,
            policy.h_max_reusable_secs,
        ] {
            if range.from > range.to {
                return Err(XhttpTransportError::DescendingXmuxRange);
            }
        }
        if policy.max_connections.to > 0 && policy.max_concurrency.to > 0 {
            return Err(XhttpTransportError::ConflictingXmuxConnectionLimits);
        }
        let (concurrency, connections) = {
            let mut rng = rng
                .lock()
                .map_err(|_| XhttpTransportError::RandomStatePoisoned)?;
            (
                draw_xmux_range(policy.max_concurrency, &mut **rng)?,
                draw_xmux_range(policy.max_connections, &mut **rng)?,
            )
        };
        let h2_keep_alive_period = match policy.h_keep_alive_period_secs {
            value if value < 0 => None,
            0 => Some(DEFAULT_H2_KEEP_ALIVE_PERIOD),
            value => Some(Duration::from_secs(value as u64)),
        };
        Ok(Self {
            policy,
            h2_window,
            concurrency,
            connections,
            h1_idle_limit,
            h2_keep_alive_period,
            h2_idle_timeout,
            rng,
            clock,
            clients: AsyncMutex::new(Vec::new()),
        })
    }

    #[cfg(test)]
    async fn select_client(
        self: &Arc<Self>,
    ) -> Result<(Arc<XmuxClient>, XmuxUsageLease), XhttpTransportError> {
        self.select_client_for_network(None).await
    }

    async fn evict_stale_network_clients(&self) {
        let mut stale = Vec::new();
        {
            let mut clients = self.clients.lock().await;
            clients.retain(|client| {
                if client.is_network_stale() {
                    client.closed.store(true, Ordering::Release);
                    stale.push(Arc::clone(client));
                    false
                } else {
                    true
                }
            });
        }
        for client in &stale {
            client.evict_idle_connections().await;
        }
        for client in &stale {
            client.abort_network_watcher();
        }
    }

    async fn select_client_for_network(
        self: &Arc<Self>,
        network_changes: Option<&NetworkChanges>,
    ) -> Result<(Arc<XmuxClient>, XmuxUsageLease), XhttpTransportError> {
        let now = (self.clock)();
        let mut stale = Vec::new();
        let mut clients = self.clients.lock().await;
        clients.retain(|client| {
            let matches_network = match (network_changes, &client.network_snapshot) {
                (Some(current), Some((saved, gen))) => {
                    saved.id() == current.id() && *gen == current.generation()
                }
                (Some(_), None) => false,
                (None, _) => !client.is_network_stale(),
            };
            if matches_network && client.is_reusable(now) {
                true
            } else {
                if !matches_network {
                    client.mark_closed();
                    stale.push(Arc::clone(client));
                }
                false
            }
        });

        let result = if clients.is_empty()
            || (self.connections > 0 && clients.len() < self.connections as usize)
        {
            let client = self.new_client(&mut clients, now, network_changes)?;
            let usage = XmuxUsageLease::new(Arc::clone(&client));
            drop(clients);
            Ok((client, usage))
        } else {
            let eligible: Vec<usize> = if self.concurrency > 0 {
                clients
                    .iter()
                    .enumerate()
                    .filter_map(|(index, client)| {
                        (client.open_usage.load(Ordering::Acquire) < self.concurrency)
                            .then_some(index)
                    })
                    .collect()
            } else {
                (0..clients.len()).collect()
            };
            if eligible.is_empty() {
                let client = self.new_client(&mut clients, now, network_changes)?;
                let usage = XmuxUsageLease::new(Arc::clone(&client));
                drop(clients);
                Ok((client, usage))
            } else {
                // Prefer the least-loaded healthy slot (idle slots first, then
                // lowest active stream count while steering new flows away from
                // bulk-heavy slots to prevent HTTP/2 HoL blocking). Ties among
                // equally loaded minimum-score slots break uniformly via RNG.
                let min_load = eligible
                    .iter()
                    .map(|&index| clients[index].effective_load())
                    .min()
                    .unwrap_or(0);
                let least_loaded: Vec<usize> = eligible
                    .into_iter()
                    .filter(|&index| clients[index].effective_load() == min_load)
                    .collect();
                let selected = if least_loaded.len() == 1 {
                    least_loaded[0]
                } else {
                    let mut rng = self
                        .rng
                        .lock()
                        .map_err(|_| XhttpTransportError::RandomStatePoisoned)?;
                    let offset = draw_index(least_loaded.len(), &mut **rng)?;
                    least_loaded[offset]
                };
                let client = Arc::clone(&clients[selected]);
                let left_usage = client.left_usage.load(Ordering::Acquire);
                if left_usage > 0 {
                    client.left_usage.fetch_sub(1, Ordering::AcqRel);
                }
                let usage = XmuxUsageLease::new(Arc::clone(&client));
                drop(clients);
                Ok((client, usage))
            }
        };
        for retired in stale {
            retired.evict_idle_connections().await;
        }
        result
    }

    fn new_client(
        self: &Arc<Self>,
        clients: &mut Vec<Arc<XmuxClient>>,
        now: Instant,
        network_changes: Option<&NetworkChanges>,
    ) -> Result<Arc<XmuxClient>, XhttpTransportError> {
        let (reuse_times, request_times, reusable_secs) = {
            let mut rng = self
                .rng
                .lock()
                .map_err(|_| XhttpTransportError::RandomStatePoisoned)?;
            (
                draw_xmux_range(self.policy.c_max_reuse_times, &mut **rng)?,
                draw_xmux_range(self.policy.h_max_request_times, &mut **rng)?,
                draw_xmux_range(self.policy.h_max_reusable_secs, &mut **rng)?,
            )
        };
        let left_usage = if reuse_times > 0 { reuse_times - 1 } else { -1 };
        let left_requests = if request_times > 0 {
            request_times
        } else {
            i32::MAX
        };
        let unreusable_at = if reusable_secs > 0 {
            Some(
                now.checked_add(Duration::from_secs(reusable_secs as u64))
                    .ok_or(XhttpTransportError::XmuxReusableDeadlineOverflow)?,
            )
        } else {
            None
        };
        let network_snapshot =
            network_changes.map(|changes| (changes.clone(), changes.generation()));
        let network_watcher = network_changes.and_then(|changes| {
            let handle = tokio::runtime::Handle::try_current().ok()?;
            let mut observer = changes.observe();
            let manager = Arc::downgrade(self);
            Some(
                handle
                    .spawn(async move {
                        if observer.changed().await.is_ok() {
                            if let Some(manager) = manager.upgrade() {
                                manager.evict_stale_network_clients().await;
                            }
                        }
                    })
                    .abort_handle(),
            )
        });
        let client = Arc::new(XmuxClient {
            h1_pool: H1Pool::new(self.h1_idle_limit),
            h2_pool: H2Pool::new(
                self.h2_keep_alive_period,
                self.h2_window,
                Arc::clone(&self.clock),
                self.h2_idle_timeout,
            ),
            h3_pool: H3Pool::new(Arc::clone(&self.clock), self.h2_idle_timeout),
            open_usage: AtomicI32::new(0),
            active_transfer_bytes: AtomicU64::new(0),
            left_usage: AtomicI32::new(left_usage),
            left_requests: AtomicI32::new(left_requests),
            unreusable_at,
            network_snapshot,
            network_watcher,
            closed: AtomicBool::new(false),
        });
        clients.push(Arc::clone(&client));
        Ok(client)
    }
}

struct XmuxClient {
    h1_pool: H1Pool,
    h2_pool: H2Pool,
    h3_pool: H3Pool,
    open_usage: AtomicI32,
    /// Cumulative payload bytes transferred while this slot has active flows;
    /// reset to zero when `open_usage` returns to zero.
    active_transfer_bytes: AtomicU64,
    left_usage: AtomicI32,
    left_requests: AtomicI32,
    unreusable_at: Option<Instant>,
    network_snapshot: Option<(NetworkChanges, u64)>,
    network_watcher: Option<AbortHandle>,
    closed: AtomicBool,
}

impl Drop for XmuxClient {
    fn drop(&mut self) {
        self.abort_network_watcher();
    }
}

impl XmuxClient {
    fn is_expired(&self, now: Instant) -> bool {
        self.unreusable_at.is_some_and(|deadline| now > deadline)
    }

    fn is_network_stale(&self) -> bool {
        self.network_snapshot
            .as_ref()
            .is_some_and(|(changes, gen)| changes.generation() != *gen)
    }

    fn is_reusable(&self, now: Instant) -> bool {
        !self.closed.load(Ordering::Acquire)
            && !self.is_network_stale()
            && self.left_usage.load(Ordering::Acquire) != 0
            && self.left_requests.load(Ordering::Acquire) > 0
            && !self.is_expired(now)
    }

    async fn evict_idle_connections(&self) {
        self.h1_pool.clear().await;
        self.h2_pool.evict_idle().await;
        self.h3_pool.evict_idle().await;
    }

    fn consume_request(&self) -> i32 {
        self.left_requests
            .fetch_sub(1, Ordering::AcqRel)
            .wrapping_sub(1)
    }

    fn abort_network_watcher(&self) {
        if let Some(watcher) = &self.network_watcher {
            watcher.abort();
        }
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn has_active_usage(&self) -> bool {
        self.open_usage.load(Ordering::Acquire) > 0
    }

    fn record_transfer_bytes(&self, bytes: usize) {
        self.active_transfer_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
    }

    /// Effective load score used to isolate interactive flows from busy or
    /// bulk-transferring XMUX slots.
    fn effective_load(&self) -> i32 {
        let active = self.open_usage.load(Ordering::Acquire).max(0);
        if active == 0 {
            return 0;
        }
        let bulk_penalty = if self.active_transfer_bytes.load(Ordering::Acquire)
            >= XMUX_BULK_SLOT_BYTES_THRESHOLD
        {
            XMUX_BULK_SLOT_LOAD_PENALTY
        } else {
            0
        };
        active.saturating_add(bulk_penalty)
    }

    fn mark_closed(&self) {
        self.closed.store(true, Ordering::Release);
        self.abort_network_watcher();
        self.h2_pool.close();
    }

    async fn h2_client(&self, dial: XhttpDial) -> Result<H2Checkout, XhttpTransportError> {
        self.h2_pool.client(dial).await
    }

    async fn prewarm_h2(&self, dial: XhttpDial) -> bool {
        if self.is_closed() {
            return false;
        }
        self.h2_pool.prewarm(dial).await
    }

    async fn retire_h2_and_prewarm(&self, checkout: &H2Checkout, dial: XhttpDial) -> bool {
        checkout.retire();
        if self.is_closed() {
            return false;
        }
        self.h2_pool.prewarm(dial).await
    }

    async fn h3_client(&self, dial: XhttpH3Dial) -> Result<H3Checkout, XhttpTransportError> {
        self.h3_pool.client(dial).await
    }
}

struct XmuxUsageLease {
    client: Arc<XmuxClient>,
}

impl XmuxUsageLease {
    fn new(client: Arc<XmuxClient>) -> Self {
        client.open_usage.fetch_add(1, Ordering::AcqRel);
        Self { client }
    }
}

impl Drop for XmuxUsageLease {
    fn drop(&mut self) {
        if self.client.open_usage.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.client
                .active_transfer_bytes
                .store(0, Ordering::Release);
        }
    }
}

fn draw_xmux_range<R: RngCore + ?Sized>(
    range: XhttpRange,
    rng: &mut R,
) -> Result<i32, XhttpTransportError> {
    if range.from > range.to {
        return Err(XhttpTransportError::DescendingXmuxRange);
    }
    if range.from == range.to {
        return Ok(range.from);
    }
    let span = (i64::from(range.to) - i64::from(range.from)) as u64;
    let offset = draw_below(span, rng)?;
    Ok((i64::from(range.from) + offset as i64) as i32)
}

fn draw_index<R: RngCore + ?Sized>(
    candidates: usize,
    rng: &mut R,
) -> Result<usize, XhttpTransportError> {
    let candidates =
        u64::try_from(candidates).map_err(|_| XhttpTransportError::XmuxCandidateCountTooLarge)?;
    let selected = draw_below(candidates, rng)?;
    usize::try_from(selected).map_err(|_| XhttpTransportError::XmuxCandidateCountTooLarge)
}

fn draw_below<R: RngCore + ?Sized>(upper: u64, rng: &mut R) -> Result<u64, XhttpTransportError> {
    debug_assert!(upper > 0);
    let threshold = upper.wrapping_neg() % upper;
    loop {
        let mut bytes = [0_u8; 8];
        rng.try_fill_bytes(&mut bytes)
            .map_err(XhttpTransportError::Random)?;
        let sample = u64::from_le_bytes(bytes);
        if sample >= threshold {
            return Ok(sample % upper);
        }
    }
}

struct H1Pool {
    idle: AsyncMutex<Vec<BoxedTransportStream>>,
    max_idle: usize,
}

impl H1Pool {
    fn new(max_idle: usize) -> Self {
        Self {
            idle: AsyncMutex::new(Vec::new()),
            max_idle,
        }
    }

    async fn take(&self) -> Option<BoxedTransportStream> {
        self.idle.lock().await.pop()
    }

    async fn put(&self, stream: BoxedTransportStream) {
        let mut idle = self.idle.lock().await;
        if idle.len() < self.max_idle {
            idle.push(stream);
        }
    }

    async fn clear(&self) {
        self.idle.lock().await.clear();
    }
}

struct H2Pool {
    state: Arc<AsyncMutex<H2PoolState>>,
    /// Propagated xmux read-idle/PING policy for every connection opened by
    /// this client slot.
    keep_alive_period: Option<Duration>,
    window: H2ReceiveWindow,
    clock: XhttpClock,
    idle_timeout: Duration,
    /// Set on `close()` / `Drop` to prevent background pre-warm tasks from
    /// starting or inserting new connections after teardown.
    closed: Arc<AtomicBool>,
    /// Bounded 1-slot abort handle for the single in-flight shared/pre-warm
    /// dial task, kept behind a non-async mutex so `Drop` and `close()` can
    /// cancel immediately without awaiting.
    in_flight_abort: Arc<StdMutex<Option<AbortHandle>>>,
}

impl Drop for H2Pool {
    fn drop(&mut self) {
        self.close();
    }
}

#[derive(Default)]
struct H2PoolState {
    connections: Vec<H2PoolConnection>,
    dialing: Option<Arc<H2DialAttempt>>,
}

struct H2PoolConnection {
    client: H2Client,
    lifecycle: Arc<ConnectionLifecycle>,
    fresh: bool,
}

struct H2Checkout {
    client: H2Client,
    activity: ConnectionActivityLease,
    was_pooled: bool,
}

impl H2Checkout {
    fn retire(&self) {
        self.activity.lifecycle.retire();
    }
}

struct ConnectionLifecycle {
    active: AtomicUsize,
    retired: AtomicBool,
    last_idle: StdMutex<Instant>,
    clock: XhttpClock,
}

impl ConnectionLifecycle {
    fn new(clock: XhttpClock) -> Self {
        let now = clock();
        Self {
            active: AtomicUsize::new(0),
            retired: AtomicBool::new(false),
            last_idle: StdMutex::new(now),
            clock,
        }
    }

    fn checkout(self: &Arc<Self>) -> ConnectionActivityLease {
        self.active.fetch_add(1, Ordering::AcqRel);
        ConnectionActivityLease {
            lifecycle: Arc::clone(self),
        }
    }

    fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire) > 0
    }

    fn is_retired(&self) -> bool {
        self.retired.load(Ordering::Acquire)
    }

    fn retire(&self) {
        self.retired.store(true, Ordering::Release);
    }

    fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    fn idle_for(&self, now: Instant) -> Duration {
        now.saturating_duration_since(*lock_unpoisoned(&self.last_idle))
    }
}

struct ConnectionActivityLease {
    lifecycle: Arc<ConnectionLifecycle>,
}

struct LeasedRead {
    inner: BoxedRead,
    _lease: ConnectionActivityLease,
}

impl AsyncRead for LeasedRead {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl Drop for ConnectionActivityLease {
    fn drop(&mut self) {
        if self.lifecycle.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            *lock_unpoisoned(&self.lifecycle.last_idle) = (self.lifecycle.clock)();
        }
    }
}

impl H2Pool {
    fn new(
        keep_alive_period: Option<Duration>,
        window: H2ReceiveWindow,
        clock: XhttpClock,
        idle_timeout: Duration,
    ) -> Self {
        Self {
            state: Arc::new(AsyncMutex::new(H2PoolState::default())),
            keep_alive_period,
            window,
            clock,
            idle_timeout,
            closed: Arc::new(AtomicBool::new(false)),
            in_flight_abort: Arc::new(StdMutex::new(None)),
        }
    }

    fn cancel_in_flight(&self) {
        if let Some(handle) = lock_unpoisoned(&self.in_flight_abort).take() {
            handle.abort();
        }
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.cancel_in_flight();
    }

    /// Triggers at most one bounded, deduplicated background warm dial when no
    /// live non-retired H2 connection with spare stream capacity is available
    /// and no dial is already in flight.
    async fn prewarm(&self, dial: XhttpDial) -> bool {
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        let mut state = self.state.lock().await;
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        let has_healthy_spare = state.connections.iter().any(|connection| {
            !connection.lifecycle.is_retired()
                && connection.client.is_live()
                && connection.lifecycle.active() < connection.client.current_max_send_streams()
        });
        if has_healthy_spare || state.dialing.is_some() {
            return false;
        }
        let attempt = Arc::new(H2DialAttempt::new());
        state.dialing = Some(Arc::clone(&attempt));
        self.spawn_dial(dial, attempt);
        true
    }

    async fn client(&self, dial: XhttpDial) -> Result<H2Checkout, XhttpTransportError> {
        loop {
            let mut state = self.state.lock().await;
            let now = (self.clock)();
            state.connections.retain(|connection| {
                !connection.lifecycle.is_retired()
                    && connection.client.is_live()
                    && (connection.fresh
                        || connection.lifecycle.is_active()
                        || connection.lifecycle.idle_for(now) < self.idle_timeout)
            });

            if let Some(connection) = state.connections.iter_mut().find(|connection| {
                !connection.lifecycle.is_retired()
                    && connection.lifecycle.active() < connection.client.current_max_send_streams()
            }) {
                let was_pooled = !connection.fresh;
                connection.fresh = false;
                return Ok(H2Checkout {
                    client: connection.client.clone(),
                    activity: connection.lifecycle.checkout(),
                    was_pooled,
                });
            }

            let attempt = match &state.dialing {
                Some(attempt) => Arc::clone(attempt),
                None => {
                    let attempt = Arc::new(H2DialAttempt::new());
                    state.dialing = Some(Arc::clone(&attempt));
                    self.spawn_dial(Arc::clone(&dial), Arc::clone(&attempt));
                    attempt
                }
            };
            drop(state);
            attempt.wait().await?;
        }
    }

    fn spawn_dial(&self, dial: XhttpDial, attempt: Arc<H2DialAttempt>) {
        let state = Arc::clone(&self.state);
        let clock = Arc::clone(&self.clock);
        let keep_alive_period = self.keep_alive_period;
        let window = self.window;
        let closed = Arc::clone(&self.closed);
        let in_flight_abort = Arc::clone(&self.in_flight_abort);
        let task = tokio::spawn(async move {
            let mut guard = H2DialTaskGuard::new(Arc::clone(&attempt));
            let result = async {
                let io = dial().await.map_err(XhttpTransportError::Dial)?;
                connect_h2_with_window(io, keep_alive_period, window)
                    .await
                    .map_err(XhttpTransportError::Http2)
            }
            .await;

            let mut pool_state = state.lock().await;
            let still_current = pool_state
                .dialing
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &attempt));
            if !still_current {
                return;
            }
            pool_state.dialing = None;
            let _ = lock_unpoisoned(&in_flight_abort).take();
            if closed.load(Ordering::Acquire) {
                guard.finish(H2DialOutcome::Failed(Arc::from("HTTP/2 pool closed")));
                return;
            }
            match result {
                Ok(client) => {
                    pool_state.connections.push(H2PoolConnection {
                        client,
                        lifecycle: Arc::new(ConnectionLifecycle::new(clock)),
                        fresh: true,
                    });
                    guard.finish(H2DialOutcome::Ready);
                }
                Err(error) => {
                    guard.finish(H2DialOutcome::Failed(Arc::from(error.to_string())));
                }
            }
        });
        let abort_handle = task.abort_handle();
        let mut slot = lock_unpoisoned(&self.in_flight_abort);
        if let Some(previous) = slot.replace(abort_handle.clone()) {
            previous.abort();
        }
        if self.closed.load(Ordering::Acquire) {
            if let Some(handle) = slot.take() {
                handle.abort();
            }
        }
    }

    async fn connection_activity_counts(&self) -> Vec<usize> {
        self.state
            .lock()
            .await
            .connections
            .iter()
            .map(|connection| connection.lifecycle.active())
            .collect()
    }

    async fn evict_idle(&self) {
        self.cancel_in_flight();
        let mut state = self.state.lock().await;
        if let Some(attempt) = state.dialing.take() {
            attempt.complete(H2DialOutcome::Failed(Arc::from(
                "HTTP/2 dial evicted on network change",
            )));
        }
        for connection in &state.connections {
            connection.lifecycle.retire();
        }
        state
            .connections
            .retain(|connection| connection.lifecycle.is_active());
    }
}

/// Ensures an aborted background H2 dial always resolves its `H2DialAttempt`
/// so any concurrent waiter wakes immediately instead of hanging.
struct H2DialTaskGuard {
    attempt: Arc<H2DialAttempt>,
    finished: bool,
}

impl H2DialTaskGuard {
    fn new(attempt: Arc<H2DialAttempt>) -> Self {
        Self {
            attempt,
            finished: false,
        }
    }

    fn finish(&mut self, outcome: H2DialOutcome) {
        self.finished = true;
        self.attempt.complete(outcome);
    }
}

impl Drop for H2DialTaskGuard {
    fn drop(&mut self) {
        if !self.finished {
            self.attempt
                .complete(H2DialOutcome::Failed(Arc::from("HTTP/2 dial cancelled")));
        }
    }
}

#[derive(Clone)]
enum H2DialOutcome {
    Pending,
    Ready,
    Failed(Arc<str>),
}

struct H2DialAttempt {
    outcome: watch::Sender<H2DialOutcome>,
}

impl H2DialAttempt {
    fn new() -> Self {
        let (outcome, _) = watch::channel(H2DialOutcome::Pending);
        Self { outcome }
    }

    fn complete(&self, outcome: H2DialOutcome) {
        self.outcome.send_replace(outcome);
    }

    async fn wait(&self) -> Result<(), XhttpTransportError> {
        let mut outcome = self.outcome.subscribe();
        loop {
            let current = outcome.borrow().clone();
            match current {
                H2DialOutcome::Pending => {}
                H2DialOutcome::Ready => return Ok(()),
                H2DialOutcome::Failed(reason) => {
                    return Err(XhttpTransportError::SharedHttp2Dial(reason));
                }
            }
            if outcome.changed().await.is_err() {
                return Err(XhttpTransportError::BackgroundTask(
                    "shared HTTP/2 dial disappeared".to_owned(),
                ));
            }
        }
    }
}

struct H3Pool {
    state: Arc<AsyncMutex<H3PoolState>>,
    clock: XhttpClock,
    idle_timeout: Duration,
}

#[derive(Default)]
struct H3PoolState {
    connections: Vec<H3PoolConnection>,
    dialing: Option<Arc<H3DialAttempt>>,
}

struct H3PoolConnection {
    client: H3Client,
    lifecycle: Arc<ConnectionLifecycle>,
    fresh: bool,
}

struct H3Checkout {
    client: H3Client,
    activity: ConnectionActivityLease,
}

impl H3Pool {
    fn new(clock: XhttpClock, idle_timeout: Duration) -> Self {
        Self {
            state: Arc::new(AsyncMutex::new(H3PoolState::default())),
            clock,
            idle_timeout,
        }
    }

    async fn client(&self, dial: XhttpH3Dial) -> Result<H3Checkout, XhttpTransportError> {
        loop {
            let mut state = self.state.lock().await;
            let now = (self.clock)();
            state.connections.retain(|connection| {
                connection.client.is_live()
                    && (connection.fresh
                        || connection.lifecycle.is_active()
                        || connection.lifecycle.idle_for(now) < self.idle_timeout)
            });

            if let Some(connection) = state
                .connections
                .iter_mut()
                .find(|connection| connection.lifecycle.active() < H3_REQUESTS_PER_CONNECTION)
            {
                connection.fresh = false;
                return Ok(H3Checkout {
                    client: connection.client.clone(),
                    activity: connection.lifecycle.checkout(),
                });
            }

            let attempt = match &state.dialing {
                Some(attempt) => Arc::clone(attempt),
                None => {
                    let attempt = Arc::new(H3DialAttempt::new());
                    state.dialing = Some(Arc::clone(&attempt));
                    self.spawn_dial(Arc::clone(&dial), Arc::clone(&attempt));
                    attempt
                }
            };
            drop(state);
            attempt.wait().await?;
        }
    }

    fn spawn_dial(&self, dial: XhttpH3Dial, attempt: Arc<H3DialAttempt>) {
        let state = Arc::clone(&self.state);
        let clock = Arc::clone(&self.clock);
        tokio::spawn(async move {
            let result = dial().await.map_err(XhttpTransportError::Http3);
            let mut pool_state = state.lock().await;
            let still_current = pool_state
                .dialing
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &attempt));
            if !still_current {
                return;
            }
            pool_state.dialing = None;
            match result {
                Ok(client) => {
                    pool_state.connections.push(H3PoolConnection {
                        client,
                        lifecycle: Arc::new(ConnectionLifecycle::new(clock)),
                        fresh: true,
                    });
                    attempt.complete(H3DialOutcome::Ready);
                }
                Err(error) => {
                    attempt.complete(H3DialOutcome::Failed(Arc::from(error.to_string())));
                }
            }
        });
    }

    async fn evict_idle(&self) {
        let mut state = self.state.lock().await;
        for connection in &state.connections {
            connection.lifecycle.retire();
        }
        state
            .connections
            .retain(|connection| connection.lifecycle.is_active());
    }
}

#[derive(Clone)]
enum H3DialOutcome {
    Pending,
    Ready,
    Failed(Arc<str>),
}

struct H3DialAttempt {
    outcome: watch::Sender<H3DialOutcome>,
}

impl H3DialAttempt {
    fn new() -> Self {
        let (outcome, _) = watch::channel(H3DialOutcome::Pending);
        Self { outcome }
    }

    fn complete(&self, outcome: H3DialOutcome) {
        self.outcome.send_replace(outcome);
    }

    async fn wait(&self) -> Result<(), XhttpTransportError> {
        let mut outcome = self.outcome.subscribe();
        loop {
            match outcome.borrow().clone() {
                H3DialOutcome::Pending => {}
                H3DialOutcome::Ready => return Ok(()),
                H3DialOutcome::Failed(reason) => {
                    return Err(XhttpTransportError::SharedHttp3Dial(reason));
                }
            }
            if outcome.changed().await.is_err() {
                return Err(XhttpTransportError::BackgroundTask(
                    "shared HTTP/3 dial disappeared".to_owned(),
                ));
            }
        }
    }
}

#[cfg(test)]
mod packet_buffer_tests {
    use tokio::io::AsyncWriteExt;

    use super::*;

    #[tokio::test]
    async fn packet_input_is_taken_whole_while_responses_are_watched() {
        const MAX_PACKET: usize = 500_000;
        let (mut writer, mut input) = packet_pipe(MAX_PACKET);
        let mut responses = JoinSet::new();

        writer.write_all(b"vless-header").await.unwrap();
        let body = take_packet_input(&mut input, &mut responses)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(body, b"vless-header");
        assert!(body.capacity() < MAX_PACKET);

        // An answered POST is reaped while the worker waits for input.
        responses.spawn(async { Ok(()) });
        let full = vec![0x42_u8; MAX_PACKET];
        writer.write_all(&full).await.unwrap();
        let body = take_packet_input(&mut input, &mut responses)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(body.len(), MAX_PACKET);
        assert_eq!(body.capacity(), MAX_PACKET);

        // A failed one ends the worker though nothing was written.
        responses.spawn(async {
            Err(StoredFailure::from_error(
                &XhttpTransportError::UploadCompletionLost,
            ))
        });
        let failed = take_packet_input(&mut input, &mut responses).await;
        assert!(failed.is_err());

        drop(writer);
        let closed = take_packet_input(&mut input, &mut responses).await.unwrap();
        assert_eq!(closed, None);
    }

    #[test]
    fn take_fixed_packet_body_transfers_vec_without_copying_and_clears_request() {
        let payload = vec![0x7a_u8; 256];
        let ptr = payload.as_ptr();
        let mut request = XhttpRequest {
            method: "POST".to_owned(),
            target: "/upload".to_owned(),
            headers: XhttpHeaderMap::new(),
            body: XhttpRequestBody::Bytes(payload),
        };

        let taken = take_fixed_packet_body(&mut request).unwrap();
        assert_eq!(taken.as_ptr(), ptr);
        assert_eq!(taken.len(), 256);
        assert!(matches!(request.body, XhttpRequestBody::None));
    }
}

#[cfg(test)]
mod request_sanitizer_tests {
    use super::*;
    use crate::stream::http_headers::HeaderMap as XhttpHeaderMap;

    fn request(method: &str, headers: XhttpHeaderMap) -> XhttpRequest {
        XhttpRequest {
            method: method.to_owned(),
            target: "/resource".to_owned(),
            headers,
            body: XhttpRequestBody::None,
        }
    }

    fn endpoint() -> XhttpEndpoint {
        XhttpEndpoint::new(super::super::config::XhttpScheme::Https, "example.com")
            .expect("test endpoint")
    }

    #[test]
    fn zero_content_length_is_emitted_only_for_post_put_and_patch() {
        for (method, expected) in [
            ("POST", true),
            ("PUT", true),
            ("PATCH", true),
            ("DELETE", false),
            ("OPTIONS", false),
            ("GET", false),
            ("HEAD", false),
            ("PURGE", false),
        ] {
            let request = request(method, XhttpHeaderMap::new());
            for output in [
                h2_request(&request, &endpoint(), Some(0)).expect("H2 request"),
                h3_request(&request, &endpoint(), Some(0)).expect("H3 request"),
            ] {
                assert_eq!(
                    output.headers().contains_key(header::CONTENT_LENGTH),
                    expected,
                    "method={method} version={:?}",
                    output.version()
                );
            }
        }
    }

    #[test]
    fn positive_content_length_is_emitted_for_arbitrary_methods() {
        let request = request("PURGE", XhttpHeaderMap::new());
        for output in [
            h2_request(&request, &endpoint(), Some(7)).expect("H2 request"),
            h3_request(&request, &endpoint(), Some(7)).expect("H3 request"),
        ] {
            assert_eq!(output.headers()[header::CONTENT_LENGTH], "7");
        }
    }

    #[test]
    fn user_agent_absent_empty_and_custom_are_distinct() {
        let absent = request("GET", XhttpHeaderMap::new());
        assert_eq!(
            h2_request(&absent, &endpoint(), None).unwrap().headers()[header::USER_AGENT],
            "Go-http-client/2.0"
        );
        assert_eq!(
            h3_request(&absent, &endpoint(), None).unwrap().headers()[header::USER_AGENT],
            "quic-go HTTP/3"
        );

        let mut empty_headers = XhttpHeaderMap::new();
        empty_headers.set("User-Agent", "");
        let empty = request("GET", empty_headers);
        assert!(!h2_request(&empty, &endpoint(), None)
            .unwrap()
            .headers()
            .contains_key(header::USER_AGENT));
        assert!(!h3_request(&empty, &endpoint(), None)
            .unwrap()
            .headers()
            .contains_key(header::USER_AGENT));

        let mut custom_headers = XhttpHeaderMap::new();
        custom_headers.set("User-Agent", "custom-agent");
        let custom = request("GET", custom_headers);
        assert_eq!(
            h2_request(&custom, &endpoint(), None).unwrap().headers()[header::USER_AGENT],
            "custom-agent"
        );
        assert_eq!(
            h3_request(&custom, &endpoint(), None).unwrap().headers()[header::USER_AGENT],
            "custom-agent"
        );
    }

    #[test]
    fn multiplexed_cookie_is_split_and_connection_headers_are_removed() {
        let mut headers = XhttpHeaderMap::new();
        headers.set("Cookie", "a=1; b=2; c=3");
        headers.set("Connection", "close");
        headers.set("Keep-Alive", "timeout=5");
        let request = request("GET", headers);
        for output in [
            h2_request(&request, &endpoint(), None).expect("H2 request"),
            h3_request(&request, &endpoint(), None).expect("H3 request"),
        ] {
            let cookies: Vec<_> = output
                .headers()
                .get_all(header::COOKIE)
                .iter()
                .map(|value| value.to_str().expect("ASCII cookie"))
                .collect();
            assert_eq!(cookies, ["a=1", "b=2", "c=3"]);
            assert!(!output.headers().contains_key(header::CONNECTION));
            assert!(!output.headers().contains_key("keep-alive"));
        }
    }

    #[test]
    fn duplicate_canonical_headers_keep_add_order_on_multiplexed_requests() {
        let mut headers = XhttpHeaderMap::new();
        headers.add("X-Foo", "first");
        headers.add("X-Foo", "second");
        let mut request = request("GET", headers);

        // Auto-gzip rebuilds the header map before every downlink request; it
        // must replace only Accept-Encoding and preserve unrelated Add values.
        assert!(prepare_auto_gzip(&mut request, true));
        for output in [
            h2_request(&request, &endpoint(), None).expect("H2 request"),
            h3_request(&request, &endpoint(), None).expect("H3 request"),
        ] {
            let values: Vec<_> = output
                .headers()
                .get_all("x-foo")
                .iter()
                .map(|value| value.to_str().expect("ASCII test header"))
                .collect();
            assert_eq!(values, ["first", "second"]);
        }
    }

    #[test]
    fn auto_gzip_matches_go_transport_request_conditions() {
        let mut absent = request("GET", XhttpHeaderMap::new());
        assert!(prepare_auto_gzip(&mut absent, true));
        assert_eq!(absent.headers.get("Accept-Encoding"), Some("gzip"));

        let mut empty_headers = XhttpHeaderMap::new();
        empty_headers.set("accept-encoding", "");
        let mut explicit_empty = request("GET", empty_headers);
        assert!(prepare_auto_gzip(&mut explicit_empty, true));
        assert_eq!(explicit_empty.headers.get("Accept-Encoding"), Some("gzip"));
        assert_eq!(
            explicit_empty
                .headers
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case("Accept-Encoding"))
                .count(),
            1
        );

        let mut custom_headers = XhttpHeaderMap::new();
        custom_headers.set("Accept-Encoding", "br");
        let mut custom = request("GET", custom_headers);
        assert!(!prepare_auto_gzip(&mut custom, true));
        assert_eq!(custom.headers.get("Accept-Encoding"), Some("br"));

        let mut range_headers = XhttpHeaderMap::new();
        range_headers.set("Range", "bytes=0-9");
        let mut ranged = request("GET", range_headers);
        assert!(!prepare_auto_gzip(&mut ranged, true));
        assert!(ranged.headers.get("Accept-Encoding").is_none());

        let mut empty_range_headers = XhttpHeaderMap::new();
        empty_range_headers.set("Range", "");
        let mut empty_range = request("GET", empty_range_headers);
        assert!(prepare_auto_gzip(&mut empty_range, true));

        let mut head = request("HEAD", XhttpHeaderMap::new());
        assert!(!prepare_auto_gzip(&mut head, true));
        assert!(head.headers.get("Accept-Encoding").is_none());
    }

    #[test]
    fn raw_h1_packet_path_bypasses_auto_gzip() {
        let mut packet = request("POST", XhttpHeaderMap::new());
        assert!(!prepare_auto_gzip(&mut packet, false));
        assert!(packet.headers.get("Accept-Encoding").is_none());
    }

    #[test]
    fn stored_gzip_failure_remains_request_local_across_packet_worker_round_trips() {
        let decode = io::Error::new(
            io::ErrorKind::InvalidData,
            GzipDecodeError(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed member",
            )),
        );
        let first = StoredFailure::from_io(&decode);
        assert!(!first.retires_client);

        let transport_error = first.into_transport_error();
        assert!(!transport_error.retires_client());
        let second = StoredFailure::from_error(&transport_error);
        assert!(!second.retires_client);
    }
}

#[cfg(test)]
mod xmux_reservation_tests {
    use rand::rngs::mock::StepRng;
    use tokio::io::AsyncReadExt;

    use super::*;

    #[tokio::test]
    async fn simultaneous_selections_reserve_max_concurrency_before_unlocking() {
        let rng: Arc<StdMutex<Box<dyn RngCore + Send>>> =
            Arc::new(StdMutex::new(Box::new(StepRng::new(0, 0))));
        // Keep every range exact so this locking test cannot enter random
        // rejection sampling. Only maxConcurrency is relevant here.
        let policy = XhttpXmuxPolicy {
            max_concurrency: XhttpRange::exact(1),
            max_connections: XhttpRange::exact(0),
            c_max_reuse_times: XhttpRange::exact(0),
            h_max_request_times: XhttpRange::exact(1),
            h_max_reusable_secs: XhttpRange::exact(0),
            h_keep_alive_period_secs: 0,
        };
        let manager = Arc::new(
            XmuxManager::new(
                policy,
                H2ReceiveWindow::Fixed(super::super::config::DEFAULT_H2_STREAM_RECEIVE_WINDOW),
                MAX_H1_IDLE_UPLOAD_STREAMS,
                rng,
                Arc::new(Instant::now),
                HTTP_MULTIPLEXED_IDLE_TIMEOUT,
            )
            .expect("xmux manager"),
        );

        // `join!` polls both selections before this test can construct any
        // follow-up state. If reservation happened after selection, both
        // futures would deterministically observe usage zero and return the
        // same explicitly selected maxConcurrency=1 client.
        let (first, second) = tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(manager.select_client(), manager.select_client())
        })
        .await
        .expect("simultaneous xmux selections deadlocked");
        let (first_client, first_usage) = first.expect("first selection");
        let (second_client, second_usage) = second.expect("second selection");

        assert!(!Arc::ptr_eq(&first_client, &second_client));
        assert_eq!(first_client.open_usage.load(Ordering::Acquire), 1);
        assert_eq!(second_client.open_usage.load(Ordering::Acquire), 1);

        drop((first_usage, second_usage));
        assert_eq!(first_client.open_usage.load(Ordering::Acquire), 0);
        assert_eq!(second_client.open_usage.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn xmux_client_aborts_network_watcher_on_close_and_drop() {
        let rng: Arc<StdMutex<Box<dyn RngCore + Send>>> =
            Arc::new(StdMutex::new(Box::new(StepRng::new(0, 0))));
        let policy = XhttpXmuxPolicy {
            max_concurrency: XhttpRange::exact(1),
            max_connections: XhttpRange::exact(0),
            c_max_reuse_times: XhttpRange::exact(0),
            h_max_request_times: XhttpRange::exact(1),
            h_max_reusable_secs: XhttpRange::exact(0),
            h_keep_alive_period_secs: 0,
        };
        let manager = Arc::new(
            XmuxManager::new(
                policy,
                H2ReceiveWindow::Fixed(super::super::config::DEFAULT_H2_STREAM_RECEIVE_WINDOW),
                MAX_H1_IDLE_UPLOAD_STREAMS,
                rng,
                Arc::new(Instant::now),
                HTTP_MULTIPLEXED_IDLE_TIMEOUT,
            )
            .expect("xmux manager"),
        );
        let changes = NetworkChanges::default();
        let (first, first_usage) = manager
            .select_client_for_network(Some(&changes))
            .await
            .expect("first client");
        let first_watcher = first
            .network_watcher
            .clone()
            .expect("watcher handle should be tracked");
        assert!(!first_watcher.is_finished());

        first.mark_closed();
        tokio::task::yield_now().await;
        assert!(
            first_watcher.is_finished(),
            "closing an XmuxClient must abort its network watcher task"
        );
        drop((first, first_usage));

        let (second, second_usage) = manager
            .select_client_for_network(Some(&changes))
            .await
            .expect("second client");
        let second_watcher = second
            .network_watcher
            .clone()
            .expect("watcher handle should be tracked");
        assert!(!second_watcher.is_finished());

        drop((second, second_usage, manager));
        tokio::task::yield_now().await;
        assert!(
            second_watcher.is_finished(),
            "dropping XmuxClient/XmuxManager must abort its network watcher task"
        );
    }

    #[test]
    fn h2_keepalive_defaults_to_30s_and_honors_explicit_overrides() {
        let config = XhttpConfig::normalize(super::super::config::XhttpConfigInput::default())
            .expect("default config");
        let endpoint = XhttpEndpoint::new(super::super::config::XhttpScheme::Https, "example.test")
            .expect("endpoint");

        let default_transport = XhttpTransport::new(
            config.clone(),
            endpoint.clone(),
            XhttpHttpVersion::Http2,
            XhttpXmuxPolicy::default(),
        )
        .expect("default transport");
        assert_eq!(
            default_transport.h2_keep_alive_period(),
            Some(Duration::from_secs(30))
        );

        let custom_transport = XhttpTransport::new(
            config.clone(),
            endpoint.clone(),
            XhttpHttpVersion::Http2,
            XhttpXmuxPolicy {
                h_keep_alive_period_secs: 60,
                ..XhttpXmuxPolicy::default()
            },
        )
        .expect("custom transport");
        assert_eq!(
            custom_transport.h2_keep_alive_period(),
            Some(Duration::from_secs(60))
        );

        let disabled_transport = XhttpTransport::new(
            config,
            endpoint,
            XhttpHttpVersion::Http2,
            XhttpXmuxPolicy {
                h_keep_alive_period_secs: -1,
                ..XhttpXmuxPolicy::default()
            },
        )
        .expect("disabled transport");
        assert_eq!(disabled_transport.h2_keep_alive_period(), None);
    }

    struct PrewarmDropProbe(Arc<AtomicUsize>);

    impl Drop for PrewarmDropProbe {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn h2_pool_prewarm_deduplicates_and_serves_warm_connection() {
        let pool = H2Pool::new(
            None,
            H2ReceiveWindow::Fixed(super::super::config::DEFAULT_H2_STREAM_RECEIVE_WINDOW),
            Arc::new(Instant::now),
            HTTP_MULTIPLEXED_IDLE_TIMEOUT,
        );
        let dial_calls = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(tokio::sync::Notify::new());
        let server_tasks = Arc::new(StdMutex::new(Vec::<JoinHandle<()>>::new()));

        let dial_calls_ref = Arc::clone(&dial_calls);
        let gate_ref = Arc::clone(&gate);
        let server_tasks_ref = Arc::clone(&server_tasks);
        let dial: XhttpDial = Arc::new(move || {
            let dial_calls = Arc::clone(&dial_calls_ref);
            let gate = Arc::clone(&gate_ref);
            let server_tasks = Arc::clone(&server_tasks_ref);
            Box::pin(async move {
                dial_calls.fetch_add(1, Ordering::SeqCst);
                gate.notified().await;
                let (client_io, server_io) = tokio::io::duplex(64 * 1024);
                let task = tokio::spawn(async move {
                    let mut conn = h2::server::handshake(server_io).await.unwrap();
                    while let Some(next) = conn.accept().await {
                        let _ = next;
                    }
                });
                lock_unpoisoned(&server_tasks).push(task);
                Ok(Box::new(client_io) as BoxedTransportStream)
            })
        });

        // Multiple concurrent pre-warms must collapse to at most 1 in-flight dial.
        let started_first = pool.prewarm(Arc::clone(&dial)).await;
        let started_second = pool.prewarm(Arc::clone(&dial)).await;
        let started_third = pool.prewarm(Arc::clone(&dial)).await;
        assert!(
            started_first,
            "first prewarm should spawn a bounded warm dial"
        );
        assert!(!started_second, "second prewarm must be deduplicated");
        assert!(!started_third, "third prewarm must be deduplicated");

        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        assert_eq!(dial_calls.load(Ordering::SeqCst), 1);

        // Complete the warm dial, then verify the next checkout hits the warm connection
        // without opening a second connection.
        gate.notify_one();
        let checkout = pool
            .client(Arc::clone(&dial))
            .await
            .expect("warm H2 checkout");
        assert!(checkout.client.is_live());
        assert_eq!(dial_calls.load(Ordering::SeqCst), 1);

        // Prewarm while a healthy spare connection exists is a no-op.
        assert!(!pool.prewarm(Arc::clone(&dial)).await);
        assert_eq!(dial_calls.load(Ordering::SeqCst), 1);

        drop(checkout);
        for task in lock_unpoisoned(&server_tasks).drain(..) {
            task.abort();
        }
    }

    #[tokio::test]
    async fn h2_pool_prewarm_cancels_cleanly_on_drop_and_close() {
        // 1. Cancellation on Drop (no leaked background task).
        let dropped = Arc::new(AtomicUsize::new(0));
        let (started_tx, started_rx) = oneshot::channel::<()>();
        let started_tx = Arc::new(StdMutex::new(Some(started_tx)));
        let dropped_ref = Arc::clone(&dropped);
        let dial: XhttpDial = Arc::new(move || {
            let probe = PrewarmDropProbe(Arc::clone(&dropped_ref));
            let started_tx = Arc::clone(&started_tx);
            Box::pin(async move {
                let _probe = probe;
                if let Some(tx) = lock_unpoisoned(&started_tx).take() {
                    let _ = tx.send(());
                }
                std::future::pending::<Result<BoxedTransportStream, TransportError>>().await
            })
        });

        let pool = H2Pool::new(
            None,
            H2ReceiveWindow::Fixed(super::super::config::DEFAULT_H2_STREAM_RECEIVE_WINDOW),
            Arc::new(Instant::now),
            HTTP_MULTIPLEXED_IDLE_TIMEOUT,
        );
        assert!(pool.prewarm(Arc::clone(&dial)).await);
        started_rx.await.unwrap();
        let abort_handle = lock_unpoisoned(&pool.in_flight_abort)
            .clone()
            .expect("in-flight prewarm handle must be tracked");
        assert!(!abort_handle.is_finished());

        drop(pool);
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            abort_handle.is_finished(),
            "dropping H2Pool must abort its in-flight prewarm task"
        );
        assert_eq!(
            dropped.load(Ordering::SeqCst),
            1,
            "aborted prewarm future must drop cleanly without leaking"
        );

        // 2. Cancellation on explicit close() + rejection of subsequent prewarms.
        let dropped2 = Arc::new(AtomicUsize::new(0));
        let (started_tx2, started_rx2) = oneshot::channel::<()>();
        let started_tx2 = Arc::new(StdMutex::new(Some(started_tx2)));
        let dropped2_ref = Arc::clone(&dropped2);
        let dial2: XhttpDial = Arc::new(move || {
            let probe = PrewarmDropProbe(Arc::clone(&dropped2_ref));
            let started_tx2 = Arc::clone(&started_tx2);
            Box::pin(async move {
                let _probe = probe;
                if let Some(tx) = lock_unpoisoned(&started_tx2).take() {
                    let _ = tx.send(());
                }
                std::future::pending::<Result<BoxedTransportStream, TransportError>>().await
            })
        });

        let pool2 = H2Pool::new(
            None,
            H2ReceiveWindow::Fixed(super::super::config::DEFAULT_H2_STREAM_RECEIVE_WINDOW),
            Arc::new(Instant::now),
            HTTP_MULTIPLEXED_IDLE_TIMEOUT,
        );
        assert!(pool2.prewarm(Arc::clone(&dial2)).await);
        started_rx2.await.unwrap();
        let abort_handle2 = lock_unpoisoned(&pool2.in_flight_abort)
            .clone()
            .expect("tracked prewarm handle");
        pool2.close();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(abort_handle2.is_finished());
        assert_eq!(dropped2.load(Ordering::SeqCst), 1);
        assert!(
            !pool2.prewarm(dial2).await,
            "closed H2Pool must not spawn new prewarm dials"
        );
    }

    #[tokio::test]
    async fn h2_goaway_drains_existing_stream_and_switches_next_stream_to_replacement() {
        let config = XhttpConfig::normalize(super::super::config::XhttpConfigInput {
            mode: super::super::config::XhttpModeSelection::StreamOne,
            ..super::super::config::XhttpConfigInput::default()
        })
        .expect("stream-one config");
        let endpoint = XhttpEndpoint::new(super::super::config::XhttpScheme::Https, "example.test")
            .expect("endpoint");
        let transport = XhttpTransport::new(
            config,
            endpoint,
            XhttpHttpVersion::Http2,
            XhttpXmuxPolicy {
                max_connections: XhttpRange::exact(1),
                ..XhttpXmuxPolicy::default()
            },
        )
        .expect("transport");

        let dial_count = Arc::new(AtomicUsize::new(0));
        let (goaway_tx, goaway_rx) = oneshot::channel::<()>();
        let goaway_rx = Arc::new(AsyncMutex::new(Some(goaway_rx)));
        let (drain_tx, drain_rx) = oneshot::channel::<()>();
        let drain_rx = Arc::new(AsyncMutex::new(Some(drain_rx)));
        let server_tasks = Arc::new(StdMutex::new(Vec::<JoinHandle<()>>::new()));

        let dial_count_ref = Arc::clone(&dial_count);
        let goaway_rx_ref = Arc::clone(&goaway_rx);
        let drain_rx_ref = Arc::clone(&drain_rx);
        let server_tasks_ref = Arc::clone(&server_tasks);
        let dial: XhttpDial = Arc::new(move || {
            let n = dial_count_ref.fetch_add(1, Ordering::SeqCst) + 1;
            let goaway_rx = Arc::clone(&goaway_rx_ref);
            let drain_rx = Arc::clone(&drain_rx_ref);
            let server_tasks = Arc::clone(&server_tasks_ref);
            Box::pin(async move {
                let (client_io, server_io) = tokio::io::duplex(64 * 1024);
                let task = tokio::spawn(async move {
                    let mut conn = h2::server::handshake(server_io).await.unwrap();
                    if n == 1 {
                        // Connection 1 accepts stream 1, sends GOAWAY, and keeps draining stream 1.
                        let (_req, mut respond) = conn.accept().await.unwrap().unwrap();
                        let resp = http::Response::builder()
                            .status(http::StatusCode::OK)
                            .body(())
                            .unwrap();
                        let mut send = respond.send_response(resp, false).unwrap();
                        send.send_data(Bytes::from_static(b"part1-"), false)
                            .unwrap();

                        let rx = goaway_rx.lock().await.take().unwrap();
                        let drain = drain_rx.lock().await.take().unwrap();
                        let server_stream = tokio::spawn(async move {
                            let _ = drain.await;
                            let _ = send.send_data(Bytes::from_static(b"part2"), true);
                        });
                        tokio::select! {
                            _ = rx => {
                                conn.graceful_shutdown();
                            }
                            _ = async { while conn.accept().await.is_some() {} } => {}
                        }
                        // Keep driving connection 1 so stream 1 drains to EOF cleanly.
                        while conn.accept().await.is_some() {}
                        let _ = server_stream.await;
                    } else {
                        // Connection 2 serves the replacement stream cleanly.
                        let (_req, mut respond) = conn.accept().await.unwrap().unwrap();
                        let resp = http::Response::builder()
                            .status(http::StatusCode::OK)
                            .body(())
                            .unwrap();
                        let mut send = respond.send_response(resp, false).unwrap();
                        send.send_data(Bytes::from_static(b"fresh-conn"), true)
                            .unwrap();
                        while conn.accept().await.is_some() {}
                    }
                });
                lock_unpoisoned(&server_tasks).push(task);
                Ok(Box::new(client_io) as BoxedTransportStream)
            })
        });

        let mut stream1 = transport
            .open_stream_with_dial(Arc::clone(&dial))
            .await
            .expect("open stream 1 on conn 1");
        let mut head = [0u8; 6];
        stream1.read_exact(&mut head).await.unwrap();
        assert_eq!(&head, b"part1-");
        assert_eq!(dial_count.load(Ordering::SeqCst), 1);

        // Trigger remote GOAWAY on connection 1 while stream 1 is still active.
        let _ = goaway_tx.send(());
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }

        // Stream 2 hits GOAWAY on conn 1, retires conn 1 gracefully, pre-warms & uses conn 2.
        let mut stream2 = transport
            .open_stream_with_dial(Arc::clone(&dial))
            .await
            .expect("open stream 2 on replacement conn 2");
        let mut body2 = Vec::new();
        stream2.read_to_end(&mut body2).await.unwrap();
        assert_eq!(body2, b"fresh-conn");
        assert_eq!(dial_count.load(Ordering::SeqCst), 2);

        // Stream 1 on retired conn 1 still drains cleanly to EOF!
        let _ = drain_tx.send(());
        let mut tail = Vec::new();
        stream1.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, b"part2");

        drop((stream1, stream2));
        for task in lock_unpoisoned(&server_tasks).drain(..) {
            task.abort();
        }
    }

    #[tokio::test]
    async fn h2_abrupt_drop_on_pooled_connection_retries_once_on_fresh_dial() {
        let config = XhttpConfig::normalize(super::super::config::XhttpConfigInput {
            mode: super::super::config::XhttpModeSelection::PacketUp,
            ..super::super::config::XhttpConfigInput::default()
        })
        .expect("packet-up config");
        let endpoint = XhttpEndpoint::new(super::super::config::XhttpScheme::Https, "example.test")
            .expect("endpoint");
        let transport = XhttpTransport::new(
            config,
            endpoint,
            XhttpHttpVersion::Http2,
            XhttpXmuxPolicy {
                max_connections: XhttpRange::exact(1),
                ..XhttpXmuxPolicy::default()
            },
        )
        .expect("transport");

        let dial_count = Arc::new(AtomicUsize::new(0));
        let (kill_tx, kill_rx) = oneshot::channel::<()>();
        let kill_rx = Arc::new(AsyncMutex::new(Some(kill_rx)));
        let server_tasks = Arc::new(StdMutex::new(Vec::<JoinHandle<()>>::new()));

        let dial_count_ref = Arc::clone(&dial_count);
        let kill_rx_ref = Arc::clone(&kill_rx);
        let server_tasks_ref = Arc::clone(&server_tasks);
        let dial: XhttpDial = Arc::new(move || {
            let n = dial_count_ref.fetch_add(1, Ordering::SeqCst) + 1;
            let kill_rx = Arc::clone(&kill_rx_ref);
            let server_tasks = Arc::clone(&server_tasks_ref);
            Box::pin(async move {
                let (client_io, server_io) = tokio::io::duplex(64 * 1024);
                let task = tokio::spawn(async move {
                    let mut conn = h2::server::handshake(server_io).await.unwrap();
                    if n == 1 {
                        // Serve GET downlink for stream 1.
                        let (_req, mut respond) = conn.accept().await.unwrap().unwrap();
                        let resp = http::Response::builder()
                            .status(http::StatusCode::OK)
                            .body(())
                            .unwrap();
                        let mut send = respond.send_response(resp, false).unwrap();
                        send.send_data(Bytes::from_static(b"first"), true).unwrap();
                        // Keep driving `conn` so stream 1's 200 OK + body actually flush,
                        // then abruptly drop the H2 connection without GOAWAY once signaled
                        // (simulates DPI/NAT RST/EOF on a pooled carrier).
                        if let Some(rx) = kill_rx.lock().await.take() {
                            tokio::select! {
                                _ = rx => {}
                                _ = async { while conn.accept().await.is_some() {} } => {}
                            }
                        }
                        drop(send);
                        drop(conn);
                    } else {
                        // Replacement connection serves stream 2 cleanly (GET downlink + POST uplink).
                        while let Some(Ok((req, mut respond))) = conn.accept().await {
                            let is_get = req.method() == http::Method::GET;
                            let resp = http::Response::builder()
                                .status(http::StatusCode::OK)
                                .body(())
                                .unwrap();
                            let mut send = respond.send_response(resp, !is_get).unwrap();
                            if is_get {
                                send.send_data(Bytes::from_static(b"fresh-after-drop"), true)
                                    .unwrap();
                            }
                        }
                    }
                });
                lock_unpoisoned(&server_tasks).push(task);
                Ok(Box::new(client_io) as BoxedTransportStream)
            })
        });

        let mut stream1 = transport
            .open_stream_with_dial(Arc::clone(&dial))
            .await
            .expect("open stream 1 on conn 1");
        let mut body1 = Vec::new();
        stream1.read_to_end(&mut body1).await.unwrap();
        assert_eq!(body1, b"first");
        drop(stream1);
        assert_eq!(dial_count.load(Ordering::SeqCst), 1);

        // Kill conn 1 abruptly without GOAWAY right before stream 2 opens (racing
        // the pool checkout so pending.open() hits broken pipe / connection reset).
        let _ = kill_tx.send(());
        tokio::task::yield_now().await;

        let mut stream2 = transport
            .open_stream_with_dial(Arc::clone(&dial))
            .await
            .expect("stream 2 open");
        let mut body2 = Vec::new();
        stream2.read_to_end(&mut body2).await.unwrap();
        assert_eq!(body2, b"fresh-after-drop");
        assert_eq!(dial_count.load(Ordering::SeqCst), 2);

        drop(stream2);
        for task in lock_unpoisoned(&server_tasks).drain(..) {
            task.abort();
        }
    }

    #[tokio::test]
    async fn xmux_least_loaded_slot_avoids_busy_and_bulk_slots_while_preserving_limits() {
        let rng: Arc<StdMutex<Box<dyn RngCore + Send>>> =
            Arc::new(StdMutex::new(Box::new(StepRng::new(0, 0))));
        // Default-like max_connections=3, c_max_reuse_times=10.
        let policy = XhttpXmuxPolicy {
            max_concurrency: XhttpRange::exact(0),
            max_connections: XhttpRange::exact(3),
            c_max_reuse_times: XhttpRange::exact(10),
            h_max_request_times: XhttpRange::exact(100),
            h_max_reusable_secs: XhttpRange::exact(0),
            h_keep_alive_period_secs: 0,
        };
        let manager = Arc::new(
            XmuxManager::new(
                policy,
                H2ReceiveWindow::Fixed(super::super::config::DEFAULT_H2_STREAM_RECEIVE_WINDOW),
                MAX_H1_IDLE_UPLOAD_STREAMS,
                rng,
                Arc::new(Instant::now),
                HTTP_MULTIPLEXED_IDLE_TIMEOUT,
            )
            .expect("xmux manager"),
        );

        // First 3 selections create 3 distinct slots (honoring max_connections=3).
        let (slot0, lease0) = manager.select_client().await.unwrap();
        let (slot1, lease1) = manager.select_client().await.unwrap();
        let (slot2, lease2) = manager.select_client().await.unwrap();
        assert!(!Arc::ptr_eq(&slot0, &slot1));
        assert!(!Arc::ptr_eq(&slot1, &slot2));
        assert!(!Arc::ptr_eq(&slot0, &slot2));
        assert_eq!(manager.clients.lock().await.len(), 3);

        // 1. Busy-slot avoidance: mark slot0 bulk-loaded and give slot1 an extra flow,
        // release slot2 so slot2 is completely idle -> next selection MUST pick idle slot2!
        slot0.record_transfer_bytes((XMUX_BULK_SLOT_BYTES_THRESHOLD as usize) + 64 * 1024);
        let extra_slot1_lease = XmuxUsageLease::new(Arc::clone(&slot1));
        drop(lease2);
        assert_eq!(slot0.effective_load(), 1 + XMUX_BULK_SLOT_LOAD_PENALTY);
        assert_eq!(slot1.effective_load(), 2);
        assert_eq!(slot2.effective_load(), 0);

        let (picked_idle, picked_idle_lease) = manager.select_client().await.unwrap();
        assert!(
            Arc::ptr_eq(&picked_idle, &slot2),
            "least-loaded selection must pick the idle slot (load 0) over busy/bulk slots"
        );
        assert_eq!(manager.clients.lock().await.len(), 3);

        // 2. Interactive-vs-bulk isolation: now slot0 has 1 bulk flow (load 5),
        // slot1 has 2 interactive flows (load 2), slot2 has 1 interactive flow (load 1).
        // Next interactive flow MUST pick slot2 (load 1), and the one after picks slot1/slot2
        // (load 2) — NEVER colliding onto bulk slot0!
        let (picked_light, picked_light_lease) = manager.select_client().await.unwrap();
        assert!(
            Arc::ptr_eq(&picked_light, &slot2),
            "interactive flow must prefer lighter slot2 (load 1) over slot1 (load 2) and bulk slot0 (load 5)"
        );
        let (picked_non_bulk, picked_non_bulk_lease) = manager.select_client().await.unwrap();
        assert!(
            !Arc::ptr_eq(&picked_non_bulk, &slot0),
            "interactive flow must avoid bulk-loaded slot0 (load 5) when interactive slots have load 2"
        );

        // 3. Once the bulk download finishes and slot0 returns to idle, its bulk
        // byte counter resets and slot0 re-enters service as an idle (load 0) slot.
        drop(lease0);
        assert_eq!(slot0.effective_load(), 0);
        let (reclaimed_slot0, reclaimed_lease0) = manager.select_client().await.unwrap();
        assert!(
            Arc::ptr_eq(&reclaimed_slot0, &slot0),
            "slot0 should become eligible again as idle load 0 once its bulk lease drops"
        );

        // 4. Verify c_max_reuse_times accounting is preserved under least-loaded selection.
        assert_eq!(slot0.left_usage.load(Ordering::Acquire), 8);

        drop((
            lease1,
            extra_slot1_lease,
            picked_idle_lease,
            picked_light_lease,
            picked_non_bulk_lease,
            reclaimed_lease0,
        ));
    }
}

#[cfg(test)]
mod h3_fallback_tests {
    use super::*;

    struct CancelDropProbe(Arc<AtomicUsize>);

    impl Drop for CancelDropProbe {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn h3_fast_success_clears_negative_cache_and_never_calls_h2() {
        let cache = H3CapabilityCache::new();
        let key = "fast.example.test:443";
        let h2_calls = Arc::new(AtomicUsize::new(0));
        let h2_calls_ref = Arc::clone(&h2_calls);

        // Pre-populate a stale/concurrently recorded negative entry once H3 is in flight
        // so we prove a fast H3 success clears the cache and never calls H2.
        let started = Instant::now();
        let outcome = race_h3_with_h2_fallback(
            &cache,
            key,
            Instant::now,
            || async {
                tokio::time::sleep(Duration::from_millis(50)).await;
                cache.record_h3_failure(key, Instant::now());
                assert!(cache.is_h3_negatively_cached(key, Instant::now()));
                Ok::<&'static str, &'static str>("h3-ok")
            },
            || {
                h2_calls_ref.fetch_add(1, Ordering::SeqCst);
                async { Ok::<&'static str, &'static str>("h2-unused") }
            },
        )
        .await
        .expect("H3 fast success");

        assert_eq!(outcome, H3FallbackOutcome::Http3("h3-ok"));
        assert_eq!(h2_calls.load(Ordering::SeqCst), 0);
        assert!(started.elapsed() < H3_FALLBACK_STAGGER);
        assert!(
            !cache.is_h3_negatively_cached(key, Instant::now()),
            "H3 success must clear negative capability cache"
        );
        assert!(cache.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn h3_immediate_failure_invokes_h2_immediately_and_caches_for_zero_ms_skip() {
        let cache = H3CapabilityCache::new();
        let key = "udp-blocked.example.test:443";
        let h3_calls = Arc::new(AtomicUsize::new(0));
        let h2_calls = Arc::new(AtomicUsize::new(0));

        let started = Instant::now();
        let outcome1 = race_h3_with_h2_fallback(
            &cache,
            key,
            Instant::now,
            || {
                h3_calls.fetch_add(1, Ordering::SeqCst);
                async { Err::<&'static str, &'static str>("udp blocked") }
            },
            || {
                h2_calls.fetch_add(1, Ordering::SeqCst);
                async { Ok::<&'static str, &'static str>("h2-first") }
            },
        )
        .await
        .expect("immediate H2 fallback");

        assert_eq!(outcome1, H3FallbackOutcome::Http2("h2-first"));
        assert_eq!(
            started.elapsed(),
            Duration::ZERO,
            "immediate H3 failure must not wait for 300ms stagger"
        );
        assert_eq!(h3_calls.load(Ordering::SeqCst), 1);
        assert_eq!(h2_calls.load(Ordering::SeqCst), 1);
        assert!(cache.is_h3_negatively_cached(key, Instant::now()));

        // Next call skips H3 completely with 0ms delay and dials H2 directly.
        let started_second = Instant::now();
        let outcome2 = race_h3_with_h2_fallback(
            &cache,
            key,
            Instant::now,
            || {
                h3_calls.fetch_add(1, Ordering::SeqCst);
                async { Ok::<&'static str, &'static str>("h3-should-not-run") }
            },
            || {
                h2_calls.fetch_add(1, Ordering::SeqCst);
                async { Ok::<&'static str, &'static str>("h2-cached") }
            },
        )
        .await
        .expect("negative cache direct H2");

        assert_eq!(outcome2, H3FallbackOutcome::Http2("h2-cached"));
        assert_eq!(started_second.elapsed(), Duration::ZERO);
        assert_eq!(
            h3_calls.load(Ordering::SeqCst),
            1,
            "H3 must not be attempted while negatively cached"
        );
        assert_eq!(h2_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn h3_hanging_past_stagger_triggers_h2_fallback_cancels_h3_and_caches_negative_entry() {
        let cache = H3CapabilityCache::new();
        let key = "blackhole-udp.example.test:443";
        let h3_dropped = Arc::new(AtomicUsize::new(0));
        let h2_started_at = Arc::new(StdMutex::new(None::<Duration>));

        let started = Instant::now();
        let h3_dropped_ref = Arc::clone(&h3_dropped);
        let h2_started_ref = Arc::clone(&h2_started_at);
        let outcome = race_h3_with_h2_fallback(
            &cache,
            key,
            Instant::now,
            || {
                let probe = CancelDropProbe(h3_dropped_ref);
                async move {
                    let _probe = probe;
                    std::future::pending::<Result<&'static str, &'static str>>().await
                }
            },
            || {
                *lock_unpoisoned(&h2_started_ref) = Some(started.elapsed());
                async {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    Ok::<&'static str, &'static str>("h2-won")
                }
            },
        )
        .await
        .expect("H2 fallback wins after stagger");

        assert_eq!(outcome, H3FallbackOutcome::Http2("h2-won"));
        assert_eq!(
            *lock_unpoisoned(&h2_started_at),
            Some(H3_FALLBACK_STAGGER),
            "H2 must launch right at the 300ms stagger boundary"
        );
        assert_eq!(
            started.elapsed(),
            H3_FALLBACK_STAGGER + Duration::from_millis(25)
        );
        assert_eq!(
            h3_dropped.load(Ordering::SeqCst),
            1,
            "losing hanging H3 dial must be cancelled and dropped cleanly"
        );
        assert!(cache.is_h3_negatively_cached(key, Instant::now()));
    }

    #[tokio::test(start_paused = true)]
    async fn negative_cache_expires_after_five_minutes_and_reattempts_h3() {
        let cache = H3CapabilityCache::new();
        let key = "recovering.example.test:443";
        let h3_calls = Arc::new(AtomicUsize::new(0));
        let h2_calls = Arc::new(AtomicUsize::new(0));

        // Seed negative cache via H3 failure -> H2 success.
        let outcome = race_h3_with_h2_fallback(
            &cache,
            key,
            Instant::now,
            || {
                h3_calls.fetch_add(1, Ordering::SeqCst);
                async { Err::<&'static str, &'static str>("udp dropped") }
            },
            || {
                h2_calls.fetch_add(1, Ordering::SeqCst);
                async { Ok::<&'static str, &'static str>("h2") }
            },
        )
        .await
        .unwrap();
        assert_eq!(outcome, H3FallbackOutcome::Http2("h2"));
        assert_eq!(h3_calls.load(Ordering::SeqCst), 1);

        // 1 second before TTL expiry: still negatively cached, H3 skipped.
        tokio::time::advance(H3_NEGATIVE_CACHE_TTL - Duration::from_secs(1)).await;
        assert!(cache.is_h3_negatively_cached(key, Instant::now()));
        let still_cached = race_h3_with_h2_fallback(
            &cache,
            key,
            Instant::now,
            || {
                h3_calls.fetch_add(1, Ordering::SeqCst);
                async { Ok::<&'static str, &'static str>("h3") }
            },
            || {
                h2_calls.fetch_add(1, Ordering::SeqCst);
                async { Ok::<&'static str, &'static str>("h2-still-cached") }
            },
        )
        .await
        .unwrap();
        assert_eq!(still_cached, H3FallbackOutcome::Http2("h2-still-cached"));
        assert_eq!(h3_calls.load(Ordering::SeqCst), 1);

        // Advance past the 5-minute TTL: H3 is re-attempted and succeeds.
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(!cache.is_h3_negatively_cached(key, Instant::now()));
        let recovered = race_h3_with_h2_fallback(
            &cache,
            key,
            Instant::now,
            || {
                h3_calls.fetch_add(1, Ordering::SeqCst);
                async { Ok::<&'static str, &'static str>("h3-recovered") }
            },
            || {
                h2_calls.fetch_add(1, Ordering::SeqCst);
                async { Ok::<&'static str, &'static str>("h2-unused") }
            },
        )
        .await
        .unwrap();
        assert_eq!(recovered, H3FallbackOutcome::Http3("h3-recovered"));
        assert_eq!(h3_calls.load(Ordering::SeqCst), 2);
        assert_eq!(h2_calls.load(Ordering::SeqCst), 2);
        assert!(!cache.is_h3_negatively_cached(key, Instant::now()));
    }

    #[tokio::test(start_paused = true)]
    async fn negative_cache_stays_bounded_at_max_entries_with_oldest_eviction() {
        let cache = H3CapabilityCache::new();
        let total = H3_NEGATIVE_CACHE_MAX_ENTRIES + 72;
        for idx in 0..total {
            let key = format!("ep-{idx}.example.test:443");
            cache.record_h3_failure(&key, Instant::now());
            assert!(cache.len() <= H3_NEGATIVE_CACHE_MAX_ENTRIES);
            tokio::time::advance(Duration::from_millis(1)).await;
        }

        assert_eq!(cache.len(), H3_NEGATIVE_CACHE_MAX_ENTRIES);
        let now = Instant::now();
        for idx in 0..72 {
            let evicted = format!("ep-{idx}.example.test:443");
            assert!(
                !cache.is_h3_negatively_cached(&evicted, now),
                "oldest entry {evicted} should have been evicted"
            );
        }
        for idx in 72..total {
            let retained = format!("ep-{idx}.example.test:443");
            assert!(
                cache.is_h3_negatively_cached(&retained, now),
                "recent entry {retained} should remain cached"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn race_handles_both_failing_and_late_h3_win_after_stagger_and_transport_wiring() {
        let config = XhttpConfig::normalize(super::super::config::XhttpConfigInput::default())
            .expect("default config");
        let endpoint = XhttpEndpoint::new(
            super::super::config::XhttpScheme::Https,
            "race.example.test",
        )
        .expect("endpoint");
        let transport = XhttpTransport::new(
            config,
            endpoint,
            XhttpHttpVersion::Http3,
            XhttpXmuxPolicy::default(),
        )
        .expect("transport");

        // 1. Both fail -> returns Both error without negatively caching H3.
        let both_err = transport
            .race_h3_with_h2_fallback(
                || async { Err::<&'static str, &'static str>("h3-down") },
                || async { Err::<&'static str, &'static str>("h2-down") },
            )
            .await
            .unwrap_err();
        assert_eq!(
            both_err,
            H3FallbackError::Both {
                h3: "h3-down",
                h2: "h2-down"
            }
        );
        assert!(transport.h3_capability_cache().is_empty());

        // 2. H3 finishes slightly after stagger while H2 is slower -> H3 wins and cancels H2.
        let h2_dropped = Arc::new(AtomicUsize::new(0));
        let h2_dropped_ref = Arc::clone(&h2_dropped);
        let late_h3 = transport
            .race_h3_with_h2_fallback(
                || async {
                    tokio::time::sleep(H3_FALLBACK_STAGGER + Duration::from_millis(10)).await;
                    Ok::<&'static str, &'static str>("h3-late-win")
                },
                || {
                    let probe = CancelDropProbe(h2_dropped_ref);
                    async move {
                        let _probe = probe;
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        Ok::<&'static str, &'static str>("h2-slower")
                    }
                },
            )
            .await
            .expect("late H3 win");
        assert_eq!(late_h3, H3FallbackOutcome::Http3("h3-late-win"));
        assert_eq!(h2_dropped.load(Ordering::SeqCst), 1);
        assert!(transport.h3_capability_cache().is_empty());
        assert!(transport
            .h3_capability_cache()
            .is_h3_positively_cached("race.example.test", Instant::now()));
    }

    #[tokio::test(start_paused = true)]
    async fn h3_positive_cache_prefers_h3_without_stagger_evicts_on_failure_and_bounds_entries() {
        let cache = H3CapabilityCache::new();
        let key = "positive.example.test:443";
        let h2_calls = Arc::new(AtomicUsize::new(0));

        // 1. Cold dial succeeds via H3 -> populates positive cache.
        let outcome1 = race_h3_with_h2_fallback(
            &cache,
            key,
            Instant::now,
            || async {
                tokio::time::sleep(Duration::from_millis(40)).await;
                Ok::<&'static str, &'static str>("h3-warm")
            },
            || {
                h2_calls.fetch_add(1, Ordering::SeqCst);
                async { Ok::<&'static str, &'static str>("h2-unused") }
            },
        )
        .await
        .expect("cold H3 succeeds");
        assert_eq!(outcome1, H3FallbackOutcome::Http3("h3-warm"));
        assert!(cache.is_h3_positively_cached(key, Instant::now()));
        assert!(!cache.is_h3_negatively_cached(key, Instant::now()));
        assert_eq!(cache.positive_len(), 1);
        assert_eq!(h2_calls.load(Ordering::SeqCst), 0);

        // 2. Subsequent dial on positively cached endpoint prefers H3 without
        // launching H2 at the cold 300ms stagger even when H3 takes 500ms.
        let outcome2 = race_h3_with_h2_fallback(
            &cache,
            key,
            Instant::now,
            || async {
                tokio::time::sleep(Duration::from_millis(500)).await;
                Ok::<&'static str, &'static str>("h3-preferred")
            },
            || {
                h2_calls.fetch_add(1, Ordering::SeqCst);
                async { Ok::<&'static str, &'static str>("h2-should-not-launch") }
            },
        )
        .await
        .expect("positively cached H3 succeeds without H2 stagger");
        assert_eq!(outcome2, H3FallbackOutcome::Http3("h3-preferred"));
        assert_eq!(
            h2_calls.load(Ordering::SeqCst),
            0,
            "positively cached endpoint must not launch speculative H2 at 300ms"
        );
        assert!(cache.is_h3_positively_cached(key, Instant::now()));

        // 3. Any H3 failure immediately evicts the positive entry, falls back
        // to H2 with 0ms delay, and records the negative entry.
        let started_fail = Instant::now();
        let outcome3 = race_h3_with_h2_fallback(
            &cache,
            key,
            Instant::now,
            || async { Err::<&'static str, &'static str>("udp blocked") },
            || {
                h2_calls.fetch_add(1, Ordering::SeqCst);
                async { Ok::<&'static str, &'static str>("h2-fallback") }
            },
        )
        .await
        .expect("immediate H2 fallback on H3 failure");
        assert_eq!(outcome3, H3FallbackOutcome::Http2("h2-fallback"));
        assert_eq!(started_fail.elapsed(), Duration::ZERO);
        assert_eq!(h2_calls.load(Ordering::SeqCst), 1);
        assert!(
            !cache.is_h3_positively_cached(key, Instant::now()),
            "H3 failure must immediately evict positive cache entry"
        );
        assert!(
            cache.is_h3_negatively_cached(key, Instant::now()),
            "H3 failure with H2 fallback must record negative cache entry"
        );

        // 4. Positive cache expires after 5-minute TTL and stays bounded at 128 entries.
        let bounded = H3CapabilityCache::new();
        let total = H3_POSITIVE_CACHE_MAX_ENTRIES + 40;
        for idx in 0..total {
            let k = format!("pos-{idx}.example.test:443");
            bounded.record_h3_success_at(&k, Instant::now());
            assert!(bounded.positive_len() <= H3_POSITIVE_CACHE_MAX_ENTRIES);
            tokio::time::advance(Duration::from_millis(1)).await;
        }
        assert_eq!(bounded.positive_len(), H3_POSITIVE_CACHE_MAX_ENTRIES);
        assert!(!bounded.is_h3_positively_cached("pos-0.example.test:443", Instant::now()));
        let newest = format!("pos-{}.example.test:443", total - 1);
        assert!(bounded.is_h3_positively_cached(&newest, Instant::now()));
        tokio::time::advance(H3_POSITIVE_CACHE_TTL + Duration::from_secs(1)).await;
        assert!(!bounded.is_h3_positively_cached(&newest, Instant::now()));
    }
}
