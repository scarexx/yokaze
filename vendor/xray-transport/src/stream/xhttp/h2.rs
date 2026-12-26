//! HTTP/2 wire engine for outbound XHTTP.
//!
//! The XHTTP mode layer composes request URIs and headers. This module owns
//! one reusable HTTP/2 connection plus the flow-controlled request and
//! response bodies opened on it. A streaming exchange is deliberately split
//! into independently pollable halves. Dropping either half before its clean
//! end cancels that exchange, while a shared reset handle keeps the reset
//! scoped to that stream and returns reserved capacity to the connection.

use std::collections::VecDeque;
use std::future::{poll_fn, Future};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{ready, Context, Poll, Waker};

use bytes::Bytes;
use futures_util::FutureExt;
use h2::client::{self, ResponseFuture, SendRequest};
use h2::{FlowControl, Ping, PingPong, Reason, RecvStream, SendStream};
use http::{HeaderMap, Method, Request, StatusCode};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::{Duration, Instant};

use crate::stream::h2_bdp::{BdpEstimator, BdpPings, BdpSampler};
use crate::{BoxedTransportStream, MemoryClass};

use super::config::{
    h2_stream_receive_window, XhttpConfig, XhttpConfigError, DEFAULT_H2_STREAM_RECEIVE_WINDOW,
    H2_CONNECTION_RECEIVE_WINDOW,
};

/// Matches x/net/http2's default stream receive credit. The HTTP/2 default
/// (65,535 bytes) limits a download to about 4.6 Mbit/s at RTT 113 ms even
/// when the connection window is larger (issue #28). Credit is replenished
/// only as the caller reads; this does not eagerly allocate a 4 MiB buffer.
const STREAM_WINDOW_SIZE: u32 = DEFAULT_H2_STREAM_RECEIVE_WINDOW;

/// Aggregate unread DATA credit remains bounded at 16 MiB per connection.
/// At the 4 MiB default, three full unread responses leave a complete stream
/// window for other traffic. Four can exhaust it until a consumer reads or cancels;
/// this is not an RSS bound (TLS, framing and application buffers add to it).
const CONNECTION_WINDOW_SIZE: u32 = H2_CONNECTION_RECEIVE_WINDOW;

/// Stream credit goes back once a sixteenth of the opening window has been
/// read, so the sender keeps at least 15/16 of it. h2 alone waits for half the
/// remaining window, about 1.4 MB of a 4 MiB one, and at 113 ms that left our
/// downloads 28% behind Go's (`docs/issue28-client-comparison.md`). Go's
/// client returns credit every 4 KiB, x/net/http2's `inflowMinRefresh` and the
/// floor here, but a WINDOW_UPDATE for every read cost a fast download 16% of
/// its throughput.
const STREAM_WINDOW_UPDATE_FRACTION: u32 = 16;
const MIN_STREAM_WINDOW_UPDATE: u32 = 4 * 1024;

/// The stream window a constrained host opens with: a quarter of Go's, so
/// that eight stalled downloads pin 8 MiB rather than 32. A reader that keeps
/// up grows it back to [`STREAM_WINDOW_SIZE`] within two round trips.
const CONSTRAINED_STREAM_WINDOW_SIZE: u32 = 1024 * 1024;

/// Go's client never pings to grow a window, and a CDN sees every PING, so
/// sampling also stops once three samples in a row leave the window alone.
const BDP_IDLE_SAMPLES: u32 = 3;

/// The stream receive window an XHTTP H2 connection opens with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum H2ReceiveWindow {
    /// Fixed credit per stream: Go's 4 MiB, or the configured value.
    Fixed(u32),
    /// Opens at `initial` and grows for a reader that keeps up, up to `max`.
    Adaptive { initial: u32, max: u32 },
}

impl H2ReceiveWindow {
    /// A configured window stays as configured. Otherwise a constrained host
    /// opens at [`CONSTRAINED_STREAM_WINDOW_SIZE`] and grows to the default.
    pub(crate) fn for_config(config: &XhttpConfig, class: MemoryClass) -> Self {
        match class {
            MemoryClass::Constrained if !config.h2_stream_receive_window_configured => {
                Self::Adaptive {
                    initial: CONSTRAINED_STREAM_WINDOW_SIZE.min(config.h2_stream_receive_window),
                    max: config.h2_stream_receive_window,
                }
            }
            _ => Self::Fixed(config.h2_stream_receive_window),
        }
    }

    /// The window of a connection no XHTTP config shapes, opened as XHTTP
    /// opens one without a configured window: Go's 4 MiB, or a quarter of it
    /// growing back to 4 MiB on a constrained host.
    pub(crate) fn for_host(class: MemoryClass) -> Self {
        match class {
            MemoryClass::Constrained => Self::Adaptive {
                initial: CONSTRAINED_STREAM_WINDOW_SIZE,
                max: STREAM_WINDOW_SIZE,
            },
            MemoryClass::Standard => Self::Fixed(STREAM_WINDOW_SIZE),
        }
    }

    fn initial(self) -> u32 {
        match self {
            Self::Fixed(window)
            | Self::Adaptive {
                initial: window, ..
            } => window,
        }
    }

    /// The read credit a stream gathers before it goes back to the peer.
    fn update_threshold(self) -> u32 {
        (self.initial() / STREAM_WINDOW_UPDATE_FRACTION).max(MIN_STREAM_WINDOW_UPDATE)
    }
}

/// x/net/http2's `initialMaxConcurrentStreams`: the streams Go's client assumes
/// it may open before the server's SETTINGS arrive. Assuming one made the
/// first upload of a packet-up flow dial a second connection, a whole TLS
/// round trip, while the download held the only stream of a fresh one.
const INITIAL_MAX_SEND_STREAMS: usize = 100;

/// x/net/http2's `defaultMaxReadFrameSize`, which Xray's `http2.Transport`
/// (no `MaxReadFrameSize` set, `transport/internet/splithttp/dialer.go`)
/// advertises as `SETTINGS_MAX_FRAME_SIZE`.
const GO_MAX_READ_FRAME_SIZE: u32 = 1 << 20;

/// x/net/http2's `Transport.maxHeaderListSize` default (10 MiB), advertised as
/// `SETTINGS_MAX_HEADER_LIST_SIZE`.
const GO_MAX_HEADER_LIST_SIZE: u32 = 10 << 20;

/// Lower bound for adaptive HTTP/2 upload chunk sizing when an open stream
/// already holds partial send capacity.
const MIN_UPLOAD_DATA_BYTES: usize = 16 * 1024;

/// Bounds the copy made by one [`AsyncWrite::poll_write`] or fixed-body upload
/// step when peer flow-control capacity is open. Allowing up to 64 KiB reduces
/// per-poll copy and framing overhead on large uploads while still honoring
/// smaller `h2::SendStream` flow-control grants.
const MAX_UPLOAD_DATA_BYTES: usize = 64 * 1024;

fn adaptive_upload_chunk_bytes(remaining: usize, current_capacity: usize) -> usize {
    let limit = if current_capacity > 0 {
        current_capacity.clamp(MIN_UPLOAD_DATA_BYTES, MAX_UPLOAD_DATA_BYTES)
    } else {
        MAX_UPLOAD_DATA_BYTES
    };
    remaining.min(limit)
}

/// x/net/http2's default `Transport.PingTimeout`.
const PING_TIMEOUT: Duration = Duration::from_secs(15);

/// Duration without inbound socket progress while an HTTP/2 connection has
/// active in-flight stream work before firing a rapid stall-probe PING.
///
/// Kept at 8s so heavy multiplexed uploads and brief 1–3s WAN packet-loss
/// spikes do not trigger unnecessary probes on healthy carriers while real
/// ISP/DPI mid-stream blackholes are still evicted far faster than TCP RTO
/// or idle keepalive.
pub const STALL_PROBE_IDLE: Duration = Duration::from_secs(8);

/// PING ACK timeout for an active in-flight stall probe. Exceeding this
/// marks the connection unhealthy and tears it down immediately instead of
/// hanging behind idle keepalive timings (e.g. ISP/DPI 16 KiB blackholes),
/// while giving 6s of headroom for queued PINGs during bulk uploads.
pub const STALL_PING_TIMEOUT: Duration = Duration::from_secs(6);

/// Upper bound on backoff between consecutive stall probes when a live peer
/// keeps answering PINGs on a legitimately quiet long-lived stream.
const MAX_STALL_PROBE_BACKOFF: Duration = Duration::from_secs(30);

/// Tunable timings for the active in-flight H2 stall watchdog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct H2StallWatchdogConfig {
    pub(crate) probe_idle: Duration,
    pub(crate) ping_timeout: Duration,
}

impl Default for H2StallWatchdogConfig {
    fn default() -> Self {
        Self {
            probe_idle: STALL_PROBE_IDLE,
            ping_timeout: STALL_PING_TIMEOUT,
        }
    }
}

/// HTTP/2 connection, request, and response failures.
#[derive(Debug, Error)]
pub enum H2Error {
    #[error(transparent)]
    Configuration(#[from] XhttpConfigError),
    #[error("{}", format_protocol_error(.context, .source))]
    Protocol {
        context: &'static str,
        #[source]
        source: h2::Error,
    },
    #[error("HTTP/2 stall watchdog timeout ({context}): {source}")]
    StallTimeout {
        context: &'static str,
        #[source]
        source: h2::Error,
    },
    #[error("HTTP/2 GOAWAY ({context}): {source}")]
    GoAway {
        context: &'static str,
        #[source]
        source: h2::Error,
    },
    #[error("XHTTP HTTP/2 server returned status {status}")]
    UnexpectedStatus { status: StatusCode },
    #[error("HTTP/2 stream state lock is poisoned")]
    StatePoisoned,
    #[error("HTTP/2 response was already consumed")]
    ResponseConsumed,
    #[error("HTTP/2 request body is already closed")]
    RequestBodyClosed,
    #[error("HTTP/2 request stream is reset")]
    RequestBodyReset,
    #[error("HTTP/2 granted zero bytes of upload capacity")]
    ZeroCapacityGrant,
}

impl H2Error {
    /// Returns `true` when a pooled HTTP/2 connection failed before the new
    /// request could be committed (remote or local GOAWAY, abrupt TCP RST/EOF,
    /// stall-watchdog teardown, or dead connection driver).
    pub(crate) fn is_stale_connection_before_request_commit(&self, client: &H2Client) -> bool {
        match self {
            Self::Protocol { context, source } => match *context {
                // `SendRequest::ready()` takes no request payload or headers, so
                // any failure here means the pooled connection itself is unusable
                // before this request is sent.
                "connection is not ready" => true,
                // `send_request()` fails without sending the stream when the
                // underlying connection closed or reset concurrently.
                "request HEADERS could not be sent" => {
                    source.is_go_away()
                        || source.is_io()
                        || source.is_reset()
                        || !client.is_live()
                }
                _ => false,
            },
            Self::StallTimeout { context, .. } | Self::GoAway { context, .. } => matches!(
                *context,
                "connection is not ready" | "request HEADERS could not be sent"
            ),
            _ => false,
        }
    }

    /// Returns `true` when a pooled HTTP/2 connection died before delivering
    /// any HTTP response HEADERS (includes `is_stale_connection_before_request_commit`
    /// plus abrupt `broken pipe` / `RST` / `GOAWAY` while awaiting response HEADERS
    /// on a half-open pooled socket; never matches HTTP error status codes because
    /// non-200 responses become `H2Error::UnexpectedStatus`).
    pub(crate) fn is_stale_connection_before_response(&self, client: &H2Client) -> bool {
        if self.is_stale_connection_before_request_commit(client) {
            return true;
        }
        matches!(
            self,
            Self::Protocol {
                context: "response HEADERS failed",
                ..
            } | Self::StallTimeout {
                context: "response HEADERS failed",
                ..
            } | Self::GoAway {
                context: "response HEADERS failed",
                ..
            }
        )
    }
}

/// A reusable HTTP/2 client connection.
///
/// Clones share the underlying connection. Each request clones the h2
/// `SendRequest` handle again before waiting for readiness, which gives every
/// concurrent request its own pending slot.
#[derive(Clone, Debug)]
pub struct H2Client {
    send_request: SendRequest<Bytes>,
    driver: Arc<H2ConnectionDriver>,
    activity: Arc<H2ActivityState>,
    /// Where responses count the DATA they read, for an adaptive window.
    bdp: Option<Arc<BdpSampler>>,
}

#[derive(Debug)]
struct H2ConnectionDriver {
    task: JoinHandle<Result<(), h2::Error>>,
}

impl H2Client {
    /// Whether the connection driver is still running and healthy.
    ///
    /// A graceful GOAWAY completes the driver successfully, and a failed active
    /// stall-probe marks the connection unhealthy immediately, so either signal
    /// retires the connection for pooled callers.
    pub fn is_live(&self) -> bool {
        !self.driver.task.is_finished() && !self.activity.is_unhealthy()
    }

    /// Whether the active stall watchdog poisoned this connection after an
    /// unanswered in-flight stall probe.
    pub fn is_unhealthy(&self) -> bool {
        self.activity.is_unhealthy()
    }

    /// The peer's currently advertised concurrent request-stream limit.
    ///
    /// Before the peer SETTINGS frame is processed this returns the
    /// conservative value installed by [`connect_h2_with_keepalive`]. Pool
    /// checkout uses it together with an atomic activity reservation so a
    /// request never waits behind a persistent stream on a saturated
    /// connection.
    pub fn current_max_send_streams(&self) -> usize {
        self.send_request.current_max_send_streams()
    }

    /// Sends one fixed request body and opens its status-200 response.
    ///
    /// An empty body sets END_STREAM on the request HEADERS. A non-empty body
    /// ends on its final DATA frame; no empty DATA frame is appended.
    pub async fn send_fixed(
        &self,
        request: Request<()>,
        body: Bytes,
    ) -> Result<H2ResponseBody, H2Error> {
        if body.is_empty() {
            return self.start_fixed(request, body).await?.open().await;
        }

        let (mut upload, response) = self.open_request(request, false).await?;

        // Poll the response while the fixed body is flowing. Servers may
        // reject a request before consuming it; observing that status here
        // prevents a large upload from waiting forever for a window the peer
        // deliberately stopped opening.
        let (_, response) = tokio::try_join!(upload.send_owned(body), response.open())?;
        Ok(response)
    }

    /// Sends one complete fixed request body without waiting for response
    /// HEADERS.
    ///
    /// Empty bodies set END_STREAM on the request HEADERS. Non-empty bodies
    /// return only after their final DATA frame carries END_STREAM. The caller
    /// can then wait for and validate the response through
    /// [`H2PendingResponse::open`]. Cancelling this future while a
    /// flow-controlled upload is pending resets only this request stream.
    pub async fn start_fixed(
        &self,
        request: Request<()>,
        body: Bytes,
    ) -> Result<H2PendingResponse, H2Error> {
        let end_on_headers = body.is_empty();
        let (mut upload, response) = self.open_request(request, end_on_headers).await?;
        if !end_on_headers {
            upload.send_owned(body).await?;
        }
        Ok(response)
    }

    /// Starts a streaming request and returns its independently pollable
    /// upload and response halves.
    ///
    /// Both halves must end cleanly. Dropping the upload before
    /// [`AsyncWrite::poll_shutdown`] or dropping the response before EOF
    /// sends `RST_STREAM(CANCEL)` and causes the sibling half to fail.
    pub async fn start_streaming(
        &self,
        request: Request<()>,
    ) -> Result<(H2Upload, H2PendingResponse), H2Error> {
        self.open_request(request, false).await
    }

    async fn open_request(
        &self,
        request: Request<()>,
        end_on_headers: bool,
    ) -> Result<(H2Upload, H2PendingResponse), H2Error> {
        let response_is_bodyless = request.method() == Method::HEAD;
        let mut send_request = self.send_request.clone().ready().await.map_err(|source| {
            protocol_error_with_activity("connection is not ready", source, &self.activity)
        })?;
        let (response, send) =
            send_request
                .send_request(request, end_on_headers)
                .map_err(|source| {
                    protocol_error_with_activity(
                        "request HEADERS could not be sent",
                        source,
                        &self.activity,
                    )
                })?;

        let shared = Arc::new(SharedSend::new(send, end_on_headers));
        let stream_guard = self.activity.enter_active_stream();
        let pending_guard = self.activity.enter_pending_response();
        self.activity.mark_app_tx();
        Ok((
            H2Upload {
                shared: Arc::clone(&shared),
                activity: Arc::clone(&self.activity),
                stream_guard: (!end_on_headers).then(|| Arc::clone(&stream_guard)),
            },
            H2PendingResponse {
                response: Some(response),
                shared,
                response_is_bodyless,
                cancel_on_drop: true,
                bdp: self.bdp.clone(),
                activity: Arc::clone(&self.activity),
                stream_guard: Some(stream_guard),
                pending_guard: Some(pending_guard),
            },
        ))
    }
}

/// Completes the HTTP/2 handshake on an already secured stream and starts its
/// connection driver.
pub async fn connect_h2(io: BoxedTransportStream) -> Result<H2Client, H2Error> {
    connect_h2_with_keepalive(io, None).await
}

/// Completes the HTTP/2 handshake and optionally probes a read-idle peer.
///
/// The interval is measured from the last bytes read from the secured stream,
/// not from the previous timer wake. A zero interval disables keepalive, just
/// like x/net/http2's zero `ReadIdleTimeout`. An unanswered PING retires the
/// entire connection after x/net/http2's 15-second `PingTimeout`.
pub async fn connect_h2_with_keepalive(
    io: BoxedTransportStream,
    read_idle: Option<Duration>,
) -> Result<H2Client, H2Error> {
    connect_h2_with_receive_window(io, read_idle, STREAM_WINDOW_SIZE).await
}

/// Opens H2 with fixed per-stream receive credit and optional keepalive.
/// Invalid windows fail before any handshake; connection credit stays 16 MiB.
pub async fn connect_h2_with_receive_window(
    io: BoxedTransportStream,
    read_idle: Option<Duration>,
    stream_receive_window: u32,
) -> Result<H2Client, H2Error> {
    let stream_receive_window = h2_stream_receive_window(Some(stream_receive_window))?;
    connect_h2_with_window(io, read_idle, H2ReceiveWindow::Fixed(stream_receive_window)).await
}

/// Opens H2 with `window` and optional keepalive; connection credit stays
/// 16 MiB. An adaptive window grows as grpc-go's BDP estimator grows one
/// (see `crate::stream::h2_bdp`).
pub async fn connect_h2_with_window(
    io: BoxedTransportStream,
    read_idle: Option<Duration>,
    window: H2ReceiveWindow,
) -> Result<H2Client, H2Error> {
    connect_h2_with_options(
        io,
        read_idle,
        window,
        Some(H2StallWatchdogConfig::default()),
    )
    .await
}

/// Opens H2 with explicit receive window, idle keepalive, and active in-flight
/// stall watchdog configuration.
pub(crate) async fn connect_h2_with_options(
    mut io: BoxedTransportStream,
    read_idle: Option<Duration>,
    window: H2ReceiveWindow,
    stall_watchdog: Option<H2StallWatchdogConfig>,
) -> Result<H2Client, H2Error> {
    // XHTTP cannot use Vision direct mode, so retaining TLS record boundaries
    // after the stream has moved into h2 is pure overhead.
    io.release_record_alignment();

    let read_idle = read_idle.filter(|duration| !duration.is_zero());
    let (io, activity) = WatchedIo::new(io);
    // The opening SETTINGS frame carries what x/net/http2's
    // `Transport.newClientConn` writes, in the same order: ENABLE_PUSH=0,
    // INITIAL_WINDOW_SIZE, MAX_FRAME_SIZE, MAX_HEADER_LIST_SIZE. h2 encodes
    // set values in identifier order, which is Go's order here.
    let mut builder = client::Builder::new();
    builder
        .enable_push(false)
        .authority_after_method(true)
        .max_frame_size(GO_MAX_READ_FRAME_SIZE)
        .max_header_list_size(GO_MAX_HEADER_LIST_SIZE)
        .initial_window_size(window.initial())
        .initial_connection_window_size(CONNECTION_WINDOW_SIZE)
        .stream_window_update_threshold(window.update_threshold())
        .initial_max_send_streams(INITIAL_MAX_SEND_STREAMS);
    let (send_request, mut connection) = builder
        .handshake::<_, Bytes>(io)
        .await
        .map_err(|source| protocol_error("handshake failed", source))?;

    // `PingPong` is a single-take handle owned by `Connection`, so it must be
    // extracted before the connection moves into its driver task. The
    // keepalive, stall watchdog, and BDP loop share it: h2 allows one user PING
    // in flight.
    let ping_pong = connection
        .ping_pong()
        .map(|ping_pong| Arc::new(tokio::sync::Mutex::new(ping_pong)));
    let keepalive = read_idle
        .zip(ping_pong.clone())
        .map(|(read_idle, ping_pong)| H2Keepalive {
            ping_pong,
            read_idle,
            activity: Arc::clone(&activity),
        });
    let stall_watchdog = stall_watchdog
        .filter(|cfg| !cfg.probe_idle.is_zero() && !cfg.ping_timeout.is_zero())
        .zip(ping_pong.clone())
        .map(|(config, ping_pong)| H2StallWatchdog {
            ping_pong,
            activity: Arc::clone(&activity),
            config,
        });
    let bdp = match window {
        H2ReceiveWindow::Fixed(_) => None,
        H2ReceiveWindow::Adaptive { initial, max } => ping_pong.map(|ping_pong| BdpPings {
            sampler: Arc::default(),
            ping_pong,
            estimator: BdpEstimator::new(initial, max),
            idle_limit: Some(BDP_IDLE_SAMPLES),
        }),
    };
    let sampler = bdp.as_ref().map(|bdp| Arc::clone(&bdp.sampler));

    let driver = Arc::new(H2ConnectionDriver {
        task: tokio::spawn(drive_connection(
            connection,
            Arc::clone(&activity),
            keepalive,
            stall_watchdog,
            bdp,
        )),
    });
    Ok(H2Client {
        send_request,
        driver,
        activity,
        bdp: sampler,
    })
}

async fn drive_connection(
    mut connection: client::Connection<WatchedIo, Bytes>,
    activity: Arc<H2ActivityState>,
    keepalive: Option<H2Keepalive>,
    stall_watchdog: Option<H2StallWatchdog>,
    bdp: Option<BdpPings>,
) -> Result<(), h2::Error> {
    let sampler = bdp.as_ref().map(|bdp| Arc::clone(&bdp.sampler));
    let conn_activity = Arc::clone(&activity);
    let connection = poll_fn(move |cx| {
        if let Some(sampler) = &sampler {
            if let Some(window) = sampler.take_window(cx.waker()) {
                // h2 refuses a SETTINGS while our previous one is
                // unacknowledged. Reading its ACK polls this again.
                if connection.set_initial_window_size(window).is_err() {
                    sampler.defer_window(window);
                }
            }
        }
        let polled = Pin::new(&mut connection).poll(cx);
        if let Poll::Ready(Err(ref err)) = polled {
            if err.is_go_away() {
                conn_activity.mark_goaway();
            }
        }
        polled
    });
    let keepalive = async move {
        match keepalive {
            Some(keepalive) => keepalive.run().await,
            None => std::future::pending().await,
        }
    };
    let stall_watchdog = async move {
        match stall_watchdog {
            Some(watchdog) => watchdog.run().await,
            None => std::future::pending().await,
        }
    };
    let bdp = async move {
        match bdp {
            Some(bdp) => bdp.run().await,
            None => std::future::pending().await,
        }
    };

    tokio::select! {
        outcome = connection => outcome,
        () = keepalive => Ok(()),
        () = stall_watchdog => Ok(()),
        () = bdp => Ok(()),
    }
}

#[derive(Debug)]
struct H2ActivityState {
    opened: Instant,
    last_rx_nanos: AtomicU64,
    app_activity_seq: AtomicU64,
    awaiting_rx_after_tx: AtomicBool,
    active_streams: AtomicUsize,
    pending_responses: AtomicUsize,
    waiting_readers: AtomicUsize,
    unhealthy: AtomicBool,
    saw_goaway: AtomicBool,
    notify: Notify,
}

impl H2ActivityState {
    fn new() -> Self {
        Self {
            opened: Instant::now(),
            last_rx_nanos: AtomicU64::new(0),
            app_activity_seq: AtomicU64::new(0),
            awaiting_rx_after_tx: AtomicBool::new(false),
            active_streams: AtomicUsize::new(0),
            pending_responses: AtomicUsize::new(0),
            waiting_readers: AtomicUsize::new(0),
            unhealthy: AtomicBool::new(false),
            saw_goaway: AtomicBool::new(false),
            notify: Notify::new(),
        }
    }

    fn mark_rx(&self) {
        let elapsed = self.opened.elapsed().as_nanos();
        self.last_rx_nanos.store(
            u64::try_from(elapsed).unwrap_or(u64::MAX),
            Ordering::Release,
        );
        self.awaiting_rx_after_tx.store(false, Ordering::Release);
    }

    fn mark_app_rx(&self) {
        self.app_activity_seq.fetch_add(1, Ordering::Release);
    }

    fn mark_app_tx(&self) {
        self.app_activity_seq.fetch_add(1, Ordering::Release);
        self.awaiting_rx_after_tx.store(true, Ordering::Release);
        if self.active_streams.load(Ordering::Acquire) > 0 {
            self.notify.notify_one();
        }
    }

    fn last_rx_at(&self) -> Instant {
        self.opened + Duration::from_nanos(self.last_rx_nanos.load(Ordering::Acquire))
    }

    fn app_activity_seq(&self) -> u64 {
        self.app_activity_seq.load(Ordering::Acquire)
    }

    fn needs_stall_probe(&self) -> bool {
        if self.active_streams.load(Ordering::Acquire) == 0 {
            return false;
        }
        self.pending_responses.load(Ordering::Acquire) > 0
            || self.waiting_readers.load(Ordering::Acquire) > 0
            || self.awaiting_rx_after_tx.load(Ordering::Acquire)
    }

    fn enter_active_stream(self: &Arc<Self>) -> Arc<ActiveStreamGuard> {
        let prev = self.active_streams.fetch_add(1, Ordering::AcqRel);
        if prev == 0 {
            self.notify.notify_one();
        }
        Arc::new(ActiveStreamGuard {
            activity: Arc::clone(self),
        })
    }

    fn enter_pending_response(self: &Arc<Self>) -> PendingResponseGuard {
        let prev = self.pending_responses.fetch_add(1, Ordering::AcqRel);
        if prev == 0 {
            self.notify.notify_one();
        }
        PendingResponseGuard {
            activity: Arc::clone(self),
        }
    }

    fn enter_waiting_read(&self) {
        let prev = self.waiting_readers.fetch_add(1, Ordering::AcqRel);
        if prev == 0 {
            self.notify.notify_one();
        }
    }

    fn leave_waiting_read(&self) {
        self.waiting_readers.fetch_sub(1, Ordering::AcqRel);
    }

    fn mark_unhealthy(&self) {
        self.unhealthy.store(true, Ordering::Release);
    }

    fn is_unhealthy(&self) -> bool {
        self.unhealthy.load(Ordering::Acquire)
    }

    fn mark_goaway(&self) {
        self.saw_goaway.store(true, Ordering::Release);
    }

    fn saw_goaway(&self) -> bool {
        self.saw_goaway.load(Ordering::Acquire)
    }
}

#[derive(Debug)]
struct ActiveStreamGuard {
    activity: Arc<H2ActivityState>,
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        self.activity.active_streams.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Debug)]
struct PendingResponseGuard {
    activity: Arc<H2ActivityState>,
}

impl Drop for PendingResponseGuard {
    fn drop(&mut self) {
        self.activity
            .pending_responses
            .fetch_sub(1, Ordering::AcqRel);
    }
}

struct WatchedIo {
    io: BoxedTransportStream,
    activity: Arc<H2ActivityState>,
}

impl WatchedIo {
    fn new(io: BoxedTransportStream) -> (Self, Arc<H2ActivityState>) {
        let activity = Arc::new(H2ActivityState::new());
        (
            Self {
                io,
                activity: Arc::clone(&activity),
            },
            activity,
        )
    }
}

impl AsyncRead for WatchedIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = output.filled().len();
        let polled = Pin::new(&mut self.io).poll_read(cx, output);
        if matches!(polled, Poll::Ready(Ok(()))) && output.filled().len() > before {
            self.activity.mark_rx();
        }
        polled
    }
}

impl AsyncWrite for WatchedIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, input)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffers: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write_vectored(cx, buffers)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }
}

struct H2Keepalive {
    ping_pong: Arc<tokio::sync::Mutex<PingPong>>,
    read_idle: Duration,
    activity: Arc<H2ActivityState>,
}

impl H2Keepalive {
    async fn run(self) {
        let mut previous_read = self.activity.last_rx_at();
        loop {
            let deadline = previous_read + self.read_idle;
            tokio::time::sleep_until(deadline).await;

            let last_read = self.activity.last_rx_at();
            if last_read > previous_read {
                previous_read = last_read;
                continue;
            }

            let pong = tokio::time::timeout(PING_TIMEOUT, async {
                self.ping_pong.lock().await.ping(Ping::opaque()).await
            });
            if !matches!(pong.await, Ok(Ok(_))) {
                self.activity.mark_unhealthy();
                return;
            }
            previous_read = self.activity.last_rx_at().max(deadline);
        }
    }
}

/// Rapid active in-flight stall / DPI-blackhole watchdog.
///
/// Remains dormant while idle; whenever active streams are awaiting inbound
/// progress (pending response HEADERS, blocked reader, or unacknowledged
/// outbound TX) and no inbound socket bytes arrive for `config.probe_idle`,
/// sends an active H2 PING with tight `config.ping_timeout`. On failure or
/// timeout, marks the connection unhealthy and exits so the driver tears down
/// the socket immediately.
struct H2StallWatchdog {
    ping_pong: Arc<tokio::sync::Mutex<PingPong>>,
    activity: Arc<H2ActivityState>,
    config: H2StallWatchdogConfig,
}

impl H2StallWatchdog {
    async fn run(self) {
        let max_backoff = MAX_STALL_PROBE_BACKOFF.max(self.config.probe_idle);
        let mut backoff_shift: u32 = 0;
        let mut last_app_seq = self.activity.app_activity_seq();
        let mut in_flight_since: Option<Instant> = None;

        loop {
            if !self.activity.needs_stall_probe() {
                in_flight_since = None;
                backoff_shift = 0;
                self.activity.notify.notified().await;
                continue;
            }

            let now = Instant::now();
            let started = *in_flight_since.get_or_insert(now);
            let observed_rx = self.activity.last_rx_at();
            let current_app_seq = self.activity.app_activity_seq();
            if current_app_seq != last_app_seq {
                backoff_shift = 0;
                last_app_seq = current_app_seq;
            }

            let multiplier = 1u32.checked_shl(backoff_shift).unwrap_or(u32::MAX);
            let probe_idle = self
                .config
                .probe_idle
                .saturating_mul(multiplier)
                .min(max_backoff);
            let anchor = started.max(observed_rx);
            let deadline = anchor + probe_idle;

            if backoff_shift > 0 {
                // If new application TX/RX happens while backed off, drop back
                // to the fast `probe_idle` cadence immediately.
                tokio::select! {
                    () = tokio::time::sleep_until(deadline) => {}
                    () = self.activity.notify.notified() => {
                        if self.activity.app_activity_seq() != last_app_seq {
                            backoff_shift = 0;
                            last_app_seq = self.activity.app_activity_seq();
                            in_flight_since = Some(Instant::now());
                        }
                        continue;
                    }
                }
            } else {
                tokio::time::sleep_until(deadline).await;
            }

            if !self.activity.needs_stall_probe() {
                continue;
            }

            let latest_rx = self.activity.last_rx_at();
            if latest_rx > observed_rx {
                let latest_app_seq = self.activity.app_activity_seq();
                if latest_app_seq != last_app_seq {
                    backoff_shift = 0;
                    last_app_seq = latest_app_seq;
                }
                continue;
            }

            let pong = tokio::time::timeout(self.config.ping_timeout, async {
                let mut ping_pong = self.ping_pong.lock().await;
                if self.activity.last_rx_at() > observed_rx {
                    return Ok(());
                }
                ping_pong.ping(Ping::opaque()).await.map(|_| ())
            })
            .await;

            if !matches!(pong, Ok(Ok(()))) {
                self.activity.mark_unhealthy();
                return;
            }

            let after_ping_seq = self.activity.app_activity_seq();
            if after_ping_seq != last_app_seq {
                backoff_shift = 0;
                last_app_seq = after_ping_seq;
            } else {
                backoff_shift = backoff_shift.saturating_add(1).min(4);
            }
            in_flight_since = Some(self.activity.last_rx_at().max(deadline));
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SendPhase {
    Open,
    Ended,
    Reset,
}

#[derive(Debug)]
struct SendState {
    stream: SendStream<Bytes>,
    phase: SendPhase,
}

#[derive(Debug)]
struct SharedSend {
    state: Mutex<SendState>,
}

impl SharedSend {
    fn new(stream: SendStream<Bytes>, ended: bool) -> Self {
        Self {
            state: Mutex::new(SendState {
                stream,
                phase: if ended {
                    SendPhase::Ended
                } else {
                    SendPhase::Open
                },
            }),
        }
    }

    fn lock(&self) -> Result<MutexGuard<'_, SendState>, H2Error> {
        self.state.lock().map_err(|_| H2Error::StatePoisoned)
    }

    fn cancel(&self) {
        let mut state = match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        if state.phase == SendPhase::Reset {
            return;
        }

        state.stream.reserve_capacity(0);
        state.stream.send_reset(Reason::CANCEL);
        state.phase = SendPhase::Reset;
    }

    fn cancel_if_open(&self) {
        let mut state = match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        if state.phase == SendPhase::Open {
            state.stream.reserve_capacity(0);
            state.stream.send_reset(Reason::CANCEL);
            state.phase = SendPhase::Reset;
        }
    }
}

/// Flow-controlled request body for one streaming HTTP/2 request.
///
/// No borrowed caller buffer is retained across `Poll::Pending`. Capacity is
/// reserved first and bytes are copied only after h2 grants a non-zero slice,
/// so a cancelled write has not silently consumed input.
///
/// Dropping this handle before a successful shutdown resets the exchange.
#[derive(Debug)]
pub struct H2Upload {
    shared: Arc<SharedSend>,
    activity: Arc<H2ActivityState>,
    stream_guard: Option<Arc<ActiveStreamGuard>>,
}

impl H2Upload {
    pub(crate) async fn send_owned(&mut self, mut body: Bytes) -> Result<(), H2Error> {
        if body.is_empty() {
            let mut state = self.shared.lock()?;
            return match state.phase {
                SendPhase::Ended => {
                    self.stream_guard = None;
                    Ok(())
                }
                SendPhase::Reset => {
                    self.stream_guard = None;
                    Err(H2Error::RequestBodyReset)
                }
                SendPhase::Open => {
                    state.stream.reserve_capacity(0);
                    if let Err(source) = state.stream.send_data(Bytes::new(), true) {
                        state.phase = SendPhase::Reset;
                        self.stream_guard = None;
                        return Err(protocol_error_with_activity(
                            "request END_STREAM could not be sent",
                            source,
                            &self.activity,
                        ));
                    }
                    state.phase = SendPhase::Ended;
                    self.activity.mark_app_tx();
                    self.stream_guard = None;
                    Ok(())
                }
            };
        }
        while !body.is_empty() {
            let result = poll_fn(|cx| {
                let mut state = match self.shared.lock() {
                    Ok(state) => state,
                    Err(error) => return Poll::Ready(Err(error)),
                };
                match state.phase {
                    SendPhase::Open => {}
                    SendPhase::Ended => {
                        return Poll::Ready(Err(H2Error::RequestBodyClosed));
                    }
                    SendPhase::Reset => {
                        return Poll::Ready(Err(H2Error::RequestBodyReset));
                    }
                }

                let wanted = adaptive_upload_chunk_bytes(body.len(), state.stream.capacity());
                state.stream.reserve_capacity(wanted);
                let granted = match ready!(state.stream.poll_capacity(cx)) {
                    Some(Ok(granted)) => granted.min(wanted),
                    Some(Err(source)) => {
                        state.stream.reserve_capacity(0);
                        state.phase = SendPhase::Reset;
                        return Poll::Ready(Err(protocol_error_with_activity(
                            "request body flow control failed",
                            source,
                            &self.activity,
                        )));
                    }
                    None => {
                        state.stream.reserve_capacity(0);
                        state.phase = SendPhase::Reset;
                        return Poll::Ready(Err(H2Error::RequestBodyClosed));
                    }
                };
                if granted == 0 {
                    state.stream.reserve_capacity(0);
                    state.stream.send_reset(Reason::CANCEL);
                    state.phase = SendPhase::Reset;
                    return Poll::Ready(Err(H2Error::ZeroCapacityGrant));
                }

                let chunk = body.split_to(granted);
                let end_of_stream = body.is_empty();
                if let Err(source) = state.stream.send_data(chunk, end_of_stream) {
                    state.stream.reserve_capacity(0);
                    state.phase = SendPhase::Reset;
                    return Poll::Ready(Err(protocol_error_with_activity(
                        "request DATA could not be sent",
                        source,
                        &self.activity,
                    )));
                }
                self.activity.mark_app_tx();
                if end_of_stream {
                    state.stream.reserve_capacity(0);
                    state.phase = SendPhase::Ended;
                }
                Poll::Ready(Ok(end_of_stream))
            })
            .await;
            match result {
                Ok(true) => self.stream_guard = None,
                Ok(false) => {}
                Err(error) => {
                    self.stream_guard = None;
                    return Err(error);
                }
            }
        }
        Ok(())
    }
}

impl Drop for H2Upload {
    fn drop(&mut self) {
        self.shared.cancel_if_open();
        self.stream_guard = None;
    }
}

impl AsyncWrite for H2Upload {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let this = self.get_mut();
        let mut state = match this.shared.state.lock() {
            Ok(state) => state,
            Err(_) => return Poll::Ready(Err(state_io_error())),
        };
        match state.phase {
            SendPhase::Open => {}
            SendPhase::Ended => {
                this.stream_guard = None;
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "HTTP/2 request body is already closed",
                )));
            }
            SendPhase::Reset => {
                this.stream_guard = None;
                return Poll::Ready(Err(reset_io_error(&this.activity)));
            }
        }

        let wanted = adaptive_upload_chunk_bytes(input.len(), state.stream.capacity());
        state.stream.reserve_capacity(wanted);
        let granted = match ready!(state.stream.poll_capacity(cx)) {
            Some(Ok(granted)) => granted.min(wanted),
            Some(Err(source)) => {
                state.stream.reserve_capacity(0);
                state.phase = SendPhase::Reset;
                this.stream_guard = None;
                return Poll::Ready(Err(h2_io_error(
                    "request body flow control failed",
                    source,
                    &this.activity,
                )));
            }
            None => {
                state.stream.reserve_capacity(0);
                state.phase = SendPhase::Reset;
                this.stream_guard = None;
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "HTTP/2 request body closed before the write",
                )));
            }
        };
        if granted == 0 {
            state.stream.reserve_capacity(0);
            state.stream.send_reset(Reason::CANCEL);
            state.phase = SendPhase::Reset;
            this.stream_guard = None;
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::WriteZero,
                H2Error::ZeroCapacityGrant,
            )));
        }

        if let Err(source) = state
            .stream
            .send_data(Bytes::copy_from_slice(&input[..granted]), false)
        {
            state.stream.reserve_capacity(0);
            state.phase = SendPhase::Reset;
            this.stream_guard = None;
            return Poll::Ready(Err(h2_io_error(
                "request DATA could not be sent",
                source,
                &this.activity,
            )));
        }
        this.activity.mark_app_tx();
        Poll::Ready(Ok(granted))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let state = match self.shared.state.lock() {
            Ok(state) => state,
            Err(_) => return Poll::Ready(Err(state_io_error())),
        };
        if state.phase == SendPhase::Reset {
            Poll::Ready(Err(reset_io_error(&self.activity)))
        } else {
            // DATA is owned by h2 once `poll_write` returns. The connection
            // driver, rather than this adapter, owns socket flushing. Keep a
            // bounded outstanding capacity request intact: the read half of a
            // split XHTTP stream may flush while its write half is waiting for
            // flow control, and cancelling that reservation would strand the
            // pending writer without a wakeup.
            Poll::Ready(Ok(()))
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut state = match this.shared.state.lock() {
            Ok(state) => state,
            Err(_) => return Poll::Ready(Err(state_io_error())),
        };
        match state.phase {
            SendPhase::Ended => {
                this.stream_guard = None;
                Poll::Ready(Ok(()))
            }
            SendPhase::Reset => {
                this.stream_guard = None;
                Poll::Ready(Err(reset_io_error(&this.activity)))
            }
            SendPhase::Open => {
                state.stream.reserve_capacity(0);
                if let Err(source) = state.stream.send_data(Bytes::new(), true) {
                    state.phase = SendPhase::Reset;
                    this.stream_guard = None;
                    return Poll::Ready(Err(h2_io_error(
                        "request END_STREAM could not be sent",
                        source,
                        &this.activity,
                    )));
                }
                state.phase = SendPhase::Ended;
                this.activity.mark_app_tx();
                this.stream_guard = None;
                Poll::Ready(Ok(()))
            }
        }
    }
}

/// Response HEADERS that have not arrived yet.
///
/// Dropping this value cancels the request, including a live upload half.
#[derive(Debug)]
pub struct H2PendingResponse {
    response: Option<ResponseFuture>,
    shared: Arc<SharedSend>,
    response_is_bodyless: bool,
    cancel_on_drop: bool,
    bdp: Option<Arc<BdpSampler>>,
    activity: Arc<H2ActivityState>,
    stream_guard: Option<Arc<ActiveStreamGuard>>,
    pending_guard: Option<PendingResponseGuard>,
}

impl H2PendingResponse {
    /// Waits for and validates the final response HEADERS.
    pub async fn open(mut self) -> Result<H2ResponseBody, H2Error> {
        let _pending_guard = self.pending_guard.take();
        let Some(response) = self.response.take() else {
            self.cancel_on_drop = false;
            self.stream_guard = None;
            return Err(H2Error::ResponseConsumed);
        };
        let response = match response.await {
            Ok(response) => response,
            Err(source) => {
                self.shared.cancel();
                self.cancel_on_drop = false;
                self.stream_guard = None;
                return Err(protocol_error_with_activity(
                    "response HEADERS failed",
                    source,
                    &self.activity,
                ));
            }
        };
        self.activity.mark_app_rx();

        let (parts, recv) = response.into_parts();
        if parts.status != StatusCode::OK {
            self.shared.cancel();
            self.cancel_on_drop = false;
            self.stream_guard = None;
            return Err(H2Error::UnexpectedStatus {
                status: parts.status,
            });
        }

        self.cancel_on_drop = false;
        if self.response_is_bodyless || recv.is_end_stream() {
            // Dropping RecvStream clears any illegal DATA already queued for a
            // HEAD response and returns its receive capacity to h2. For an
            // ordinary END_STREAM-on-HEADERS response it also records clean
            // EOF before a caller can drop the body without polling it.
            drop(recv);
            self.stream_guard = None;
            return Ok(H2ResponseBody::new(
                parts.headers,
                None,
                self.shared.clone(),
                None,
                Arc::clone(&self.activity),
                None,
            ));
        }

        Ok(H2ResponseBody::new(
            parts.headers,
            Some(recv),
            self.shared.clone(),
            self.bdp.take(),
            Arc::clone(&self.activity),
            self.stream_guard.take(),
        ))
    }
}

impl Drop for H2PendingResponse {
    fn drop(&mut self) {
        if self.cancel_on_drop {
            self.shared.cancel();
        }
        self.pending_guard = None;
        self.stream_guard = None;
    }
}

/// Flow-controlled response body for one HTTP/2 request.
///
/// Dropping the body before EOF cancels the request, including a live upload
/// half. Successful completion consumes optional response trailers before it
/// reports EOF.
#[derive(Debug)]
pub struct H2ResponseBody {
    headers: HeaderMap,
    /// Absent for a response that ended with its HEADERS.
    received: Option<Arc<Mutex<ReceivedBody>>>,
    flow: Option<FlowControl>,
    drain: Option<JoinHandle<()>>,
    pending: Bytes,
    trailers: Option<HeaderMap>,
    eof: bool,
    failure: Option<String>,
    shared: Arc<SharedSend>,
    bdp: Option<Arc<BdpSampler>>,
    activity: Arc<H2ActivityState>,
    stream_guard: Option<Arc<ActiveStreamGuard>>,
    waiting_read: bool,
}

/// DATA received for one response and not yet read, filled by
/// [`drain_response`].
#[derive(Debug, Default)]
struct ReceivedBody {
    chunks: VecDeque<Bytes>,
    end: Option<ReceivedEnd>,
    reader: Option<Waker>,
}

#[derive(Debug)]
enum ReceivedEnd {
    Trailers(Option<HeaderMap>),
    Failed(String),
}

fn lock_received(received: &Mutex<ReceivedBody>) -> MutexGuard<'_, ReceivedBody> {
    received
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Moves response DATA out of h2 as it arrives.
///
/// h2 keeps every received frame as a slice of its shared read buffer, so
/// frames queued behind a slow or paused reader pin roughly twice their size:
/// eight stalled streams held about 60 MiB for 32 MiB of window. A frame that
/// has to wait is therefore copied to an exact-size buffer; a frame the reader
/// takes at once is passed through. Flow control is unchanged: credit returns
/// to the peer only as the reader consumes bytes.
async fn drain_response(
    mut recv: RecvStream,
    received: Arc<Mutex<ReceivedBody>>,
    activity: Arc<H2ActivityState>,
) {
    let end = loop {
        let Some(first) = recv.data().await else {
            break match recv.trailers().await {
                Ok(trailers) => ReceivedEnd::Trailers(trailers),
                Err(source) => ReceivedEnd::Failed(format_h2_failure(
                    "response trailers failed",
                    &source,
                    &activity,
                )),
            };
        };
        let mut next = Some(first);
        let mut failure = None;
        let mut saw_data = false;
        let mut guard = lock_received(&received);
        while let Some(data) = next.take() {
            match data {
                Ok(chunk) if chunk.is_empty() => {}
                Ok(chunk) => {
                    saw_data = true;
                    let chunk = if guard.chunks.is_empty() {
                        chunk
                    } else {
                        Bytes::copy_from_slice(&chunk)
                    };
                    guard.chunks.push_back(chunk);
                }
                Err(source) => {
                    failure = Some(format_h2_failure(
                        "response DATA failed",
                        &source,
                        &activity,
                    ));
                    break;
                }
            }
            // Take frames that are already buffered without yielding, so the
            // reader is woken once per burst. A Pending result here leaves a
            // no-op waker that the next real poll replaces before it waits.
            next = recv.data().now_or_never().flatten();
        }
        if saw_data {
            activity.mark_app_rx();
        }
        if let Some(reader) = guard.reader.take() {
            reader.wake();
        }
        drop(guard);
        if let Some(failure) = failure {
            break ReceivedEnd::Failed(failure);
        }
    };
    let mut guard = lock_received(&received);
    guard.end = Some(end);
    if let Some(reader) = guard.reader.take() {
        reader.wake();
    }
}

impl H2ResponseBody {
    fn new(
        headers: HeaderMap,
        recv: Option<RecvStream>,
        shared: Arc<SharedSend>,
        bdp: Option<Arc<BdpSampler>>,
        activity: Arc<H2ActivityState>,
        stream_guard: Option<Arc<ActiveStreamGuard>>,
    ) -> Self {
        let Some(mut recv) = recv else {
            return Self {
                headers,
                received: None,
                flow: None,
                drain: None,
                pending: Bytes::new(),
                trailers: None,
                eof: true,
                failure: None,
                shared,
                bdp,
                activity,
                stream_guard: None,
                waiting_read: false,
            };
        };
        let flow = recv.flow_control().clone();
        let received = Arc::new(Mutex::new(ReceivedBody::default()));
        let drain = tokio::spawn(drain_response(
            recv,
            Arc::clone(&received),
            Arc::clone(&activity),
        ));
        Self {
            headers,
            received: Some(received),
            flow: Some(flow),
            drain: Some(drain),
            pending: Bytes::new(),
            trailers: None,
            eof: false,
            failure: None,
            shared,
            bdp,
            activity,
            stream_guard,
            waiting_read: false,
        }
    }

    fn set_waiting_read(&mut self, waiting: bool) {
        if self.waiting_read != waiting {
            self.waiting_read = waiting;
            if waiting {
                self.activity.enter_waiting_read();
            } else {
                self.activity.leave_waiting_read();
            }
        }
    }

    /// Response headers excluding the HTTP/2 pseudo-headers.
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// Trailers received after the response body reached EOF.
    pub fn trailers(&self) -> Option<&HeaderMap> {
        self.trailers.as_ref()
    }

    fn fail(&mut self, message: String) -> io::Error {
        self.set_waiting_read(false);
        self.stream_guard = None;
        self.failure = Some(message.clone());
        self.shared.cancel();
        io::Error::new(io::ErrorKind::ConnectionReset, message)
    }
}

impl Drop for H2ResponseBody {
    fn drop(&mut self) {
        self.set_waiting_read(false);
        self.stream_guard = None;
        if !self.eof {
            self.shared.cancel();
        }
        // Dropping the receive stream with the flow-control handle returns
        // any unread credit to the connection.
        if let Some(drain) = self.drain.take() {
            drain.abort();
        }
    }
}

impl AsyncRead for H2ResponseBody {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if output.remaining() == 0 || this.eof {
            this.set_waiting_read(false);
            return Poll::Ready(Ok(()));
        }
        if let Some(failure) = this.failure.clone() {
            this.set_waiting_read(false);
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionReset, failure)));
        }

        let mut copied = 0;
        loop {
            if !this.pending.is_empty() {
                let take = this.pending.len().min(output.remaining());
                output.put_slice(&this.pending[..take]);
                this.pending = this.pending.slice(take..);
                copied += take;
                if output.remaining() == 0 {
                    break;
                }
                continue;
            }
            let Some(received) = this.received.as_ref() else {
                this.eof = true;
                this.stream_guard = None;
                break;
            };
            let mut guard = lock_received(received);
            if let Some(chunk) = guard.chunks.pop_front() {
                drop(guard);
                this.pending = chunk;
                continue;
            }
            if copied > 0 {
                break;
            }
            match guard.end.take() {
                Some(ReceivedEnd::Trailers(trailers)) => {
                    drop(guard);
                    this.trailers = trailers;
                    this.received = None;
                    this.flow = None;
                    this.eof = true;
                    this.stream_guard = None;
                    this.set_waiting_read(false);
                    return Poll::Ready(Ok(()));
                }
                Some(ReceivedEnd::Failed(message)) => {
                    drop(guard);
                    return Poll::Ready(Err(this.fail(message)));
                }
                None => {
                    guard.reader = Some(cx.waker().clone());
                    drop(guard);
                    this.set_waiting_read(true);
                    return Poll::Pending;
                }
            }
        }

        this.set_waiting_read(false);
        if copied > 0 {
            let release = match this.flow.as_mut() {
                Some(flow) => flow.release_capacity(copied),
                None => Ok(()),
            };
            if let Err(source) = release {
                return Poll::Ready(Err(this.fail(format_h2_failure(
                    "response flow control failed",
                    &source,
                    &this.activity,
                ))));
            }
            if let Some(bdp) = &this.bdp {
                bdp.record_data(copied);
            }
        }
        Poll::Ready(Ok(()))
    }
}

fn format_protocol_error(context: &str, source: &h2::Error) -> String {
    if source.is_go_away() {
        format!("HTTP/2 GOAWAY ({context}): {source}")
    } else {
        format!("HTTP/2 {context}: {source}")
    }
}

fn format_h2_failure(context: &str, source: &h2::Error, activity: &H2ActivityState) -> String {
    if activity.is_unhealthy() {
        format!("HTTP/2 stall watchdog timeout ({context}): {source}")
    } else if source.is_go_away() || activity.saw_goaway() {
        format!("HTTP/2 GOAWAY ({context}): {source}")
    } else {
        format_protocol_error(context, source)
    }
}

fn protocol_error(context: &'static str, source: h2::Error) -> H2Error {
    H2Error::Protocol { context, source }
}

fn protocol_error_with_activity(
    context: &'static str,
    source: h2::Error,
    activity: &H2ActivityState,
) -> H2Error {
    if activity.is_unhealthy() {
        H2Error::StallTimeout { context, source }
    } else if source.is_go_away() || activity.saw_goaway() {
        H2Error::GoAway { context, source }
    } else {
        H2Error::Protocol { context, source }
    }
}

fn h2_io_error(context: &'static str, source: h2::Error, activity: &H2ActivityState) -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionReset,
        protocol_error_with_activity(context, source, activity),
    )
}

fn reset_io_error(activity: &H2ActivityState) -> io::Error {
    let message = if activity.is_unhealthy() {
        "HTTP/2 stall watchdog timeout (request stream is reset)"
    } else if activity.saw_goaway() {
        "HTTP/2 GOAWAY (request stream is reset)"
    } else {
        "HTTP/2 request stream is reset"
    };
    io::Error::new(io::ErrorKind::ConnectionReset, message)
}

fn state_io_error() -> io::Error {
    io::Error::other(H2Error::StatePoisoned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::XhttpConfigInput;

    fn config(window: Option<u32>) -> XhttpConfig {
        XhttpConfig::normalize(XhttpConfigInput {
            h2_stream_receive_window: window,
            ..XhttpConfigInput::default()
        })
        .unwrap()
    }

    #[test]
    fn a_standard_host_keeps_gos_fixed_window() {
        assert_eq!(
            H2ReceiveWindow::for_config(&config(None), MemoryClass::Standard),
            H2ReceiveWindow::Fixed(4 << 20)
        );
    }

    #[test]
    fn a_constrained_host_opens_smaller_and_grows_to_the_default() {
        assert_eq!(
            H2ReceiveWindow::for_config(&config(None), MemoryClass::Constrained),
            H2ReceiveWindow::Adaptive {
                initial: 1 << 20,
                max: 4 << 20
            }
        );
    }

    #[test]
    fn a_configured_window_stays_fixed_on_every_host() {
        for class in [MemoryClass::Standard, MemoryClass::Constrained] {
            assert_eq!(
                H2ReceiveWindow::for_config(&config(Some(8 << 20)), class),
                H2ReceiveWindow::Fixed(8 << 20)
            );
        }
    }

    struct DuplexTransport(tokio::io::DuplexStream);

    impl AsyncRead for DuplexTransport {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for DuplexTransport {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    impl crate::TransportStream for DuplexTransport {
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

    #[tokio::test(start_paused = true)]
    async fn idle_h2_stream_stays_alive_across_keepalive_pings() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            let (request, mut respond) = conn.accept().await.unwrap().unwrap();
            let mut body = request.into_body();
            let response = http::Response::builder()
                .status(StatusCode::OK)
                .body(())
                .unwrap();
            let mut send = respond.send_response(response, false).unwrap();

            // Keep driving the server connection so it flushes response frames
            // and answers client keepalive PINGs while the stream stays idle.
            let drive = tokio::spawn(async move {
                while let Some(next) = conn.accept().await {
                    let _ = next;
                }
            });

            let chunk = body.data().await.unwrap().unwrap();
            assert_eq!(&chunk[..], b"after-idle");
            let _ = body.flow_control().release_capacity(chunk.len());
            send.send_data(Bytes::from_static(b"still-alive"), true)
                .unwrap();
            let _ = done_rx.await;
            drive.abort();
        });

        let client = connect_h2_with_keepalive(
            Box::new(DuplexTransport(client_io)),
            Some(Duration::from_secs(30)),
        )
        .await
        .unwrap();

        let request = Request::builder()
            .method(Method::POST)
            .uri("https://example.test/stream")
            .body(())
            .unwrap();
        let (mut upload, pending) = client.start_streaming(request).await.unwrap();
        let mut response = pending.open().await.unwrap();

        // Advance well past multiple 30-second keepalive periods with zero DATA.
        for _ in 0..3 {
            tokio::time::advance(Duration::from_secs(31)).await;
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            assert!(
                client.is_live(),
                "H2 connection must remain live while peer answers keepalive PINGs"
            );
        }

        upload.write_all(b"after-idle").await.unwrap();
        upload.shutdown().await.unwrap();
        let mut echoed = Vec::new();
        response.read_to_end(&mut echoed).await.unwrap();
        assert_eq!(echoed, b"still-alive");
        assert!(client.is_live());

        let _ = done_tx.send(());
        server_task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn unanswered_keepalive_ping_retires_h2_connection_cleanly() {
        use tokio::io::AsyncReadExt;

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (freeze_tx, mut freeze_rx) = tokio::sync::oneshot::channel::<()>();
        let (_hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();

        // Complete the H2 handshake and deliver response HEADERS, then stop
        // polling `conn` while keeping the duplex open so PINGs go unanswered.
        let server_task = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            let (_request, mut respond) = conn.accept().await.unwrap().unwrap();
            let response = http::Response::builder()
                .status(StatusCode::OK)
                .body(())
                .unwrap();
            let _send = respond.send_response(response, false).unwrap();

            tokio::select! {
                _ = async {
                    while let Some(next) = conn.accept().await {
                        let _ = next;
                    }
                } => {}
                _ = &mut freeze_rx => {}
            }
            // Freeze here with `conn` and `_send` still alive so no FIN/RST is sent.
            let _ = hold_rx.await;
            drop(conn);
        });

        let client = connect_h2_with_keepalive(
            Box::new(DuplexTransport(client_io)),
            Some(Duration::from_secs(30)),
        )
        .await
        .unwrap();

        let request = Request::builder()
            .method(Method::POST)
            .uri("https://example.test/stream")
            .body(())
            .unwrap();
        let (_upload, pending) = client.start_streaming(request).await.unwrap();
        let mut response = pending.open().await.unwrap();
        let _ = freeze_tx.send(());
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        assert!(client.is_live());

        // Advance past read_idle (30s): PING is sent and awaits PING_TIMEOUT (15s).
        tokio::time::advance(Duration::from_secs(31)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            client.is_live(),
            "connection should still wait for PING_TIMEOUT"
        );

        tokio::time::advance(PING_TIMEOUT + Duration::from_secs(1)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            !client.is_live(),
            "unanswered PING must retire the H2 connection driver"
        );

        let mut buf = [0u8; 16];
        let read_res = response.read(&mut buf).await;
        assert!(
            read_res.is_err() || matches!(read_res, Ok(0)),
            "stream on retired connection must fail or terminate cleanly"
        );

        server_task.abort();
    }

    #[test]
    fn adaptive_upload_chunk_bytes_clamps_within_16kib_to_64kib() {
        assert_eq!(
            adaptive_upload_chunk_bytes(128 * 1024, 0),
            MAX_UPLOAD_DATA_BYTES
        );
        assert_eq!(adaptive_upload_chunk_bytes(4 * 1024, 0), 4 * 1024);
        assert_eq!(
            adaptive_upload_chunk_bytes(128 * 1024, 4 * 1024),
            MIN_UPLOAD_DATA_BYTES
        );
        assert_eq!(
            adaptive_upload_chunk_bytes(128 * 1024, 32 * 1024),
            32 * 1024
        );
        assert_eq!(
            adaptive_upload_chunk_bytes(128 * 1024, 256 * 1024),
            MAX_UPLOAD_DATA_BYTES
        );
    }

    #[tokio::test]
    async fn upload_chunking_grants_up_to_64kib_and_respects_flow_control_capacity() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // 1. Open peer window: a single write of 128 KiB should grant up to 64 KiB.
        let (client_io, server_io) = tokio::io::duplex(512 * 1024);
        let (settings_tx, settings_rx) = tokio::sync::oneshot::channel::<()>();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            let mut server_builder = h2::server::Builder::new();
            server_builder
                .initial_window_size(256 * 1024)
                .initial_connection_window_size(256 * 1024);
            let mut conn = server_builder.handshake(server_io).await.unwrap();
            let _ = settings_tx.send(());
            let (request, mut respond) = conn.accept().await.unwrap().unwrap();
            let mut body = request.into_body();
            let response = http::Response::builder()
                .status(StatusCode::OK)
                .body(())
                .unwrap();
            let mut send = respond.send_response(response, false).unwrap();

            let drive = tokio::spawn(async move {
                while let Some(next) = conn.accept().await {
                    let _ = next;
                }
            });

            let mut received = Vec::new();
            while let Some(chunk) = body.data().await {
                let chunk = chunk.unwrap();
                received.extend_from_slice(&chunk);
                let _ = body.flow_control().release_capacity(chunk.len());
            }
            send.send_data(Bytes::from(received.len().to_string()), true)
                .unwrap();
            let _ = done_rx.await;
            drive.abort();
            received
        });

        let client = connect_h2(Box::new(DuplexTransport(client_io)))
            .await
            .unwrap();
        let _ = settings_rx.await;
        // Let client driver process peer SETTINGS before measuring first write grant.
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }

        let request = Request::builder()
            .method(Method::POST)
            .uri("https://example.test/upload-large")
            .body(())
            .unwrap();
        let (mut upload, pending) = client.start_streaming(request).await.unwrap();

        let payload = vec![0x5a_u8; 128 * 1024];
        let first_written = upload.write(&payload).await.unwrap();
        assert_eq!(
            first_written, MAX_UPLOAD_DATA_BYTES,
            "open window should grant a full 64 KiB upload chunk"
        );
        upload.write_all(&payload[first_written..]).await.unwrap();
        upload.shutdown().await.unwrap();

        let mut response = pending.open().await.unwrap();
        let mut resp_body = Vec::new();
        response.read_to_end(&mut resp_body).await.unwrap();
        assert_eq!(resp_body, payload.len().to_string().as_bytes());
        let _ = done_tx.send(());
        let received = server_task.await.unwrap();
        assert_eq!(received, payload);

        // 2. Constrained peer window (8 KiB): write must respect the smaller grant.
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let (done2_tx, done2_rx) = tokio::sync::oneshot::channel::<()>();
        let constrained_server = tokio::spawn(async move {
            let mut server_builder = h2::server::Builder::new();
            server_builder
                .initial_window_size(8 * 1024)
                .initial_connection_window_size(8 * 1024);
            let mut conn = server_builder.handshake(server_io).await.unwrap();
            let (request, mut respond) = conn.accept().await.unwrap().unwrap();
            let mut body = request.into_body();
            let response = http::Response::builder()
                .status(StatusCode::OK)
                .body(())
                .unwrap();
            let mut send = respond.send_response(response, false).unwrap();

            let drive = tokio::spawn(async move {
                while let Some(next) = conn.accept().await {
                    let _ = next;
                }
            });

            let _ = release_rx.await;
            let mut received = Vec::new();
            while let Some(chunk) = body.data().await {
                let chunk = chunk.unwrap();
                received.extend_from_slice(&chunk);
                let _ = body.flow_control().release_capacity(chunk.len());
            }
            send.send_data(Bytes::from_static(b"ok"), true).unwrap();
            let _ = done2_rx.await;
            drive.abort();
            received
        });

        let client = connect_h2(Box::new(DuplexTransport(client_io)))
            .await
            .unwrap();
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        let request = Request::builder()
            .method(Method::POST)
            .uri("https://example.test/upload-small-window")
            .body(())
            .unwrap();
        let (mut upload, pending) = client.start_streaming(request).await.unwrap();

        let small_payload = vec![0x3c_u8; 24 * 1024];
        let first_written = upload.write(&small_payload).await.unwrap();
        assert!(
            first_written > 0 && first_written <= 8 * 1024,
            "constrained 8 KiB peer window must bound the upload grant (got {first_written})"
        );
        let _ = release_tx.send(());
        upload
            .write_all(&small_payload[first_written..])
            .await
            .unwrap();
        upload.shutdown().await.unwrap();

        let mut response = pending.open().await.unwrap();
        let mut resp_body = Vec::new();
        response.read_to_end(&mut resp_body).await.unwrap();
        assert_eq!(resp_body, b"ok");
        let _ = done2_tx.send(());
        assert_eq!(constrained_server.await.unwrap(), small_payload);
    }

    #[tokio::test]
    async fn active_stall_watchdog_probes_and_evicts_stalled_mid_stream_blackhole() {
        use tokio::io::AsyncReadExt;

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (freeze_tx, mut freeze_rx) = tokio::sync::oneshot::channel::<()>();
        let (_hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();

        // Simulate an ISP/DPI 16 KiB mid-download silent blackhole: deliver
        // 200 OK + 16 KiB DATA, then freeze the server socket without FIN/RST.
        let server_task = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            let (_request, mut respond) = conn.accept().await.unwrap().unwrap();
            let response = http::Response::builder()
                .status(StatusCode::OK)
                .body(())
                .unwrap();
            let mut send = respond.send_response(response, false).unwrap();
            send.send_data(Bytes::from(vec![0xAB_u8; 16 * 1024]), false)
                .unwrap();

            tokio::select! {
                _ = async {
                    while let Some(next) = conn.accept().await {
                        let _ = next;
                    }
                } => {}
                _ = &mut freeze_rx => {}
            }
            let _ = hold_rx.await;
            drop((send, conn));
        });

        let watchdog = H2StallWatchdogConfig {
            probe_idle: Duration::from_millis(50),
            ping_timeout: Duration::from_millis(40),
        };
        let client = connect_h2_with_options(
            Box::new(DuplexTransport(client_io)),
            Some(Duration::from_secs(30)),
            H2ReceiveWindow::Fixed(STREAM_WINDOW_SIZE),
            Some(watchdog),
        )
        .await
        .unwrap();

        let request = Request::builder()
            .method(Method::GET)
            .uri("https://example.test/download")
            .body(())
            .unwrap();
        let (_upload, pending) = client.start_streaming(request).await.unwrap();
        let mut response = pending.open().await.unwrap();

        // First 16 KiB arrives cleanly.
        let mut first_16k = vec![0u8; 16 * 1024];
        response.read_exact(&mut first_16k).await.unwrap();
        assert!(first_16k.iter().all(|b| *b == 0xAB));
        assert!(client.is_live());

        // Now blackhole the connection mid-stream while the caller keeps reading.
        let _ = freeze_tx.send(());
        let started = Instant::now();
        let mut tail = [0u8; 64];
        let read_res = tokio::time::timeout(Duration::from_secs(2), response.read(&mut tail))
            .await
            .expect("stall watchdog must tear down stalled stream far faster than 30s keepalive");
        let elapsed = started.elapsed();

        let read_err = read_res.expect_err("read on blackholed stream must fail");
        assert!(
            read_err
                .to_string()
                .contains("HTTP/2 stall watchdog timeout"),
            "expected stall watchdog diagnostic, got: {read_err}"
        );
        assert!(
            elapsed < Duration::from_millis(800),
            "stall watchdog should evict within ~90ms test budget, took {elapsed:?}"
        );
        assert!(
            client.is_unhealthy(),
            "stalled H2 connection must be marked unhealthy"
        );
        assert!(
            !client.is_live(),
            "stalled H2 connection must report !is_live() for immediate pool eviction"
        );

        server_task.abort();
    }

    #[tokio::test]
    async fn active_stall_watchdog_keeps_live_slow_peer_alive_when_ping_answered() {
        use tokio::io::AsyncReadExt;

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();

        let server_task = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            let (_request, mut respond) = conn.accept().await.unwrap().unwrap();
            let response = http::Response::builder()
                .status(StatusCode::OK)
                .body(())
                .unwrap();
            let mut send = respond.send_response(response, false).unwrap();

            // Keep driving `conn` so stall-probe PINGs are answered while the
            // server intentionally pauses before sending the response body.
            let drive = tokio::spawn(async move {
                while let Some(next) = conn.accept().await {
                    let _ = next;
                }
            });

            tokio::time::sleep(Duration::from_millis(140)).await;
            send.send_data(Bytes::from_static(b"slow-but-healthy"), true)
                .unwrap();
            let _ = done_rx.await;
            drive.abort();
        });

        let watchdog = H2StallWatchdogConfig {
            probe_idle: Duration::from_millis(40),
            ping_timeout: Duration::from_millis(80),
        };
        let client = connect_h2_with_options(
            Box::new(DuplexTransport(client_io)),
            Some(Duration::from_secs(30)),
            H2ReceiveWindow::Fixed(STREAM_WINDOW_SIZE),
            Some(watchdog),
        )
        .await
        .unwrap();

        let request = Request::builder()
            .method(Method::GET)
            .uri("https://example.test/slow")
            .body(())
            .unwrap();
        let (_upload, pending) = client.start_streaming(request).await.unwrap();
        let mut response = pending.open().await.unwrap();

        let mut body = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), response.read_to_end(&mut body))
            .await
            .expect("slow healthy peer completes")
            .expect("read succeeds");
        assert_eq!(body, b"slow-but-healthy");
        assert!(client.is_live());
        assert!(!client.is_unhealthy());

        let _ = done_tx.send(());
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn active_stall_watchdog_evicts_blackholed_pending_headers_rapidly() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (_hold_tx, hold_rx) = tokio::sync::oneshot::channel::<()>();

        // Complete H2 handshake, then freeze immediately without reading request
        // HEADERS or answering PINGs.
        let server_task = tokio::spawn(async move {
            let conn = h2::server::handshake(server_io).await.unwrap();
            let _ = hold_rx.await;
            drop(conn);
        });

        let watchdog = H2StallWatchdogConfig {
            probe_idle: Duration::from_millis(40),
            ping_timeout: Duration::from_millis(40),
        };
        let client = connect_h2_with_options(
            Box::new(DuplexTransport(client_io)),
            Some(Duration::from_secs(30)),
            H2ReceiveWindow::Fixed(STREAM_WINDOW_SIZE),
            Some(watchdog),
        )
        .await
        .unwrap();

        let request = Request::builder()
            .method(Method::POST)
            .uri("https://example.test/blackhole-headers")
            .body(())
            .unwrap();
        let (_upload, pending) = client.start_streaming(request).await.unwrap();

        let started = Instant::now();
        let opened = tokio::time::timeout(Duration::from_secs(2), pending.open())
            .await
            .expect("watchdog must abort stalled pending HEADERS rapidly");
        let elapsed = started.elapsed();

        let open_err = opened.expect_err("watchdog must fail pending HEADERS");
        assert!(
            matches!(
                open_err,
                H2Error::StallTimeout {
                    context: "response HEADERS failed",
                    ..
                }
            ),
            "expected StallTimeout error, got: {open_err:?}"
        );
        assert!(
            open_err
                .to_string()
                .contains("HTTP/2 stall watchdog timeout"),
            "unexpected display: {open_err}"
        );
        assert!(elapsed < Duration::from_millis(800), "took {elapsed:?}");
        assert!(client.is_unhealthy());
        assert!(!client.is_live());

        server_task.abort();
    }

    #[tokio::test]
    async fn stale_connection_classifier_marks_dead_h2_before_commit_retryable() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (drop_tx, drop_rx) = tokio::sync::oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            let conn = h2::server::handshake(server_io).await.unwrap();
            let _ = drop_rx.await;
            drop(conn);
        });

        let client = connect_h2_with_options(
            Box::new(DuplexTransport(client_io)),
            None,
            H2ReceiveWindow::Fixed(STREAM_WINDOW_SIZE),
            None,
        )
        .await
        .unwrap();

        // Abrupt server disconnect (no GOAWAY) -> opening a new request fails before commit.
        let _ = drop_tx.send(());
        server_task.await.unwrap();
        let req = Request::builder()
            .method(Method::POST)
            .uri("https://example.test/after-abrupt-drop")
            .body(())
            .unwrap();
        let err = client
            .start_streaming(req)
            .await
            .expect_err("dead connection must fail start_streaming");
        assert!(
            err.is_stale_connection_before_request_commit(&client),
            "abrupt drop before commit must be retryable on a pooled carrier: {err}"
        );

        // Non-commit / status / body-reset errors must never trigger blind retry.
        assert!(
            !H2Error::UnexpectedStatus {
                status: StatusCode::BAD_GATEWAY,
            }
            .is_stale_connection_before_request_commit(&client)
        );
        assert!(!H2Error::RequestBodyReset.is_stale_connection_before_request_commit(&client));
    }

    #[test]
    fn default_stall_watchdog_config_matches_tuned_thresholds() {
        let cfg = H2StallWatchdogConfig::default();
        assert_eq!(cfg.probe_idle, Duration::from_secs(8));
        assert_eq!(cfg.ping_timeout, Duration::from_secs(6));
        assert_eq!(cfg.probe_idle, STALL_PROBE_IDLE);
        assert_eq!(cfg.ping_timeout, STALL_PING_TIMEOUT);
        assert!(cfg.ping_timeout < PING_TIMEOUT);
    }

    #[tokio::test]
    async fn remote_goaway_surfaces_explicit_goaway_diagnostic_without_marking_stall() {
        use tokio::io::AsyncReadExt;

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (goaway_tx, goaway_rx) = tokio::sync::oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            let (_request, mut respond) = conn.accept().await.unwrap().unwrap();
            let response = http::Response::builder()
                .status(StatusCode::OK)
                .body(())
                .unwrap();
            let mut send = respond.send_response(response, false).unwrap();
            send.send_data(Bytes::from_static(b"hello"), false).unwrap();
            tokio::select! {
                _ = conn.accept() => {}
                _ = goaway_rx => {}
            }
            conn.abrupt_shutdown(Reason::ENHANCE_YOUR_CALM);
            let _ = poll_fn(|cx| conn.poll_closed(cx)).await;
            drop(send);
        });

        let client = connect_h2_with_options(
            Box::new(DuplexTransport(client_io)),
            None,
            H2ReceiveWindow::Fixed(STREAM_WINDOW_SIZE),
            None,
        )
        .await
        .unwrap();

        let request = Request::builder()
            .method(Method::GET)
            .uri("https://example.test/goaway")
            .body(())
            .unwrap();
        let (_upload, pending) = client.start_streaming(request).await.unwrap();
        let mut response = pending.open().await.unwrap();

        let mut first = [0u8; 5];
        response.read_exact(&mut first).await.unwrap();
        assert_eq!(&first, b"hello");

        let _ = goaway_tx.send(());
        let mut buf = Vec::new();
        let err = tokio::time::timeout(Duration::from_secs(2), response.read_to_end(&mut buf))
            .await
            .expect("client must observe remote GOAWAY promptly")
            .expect_err("abrupt remote GOAWAY mid-stream must fail response read");
        let msg = err.to_string();
        assert!(
            msg.contains("HTTP/2 GOAWAY"),
            "expected explicit HTTP/2 GOAWAY marker, got: {msg}"
        );
        assert!(
            !msg.contains("stall watchdog"),
            "remote GOAWAY must not be mislabeled as local stall watchdog: {msg}"
        );
        assert!(!client.is_unhealthy());

        server_task.await.unwrap();
    }
}
