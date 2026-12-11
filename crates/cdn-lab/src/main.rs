use std::{
    io,
    net::SocketAddr,
    path::PathBuf,
    time::{Duration, Instant},
};

use axum::{
    Router,
    body::{Body, Bytes},
    extract::{Path, State},
    http::{Response, StatusCode},
    routing::get,
};
use clap::{Parser, Subcommand};
use futures_util::{StreamExt, stream};
use reqwest::{Client, Url};
use serde::Serialize;
use sha2::{Digest, Sha256};

mod vless_probe;

const SIZES: [usize; 9] = [
    1024, 4096, 5120, 8192, 16384, 32768, 65536, 131072, 1_048_576,
];

#[derive(Parser)]
struct Args {
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    Serve {
        #[arg(long, default_value = "127.0.0.1:0")]
        bind: SocketAddr,
        #[arg(long, default_value_t = 0)]
        tail_delay_ms: u64,
    },
    Probe {
        /// Base URL of an authorized diagnostic origin or CDN.
        #[arg(long)]
        origin: Url,
        /// Case name, without endpoint addresses or credentials.
        #[arg(long)]
        label: String,
        /// Explicit HTTP or SOCKS5 proxy URL for this round.
        #[arg(long)]
        proxy: Option<String>,
        /// Open a fresh proxy connection for every HTTP measurement.
        #[arg(long)]
        fresh: bool,
        /// Local Mihomo YAML for a direct, in-process VLESS run to an HTTP fixture.
        #[arg(long, requires = "node", conflicts_with = "proxy")]
        vless_profile: Option<PathBuf>,
        /// Inline VLESS node name in the local YAML.
        #[arg(long, requires = "vless_profile")]
        node: Option<String>,
        #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=100))]
        attempts: u32,
        #[arg(long, default_value_t = 0)]
        idle_ms: u64,
        #[arg(long, default_value_t = 15_000, value_parser = clap::value_parser!(u64).range(1..=600_000))]
        timeout_ms: u64,
    },
}

#[derive(Serialize)]
struct Probe<'a> {
    label: &'a str,
    attempt: u32,
    expected_bytes: usize,
    received_bytes: usize,
    sha256: String,
    headers_ms: Option<f64>,
    first_body_ms: Option<f64>,
    last_body_ms: Option<f64>,
    before_tail_ms: Option<f64>,
    tail_complete_ms: Option<f64>,
    elapsed_ms: f64,
    response_http: Option<String>,
    result: &'static str,
}

impl<'a> Probe<'a> {
    fn new(label: &'a str, attempt: u32, size: usize) -> Self {
        Self {
            label,
            attempt,
            expected_bytes: size,
            received_bytes: 0,
            sha256: String::new(),
            headers_ms: None,
            first_body_ms: None,
            last_body_ms: None,
            before_tail_ms: None,
            tail_complete_ms: None,
            elapsed_ms: 0.0,
            response_http: None,
            result: "complete",
        }
    }

    fn record(&mut self, start: Instant, hash: &mut Sha256, data: &[u8]) -> bool {
        if data.is_empty() {
            return true;
        }
        let at = elapsed_ms(start);
        self.first_body_ms.get_or_insert(at);
        self.last_body_ms = Some(at);
        hash.update(data);
        self.received_bytes += data.len();
        if self.expected_bytes > 16 * 1024 {
            if self.received_bytes <= self.expected_bytes - 8192 {
                self.before_tail_ms = Some(at);
            }
            if self.received_bytes == self.expected_bytes {
                self.tail_complete_ms = self.before_tail_ms.map(|before| at - before);
            }
        }
        if self.received_bytes > self.expected_bytes {
            self.result = "oversized_body";
            return false;
        }
        true
    }

    fn finish(&mut self, start: Instant, hash: Sha256) {
        self.sha256 = format!("{:x}", hash.finalize());
        if self.result == "complete"
            && (self.received_bytes != self.expected_bytes
                || self.sha256 != format!("{:x}", Sha256::digest(payload(self.expected_bytes))))
        {
            self.result = "integrity_error";
        }
        self.elapsed_ms = elapsed_ms(start);
    }
}

fn payload(len: usize) -> Vec<u8> {
    (0..len)
        .map(|offset| ((offset * 31 + offset / 251) % 251) as u8)
        .collect()
}

async fn object(State(delay): State<Duration>, Path(size): Path<usize>) -> Response<Body> {
    if !SIZES.contains(&size) {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::empty())
            .unwrap();
    }
    let data = Bytes::from(payload(size));
    let tail = if size >= 16384 {
        8192
    } else {
        (size / 2).max(1)
    };
    let (lead, rest) = (data.slice(..size - tail), data.slice(size - tail..));
    let parts =
        stream::once(async move { Ok::<_, io::Error>(lead) }).chain(stream::once(async move {
            tokio::time::sleep(delay).await;
            Ok(rest)
        }));
    Response::builder()
        .header("content-type", "application/octet-stream")
        .header("cache-control", "no-store")
        .header("content-length", size)
        .body(Body::from_stream(parts))
        .unwrap()
}

fn elapsed_ms(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1000.0
}

fn failure(error: &reqwest::Error) -> &'static str {
    if error.is_timeout() {
        "timeout"
    } else if error.is_connect() {
        "connect_error"
    } else {
        "http_error"
    }
}

async fn measure<'a>(
    client: &Client,
    url: Url,
    label: &'a str,
    attempt: u32,
    size: usize,
) -> Probe<'a> {
    let start = Instant::now();
    let mut row = Probe::new(label, attempt, size);
    let mut hash = Sha256::new();
    match client
        .get(url)
        .header("accept-encoding", "identity")
        .send()
        .await
    {
        Ok(mut response) => {
            row.headers_ms = Some(elapsed_ms(start));
            row.response_http = Some(format!("{:?}", response.version()));
            if !response.status().is_success() {
                row.result = "http_status";
            } else {
                loop {
                    match response.chunk().await {
                        Ok(Some(chunk)) => {
                            if !row.record(start, &mut hash, &chunk) {
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(error) => {
                            row.result = if error.is_timeout() {
                                "timeout"
                            } else {
                                "incomplete_body"
                            };
                            break;
                        }
                    }
                }
            }
        }
        Err(error) => row.result = failure(&error),
    }
    row.finish(start, hash);
    row
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    match Args::parse().action {
        Action::Serve {
            bind,
            tail_delay_ms,
        } => {
            let listener = tokio::net::TcpListener::bind(bind).await?;
            println!("http://{}/", listener.local_addr()?);
            axum::serve(
                listener,
                Router::new()
                    .route("/bytes/{size}", get(object))
                    .with_state(Duration::from_millis(tail_delay_ms)),
            )
            .await?;
        }
        Action::Probe {
            mut origin,
            label,
            proxy,
            fresh,
            vless_profile,
            node,
            attempts,
            idle_ms,
            timeout_ms,
        } => {
            if !matches!(origin.scheme(), "http" | "https")
                || !origin.has_host()
                || !origin.username().is_empty()
                || origin.password().is_some()
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "expected an HTTP(S) origin without credentials",
                )
                .into());
            }
            let path = format!("{}/", origin.path().trim_end_matches('/'));
            origin.set_path(&path);
            origin.set_query(None);
            origin.set_fragment(None);
            let timeout = Duration::from_millis(timeout_ms);
            let case = match (vless_profile, node) {
                (Some(path), Some(node)) => {
                    if origin.scheme() != "http" {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "the native VLESS diagnostic expects an HTTP fixture origin",
                        )
                        .into());
                    }
                    let outbound = vpn_subscription::vless_tcp_outbound_file(&path, &node)?;
                    ProbeClient::Vless(Box::new(vpn_vless::TcpRelay::from_outbound(&outbound)?))
                }
                _ => {
                    let mut builder = Client::builder()
                        .no_proxy()
                        .redirect(reqwest::redirect::Policy::none())
                        .timeout(timeout);
                    if fresh {
                        builder = builder.pool_max_idle_per_host(0);
                    }
                    if let Some(proxy) = proxy {
                        builder = builder.proxy(reqwest::Proxy::all(proxy).map_err(|_| {
                            io::Error::new(io::ErrorKind::InvalidInput, "invalid proxy URL")
                        })?);
                    }
                    ProbeClient::Http(builder.build()?)
                }
            };
            let mut successes = 0;
            let mut timeouts = 0;
            for attempt in 1..=attempts {
                if attempt > 1 {
                    tokio::time::sleep(Duration::from_millis(idle_ms)).await;
                }
                for size in SIZES {
                    let url = origin.join(&format!("bytes/{size}"))?;
                    let result = match &case {
                        ProbeClient::Http(client) => {
                            measure(client, url, &label, attempt, size).await
                        }
                        ProbeClient::Vless(relay) => {
                            vless_probe::measure(relay, url, &label, attempt, size, timeout).await
                        }
                    };
                    successes += usize::from(result.result == "complete");
                    timeouts += usize::from(result.result == "timeout");
                    println!("{}", serde_json::to_string(&result)?);
                }
            }
            let total = attempts as usize * SIZES.len();
            println!(
                "{}",
                serde_json::json!({"type":"summary", "successes":successes, "timeouts":timeouts, "total":total})
            );
            if successes != total {
                std::process::exit(2);
            }
        }
    }
    Ok(())
}

enum ProbeClient {
    Http(Client),
    Vless(Box<vpn_vless::TcpRelay>),
}
