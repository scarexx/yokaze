use std::time::{Duration, Instant};

use axum::body::Bytes;
use http_body_util::{BodyExt as _, Empty};
use hyper::{Request, client::conn::http1, header};
use hyper_util::rt::TokioIo;
use sha2::{Digest as _, Sha256};
use tokio::time::timeout;
use url::{Host, Url};
use vpn_vless::TcpRelay;

use crate::{Probe, elapsed_ms};

pub async fn measure<'a>(
    relay: &TcpRelay,
    url: Url,
    label: &'a str,
    attempt: u32,
    size: usize,
    deadline: Duration,
) -> Probe<'a> {
    let start = Instant::now();
    let mut row = Probe::new(label, attempt, size);
    let mut hash = Sha256::new();
    let mut driver = None;
    let result = timeout(deadline, async {
        let host = url.host().ok_or("invalid_origin")?;
        let port = url.port_or_known_default().ok_or("invalid_origin")?;
        let stream = match host {
            Host::Domain(domain) => relay.connect_host(domain, port).await,
            Host::Ipv4(address) => relay.connect_ip((address, port).into()).await,
            Host::Ipv6(address) => relay.connect_ip((address, port).into()).await,
        }
        .map_err(|_| "vless_open_error")?;
        let (mut client, connection) = http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|_| "http_error")?;
        driver = Some(tokio::spawn(connection));
        let request = Request::get(url.path())
            .header(header::HOST, url.authority())
            .header(header::ACCEPT_ENCODING, "identity")
            .header(header::CONNECTION, "close")
            .body(Empty::<Bytes>::new())
            .map_err(|_| "invalid_origin")?;
        let response = client
            .send_request(request)
            .await
            .map_err(|_| "http_error")?;
        row.headers_ms = Some(elapsed_ms(start));
        row.response_http = Some(format!("{:?}", response.version()));
        if !response.status().is_success() {
            return Err("http_status");
        }
        let mut body = response.into_body();
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|_| "incomplete_body")?;
            if let Some(data) = frame.data_ref()
                && !row.record(start, &mut hash, data)
            {
                break;
            }
        }
        Ok(())
    })
    .await;
    if let Some(driver) = driver {
        driver.abort();
    }
    match result {
        Ok(Ok(())) => {}
        Ok(Err(failure)) => row.result = failure,
        Err(_) => row.result = "timeout",
    }
    row.finish(start, hash);
    row
}
