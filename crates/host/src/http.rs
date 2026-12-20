use std::{
    io,
    sync::{Arc, OnceLock},
    time::Duration,
};

use http_body_util::{BodyExt as _, Empty, Limited};
use hyper::{
    Method, Request, StatusCode,
    body::Bytes,
    client::conn::http1,
    header::{self, HeaderValue},
};
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    task::JoinHandle,
};
use tokio_rustls::TlsConnector;
use url::Url;
use vpn_vless::{SocketProtector, TcpRelay, connect_direct};

pub struct Response {
    pub status: StatusCode,
    pub body: Bytes,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    #[allow(dead_code)]
    pub location: Option<String>,
    pub subscription_userinfo: Option<String>,
    pub profile_title: Option<String>,
    pub content_disposition: Option<String>,
    pub profile_update_interval: Option<String>,
    pub profile_web_page_url: Option<String>,
    pub support_url: Option<String>,
    pub announce: Option<String>,
    pub announce_url: Option<String>,
}

pub fn parse_url(url: &str) -> io::Result<Url> {
    let url = Url::parse(url).map_err(|_| io::Error::other("invalid HTTP URL"))?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(io::Error::other("unsupported HTTP URL"));
    }
    Ok(url)
}

pub async fn fetch(
    url: &Url,
    proxy: Option<&TcpRelay>,
    protector: Option<&Arc<dyn SocketProtector>>,
    bootstrap: Option<&dyn xray_transport::DnsResolver>,
    etag: Option<&str>,
    last_modified: Option<&str>,
    max_body: usize,
) -> io::Result<Response> {
    let mut headers = hyper::HeaderMap::new();
    for (name, value) in [
        (header::IF_NONE_MATCH, etag),
        (header::IF_MODIFIED_SINCE, last_modified),
    ] {
        if let Some(value) = value.and_then(|value| HeaderValue::from_str(value).ok()) {
            headers.insert(name, value);
        }
    }
    fetch_with_headers(url, proxy, protector, bootstrap, &headers, max_body).await
}

pub async fn fetch_with_headers(
    url: &Url,
    proxy: Option<&TcpRelay>,
    protector: Option<&Arc<dyn SocketProtector>>,
    bootstrap: Option<&dyn xray_transport::DnsResolver>,
    headers: &hyper::HeaderMap,
    max_body: usize,
) -> io::Result<Response> {
    send_with_headers(
        Method::GET,
        url,
        proxy,
        protector,
        bootstrap,
        headers,
        max_body,
        Duration::from_secs(10),
    )
    .await
}

pub async fn head_with_headers(
    url: &Url,
    proxy: Option<&TcpRelay>,
    protector: Option<&Arc<dyn SocketProtector>>,
    bootstrap: Option<&dyn xray_transport::DnsResolver>,
    headers: &hyper::HeaderMap,
) -> io::Result<Response> {
    send_with_headers(
        Method::HEAD,
        url,
        proxy,
        protector,
        bootstrap,
        headers,
        0,
        Duration::from_secs(4),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn send_with_headers(
    method: Method,
    url: &Url,
    proxy: Option<&TcpRelay>,
    protector: Option<&Arc<dyn SocketProtector>>,
    bootstrap: Option<&dyn xray_transport::DnsResolver>,
    headers: &hyper::HeaderMap,
    max_body: usize,
    timeout: Duration,
) -> io::Result<Response> {
    tokio::time::timeout(timeout, async {
        let host = url
            .host_str()
            .expect("validated HTTP URL")
            .trim_matches(['[', ']']);
        let port = url.port_or_known_default().expect("validated HTTP port");
        let stream: vpn_vless::BoxedTransportStream = match (proxy, protector) {
            (Some(relay), Some(protector)) => relay
                .connect_host_on_cold(host, port, protector.clone(), bootstrap)
                .await
                .map_err(io::Error::other)?,
            (Some(relay), None) => relay
                .connect_host_cold(host, port)
                .await
                .map_err(io::Error::other)?,
            (None, Some(protector)) => {
                let mut sockets = if let Ok(ip) = host.parse::<std::net::IpAddr>() {
                    vec![std::net::SocketAddr::new(ip, port)]
                } else if let Some(bootstrap) = bootstrap {
                    bootstrap
                        .resolve_all(host, port)
                        .await
                        .map_err(|_| io::Error::other("provider bootstrap failed"))?
                        .socket_addrs()
                        .to_vec()
                } else {
                    tokio::net::lookup_host((host, port)).await?.collect()
                };
                // Try IPv4 endpoints before IPv6 and cap each individual TCP connect attempt
                // so a blackholed IPv6 route or a single TSPU-dropped IP cannot consume the
                // entire 10-second request budget before trying remaining addresses.
                sockets.sort_by_key(|addr| addr.is_ipv6());
                let per_attempt = timeout.min(Duration::from_millis(3500));
                let mut stream = None;
                for socket in sockets.into_iter().take(6) {
                    if let Ok(Ok(connected)) = tokio::time::timeout(
                        per_attempt,
                        connect_direct(socket, protector.as_ref()),
                    )
                    .await
                    {
                        stream = Some(connected);
                        break;
                    }
                }
                stream.ok_or_else(|| io::Error::other("provider physical egress failed"))?
            }
            (None, None) => {
                let mut sockets: Vec<std::net::SocketAddr> =
                    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
                        vec![std::net::SocketAddr::new(ip, port)]
                    } else {
                        tokio::net::lookup_host((host, port)).await?.collect()
                    };
                sockets.sort_by_key(|addr| addr.is_ipv6());
                let per_attempt = timeout.min(Duration::from_millis(3500));
                let mut stream = None;
                let mut last_err = None;
                for socket in sockets.into_iter().take(6) {
                    match tokio::time::timeout(per_attempt, tokio::net::TcpStream::connect(socket))
                        .await
                    {
                        Ok(Ok(connected)) => {
                            stream = Some(Box::new(connected) as vpn_vless::BoxedTransportStream);
                            break;
                        }
                        Ok(Err(err)) => last_err = Some(err),
                        Err(_) => {
                            last_err = Some(io::Error::new(io::ErrorKind::TimedOut, "timed out"))
                        }
                    }
                }
                match stream {
                    Some(s) => s,
                    None => {
                        return Err(last_err
                            .unwrap_or_else(|| io::Error::other("direct TCP connection failed")));
                    }
                }
            }
        };
        if url.scheme() == "https" {
            let config = tls_client_config();
            let server = ServerName::try_from(host.to_owned())
                .map_err(|_| io::Error::other("invalid TLS server name"))?;
            let stream = TlsConnector::from(config.clone())
                .connect(server, stream)
                .await?;
            request(method, stream, url, headers, max_body).await
        } else {
            request(method, stream, url, headers, max_body).await
        }
    })
    .await?
}

const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36";

fn tls_client_config() -> &'static Arc<ClientConfig> {
    static TLS: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    TLS.get_or_init(|| {
        let mut config = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("TLS provider supports TLS 1.2/1.3")
        .with_root_certificates(RootCertStore::from_iter(
            webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
        ))
        .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(config)
    })
}

struct ConnectionTask(JoinHandle<Result<(), hyper::Error>>);

impl Drop for ConnectionTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn request(
    method: Method,
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    url: &Url,
    headers: &hyper::HeaderMap,
    max_body: usize,
) -> io::Result<Response> {
    let (mut client, connection) = http1::handshake(TokioIo::new(stream))
        .await
        .map_err(io::Error::other)?;
    let _task = ConnectionTask(tokio::spawn(connection));
    let mut path = url.path().to_owned();
    if let Some(query) = url.query() {
        path.push('?');
        path.push_str(query);
    }
    let is_head = method == Method::HEAD;
    let mut builder = Request::builder().method(method).uri(path);
    if !headers.contains_key(header::HOST) {
        builder = builder.header(header::HOST, url.authority());
    }
    if !headers.contains_key(header::USER_AGENT) {
        builder = builder.header(header::USER_AGENT, DEFAULT_USER_AGENT);
    }
    if !headers.contains_key(header::ACCEPT_ENCODING) {
        builder = builder.header(header::ACCEPT_ENCODING, "identity");
    }
    if !headers.contains_key(header::CONNECTION) {
        builder = builder.header(header::CONNECTION, "close");
    }
    for (name, value) in headers {
        builder = builder.header(name, value);
    }
    let response = client
        .send_request(
            builder
                .body(Empty::<Bytes>::new())
                .map_err(io::Error::other)?,
        )
        .await
        .map_err(io::Error::other)?;
    let (parts, body) = response.into_parts();
    let validator = |name| {
        parts
            .headers
            .get(name)
            .and_then(|value| std::str::from_utf8(value.as_bytes()).ok())
            .filter(|value| value.len() <= 2048)
            .map(str::to_owned)
    };
    let body = if !is_head && parts.status.is_success() {
        Limited::new(body, max_body)
            .collect()
            .await
            .map_err(io::Error::other)?
            .to_bytes()
    } else {
        Bytes::new()
    };
    Ok(Response {
        status: parts.status,
        body,
        etag: validator(header::ETAG),
        last_modified: validator(header::LAST_MODIFIED),
        location: validator(header::LOCATION),
        subscription_userinfo: validator(header::HeaderName::from_static("subscription-userinfo")),
        profile_title: validator(header::HeaderName::from_static("profile-title")),
        content_disposition: validator(header::CONTENT_DISPOSITION),
        profile_update_interval: validator(header::HeaderName::from_static(
            "profile-update-interval",
        )),
        profile_web_page_url: validator(header::HeaderName::from_static("profile-web-page-url")),
        support_url: validator(header::HeaderName::from_static("support-url")),
        announce: validator(header::HeaderName::from_static("announce")),
        announce_url: validator(header::HeaderName::from_static("announce-url")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn capture_request_headers(headers: &hyper::HeaderMap) -> String {
        let (client, mut server) = tokio::io::duplex(8192);
        let url = parse_url("http://example.test/sub?fmt=yaml").unwrap();
        let server_task = tokio::spawn(async move {
            let mut raw = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                let n = server.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            server
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
            String::from_utf8(raw).unwrap()
        });
        let resp = request(Method::GET, client, &url, headers, 1024)
            .await
            .unwrap();
        assert_eq!(resp.status, StatusCode::OK);
        assert_eq!(&resp.body[..], b"ok");
        server_task.await.unwrap()
    }

    #[tokio::test]
    async fn default_headers_omit_yokaze_and_do_not_duplicate_caller_overrides() {
        let default_req = capture_request_headers(&hyper::HeaderMap::new()).await;
        let default_lower = default_req.to_ascii_lowercase();
        assert!(!default_lower.contains("yokaze"));
        assert_eq!(default_lower.matches("\r\nuser-agent:").count(), 1);
        assert!(default_req.contains(DEFAULT_USER_AGENT));

        let mut custom = hyper::HeaderMap::new();
        custom.insert(
            header::USER_AGENT,
            HeaderValue::from_static("clash-verge/v2"),
        );
        custom.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
        custom.insert(header::CONNECTION, HeaderValue::from_static("keep-alive"));
        let custom_req = capture_request_headers(&custom).await;
        let custom_lower = custom_req.to_ascii_lowercase();
        assert_eq!(custom_lower.matches("\r\nuser-agent:").count(), 1);
        assert_eq!(custom_lower.matches("\r\naccept-encoding:").count(), 1);
        assert_eq!(custom_lower.matches("\r\nconnection:").count(), 1);
        assert!(custom_req.contains("clash-verge/v2"));
        assert!(!custom_req.contains("Chrome/136"));
    }

    #[test]
    fn tls_client_config_advertises_http11_alpn() {
        let cfg = tls_client_config();
        assert_eq!(cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);
    }
}
