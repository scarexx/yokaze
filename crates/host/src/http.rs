use std::{
    io,
    sync::{Arc, OnceLock},
    time::Duration,
};

use http_body_util::{BodyExt as _, Empty, Limited};
use hyper::{
    Request, StatusCode,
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
    tokio::time::timeout(Duration::from_secs(10), async {
        let host = url
            .host_str()
            .expect("validated HTTP URL")
            .trim_matches(['[', ']']);
        let port = url.port_or_known_default().expect("validated HTTP port");
        let stream: vpn_vless::BoxedTransportStream = match (proxy, protector) {
            (Some(relay), Some(protector)) => relay
                .connect_host_on(host, port, protector.clone(), bootstrap)
                .await
                .map_err(io::Error::other)?,
            (Some(relay), None) => relay
                .connect_host(host, port)
                .await
                .map_err(io::Error::other)?,
            (None, Some(protector)) => {
                let sockets = if let Ok(ip) = host.parse::<std::net::IpAddr>() {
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
                let mut stream = None;
                for socket in sockets {
                    if let Ok(connected) = connect_direct(socket, protector.as_ref()).await {
                        stream = Some(connected);
                        break;
                    }
                }
                stream.ok_or_else(|| io::Error::other("provider physical egress failed"))?
            }
            (None, None) => Box::new(tokio::net::TcpStream::connect((host, port)).await?),
        };
        if url.scheme() == "https" {
            static TLS: OnceLock<Arc<ClientConfig>> = OnceLock::new();
            let config = TLS.get_or_init(|| {
                Arc::new(
                    ClientConfig::builder_with_provider(Arc::new(
                        rustls::crypto::aws_lc_rs::default_provider(),
                    ))
                    .with_safe_default_protocol_versions()
                    .expect("TLS provider supports TLS 1.2/1.3")
                    .with_root_certificates(RootCertStore::from_iter(
                        webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
                    ))
                    .with_no_client_auth(),
                )
            });
            let server = ServerName::try_from(host.to_owned())
                .map_err(|_| io::Error::other("invalid TLS server name"))?;
            let stream = TlsConnector::from(config.clone())
                .connect(server, stream)
                .await?;
            request(stream, url, headers, max_body).await
        } else {
            request(stream, url, headers, max_body).await
        }
    })
    .await?
}

struct ConnectionTask(JoinHandle<Result<(), hyper::Error>>);

impl Drop for ConnectionTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn request(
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
    let mut builder = Request::get(path)
        .header(header::HOST, url.authority())
        .header(header::ACCEPT_ENCODING, "identity")
        .header(header::CONNECTION, "close");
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
            .and_then(|value| value.to_str().ok())
            .filter(|value| value.len() <= 1024)
            .map(str::to_owned)
    };
    let body = if parts.status.is_success() {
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
    })
}
