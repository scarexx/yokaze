use std::{fs::OpenOptions, io, os::windows::fs::OpenOptionsExt, path::Path};

use hyper::{HeaderMap, StatusCode, header};
use serde::Deserialize;
use url::Url;
use vpn_subscription::{Preview, groups::RoutingSource};
use xray_config::CoreConfig;
use xray_core_rs::Core;

use super::{read_json, tun_policy};
use crate::{http, providers::write_atomic};

const MAX_YAML: usize = 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    url: String,
    user_agent: Option<String>,
    hwid: Option<String>,
}

pub(super) async fn refresh(
    options: &tun_policy::TunPolicyConfig,
    core: CoreConfig,
    source: &Path,
) -> io::Result<Preview> {
    if !options.profile.is_absolute() {
        return Err(io::Error::other(
            "subscription destination must be absolute",
        ));
    }
    let source_path = source.canonicalize()?;
    if options
        .profile
        .canonicalize()
        .is_ok_and(|path| path == source_path)
    {
        return Err(io::Error::other(
            "subscription source and destination must differ",
        ));
    }
    let source: Source = read_json(&source_path, 8192)?;
    let url = http::parse_url(&source.url)?;
    if url.scheme() != "https" {
        return Err(io::Error::other("subscription downloads require HTTPS"));
    }
    let lock_path = options.profile.with_extension("refresh.local.lock");
    if lock_path
        .canonicalize()
        .is_ok_and(|path| path == source_path)
    {
        return Err(io::Error::other(
            "subscription source conflicts with the refresh lock",
        ));
    }
    // Hold the exclusive file handle through validation and publication. A crash
    // releases it while the old profile or the atomic replacement remains intact.
    let _lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0)
        .open(lock_path)
        .map_err(|_| io::Error::other("subscription refresh lock unavailable"))?;
    let bytes = download(&url, source.user_agent.as_deref(), source.hwid.as_deref()).await?;
    validate_and_publish(options, core, &bytes).await
}

async fn validate_and_publish(
    options: &tun_policy::TunPolicyConfig,
    mut core: CoreConfig,
    bytes: &[u8],
) -> io::Result<Preview> {
    let preview = vpn_subscription::preview(bytes)?;
    let candidate = RoutingSource::from_bytes(bytes)?;
    candidate.require_supported_transports()?;
    tun_policy::prepare_source(options, candidate, &mut core, None).await?;
    Core::new(core)
        .map_err(|_| io::Error::other("could not initialize the candidate Rust profile"))?;
    write_atomic(&options.profile, bytes)?;
    Ok(preview)
}

async fn download(
    url: &Url,
    user_agent: Option<&str>,
    hwid: Option<&str>,
) -> io::Result<bytes::Bytes> {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::USER_AGENT,
        safe_header(user_agent.unwrap_or("mihomo"))?,
    );
    if let Some(hwid) = hwid {
        let mut value = safe_header(hwid)?;
        value.set_sensitive(true);
        headers.insert("x-hwid", value);
    }
    let response = http::fetch_with_headers(url, None, None, None, &headers, MAX_YAML)
        .await
        .map_err(|_| io::Error::other("subscription download failed"))?;
    if response.status != StatusCode::OK {
        return Err(io::Error::other(
            "subscription endpoint did not return HTTP 200",
        ));
    }
    Ok(response.body)
}

fn safe_header(value: &str) -> io::Result<header::HeaderValue> {
    if value.trim().is_empty() || value.len() > 512 || !value.is_ascii() {
        return Err(io::Error::other("invalid subscription request header"));
    }
    value
        .parse()
        .map_err(|_| io::Error::other("invalid subscription request header"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    async fn serve(response: &'static str) -> (Url, tokio::task::JoinHandle<String>) {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url =
            http::parse_url(&format!("http://{}/profile", server.local_addr().unwrap())).unwrap();
        let task = tokio::spawn(async move {
            let (mut client, _) = server.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(client.read_u8().await.unwrap());
            }
            client.write_all(response.as_bytes()).await.unwrap();
            String::from_utf8(request).unwrap()
        });
        (url, task)
    }

    #[tokio::test]
    async fn subscription_headers_are_sent_and_redirects_are_rejected() {
        let (url, request) =
            serve("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]").await;
        assert_eq!(
            download(&url, None, Some("local-fixture")).await.unwrap(),
            "[]"
        );
        let request = request.await.unwrap();
        assert!(request.contains("user-agent: mihomo\r\n"));
        assert!(request.contains("x-hwid: local-fixture\r\n"));

        let (url, request) =
            serve("HTTP/1.1 302 Found\r\nLocation: /elsewhere\r\nContent-Length: 0\r\n\r\n").await;
        assert!(download(&url, Some("fixture-client"), None).await.is_err());
        let request = request.await.unwrap();
        assert!(request.contains("user-agent: fixture-client\r\n"));
        assert!(!request.contains("x-hwid"));
        assert!(safe_header("invalid\r\nheader").is_err());
    }

    #[tokio::test]
    async fn invalid_replacement_leaves_the_last_compiled_profile_on_disk() {
        let folder = tempfile::tempdir().unwrap();
        let options: tun_policy::TunPolicyConfig = serde_json::from_value(serde_json::json!({
            "profile": folder.path().join("profile.local.yaml")
        }))
        .unwrap();
        let core = xray_config::parse_xray_json(
            r#"{"inbounds":[{"protocol":"tun"}],"outbounds":[{"protocol":"freedom"}]}"#,
        )
        .unwrap()
        .config;
        let prior = b"rules: ['MATCH,DIRECT']\n";
        validate_and_publish(&options, core.clone(), prior)
            .await
            .unwrap();
        assert!(
            validate_and_publish(
                &options,
                core,
                b"rules: ['DOMAIN,example.test,REJECT', 'UNHANDLED,example.test,DIRECT']\n"
            )
            .await
            .is_err()
        );
        assert_eq!(std::fs::read(&options.profile).unwrap(), prior);
    }
}
