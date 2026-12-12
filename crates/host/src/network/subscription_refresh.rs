use std::{fs::OpenOptions, io, os::windows::fs::OpenOptionsExt, path::Path};

use hyper::{HeaderMap, StatusCode, header};
use serde::Deserialize;
use url::Url;
use vpn_subscription::{Preview, groups::RoutingSource, secrets};
use xray_config::CoreConfig;
use xray_core_rs::Core;

use super::tun_policy;
use crate::{http, providers::write_atomic};

const MAX_YAML: usize = 1024 * 1024;

/// Flatten external node lists before validating or publishing the new profile.
/// A provider never receives the subscription credentials or device headers.
pub async fn normalize_profile(bytes: &[u8]) -> io::Result<Vec<u8>> {
    let mut import = vpn_subscription::import::Import::parse(bytes)?;
    for (name, address) in import.requests() {
        let url = http::parse_url(&address)?;
        if url.scheme() != "https" {
            return Err(io::Error::other("proxy providers require HTTPS"));
        }
        let payload = download(&url, None, None).await?;
        import.supply(&name, &payload)?;
    }
    import.finish()
}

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
    let (source_data, scope) = secrets::read(&source_path, 8192)?;
    let source: Source = serde_json::from_slice(&source_data)
        .map_err(|_| io::Error::other("invalid subscription source"))?;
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
    let bytes = normalize_profile(&bytes).await?;
    validate_and_publish(options, core, &bytes, scope).await
}

async fn validate_and_publish(
    options: &tun_policy::TunPolicyConfig,
    mut core: CoreConfig,
    bytes: &[u8],
    scope: Option<bool>,
) -> io::Result<Preview> {
    let preview = vpn_subscription::preview(bytes)?;
    let candidate = RoutingSource::from_bytes(bytes)?;
    candidate.require_supported_transports()?;
    tun_policy::prepare_source(options, candidate, &mut core, None).await?;
    Core::new(core)
        .map_err(|_| io::Error::other("could not initialize the candidate Rust profile"))?;
    publish(&options.profile, bytes, scope)?;
    Ok(preview)
}

fn publish(profile: &Path, bytes: &[u8], scope: Option<bool>) -> io::Result<()> {
    // Keep an encrypted destination protected even when the legacy source is plain.
    // Encrypt before creating the temporary file used for atomic replacement.
    let previous = match secrets::read(profile, MAX_YAML) {
        Ok((_, previous)) => previous,
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    if scope.is_some() && previous.is_some() && scope != previous {
        return Err(io::Error::other("conflicting DPAPI scopes"));
    }
    if let Some(machine) = scope.or(previous) {
        write_atomic(profile, &secrets::protect(bytes, machine)?)
    } else {
        write_atomic(profile, bytes)
    }
}

pub async fn standalone_vless(address: &str) -> io::Result<Vec<u8>> {
    let url = http::parse_url(address.trim())?;
    if url.scheme() != "https" || url.as_str().len() > 8192 {
        return Err(io::Error::other("subscription downloads require HTTPS"));
    }
    vpn_subscription::import::vless_only(&download(&url, None, None).await?)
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
        return Err(io::Error::other(format!(
            "subscription HTTP {}",
            response.status.as_u16()
        )));
    }
    if response.body.is_empty() {
        return Err(io::Error::other("empty subscription"));
    }
    if response
        .body
        .iter()
        .copied()
        .find(|b| !b.is_ascii_whitespace())
        == Some(b'<')
    {
        return Err(io::Error::other("subscription returned markup"));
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
        assert_eq!(
            download(&url, Some("fixture-client"), None)
                .await
                .unwrap_err()
                .to_string(),
            "subscription HTTP 302"
        );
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
        validate_and_publish(&options, core.clone(), prior, None)
            .await
            .unwrap();
        assert!(
            validate_and_publish(
                &options,
                core,
                b"rules: ['DOMAIN,example.test,REJECT', 'UNHANDLED,example.test,DIRECT']\n",
                None
            )
            .await
            .is_err()
        );
        assert_eq!(std::fs::read(&options.profile).unwrap(), prior);
    }

    #[test]
    fn refresh_preserves_dpapi_context_and_rejects_scope_changes() {
        let folder = tempfile::tempdir().unwrap();
        let file = folder.path().join("profile.yaml");
        let prior = b"rules: ['MATCH,DIRECT']\n";
        let next = b"rules: ['MATCH,REJECT']\n";
        for machine in [false, true] {
            publish(&file, prior, Some(machine)).unwrap();
            vpn_subscription::preview_file(&file).unwrap();
            assert_ne!(std::fs::read(&file).unwrap(), prior);
            assert!(secrets::read(&file, prior.len() - 1).is_err());
            publish(&file, next, None).unwrap();
            assert!(publish(&file, prior, Some(!machine)).is_err());
            assert_eq!(
                secrets::read(&file, MAX_YAML).unwrap(),
                (next.to_vec(), Some(machine))
            );
            std::fs::remove_file(&file).unwrap();
        }
    }
}
