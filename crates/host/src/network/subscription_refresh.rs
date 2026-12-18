use std::{fs::OpenOptions, io, os::windows::fs::OpenOptionsExt, path::Path};

use hyper::{HeaderMap, StatusCode, header};
use serde::Deserialize;
use url::Url;
use vpn_subscription::{
    Preview, RawSubscriptionHeaders, SubscriptionMetadata, groups::RoutingSource,
    parse_subscription_headers, secrets,
};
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
        let (payload, _) = download(&url, None, None).await?;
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

pub(super) struct RefreshOutcome {
    pub preview: Preview,
    pub changed: bool,
}

pub(super) async fn refresh(
    options: &tun_policy::TunPolicyConfig,
    core: CoreConfig,
    source: &Path,
) -> io::Result<RefreshOutcome> {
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
    let (bytes, metadata) =
        download(&url, source.user_agent.as_deref(), source.hwid.as_deref()).await?;
    let bytes = normalize_profile(&bytes).await?;
    let outcome = validate_and_publish(options, core, &bytes, scope).await?;
    if let Some(meta) = metadata
        && let Some(dir) = options.profile.parent()
        && let Ok(meta_json) = serde_json::to_vec(&meta)
    {
        let _ = write_atomic(&dir.join("userinfo.json"), &meta_json);
    }
    Ok(outcome)
}

async fn validate_and_publish(
    options: &tun_policy::TunPolicyConfig,
    mut core: CoreConfig,
    bytes: &[u8],
    scope: Option<bool>,
) -> io::Result<RefreshOutcome> {
    let preview = vpn_subscription::preview(bytes)?;
    let candidate = RoutingSource::from_bytes(bytes)?;
    candidate.require_supported_transports()?;
    let (live, _) =
        tun_policy::prepare_source(options, candidate, &mut core, None, Default::default()).await?;
    let mut built = Core::new(core)
        .map_err(|_| io::Error::other("could not initialize the candidate Rust profile"))?;
    for (name, awg) in live.awg_outbounds() {
        built
            .register_external_outbound(tun_policy::node_tag(name), awg.clone())
            .map_err(|_| io::Error::other("could not register candidate AWG outbound"))?;
    }
    let changed = publish(&options.profile, bytes, scope)?;
    Ok(RefreshOutcome { preview, changed })
}

fn publish(profile: &Path, bytes: &[u8], scope: Option<bool>) -> io::Result<bool> {
    // Keep an encrypted destination protected even when the legacy source is plain.
    // Encrypt before creating the temporary file used for atomic replacement.
    let (previous_bytes, previous) = match secrets::read(profile, MAX_YAML) {
        Ok((prev_data, previous)) => (Some(prev_data), previous),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (None, None),
        Err(e) => return Err(e),
    };
    if scope.is_some() && previous.is_some() && scope != previous {
        return Err(io::Error::other("conflicting DPAPI scopes"));
    }
    if previous_bytes.as_deref() == Some(bytes) && (scope.is_none() || scope == previous) {
        return Ok(false);
    }
    if let Some(machine) = scope.or(previous) {
        write_atomic(profile, &secrets::protect(bytes, machine)?)?;
    } else {
        write_atomic(profile, bytes)?;
    }
    Ok(true)
}

pub async fn standalone_vless(address: &str) -> io::Result<Vec<u8>> {
    let url = http::parse_url(address.trim())?;
    if url.scheme() != "https" || url.as_str().len() > 8192 {
        return Err(io::Error::other("subscription downloads require HTTPS"));
    }
    let (body, _) = download(&url, None, None).await?;
    vpn_subscription::import::vless_only(&body)
}

/// Reads `update_interval_hours` from the profile directory's `userinfo.json` if present,
/// converting it to a clamped refresh cadence in seconds (`3600..=2_592_000`).
pub(super) fn panel_refresh_seconds(profile: &Path) -> Option<u64> {
    let path = profile.parent()?.join("userinfo.json");
    let raw = std::fs::read(&path).ok()?;
    if raw.len() > 8192 {
        return None;
    }
    let meta: SubscriptionMetadata = serde_json::from_slice(&raw).ok()?;
    meta.update_interval_hours
        .filter(|&h| h > 0)
        .map(|h| h.clamp(1, 720) * 3600)
}

async fn download(
    url: &Url,
    user_agent: Option<&str>,
    hwid: Option<&str>,
) -> io::Result<(bytes::Bytes, Option<SubscriptionMetadata>)> {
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
    let updated_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .ok();
    let parse_resp_meta = |resp: &http::Response| {
        parse_subscription_headers(
            RawSubscriptionHeaders {
                userinfo: resp.subscription_userinfo.as_deref(),
                profile_title: resp.profile_title.as_deref(),
                content_disposition: resp.content_disposition.as_deref(),
                update_interval: resp.profile_update_interval.as_deref(),
                web_page_url: resp.profile_web_page_url.as_deref(),
                support_url: resp.support_url.as_deref(),
                announce: resp.announce.as_deref(),
                announce_url: resp.announce_url.as_deref(),
            },
            updated_at,
        )
    };
    let mut metadata = parse_resp_meta(&response);
    let primary_had_title = response.profile_title.is_some();
    let needs_happ_meta = !user_agent
        .unwrap_or("mihomo")
        .to_ascii_lowercase()
        .starts_with("happ")
        && metadata
            .as_ref()
            .is_none_or(|m| m.announce.is_none() || !primary_had_title || m.support_url.is_none());
    if needs_happ_meta {
        let mut head_headers = HeaderMap::new();
        head_headers.insert(
            header::USER_AGENT,
            header::HeaderValue::from_static("Happ/2.0.0"),
        );
        if let Some(hwid) = hwid
            && let Ok(mut value) = safe_header(hwid)
        {
            value.set_sensitive(true);
            head_headers.insert("x-hwid", value);
        }
        if let Ok(head_resp) = http::head_with_headers(url, None, None, None, &head_headers).await
            && head_resp.status == StatusCode::OK
            && let Some(happ_meta) = parse_resp_meta(&head_resp)
        {
            match &mut metadata {
                Some(existing) => {
                    if !primary_had_title && head_resp.profile_title.is_some() {
                        existing.title = happ_meta.title.clone();
                    }
                    existing.merge_missing(happ_meta);
                }
                None => metadata = Some(happ_meta),
            }
        }
    }
    Ok((response.body, metadata))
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
        let (url, request) = serve(
            "HTTP/1.1 200 OK\r\nSubscription-Userinfo: upload=1024; download=2048; total=1048576; expire=1900000000\r\nProfile-Title: base64:WW9rYXplIFBybw==\r\nProfile-Update-Interval: 12\r\nProfile-Web-Page-Url: https://panel.example.test/\r\nSupport-Url: https://t.me/yokaze_support\r\nAnnounce: base64:0J/RgNC+0LLQtdGA0LrQsA==\r\nAnnounce-Url: https://status.example.test/\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]",
        )
        .await;
        let (body, metadata) = download(&url, None, Some("local-fixture")).await.unwrap();
        assert_eq!(body, "[]");
        let meta = metadata.unwrap();
        assert_eq!(meta.upload, 1024);
        assert_eq!(meta.download, 2048);
        assert_eq!(meta.total, 1048576);
        assert_eq!(meta.expire, Some(1900000000u64));
        assert_eq!(meta.title.as_deref(), Some("Yokaze Pro"));
        assert_eq!(meta.update_interval_hours, Some(12));
        assert_eq!(
            meta.web_page_url.as_deref(),
            Some("https://panel.example.test/")
        );
        assert_eq!(
            meta.support_url.as_deref(),
            Some("https://t.me/yokaze_support")
        );
        assert_eq!(meta.announce.as_deref(), Some("Проверка"));
        assert_eq!(
            meta.announce_url.as_deref(),
            Some("https://status.example.test/")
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

        // When a Clash/Mihomo wrapper strips Announce and Profile-Title, download()
        // performs a lightweight HEAD with Happ/2.0.0 and merges missing metadata.
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let merge_url =
            http::parse_url(&format!("http://{}/profile", server.local_addr().unwrap())).unwrap();
        let merge_task = tokio::spawn(async move {
            for idx in 0..2 {
                let (mut client, _) = server.accept().await.unwrap();
                let mut req = Vec::new();
                while !req.ends_with(b"\r\n\r\n") {
                    req.push(client.read_u8().await.unwrap());
                }
                let req_str = String::from_utf8(req).unwrap();
                if idx == 0 {
                    assert!(req_str.starts_with("GET /profile"));
                    client
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Disposition: attachment; filename=fallback_user\r\nProfile-Update-Interval: 12\r\nSubscription-Userinfo: upload=0; download=500; total=0; expire=0\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]",
                        )
                        .await
                        .unwrap();
                } else {
                    assert!(req_str.starts_with("HEAD /profile"));
                    assert!(req_str.contains("user-agent: Happ/2.0.0\r\n"));
                    client
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nProfile-Title: base64:WW9tb2Rvcmk=\r\nAnnounce: base64:KF9vXylfenpa\r\nSupport-Url: https://dummy.docs.rw\r\nConnection: close\r\n\r\n",
                        )
                        .await
                        .unwrap();
                }
            }
        });
        let (body, merged) = download(&merge_url, None, None).await.unwrap();
        merge_task.await.unwrap();
        assert_eq!(body, "[]");
        let merged = merged.unwrap();
        assert_eq!(merged.download, 500);
        assert_eq!(merged.update_interval_hours, Some(12));
        assert_eq!(merged.title.as_deref(), Some("Yomodori"));
        assert_eq!(merged.announce.as_deref(), Some("(_o_)_zzZ"));
        assert_eq!(merged.support_url, None);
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
            assert!(publish(&file, prior, Some(machine)).unwrap());
            assert!(!publish(&file, prior, Some(machine)).unwrap());
            vpn_subscription::preview_file(&file).unwrap();
            assert_ne!(std::fs::read(&file).unwrap(), prior);
            assert!(secrets::read(&file, prior.len() - 1).is_err());
            assert!(publish(&file, next, None).unwrap());
            assert!(!publish(&file, next, None).unwrap());
            assert!(publish(&file, prior, Some(!machine)).is_err());
            assert_eq!(
                secrets::read(&file, MAX_YAML).unwrap(),
                (next.to_vec(), Some(machine))
            );
            std::fs::remove_file(&file).unwrap();
        }
    }
}
