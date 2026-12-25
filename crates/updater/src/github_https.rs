use crate::{
    AssetReply, AuthError, CatalogReply, DEVICE_CODE_ENDPOINT, DEVICE_TOKEN_ENDPOINT, DeviceHttp,
    GITHUB_RELEASE_API_VERSION, GITHUB_RELEASE_ORIGIN, ReleaseTransport, SourceError, release_path,
    valid_asset_url,
};
use reqwest::{
    StatusCode,
    blocking::{Client, RequestBuilder, Response},
    header,
};
use std::io::Read;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::Url;
use zeroize::Zeroizing;

/// Opt-in compile-time adapter. Use on a dedicated blocking worker, never
/// GPUI/Tokio's render/runtime thread. Constructing it performs no requests.
/// There is no updater runtime configuration in the release build.
pub struct GitHubHttps {
    client: Client,
}

impl GitHubHttps {
    pub fn new() -> Result<Self, SourceError> {
        let client = Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(8))
            .timeout(Duration::from_secs(180))
            .user_agent("Yokaze-Updater")
            .build()
            .map_err(|_| SourceError::Invalid)?;
        Ok(Self { client })
    }
}
fn unix_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
fn sender(req: RequestBuilder) -> Result<Response, SourceError> {
    req.send().map_err(|_| SourceError::Network)
}
fn api_headers(req: RequestBuilder, bearer: Option<&str>) -> Result<RequestBuilder, SourceError> {
    let req = req.header("X-GitHub-Api-Version", GITHUB_RELEASE_API_VERSION);
    match bearer {
        Some(token) => {
            let auth_text = Zeroizing::new(format!("Bearer {token}"));
            let mut value = header::HeaderValue::from_str(auth_text.as_str())
                .map_err(|_| SourceError::AuthRequired)?;
            value.set_sensitive(true);
            Ok(req.header(header::AUTHORIZATION, value))
        }
        None => Ok(req),
    }
}
fn header_u64(r: &Response, h: &'static str) -> Option<u64> {
    r.headers().get(h)?.to_str().ok()?.parse().ok()
}
fn map_status(
    status: StatusCode,
    ratelimit_remaining: Option<u64>,
    retry_after: Option<u64>,
    ratelimit_reset: Option<u64>,
    now_unix: u64,
    anonymous_api: bool,
) -> SourceError {
    match status {
        StatusCode::UNAUTHORIZED => SourceError::AuthRequired,
        StatusCode::NOT_FOUND if anonymous_api => SourceError::AuthRequired,
        StatusCode::FORBIDDEN if ratelimit_remaining != Some(0) && retry_after.is_none() => {
            SourceError::Forbidden
        }
        StatusCode::FORBIDDEN | StatusCode::TOO_MANY_REQUESTS => {
            let wait = retry_after
                .or_else(|| ratelimit_reset.map(|v| v.saturating_sub(now_unix)))
                .unwrap_or(60);
            SourceError::RateLimited(wait)
        }
        code if code.is_server_error() => SourceError::Network,
        _ => SourceError::Invalid,
    }
}
fn status_error(r: &Response, anonymous_api: bool) -> SourceError {
    map_status(
        r.status(),
        header_u64(r, "x-ratelimit-remaining"),
        header_u64(r, "retry-after"),
        header_u64(r, "x-ratelimit-reset"),
        unix_s(),
        anonymous_api,
    )
}
fn bounded(response: Response, limit: usize) -> Result<Vec<u8>, SourceError> {
    if response.content_length().is_some_and(|v| v > limit as u64) {
        return Err(SourceError::Invalid);
    }
    let mut out = Vec::new();
    response
        .take(limit as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|_| SourceError::Interrupted)?;
    if out.len() > limit {
        return Err(SourceError::Invalid);
    }
    Ok(out)
}

impl DeviceHttp for GitHubHttps {
    fn post_form(
        &mut self,
        uri: &'static str,
        form: &[(&'static str, &str)],
        limit: usize,
    ) -> Result<Zeroizing<Vec<u8>>, AuthError> {
        let valid_form = match (uri, form) {
            (DEVICE_CODE_ENDPOINT, [("client_id", _)]) => true,
            (
                DEVICE_TOKEN_ENDPOINT,
                [
                    ("client_id", _),
                    ("grant_type", crate::REFRESH_GRANT),
                    ("refresh_token", _),
                ],
            ) => true,
            (
                DEVICE_TOKEN_ENDPOINT,
                [
                    ("client_id", _),
                    ("device_code", _),
                    ("grant_type", crate::DEVICE_GRANT),
                ],
            ) => true,
            _ => false,
        };
        if !valid_form || limit > 8192 {
            return Err(AuthError::NotConfigured);
        }
        let req = self
            .client
            .post(uri)
            .form(form)
            .header(header::ACCEPT, "application/json")
            .timeout(Duration::from_secs(12));
        let r = sender(req).map_err(|_| AuthError::Network)?;
        if r.status() == StatusCode::TOO_MANY_REQUESTS {
            return Err(AuthError::Network);
        }
        if !matches!(r.status(), StatusCode::OK | StatusCode::BAD_REQUEST) {
            return Err(AuthError::Network);
        }
        bounded(r, limit)
            .map(Zeroizing::new)
            .map_err(|_| AuthError::InvalidResponse)
    }
    fn unix_now(&self) -> u64 {
        unix_s()
    }
}

impl ReleaseTransport for GitHubHttps {
    fn account_login(&mut self, bearer: &str) -> Result<Option<String>, SourceError> {
        #[derive(serde::Deserialize)]
        struct UserLogin {
            login: String,
        }
        let req = api_headers(
            self.client.get(format!("{GITHUB_RELEASE_ORIGIN}/user")),
            Some(bearer),
        )?
        .header(header::ACCEPT, "application/vnd.github+json")
        .timeout(Duration::from_secs(12));
        let reply = sender(req)?;
        if reply.status() != StatusCode::OK {
            return Err(status_error(&reply, false));
        }
        let mut bytes = Zeroizing::new(bounded(reply, 64 * 1024)?);
        let login: Result<UserLogin, _> = serde_json::from_slice(bytes.as_mut_slice());
        login
            .map(|u| Some(u.login))
            .map_err(|_| SourceError::Invalid)
    }
    fn list(
        &mut self,
        page: u32,
        etag: Option<&str>,
        bearer: Option<&str>,
        cap: usize,
    ) -> Result<CatalogReply, SourceError> {
        let path = release_path(page).ok_or(SourceError::Invalid)?;
        let mut req = api_headers(
            self.client.get(format!("{GITHUB_RELEASE_ORIGIN}{path}")),
            bearer,
        )?
        .header(header::ACCEPT, "application/vnd.github+json")
        .timeout(Duration::from_secs(15));
        if let Some(etag) = etag {
            req = req.header(header::IF_NONE_MATCH, etag);
        }
        let r = sender(req)?;
        match r.status() {
            StatusCode::NOT_MODIFIED => Ok(CatalogReply::NotModified),
            StatusCode::OK => {
                let etag = r
                    .headers()
                    .get(header::ETAG)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                // Only detect whether a next page exists. Never follow the
                // URL in Link; issue the next numeric page at the pinned API.
                let more = r
                    .headers()
                    .get_all(header::LINK)
                    .iter()
                    .filter_map(|v| v.to_str().ok())
                    .any(|l| {
                        l.split(',').any(|entry| {
                            entry.rsplit_once('>').is_some_and(|(_, params)| {
                                params.split(';').any(|p| p.trim() == "rel=\"next\"")
                            })
                        })
                    });
                Ok(CatalogReply::Json {
                    body: bounded(r, cap.min(4 * 1024 * 1024))?,
                    etag,
                    more,
                })
            }
            _ => Err(status_error(&r, bearer.is_none())),
        }
    }

    fn get_asset(&mut self, id: u64, bearer: Option<&str>) -> Result<AssetReply, SourceError> {
        if id == 0 {
            return Err(SourceError::Invalid);
        }
        let request = self.client.get(format!(
            "{GITHUB_RELEASE_ORIGIN}/repos/scarexx/yokaze/releases/assets/{id}"
        ));
        let r = sender(
            api_headers(request, bearer)?.header(header::ACCEPT, "application/octet-stream"),
        )?;
        match r.status() {
            StatusCode::OK => Ok(AssetReply::Body(Box::new(r))),
            StatusCode::FOUND => {
                let val = r
                    .headers()
                    .get(header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or(SourceError::BadRedirect)?;
                Ok(AssetReply::Redirect(val.to_owned()))
            }
            _ => Err(status_error(&r, bearer.is_none())),
        }
    }
    fn get_anonymous(&mut self, url: &Url) -> Result<Box<dyn Read + Send>, SourceError> {
        if !valid_asset_url(url) {
            return Err(SourceError::BadRedirect);
        }
        let r = sender(
            self.client
                .get(url.clone())
                .header(header::ACCEPT, "application/octet-stream"),
        )?;
        if r.status() == StatusCode::OK {
            Ok(Box::new(r))
        } else {
            Err(status_error(&r, false))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anonymous_404_and_401_map_to_auth_required() {
        assert_eq!(
            map_status(StatusCode::NOT_FOUND, None, None, None, 1000, true),
            SourceError::AuthRequired
        );
        assert_eq!(
            map_status(StatusCode::NOT_FOUND, None, None, None, 1000, false),
            SourceError::Invalid
        );
        assert_eq!(
            map_status(StatusCode::UNAUTHORIZED, None, None, None, 1000, true),
            SourceError::AuthRequired
        );
        assert_eq!(
            map_status(StatusCode::UNAUTHORIZED, None, None, None, 1000, false),
            SourceError::AuthRequired
        );
        assert_eq!(
            map_status(StatusCode::FORBIDDEN, Some(0), None, Some(1120), 1000, true),
            SourceError::RateLimited(120)
        );
        assert_eq!(
            map_status(StatusCode::FORBIDDEN, Some(10), None, None, 1000, true),
            SourceError::Forbidden
        );
    }

    #[test]
    fn api_headers_omits_authorization_for_anonymous_requests() {
        let https = GitHubHttps::new().unwrap();
        let anon = api_headers(
            https.client.get(format!(
                "{GITHUB_RELEASE_ORIGIN}/repos/scarexx/yokaze/releases"
            )),
            None,
        )
        .unwrap()
        .header(header::ACCEPT, "application/vnd.github+json")
        .build()
        .unwrap();
        assert!(anon.headers().get(header::AUTHORIZATION).is_none());
        assert_eq!(
            anon.headers()
                .get("X-GitHub-Api-Version")
                .and_then(|v| v.to_str().ok()),
            Some(GITHUB_RELEASE_API_VERSION)
        );
        assert_eq!(
            anon.headers()
                .get(header::ACCEPT)
                .and_then(|v| v.to_str().ok()),
            Some("application/vnd.github+json")
        );

        let authed = api_headers(
            https.client.get(format!(
                "{GITHUB_RELEASE_ORIGIN}/repos/scarexx/yokaze/releases"
            )),
            Some("synthetic_token"),
        )
        .unwrap()
        .build()
        .unwrap();
        let auth_hdr = authed.headers().get(header::AUTHORIZATION).unwrap();
        assert!(auth_hdr.is_sensitive());
        assert_eq!(auth_hdr.to_str().unwrap(), "Bearer synthetic_token");
    }
}
