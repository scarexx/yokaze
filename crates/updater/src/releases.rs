use crate::{
    AccessToken, Channel, MAX_MANIFEST_BYTES, MAX_PACKAGE_BYTES, PackageKind, Release,
    VerifiedManifest, eligible, verify_manifest,
};
use semver::Version;
use serde::Deserialize;
use std::{collections::BTreeMap, io::Read};
use url::Url;

pub const GITHUB_RELEASE_ORIGIN: &str = "https://api.github.com";
pub const GITHUB_RELEASE_API_VERSION: &str = "2026-03-10";
const MAX_PAGES: u32 = 6;
const MAX_PAGE_BYTES: usize = 4 * 1024 * 1024;
// GitHub can change the CDN; fail closed rather than widening this indefinitely.
const ASSET_HOSTS: &[&str] = &[
    "release-assets.githubusercontent.com",
    "objects.githubusercontent.com",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceError {
    AuthRequired,
    Forbidden,
    RateLimited(u64),
    Network,
    Invalid,
    TooManyPages,
    WrongRelease,
    ReleaseChanged,
    BadRedirect,
    Interrupted,
    Untrusted,
}

// Owned wire values deliberately have no Debug to keep credentials, redirect
// signatures and contents out of logs. Deadlines are the transport's duty.
pub enum CatalogReply {
    Json {
        body: Vec<u8>,
        etag: Option<String>,
        more: bool,
    },
    NotModified,
}
pub enum AssetReply {
    Body(Box<dyn Read + Send>),
    Redirect(String),
}
pub trait ReleaseTransport {
    /// Optional GitHub account label. Only 'login' may be surfaced to the UI.
    fn account_login(&mut self, _bearer: &str) -> Result<Option<String>, SourceError> {
        Ok(None)
    }
    /// Fixed GitHub repository, HTTPS only. Pass bearer only to API origin when
    /// authenticated; `None` queries public GitHub Releases anonymously.
    /// The typed adapter disables automatic redirects and enforces byte limits
    /// before allocating the response (max_body is an independent hard cap).
    fn list(
        &mut self,
        page: u32,
        etag: Option<&str>,
        bearer: Option<&str>,
        max_body: usize,
    ) -> Result<CatalogReply, SourceError>;
    /// Fixed repository asset API, application/octet-stream. Not an URL from a
    /// manifest or the GitHub JSON. Never follow redirects with credentials.
    fn get_asset(&mut self, id: u64, bearer: Option<&str>) -> Result<AssetReply, SourceError>;
    /// Exact prevalidated CDN origin, no credentials or cookie jars. No second
    /// redirect; signed URLs must never be logged.
    fn get_anonymous(&mut self, url: &Url) -> Result<Box<dyn Read + Send>, SourceError>;
}

#[derive(Clone, Deserialize)]
struct GitHubRelease {
    id: u64,
    tag_name: String,
    draft: bool,
    prerelease: bool,
    assets: Vec<Asset>,
}
impl GitHubRelease {
    fn metadata(&self) -> Release {
        Release {
            id: self.id,
            tag: self.tag_name.clone(),
            draft: self.draft,
            prerelease: self.prerelease,
        }
    }
}
#[derive(Clone, Deserialize)]
struct Asset {
    id: u64,
    name: String,
    size: u64,
    state: String,
}
struct Cache {
    etag: Option<String>,
    more: bool,
    body: Vec<GitHubRelease>,
}

/// Cache is tied to one in-memory session binding (either anonymous public or a
/// specific bearer hash). Switching between anonymous and authenticated, or
/// between tokens, always invalidates ETags and authorization; no URLs or
/// headers are persisted.
#[derive(Default)]
pub struct ReleaseClient {
    pages: BTreeMap<u32, Cache>,
    binding: Option<[u8; 32]>,
    #[cfg(test)]
    test_keys: Option<Vec<(&'static str, [u8; 32])>>,
}
pub struct ReleaseCandidate {
    metadata: Release,
    binding: [u8; 32],
    assets: Vec<Asset>,
}
impl ReleaseCandidate {
    pub fn id(&self) -> u64 {
        self.metadata.id
    }
    pub fn tag(&self) -> &str {
        &self.metadata.tag
    }
    fn asset(&self, name: &str) -> Result<&Asset, SourceError> {
        let mut items = self.assets.iter().filter(|a| a.name == name);
        let a = items.next().ok_or(SourceError::WrongRelease)?;
        if items.next().is_some()
            || a.id == 0
            || a.size == 0
            || a.state != "uploaded"
            || self.assets.iter().filter(|b| b.id == a.id).count() != 1
        {
            return Err(SourceError::WrongRelease);
        }
        Ok(a)
    }
}

/// Signed manifest bound to this release and authorization, paired with the
/// selected asset ID. The asset name from GitHub does not grant trust.
pub struct AuthorizedPackage {
    verified: VerifiedManifest,
    asset_id: u64,
    binding: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ManifestIdentity {
    release_id: u64,
    asset_id: u64,
    signed_digest: [u8; 32],
}

impl ManifestIdentity {
    pub(crate) fn new(release_id: u64, asset_id: u64, exact_signed_bytes: &[u8]) -> Self {
        Self {
            release_id,
            asset_id,
            signed_digest: ring::digest::digest(&ring::digest::SHA256, exact_signed_bytes)
                .as_ref()
                .try_into()
                .expect("SHA256 has a 32-byte output"),
        }
    }
}

impl AuthorizedPackage {
    pub(crate) fn identity(&self) -> ManifestIdentity {
        ManifestIdentity::new(
            self.verified.release_id(),
            self.asset_id,
            self.verified.signed_bytes().0,
        )
    }
}

/// Fixed binding for anonymous public GitHub Releases sessions, guaranteed
/// distinct from any bearer token hash.
const ANONYMOUS_BINDING: [u8; 32] = [0x00; 32];

fn bind(bearer: Option<&str>) -> [u8; 32] {
    match bearer {
        None => ANONYMOUS_BINDING,
        Some(bearer) => {
            let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
            ctx.update(b"yokaze-bearer:");
            ctx.update(bearer.as_bytes());
            let mut out: [u8; 32] = ctx
                .finish()
                .as_ref()
                .try_into()
                .expect("SHA256 has a 32-byte output");
            if out == ANONYMOUS_BINDING {
                out[0] ^= 0xff;
            }
            out
        }
    }
}

impl ReleaseClient {
    #[cfg(test)]
    pub(crate) fn set_test_keys(&mut self, keys: Vec<(&'static str, [u8; 32])>) {
        self.test_keys = Some(keys);
    }

    pub fn account_login(
        &mut self,
        transport: &mut impl ReleaseTransport,
        token: &AccessToken,
        now_unix: u64,
    ) -> Result<Option<String>, SourceError> {
        let bearer = token
            .bearer(now_unix)
            .map_err(|_| SourceError::AuthRequired)?;
        let login = transport.account_login(bearer)?;
        if login.as_ref().is_some_and(|s| {
            s.is_empty()
                || s.len() > 100
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        }) {
            return Err(SourceError::Invalid);
        }
        Ok(login)
    }

    pub fn clear(&mut self) {
        self.pages.clear();
        self.binding = None;
    }
    pub fn find(
        &mut self,
        transport: &mut impl ReleaseTransport,
        token: Option<&AccessToken>,
        now_unix: u64,
        current: &Version,
        channel: Channel,
    ) -> Result<Option<ReleaseCandidate>, SourceError> {
        let bearer = match token {
            Some(token) => Some(token.bearer(now_unix).map_err(|_| {
                self.clear();
                SourceError::AuthRequired
            })?),
            None => None,
        };
        let binding = bind(bearer);
        if self.binding != Some(binding) {
            self.clear();
            self.binding = Some(binding);
        }
        let mut newest: Option<(Version, GitHubRelease)> = None;
        for page in 1..=MAX_PAGES {
            let previous = self.pages.get(&page).and_then(|p| p.etag.as_deref());
            let response = transport.list(page, previous, bearer, MAX_PAGE_BYTES);
            match response {
                Ok(CatalogReply::Json { body, etag, more }) => {
                    if body.len() > MAX_PAGE_BYTES
                        || etag.as_ref().is_some_and(|e| {
                            e.is_empty()
                                || e.len() > 256
                                || !e.bytes().all(|b| b.is_ascii_graphic())
                        })
                    {
                        return Err(SourceError::Invalid);
                    }
                    let body: Vec<GitHubRelease> =
                        serde_json::from_slice(&body).map_err(|_| SourceError::Invalid)?;
                    if body.len() > 100 || body.iter().any(|r| r.assets.len() > 200) {
                        return Err(SourceError::Invalid);
                    }
                    self.pages.insert(page, Cache { etag, more, body });
                }
                Ok(CatalogReply::NotModified) => {
                    if previous.is_none() {
                        return Err(SourceError::Invalid);
                    }
                }
                Err(error) => {
                    if matches!(error, SourceError::AuthRequired | SourceError::Forbidden) {
                        self.clear();
                    }
                    return Err(error);
                }
            }
            let cached = self.pages.get(&page).ok_or(SourceError::Invalid)?;
            for item in &cached.body {
                let Some(v) = eligible(&item.metadata(), current, channel) else {
                    continue;
                };
                if let Some((selected, release)) = &newest {
                    match v.cmp_precedence(selected) {
                        std::cmp::Ordering::Less => continue,
                        std::cmp::Ordering::Equal if item.id != release.id => {
                            return Err(SourceError::Invalid);
                        }
                        std::cmp::Ordering::Equal => continue,
                        _ => {}
                    }
                }
                newest = Some((v, item.clone()));
            }
            if !cached.more {
                self.pages.retain(|p, _| *p <= page);
                return Ok(newest.map(|(_, r)| ReleaseCandidate {
                    metadata: r.metadata(),
                    binding,
                    assets: r.assets,
                }));
            }
        }
        Err(SourceError::TooManyPages)
    }

    pub fn prepare(
        &self,
        transport: &mut impl ReleaseTransport,
        candidate: &ReleaseCandidate,
        token: Option<&AccessToken>,
        now_unix: u64,
        current: &Version,
        channel: Channel,
        kind: PackageKind,
    ) -> Result<AuthorizedPackage, SourceError> {
        let bearer = self.authorized(candidate.binding, token, now_unix)?;
        let manifest = candidate.asset("update-manifest.json")?;
        let signature = candidate.asset("update-manifest.sig")?;
        let raw = read_bounded(transport, manifest, bearer, MAX_MANIFEST_BYTES)?;
        let sig = read_bounded(transport, signature, bearer, 64)?;
        let verified = {
            #[cfg(test)]
            let res = match &self.test_keys {
                Some(keys) => crate::manifest::verify_pinned(
                    &raw,
                    &sig,
                    &candidate.metadata,
                    current,
                    channel,
                    kind,
                    keys,
                ),
                None => verify_manifest(&raw, &sig, &candidate.metadata, current, channel, kind),
            };
            #[cfg(not(test))]
            let res = verify_manifest(&raw, &sig, &candidate.metadata, current, channel, kind);
            res.map_err(|_| SourceError::Untrusted)?
        };
        let asset = candidate.asset(verified.file_name())?;
        if asset.size != verified.size() || asset.size > MAX_PACKAGE_BYTES {
            return Err(SourceError::WrongRelease);
        }
        Ok(AuthorizedPackage {
            verified,
            asset_id: asset.id,
            binding: candidate.binding,
        })
    }

    fn authorized<'a>(
        &self,
        binding: [u8; 32],
        token: Option<&'a AccessToken>,
        now_unix: u64,
    ) -> Result<Option<&'a str>, SourceError> {
        let bearer = match token {
            Some(token) => Some(
                token
                    .bearer(now_unix)
                    .map_err(|_| SourceError::AuthRequired)?,
            ),
            None => None,
        };
        if self.binding != Some(binding) || binding != bind(bearer) {
            return Err(SourceError::AuthRequired);
        }
        Ok(bearer)
    }

    pub fn stream_package(
        &self,
        transport: &mut impl ReleaseTransport,
        package: AuthorizedPackage,
        token: Option<&AccessToken>,
        now_unix: u64,
    ) -> Result<(VerifiedManifest, Box<dyn Read + Send>), SourceError> {
        let bearer = self.authorized(package.binding, token, now_unix)?;
        let reader = open(transport, package.asset_id, bearer)?;
        Ok((package.verified, reader))
    }
}

fn read_bounded(
    t: &mut impl ReleaseTransport,
    a: &Asset,
    bearer: Option<&str>,
    cap: usize,
) -> Result<Vec<u8>, SourceError> {
    if a.size > cap as u64 {
        return Err(SourceError::Invalid);
    }
    let mut body = Vec::with_capacity(a.size as usize);
    open(t, a.id, bearer)?
        .take(a.size + 1)
        .read_to_end(&mut body)
        .map_err(|_| SourceError::Interrupted)?;
    if body.len() as u64 != a.size {
        return Err(SourceError::Invalid);
    }
    Ok(body)
}

pub(crate) fn valid_asset_url(url: &Url) -> bool {
    url.as_str().len() <= 16 * 1024
        && url.scheme() == "https"
        && url.port().is_none()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
        && url
            .host_str()
            .is_some_and(|host| ASSET_HOSTS.contains(&host))
}

fn open(
    t: &mut impl ReleaseTransport,
    id: u64,
    bearer: Option<&str>,
) -> Result<Box<dyn Read + Send>, SourceError> {
    match t.get_asset(id, bearer)? {
        AssetReply::Body(b) => Ok(b),
        AssetReply::Redirect(loc) => {
            if loc.len() > 16 * 1024 {
                return Err(SourceError::BadRedirect);
            }
            let url = Url::parse(&loc).map_err(|_| SourceError::BadRedirect)?;
            if !valid_asset_url(&url) {
                return Err(SourceError::BadRedirect);
            }
            t.get_anonymous(&url)
        }
    }
}
