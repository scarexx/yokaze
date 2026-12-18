use crate::DeviceAuthorization;
use zeroize::Zeroizing;

pub const DEVICE_CODE_ENDPOINT: &str = "https://github.com/login/device/code";
pub const DEVICE_TOKEN_ENDPOINT: &str = "https://github.com/login/oauth/access_token";
pub const DEVICE_VERIFY_URI: &str = "https://github.com/login/device";
pub const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
pub const REFRESH_GRANT: &str = "refresh_token";
const MAX_SECRET: usize = 2_500;
pub(crate) const MAX_CREDENTIAL_BYTES: usize = 2560;
const CREDENTIAL_MAGIC: &[u8; 4] = b"YKC2";
const HEADER_BYTES: usize = 22;
const MAX_TTL: u64 = 30 * 60;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AuthError {
    NotConfigured,
    InvalidResponse,
    Network,
    Expired,
    Denied,
    Cancelled,
    Credentials,
    TimeWentBackwards,
}

/// Transport credentials: no Debug, loggable serde, clone or Display.
pub struct AccessToken {
    value: Zeroizing<String>,
    expires_unix: u64,
    refresh: Option<RefreshCredential>,
}
struct RefreshCredential {
    value: Zeroizing<String>,
    expires_unix: u64,
}

impl AccessToken {
    pub fn from_response(value: String, expires_unix: u64) -> Result<Self, AuthError> {
        let value = Zeroizing::new(value);
        if value.is_empty()
            || value.len() > MAX_SECRET
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            || expires_unix == 0
        {
            return Err(AuthError::InvalidResponse);
        }
        Ok(Self {
            value,
            expires_unix,
            refresh: None,
        })
    }

    pub(crate) fn with_refresh(
        mut self,
        value: String,
        expires_unix: u64,
    ) -> Result<Self, AuthError> {
        let value = Zeroizing::new(value);
        if exceeds_credential_bound(self.value.len(), value.len())
            || value.is_empty()
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            || expires_unix < self.expires_unix
            || value.as_str() == self.value.as_str()
        {
            return Err(AuthError::InvalidResponse);
        }
        self.refresh = Some(RefreshCredential {
            value,
            expires_unix,
        });
        Ok(self)
    }

    pub(crate) fn refresh_due(&self, now: u64) -> bool {
        now != 0 && now.saturating_add(5 * 60) >= self.expires_unix
    }

    pub(crate) fn refresh_value(&self, now: u64) -> Option<&str> {
        self.refresh
            .as_ref()
            .filter(|r| now != 0 && now < r.expires_unix)
            .map(|r| r.value.as_str())
    }

    /// Only for the authenticated adapter's Authorization header. Do not copy
    /// into a URL, UI snapshot, telemetry, generic request or another host.
    pub fn bearer(&self, now_unix: u64) -> Result<&str, AuthError> {
        (now_unix != 0 && now_unix < self.expires_unix)
            .then_some(self.value.as_str())
            .ok_or(AuthError::Expired)
    }
}

fn exceeds_credential_bound(a: usize, b: usize) -> bool {
    a.saturating_add(b).saturating_add(HEADER_BYTES) > MAX_CREDENTIAL_BYTES
}

pub(crate) fn encode_credential(token: &AccessToken) -> Zeroizing<Vec<u8>> {
    let extra = token.refresh.as_ref().map_or(0, |r| r.value.len());
    let mut blob = Zeroizing::new(Vec::with_capacity(HEADER_BYTES + token.value.len() + extra));
    blob.extend(CREDENTIAL_MAGIC);
    blob.extend(token.expires_unix.to_be_bytes());
    blob.extend(
        token
            .refresh
            .as_ref()
            .map_or(0, |r| r.expires_unix)
            .to_be_bytes(),
    );
    blob.extend((token.value.len() as u16).to_be_bytes());
    blob.extend(token.value.as_bytes());
    if let Some(refresh) = &token.refresh {
        blob.extend(refresh.value.as_bytes());
    }
    blob
}

pub(crate) fn decode_credential(blob: &[u8], now: u64) -> Result<Option<AccessToken>, AuthError> {
    if now == 0 || blob.len() > MAX_CREDENTIAL_BYTES {
        return Err(AuthError::Credentials);
    }
    if !blob.starts_with(CREDENTIAL_MAGIC) {
        // Read old single-token records without ever widening their expiry.
        let (exp, value) = blob.split_at_checked(8).ok_or(AuthError::Credentials)?;
        let expires = u64::from_be_bytes(exp.try_into().map_err(|_| AuthError::Credentials)?);
        if expires <= now {
            return Ok(None);
        }
        return AccessToken::from_response(
            std::str::from_utf8(value)
                .map_err(|_| AuthError::Credentials)?
                .into(),
            expires,
        )
        .map(Some);
    }
    let (header, bytes) = blob
        .split_at_checked(HEADER_BYTES)
        .ok_or(AuthError::Credentials)?;
    let expiry = u64::from_be_bytes(
        header[4..12]
            .try_into()
            .map_err(|_| AuthError::Credentials)?,
    );
    let r_expiry = u64::from_be_bytes(
        header[12..20]
            .try_into()
            .map_err(|_| AuthError::Credentials)?,
    );
    let a_len = u16::from_be_bytes(
        header[20..22]
            .try_into()
            .map_err(|_| AuthError::Credentials)?,
    ) as usize;
    let (access, refresh) = bytes
        .split_at_checked(a_len)
        .ok_or(AuthError::Credentials)?;
    if refresh.is_empty() != (r_expiry == 0) {
        return Err(AuthError::Credentials);
    }
    if expiry <= now && r_expiry <= now {
        return Ok(None);
    }
    let mut token = AccessToken::from_response(
        std::str::from_utf8(access)
            .map_err(|_| AuthError::Credentials)?
            .into(),
        expiry,
    )?;
    if r_expiry > now {
        token = token.with_refresh(
            std::str::from_utf8(refresh)
                .map_err(|_| AuthError::Credentials)?
                .into(),
            r_expiry,
        )?;
    }
    Ok(Some(token))
}

pub struct DeviceCodeReply {
    device_code: Zeroizing<String>,
    pub user_code: String,
    pub verification_uri: String,
    pub expires_in_s: u64,
    pub interval_s: u64,
}

impl DeviceCodeReply {
    pub fn new(
        device_code: String,
        user_code: String,
        verification_uri: String,
        expires_in_s: u64,
        interval_s: u64,
    ) -> Self {
        Self {
            device_code: Zeroizing::new(device_code),
            user_code,
            verification_uri,
            expires_in_s,
            interval_s,
        }
    }
}
pub enum TokenReply {
    Pending,
    SlowDown,
    Expired,
    Denied,
    Complete(AccessToken),
}

/// Only exact pinned endpoints, request parameters added by the adapter in a
/// POST form; no client secret and no request bodies in logs. The adapter owns
/// HTTPS deadlines, bounded JSON parsing, clock and request cancellation.
pub trait DeviceTransport {
    fn request_code(&mut self, client_id: &str) -> Result<DeviceCodeReply, AuthError>;
    fn request_token(
        &mut self,
        client_id: &str,
        device_code: &str,
    ) -> Result<TokenReply, AuthError>;

    fn request_refresh(
        &mut self,
        _client_id: &str,
        _refresh: &str,
    ) -> Result<AccessToken, AuthError> {
        Err(AuthError::NotConfigured)
    }
}

pub enum AuthPoll {
    Wait { until_s: u64 },
    Complete(AccessToken),
}

pub struct DeviceFlow {
    client_id: String,
    secret: Option<Zeroizing<String>>,
    prompt: DeviceAuthorization,
    next_s: u64,
    until_s: u64,
    interval_s: u64,
    last_s: u64,
    end: Option<AuthError>,
}

impl DeviceFlow {
    /// now_s is a monotonic clock in seconds, unrelated to token wall expiry.
    pub fn begin(
        client_id: &str,
        now_s: u64,
        transport: &mut impl DeviceTransport,
    ) -> Result<Self, AuthError> {
        if client_id.is_empty()
            || client_id.len() > 128
            || !client_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(AuthError::NotConfigured);
        }
        let r = transport.request_code(client_id)?;
        if r.verification_uri != DEVICE_VERIFY_URI
            || r.device_code.is_empty()
            || r.device_code.len() > MAX_SECRET
            || !r
                .device_code
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            || r.user_code.len() > 32
            || r.user_code.is_empty()
            || !r
                .user_code
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
            || !(1..=MAX_TTL).contains(&r.expires_in_s)
            || !(1..=MAX_TTL).contains(&r.interval_s)
        {
            return Err(AuthError::InvalidResponse);
        }
        let until_s = now_s
            .checked_add(r.expires_in_s)
            .ok_or(AuthError::InvalidResponse)?;
        let next_s = now_s
            .checked_add(r.interval_s)
            .ok_or(AuthError::InvalidResponse)?;
        Ok(Self {
            client_id: client_id.into(),
            secret: Some(r.device_code),
            interval_s: r.interval_s,
            prompt: DeviceAuthorization {
                verification_uri: DEVICE_VERIFY_URI,
                user_code: r.user_code,
                expires_in_s: r.expires_in_s,
            },
            until_s,
            next_s,
            last_s: now_s,
            end: None,
        })
    }

    pub fn prompt(&self, now_s: u64) -> Option<DeviceAuthorization> {
        if self.secret.is_none() || now_s >= self.until_s || now_s < self.last_s {
            return None;
        }
        let mut prompt = self.prompt.clone();
        prompt.expires_in_s = self.until_s - now_s;
        Some(prompt)
    }

    pub(crate) fn wait_s(&self, now_s: u64) -> Option<u64> {
        self.secret
            .as_ref()
            .map(|_| self.next_s.min(self.until_s).saturating_sub(now_s))
    }

    pub fn cancel(&mut self) {
        self.secret = None;
        self.end = Some(AuthError::Cancelled);
    }

    fn fail(&mut self, error: AuthError) -> Result<AuthPoll, AuthError> {
        self.secret = None;
        self.end = Some(error);
        Err(error)
    }

    pub fn poll(
        &mut self,
        now_s: u64,
        transport: &mut impl DeviceTransport,
    ) -> Result<AuthPoll, AuthError> {
        if let Some(error) = self.end {
            return Err(error);
        }
        if now_s < self.last_s {
            return self.fail(AuthError::TimeWentBackwards);
        }
        self.last_s = now_s;
        if now_s >= self.until_s {
            return self.fail(AuthError::Expired);
        }
        if now_s < self.next_s {
            return Ok(AuthPoll::Wait {
                until_s: self.next_s.min(self.until_s),
            });
        }
        let Some(secret) = &self.secret else {
            return Err(AuthError::Cancelled);
        };
        self.next_s = now_s.saturating_add(self.interval_s);
        match transport.request_token(&self.client_id, secret) {
            Ok(TokenReply::Pending) => {}
            Ok(TokenReply::SlowDown) => {
                self.interval_s = self.interval_s.saturating_add(5);
                self.next_s = now_s.saturating_add(self.interval_s);
            }
            Ok(TokenReply::Expired) => return self.fail(AuthError::Expired),
            Ok(TokenReply::Denied) => return self.fail(AuthError::Denied),
            Ok(TokenReply::Complete(token)) => {
                self.secret = None;
                self.end = Some(AuthError::Cancelled);
                return Ok(AuthPoll::Complete(token));
            }
            Err(AuthError::Network) => {
                self.interval_s = self.interval_s.saturating_mul(2);
                self.next_s = now_s.saturating_add(self.interval_s);
                return Err(AuthError::Network);
            }
            Err(error) => return self.fail(error),
        }
        Ok(AuthPoll::Wait {
            until_s: self.next_s.min(self.until_s),
        })
    }
}

/// Storage isolated from the GUI, payload and updater helper. Disconnect must
/// delete the local credential and drop account-specific release caches.
pub trait TokenVault {
    fn store(&mut self, token: &AccessToken) -> Result<(), AuthError>;
    fn load(&mut self, now_unix: u64) -> Result<Option<AccessToken>, AuthError>;
    fn clear(&mut self) -> Result<(), AuthError>;
}

#[cfg(windows)]
#[allow(unsafe_code)]
#[path = "win.rs"]
mod win;
#[cfg(windows)]
pub use win::WindowsTokenVault;
