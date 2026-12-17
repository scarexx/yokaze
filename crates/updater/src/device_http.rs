use crate::{
    AccessToken, AuthError, DEVICE_CODE_ENDPOINT, DEVICE_GRANT, DEVICE_TOKEN_ENDPOINT,
    DeviceCodeReply, DeviceTransport, TokenReply,
};
use serde::Deserialize;
use zeroize::Zeroizing;

const MAX_REPLY: usize = 8192;

/// No real client by default. Implementations must pin HTTPS origin, disable
/// redirects and cookies, percent-encode POST form values, enforce response
/// limit/deadline and never put form values into logs. Request Content-Type
/// application/x-www-form-urlencoded and Accept: application/json.
pub trait DeviceHttp {
    fn post_form(
        &mut self,
        uri: &'static str,
        form: &[(&'static str, &str)],
        max_reply: usize,
    ) -> Result<Zeroizing<Vec<u8>>, AuthError>;
    /// UTC Unix seconds for token expirations, not the monotonic poll clock.
    fn unix_now(&self) -> u64;
}
pub struct GitHubDevice<H>(pub H);

#[derive(Deserialize)]
struct Begin<'a> {
    device_code: &'a str,
    user_code: &'a str,
    verification_uri: &'a str,
    expires_in: u64,
    interval: Option<u64>,
}
#[derive(Deserialize)]
struct Poll<'a> {
    error: Option<&'a str>,
    access_token: Option<&'a str>,
    token_type: Option<&'a str>,
    expires_in: Option<u64>,
    scope: Option<&'a str>,
}

impl<H: DeviceHttp> DeviceTransport for GitHubDevice<H> {
    fn request_code(&mut self, client_id: &str) -> Result<DeviceCodeReply, AuthError> {
        let raw = self
            .0
            .post_form(DEVICE_CODE_ENDPOINT, &[("client_id", client_id)], MAX_REPLY)?;
        if raw.len() > MAX_REPLY {
            return Err(AuthError::InvalidResponse);
        }
        let reply: Begin<'_> =
            serde_json::from_slice(&raw).map_err(|_| AuthError::InvalidResponse)?;
        Ok(DeviceCodeReply::new(
            reply.device_code.into(),
            reply.user_code.into(),
            reply.verification_uri.into(),
            reply.expires_in,
            reply.interval.unwrap_or(5),
        ))
    }
    fn request_token(
        &mut self,
        client_id: &str,
        device_code: &str,
    ) -> Result<TokenReply, AuthError> {
        let raw = self.0.post_form(
            DEVICE_TOKEN_ENDPOINT,
            &[
                ("client_id", client_id),
                ("device_code", device_code),
                ("grant_type", DEVICE_GRANT),
            ],
            MAX_REPLY,
        )?;
        if raw.len() > MAX_REPLY {
            return Err(AuthError::InvalidResponse);
        }
        let r: Poll<'_> = serde_json::from_slice(&raw).map_err(|_| AuthError::InvalidResponse)?;
        match r.error {
            Some(_) if r.access_token.is_some() => Err(AuthError::InvalidResponse),
            Some("authorization_pending") => Ok(TokenReply::Pending),
            Some("slow_down") => Ok(TokenReply::SlowDown),
            Some("expired_token" | "token_expired" | "bad_verification_code") => {
                Ok(TokenReply::Expired)
            }
            Some("access_denied") => Ok(TokenReply::Denied),
            Some("incorrect_client_credentials" | "device_flow_disabled") => {
                Err(AuthError::NotConfigured)
            }
            Some(_) => Err(AuthError::InvalidResponse),
            None => {
                if !r
                    .token_type
                    .is_some_and(|t| t.eq_ignore_ascii_case("bearer"))
                    || r.scope.is_some_and(|s| !s.is_empty())
                    || self.0.unix_now() == 0
                {
                    return Err(AuthError::InvalidResponse);
                }
                // GitHub Apps are configured for expiring tokens. An absent
                // expiry is not a permanent bearer credential.
                let ttl = r
                    .expires_in
                    .filter(|s| (1..=86400).contains(s))
                    .ok_or(AuthError::InvalidResponse)?;
                let expires = self
                    .0
                    .unix_now()
                    .checked_add(ttl)
                    .ok_or(AuthError::InvalidResponse)?;
                Ok(TokenReply::Complete(AccessToken::from_response(
                    r.access_token.ok_or(AuthError::InvalidResponse)?.into(),
                    expires,
                )?))
            }
        }
    }
}
