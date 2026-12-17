use super::{AccessToken, AuthError, MAX_SECRET, TokenVault};
use std::ptr;
use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, GetLastError};
use windows_sys::Win32::Security::Credentials::{
    CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredFree, CredReadW,
    CredWriteW,
};
use zeroize::{Zeroize, Zeroizing};

/// User-scoped generic Windows credential; LOCAL_MACHINE persistence is
/// machine-local for this user's logon, not a machine-wide credential.
pub struct WindowsTokenVault {
    target: Vec<u16>,
}

impl WindowsTokenVault {
    pub fn new(client_id: &str) -> Result<Self, AuthError> {
        if client_id.is_empty()
            || client_id.len() > 128
            || !client_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(AuthError::NotConfigured);
        }
        let target = format!("Yokaze/scarexx/yokaze/GitHub/{client_id}")
            .encode_utf16()
            .chain([0])
            .collect();
        Ok(Self { target })
    }
}

impl TokenVault for WindowsTokenVault {
    fn store(&mut self, token: &AccessToken) -> Result<(), AuthError> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(8 + token.value.len()));
        bytes.extend(token.expires_unix.to_be_bytes());
        bytes.extend(token.value.as_bytes());
        // SAFETY: CREDENTIALW has only POD values/pointers. Both backing
        // buffers outlive this synchronous call; the OS copies the blob.
        let mut cred: CREDENTIALW = unsafe { std::mem::zeroed() };
        cred.Type = CRED_TYPE_GENERIC;
        cred.Persist = CRED_PERSIST_LOCAL_MACHINE;
        cred.TargetName = self.target.as_mut_ptr();
        cred.CredentialBlob = bytes.as_mut_ptr();
        cred.CredentialBlobSize = bytes.len() as u32;
        // SAFETY: no optional fields populated, lengths checked on token input.
        (unsafe { CredWriteW(&cred, 0) } != 0)
            .then_some(())
            .ok_or(AuthError::Credentials)
    }

    fn load(&mut self, now_unix: u64) -> Result<Option<AccessToken>, AuthError> {
        let mut out: *mut CREDENTIALW = ptr::null_mut();
        // SAFETY: target has a UTF-16 trailing NUL; out is writable.
        if unsafe { CredReadW(self.target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut out) } == 0 {
            // SAFETY: thread-local GetLastError immediately after failed API.
            return if unsafe { GetLastError() } == ERROR_NOT_FOUND {
                Ok(None)
            } else {
                Err(AuthError::Credentials)
            };
        }
        if out.is_null() {
            return Err(AuthError::Credentials);
        }
        // SAFETY: WinCred returned this non-null allocation on success. Never
        // expose it to another thread and release exactly once via CredFree.
        let result = unsafe {
            let item = &mut *out;
            let len = item.CredentialBlobSize as usize;
            if item.CredentialBlob.is_null() || !(9..=8 + MAX_SECRET).contains(&len) {
                Err(AuthError::Credentials)
            } else {
                let blob = std::slice::from_raw_parts_mut(item.CredentialBlob, len);
                let mut expiry = [0u8; 8];
                expiry.copy_from_slice(&blob[..8]);
                let expires = u64::from_be_bytes(expiry);
                let loaded = if now_unix == 0 || expires <= now_unix {
                    Ok(None)
                } else {
                    std::str::from_utf8(&blob[8..])
                        .map_err(|_| AuthError::Credentials)
                        .and_then(|v| AccessToken::from_response(v.to_owned(), expires))
                        .map(Some)
                };
                blob.zeroize();
                loaded
            }
        };
        // SAFETY: release ownership of the one allocation from CredReadW.
        unsafe { CredFree(out.cast()) };
        result
    }

    fn clear(&mut self) -> Result<(), AuthError> {
        // SAFETY: self.target is NUL-terminated, CredDeleteW does not retain it.
        if unsafe { CredDeleteW(self.target.as_ptr(), CRED_TYPE_GENERIC, 0) } != 0
            || unsafe { GetLastError() } == ERROR_NOT_FOUND
        {
            Ok(())
        } else {
            Err(AuthError::Credentials)
        }
    }
}
