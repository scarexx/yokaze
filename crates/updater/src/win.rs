use super::{
    AccessToken, AuthError, MAX_CREDENTIAL_BYTES, TokenVault, decode_credential, encode_credential,
};
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::ptr;
use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, GetLastError, SetLastError};
use windows_sys::Win32::Security::Credentials::{
    CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredFree, CredReadW,
    CredWriteW,
};
use windows_sys::Win32::System::Threading::CreateMutexW;
use zeroize::Zeroize;

/// User-scoped generic Windows credential; LOCAL_MACHINE persistence is
/// machine-local for this user's logon, not a machine-wide credential.
pub struct WindowsTokenVault {
    target: Vec<u16>,
    // This is an existence lease, not thread ownership of a mutex. Handle
    // stays alive while this actor reads/rotates/writes the same credential.
    _credential_lease: OwnedHandle,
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
        let name = format!("Yokaze/scarexx/yokaze/GitHub/{client_id}");
        let lease = credential_lease(&name)?;
        let target = name.encode_utf16().chain([0]).collect();
        Ok(Self {
            target,
            _credential_lease: lease,
        })
    }
}

fn lease_name(target: &str) -> Vec<u16> {
    // Use the canonical spelling and serialize case variants conservatively.
    let digest = ring::digest::digest(
        &ring::digest::SHA256,
        target.to_ascii_lowercase().as_bytes(),
    );
    let suffix: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    format!("Global\\Yokaze-credential-v1-{suffix}")
        .encode_utf16()
        .chain([0])
        .collect()
}
fn lease_is_new(last_error: u32) -> bool {
    last_error == 0
}

fn credential_lease(target: &str) -> Result<OwnedHandle, AuthError> {
    let name = lease_name(target);
    // SAFETY: name is NUL-terminated, bounded Unicode; default DACL, no
    // inheritance, and no thread acquires the mutex. Check last error
    // immediately to reject an existing object or an ambiguous result.
    let (handle, last_error) = unsafe {
        SetLastError(0);
        let handle = CreateMutexW(ptr::null(), 0, name.as_ptr());
        (handle, GetLastError())
    };
    if handle.is_null() {
        return Err(AuthError::Credentials);
    }
    // SAFETY: Win32 handed us a handle. OwnedHandle always closes it.
    let owned = unsafe { OwnedHandle::from_raw_handle(handle) };
    if !lease_is_new(last_error) {
        return Err(AuthError::Credentials);
    }
    Ok(owned)
}

#[cfg(test)]
mod lease_fixtures {
    use super::*;
    #[test]
    fn only_a_fresh_kernel_object_is_a_lease() {
        assert!(lease_is_new(0));
        assert!(!lease_is_new(
            windows_sys::Win32::Foundation::ERROR_ALREADY_EXISTS
        ));
        assert!(!lease_is_new(
            windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED
        ));
        assert_eq!(lease_name("Yokaze/Fixture"), lease_name("yokaze/fixture"));
        assert_ne!(lease_name("fixture-a"), lease_name("fixture-b"));
    }
}

impl TokenVault for WindowsTokenVault {
    fn store(&mut self, token: &AccessToken) -> Result<(), AuthError> {
        // One credential atomically replaces the whole access/refresh pair.
        let mut bytes = encode_credential(token);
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
            if item.CredentialBlob.is_null() || !(9..=MAX_CREDENTIAL_BYTES).contains(&len) {
                Err(AuthError::Credentials)
            } else {
                let blob = std::slice::from_raw_parts_mut(item.CredentialBlob, len);
                let loaded = decode_credential(blob, now_unix);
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
