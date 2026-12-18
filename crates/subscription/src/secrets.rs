//! DPAPI envelope for profiles and subscription credentials. Machine scope
//! requires a directory readable only by SYSTEM and administrators.
use std::{
    fs::File,
    io::{self, Read},
    path::Path,
};

const MAGIC: &[u8] = b"\0yokaze.dpapi.";
const OVERHEAD: usize = 64 * 1024;

fn header(machine: bool) -> &'static [u8] {
    if machine {
        b"\0yokaze.dpapi.1M"
    } else {
        b"\0yokaze.dpapi.1U"
    }
}

fn scope(bytes: &[u8]) -> io::Result<Option<bool>> {
    for machine in [false, true] {
        if bytes.starts_with(header(machine)) {
            return Ok(Some(machine));
        }
    }
    if bytes.starts_with(MAGIC) || bytes.first() == Some(&0) {
        return Err(io::Error::other("invalid DPAPI envelope"));
    }
    Ok(None)
}

pub fn protect(bytes: &[u8], machine: bool) -> io::Result<Vec<u8>> {
    let mut result = header(machine).to_vec();
    result.extend(crypt(bytes, machine, true)?);
    Ok(result)
}

/// Legacy text files remain readable. A recognized encrypted envelope
/// never falls back to plaintext after a decoding error.
pub fn unprotect(bytes: &[u8]) -> io::Result<Vec<u8>> {
    match scope(bytes)? {
        None => Ok(bytes.to_vec()),
        Some(machine) => crypt(&bytes[header(machine).len()..], machine, false),
    }
}

/// Returns plaintext and its validated DPAPI scope, if present.
pub fn read(path: &Path, max: usize) -> io::Result<(Vec<u8>, Option<bool>)> {
    let limit = max.saturating_add(OVERHEAD);
    let mut raw = Vec::new();
    File::open(path)?
        .take(limit.saturating_add(1) as u64)
        .read_to_end(&mut raw)?;
    if raw.len() > limit {
        return Err(io::Error::other("encrypted profile exceeds file limit"));
    }
    let scope = scope(&raw)?;
    let data = if scope.is_some() {
        unprotect(&raw)?
    } else {
        raw
    };
    if data.len() > max {
        return Err(io::Error::other("profile exceeds file limit"));
    }
    Ok((data, scope))
}

#[cfg(not(windows))]
fn crypt(_: &[u8], _: bool, _: bool) -> io::Result<Vec<u8>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "DPAPI requires Windows",
    ))
}

#[cfg(windows)]
fn crypt(input: &[u8], machine: bool, encrypt: bool) -> io::Result<Vec<u8>> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{
            CRYPT_INTEGER_BLOB, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN,
            CryptProtectData, CryptUnprotectData,
        },
    };
    use zeroize::Zeroize;

    fn blob(bytes: &[u8]) -> io::Result<CRYPT_INTEGER_BLOB> {
        Ok(CRYPT_INTEGER_BLOB {
            cbData: bytes
                .len()
                .try_into()
                .map_err(|_| io::Error::other("DPAPI input too large"))?,
            pbData: bytes.as_ptr().cast_mut(),
        })
    }
    if input.is_empty() {
        return Err(io::Error::other("empty DPAPI input"));
    }
    let data = blob(input)?;
    // Domain separation, not a second key. Changing the version or scope tag
    // must also invalidate the DPAPI authentication check.
    let entropy = blob(header(machine))?;
    let mut output = CRYPT_INTEGER_BLOB::default();
    let flags = CRYPTPROTECT_UI_FORBIDDEN;
    // SAFETY: data and entropy are read-only for the duration of the call.
    // DPAPI allocates the result with LocalAlloc on success.
    let ok = unsafe {
        if encrypt {
            CryptProtectData(
                &data,
                null(),
                &entropy,
                null(),
                null(),
                flags
                    | if machine {
                        CRYPTPROTECT_LOCAL_MACHINE
                    } else {
                        0
                    },
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &data,
                null_mut(),
                &entropy,
                null(),
                null(),
                flags,
                &mut output,
            )
        }
    };
    if ok == 0 || output.pbData.is_null() {
        return Err(io::Error::other("DPAPI failed for this account or file"));
    }
    // SAFETY: this buffer belongs solely to this call. Copy before wiping
    // and releasing the native allocation.
    unsafe {
        let buffer = std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
        let result = buffer.to_vec();
        buffer.zeroize();
        LocalFree(output.pbData.cast());
        Ok(result)
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn dpapi_user_and_machine_round_trip_and_reject_tampering() {
        let data = b"private-subscription-fixture";
        assert_eq!(unprotect(data).unwrap(), data);
        for machine in [false, true] {
            let mut ciphertext = protect(data, machine).unwrap();
            assert!(!ciphertext.windows(data.len()).any(|w| w == data));
            assert_eq!(scope(&ciphertext).unwrap(), Some(machine));
            assert_eq!(unprotect(&ciphertext).unwrap(), data);
            assert!(unprotect(&ciphertext[..header(machine).len()]).is_err());
            *ciphertext.last_mut().unwrap() ^= 1;
            assert!(unprotect(&ciphertext).is_err());
            let mut swapped = protect(data, machine).unwrap();
            swapped[..header(machine).len()].copy_from_slice(header(!machine));
            assert!(unprotect(&swapped).is_err());
        }
    }
}
