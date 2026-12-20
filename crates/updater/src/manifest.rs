use crate::{Channel, Release, eligible};
use ring::{digest, signature};
use semver::Version;
use serde::Deserialize;
use std::io::Read;

pub const MAX_PACKAGE_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_MANIFEST_BYTES: usize = 32 * 1024;
pub const IPC_VERSION: u32 = 1;

/// Deliberately empty until a release owner provisions trusted public keys at
/// compile time via `YOKAZE_UPDATE_TRUSTED_KEYS`.
/// No fallback to keys supplied in a manifest, GUI request or local profile.
const PINNED_KEYS: &[(&str, [u8; 32])] = crate::provisioning::COMPILED_PINNED_KEYS;
pub(crate) fn has_trusted_keys() -> bool {
    !PINNED_KEYS.is_empty()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PackageKind {
    Msi,
    Portable,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Compatibility {
    client: String,
    service: String,
    ipc: u32,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: u32,
    key_id: String,
    repository: String,
    release_id: u64,
    version: String,
    channel: Channel,
    platform: String,
    arch: String,
    min_version: String,
    compatibility: Compatibility,
    packages: [Package; 2],
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Package {
    kind: PackageKind,
    name: String,
    sha256: String,
    size: u64,
}

impl Package {
    fn valid(&self, version: &Version) -> bool {
        let suffix = match self.kind {
            PackageKind::Msi => ".msi",
            PackageKind::Portable => "-portable.zip",
        };
        self.name == format!("yokaze-{version}-windows-x64{suffix}")
            && (1..=MAX_PACKAGE_BYTES).contains(&self.size)
            && self.sha256.len() == 64
            && self
                .sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    }
}

#[derive(Debug)]
pub struct VerifiedManifest {
    pub(crate) target: Version,
    package: Package,
    min_version: Version,
    release_id: u64,
    raw: Vec<u8>,
    signature: [u8; 64],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateError {
    NoTrustedKeys,
    BadSignature,
    Malformed,
    WrongRelease,
    Incompatible,
    WrongPackage,
    TooLarge,
    NoSpace,
    Interrupted,
    Cancelled,
    WrongSize,
    BadDigest,
    BadFormat,
}

/// Verify exact bytes before JSON decoding. The signature is a detached, raw
/// 64-byte Ed25519 signature. Trust anchors are compiled into this binary.
pub fn verify_manifest(
    raw: &[u8],
    sig: &[u8],
    release: &Release,
    current: &Version,
    channel: Channel,
    kind: PackageKind,
) -> Result<VerifiedManifest, UpdateError> {
    verify_pinned(raw, sig, release, current, channel, kind, PINNED_KEYS)
}

pub(crate) fn verify_pinned(
    raw: &[u8],
    sig: &[u8],
    release: &Release,
    current: &Version,
    channel: Channel,
    kind: PackageKind,
    keys: &[(&str, [u8; 32])],
) -> Result<VerifiedManifest, UpdateError> {
    if keys.is_empty() {
        return Err(UpdateError::NoTrustedKeys);
    }
    if raw.is_empty() || raw.len() > MAX_MANIFEST_BYTES {
        return Err(UpdateError::Malformed);
    }
    if sig.len() != 64 {
        return Err(UpdateError::BadSignature);
    }
    let (signed_by, _) = keys
        .iter()
        .find(|(_, key)| {
            signature::UnparsedPublicKey::new(&signature::ED25519, key)
                .verify(raw, sig)
                .is_ok()
        })
        .ok_or(UpdateError::BadSignature)?;

    let m: Manifest = serde_json::from_slice(raw).map_err(|_| UpdateError::Malformed)?;
    if m.key_id != *signed_by
        || !(1..=64).contains(&m.key_id.len())
        || !m
            .key_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(UpdateError::BadSignature);
    }
    let target = eligible(release, current, channel).ok_or(UpdateError::WrongRelease)?;
    let expected_channel = if target.pre.is_empty() {
        Channel::Stable
    } else {
        Channel::Prerelease
    };
    if m.repository != "scarexx/yokaze"
        || m.release_id != release.id
        || m.channel != expected_channel
        || m.version != target.to_string()
    {
        return Err(UpdateError::WrongRelease);
    }
    let min = Version::parse(&m.min_version).map_err(|_| UpdateError::Malformed)?;
    if m.schema != 1
        || m.platform != "windows"
        || m.arch != "x64"
        || !min.build.is_empty()
        || min.cmp_precedence(current).is_gt()
        || m.compatibility.ipc != IPC_VERSION
        || m.compatibility.client != m.version
        || m.compatibility.service != m.version
    {
        return Err(UpdateError::Incompatible);
    }
    if m.packages[0].kind == m.packages[1].kind || !m.packages.iter().all(|p| p.valid(&target)) {
        return Err(UpdateError::WrongPackage);
    }
    let package = m
        .packages
        .into_iter()
        .find(|p| p.kind == kind)
        .ok_or(UpdateError::WrongPackage)?;
    Ok(VerifiedManifest {
        target,
        package,
        min_version: min,
        release_id: m.release_id,
        raw: raw.to_vec(),
        signature: sig.try_into().map_err(|_| UpdateError::BadSignature)?,
    })
}

#[derive(Debug)]
pub struct VerifiedStream {
    pub(crate) manifest: VerifiedManifest,
}

impl VerifiedManifest {
    /// Exact signer bytes; a future privileged helper must verify them anew.
    pub fn signed_bytes(&self) -> (&[u8], &[u8; 64]) {
        (&self.raw, &self.signature)
    }
    pub(crate) fn permits_current(&self, current: &Version) -> bool {
        self.min_version.cmp_precedence(current).is_le()
    }
    pub fn file_name(&self) -> &str {
        &self.package.name
    }
    pub fn release_id(&self) -> u64 {
        self.release_id
    }
    pub fn size(&self) -> u64 {
        self.package.size
    }
    pub fn kind(&self) -> PackageKind {
        self.package.kind
    }
    pub fn version(&self) -> &Version {
        &self.target
    }

    /// Check for staging space before opening the stream. The caller budgets
    /// separate backup and expansion requirements on each target volume.
    pub fn require_space(&self, free: u64, reserve: u64) -> Result<(), UpdateError> {
        (free.checked_sub(reserve).is_some_and(|s| s >= self.size()))
            .then_some(())
            .ok_or(UpdateError::NoSpace)
    }

    /// Bounded streaming validation. The observer returns false to cancel.
    /// Format magic is a sanity check, never extraction/installation authority.
    pub fn verify_stream(
        self,
        reader: impl Read,
        observer: impl FnMut(u64, u64) -> bool,
    ) -> Result<VerifiedStream, UpdateError> {
        self.check_stream(reader, observer)?;
        Ok(VerifiedStream { manifest: self })
    }

    pub(crate) fn check_stream(
        &self,
        mut reader: impl Read,
        mut observer: impl FnMut(u64, u64) -> bool,
    ) -> Result<(), UpdateError> {
        let mut digest = digest::Context::new(&digest::SHA256);
        let mut seen: u64 = 0;
        let mut first = [0; 8];
        let mut chunk = [0; 16384];
        loop {
            if !observer(seen, self.size()) {
                return Err(UpdateError::Cancelled);
            }
            let n = reader
                .read(&mut chunk)
                .map_err(|_| UpdateError::Interrupted)?;
            if n == 0 {
                break;
            }
            if seen + n as u64 > self.size() {
                return Err(UpdateError::TooLarge);
            }
            if seen < 8 {
                let i = seen as usize;
                let prefix = n.min(8 - i);
                first[i..i + prefix].copy_from_slice(&chunk[..prefix]);
            }
            seen += n as u64;
            digest.update(&chunk[..n]);
        }
        if seen != self.size() {
            return Err(UpdateError::WrongSize);
        }
        let sha: String = digest
            .finish()
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if self.package.sha256 != sha {
            return Err(UpdateError::BadDigest);
        }
        let magic = match self.kind() {
            PackageKind::Msi => first == [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1],
            PackageKind::Portable => first.starts_with(b"PK\x03\x04"),
        };
        if !magic {
            return Err(UpdateError::BadFormat);
        }
        Ok(())
    }
}
