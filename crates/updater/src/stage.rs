use crate::{UpdateError, VerifiedManifest, VerifiedStream};
use std::io::{self, Read, Seek, Write};
use tempfile::NamedTempFile;

/// The staging handle is opaque and private. No manifest-supplied path, no
/// external executable, no extracting an archive into a shared directory.
pub struct StagedPackage {
    pub(crate) verified: VerifiedStream,
    file: NamedTempFile,
}

struct Tee<'a, R> {
    input: R,
    output: &'a mut std::fs::File,
    left: u64,
}

impl<R: Read> Read for Tee<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let max = buf
            .len()
            .min(usize::try_from(self.left.saturating_add(1)).unwrap_or(usize::MAX));
        let n = self.input.read(&mut buf[..max])?;
        // Never write a byte beyond the authenticated length.
        if (n as u64) <= self.left {
            self.output.write_all(&buf[..n])?;
            self.left -= n as u64;
        }
        Ok(n)
    }
}

/// Caller chooses an existing current-user-only base with a verified ACL.
/// This file/handle is never sent as a path or reused across UAC. A native
/// helper must independently acquire its own immutable privileged copy.
pub fn stage_package(
    manifest: VerifiedManifest,
    source: impl Read,
    trusted_base: &std::path::Path,
    free_bytes: u64,
    reserve_bytes: u64,
    progress: impl FnMut(u64, u64) -> bool,
) -> Result<StagedPackage, UpdateError> {
    manifest.require_space(free_bytes, reserve_bytes)?;
    let mut file = NamedTempFile::new_in(trusted_base).map_err(|_| UpdateError::Interrupted)?;
    let size = manifest.size();
    let verified = manifest.verify_stream(
        Tee {
            input: source,
            output: file.as_file_mut(),
            left: size,
        },
        progress,
    )?;
    file.as_file_mut()
        .sync_all()
        .map_err(|_| UpdateError::Interrupted)?;
    Ok(StagedPackage { verified, file })
}
impl StagedPackage {
    pub(crate) fn revalidate(&mut self) -> Result<(), UpdateError> {
        self.file
            .as_file_mut()
            .rewind()
            .map_err(|_| UpdateError::Interrupted)?;
        self.verified
            .manifest
            .check_stream(self.file.as_file_mut(), |_, _| true)?;
        self.file
            .as_file_mut()
            .rewind()
            .map_err(|_| UpdateError::Interrupted)?;
        Ok(())
    }
    pub(crate) fn install_evidence(&mut self) -> (&VerifiedManifest, &mut dyn Read) {
        (&self.verified.manifest, self.file.as_file_mut())
    }
}
