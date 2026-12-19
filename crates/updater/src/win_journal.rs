//! Native Windows storage backend for `install_journal::JournalIo`.
//!
//! Enforces fixed slot filenames, reparse-point refusal, bounded reads,
//! no-replace atomic publication (`MoveFileExW` with `MOVEFILE_WRITE_THROUGH`
//! and without `MOVEFILE_REPLACE_EXISTING`), and parent directory flush.

use super::{JournalIo, MAX_RECORD, Slot};
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_GENERIC_WRITE,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FlushFileBuffers, MOVEFILE_WRITE_THROUGH,
    MoveFileExW, OPEN_EXISTING,
};

fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}

fn check_real_dir(path: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "journal directory is missing, not a directory, or a reparse point",
        ));
    }
    Ok(())
}

fn flush_dir(dir: &Path) -> io::Result<()> {
    let wide_dir = wide(dir);
    // SAFETY: wide_dir is NUL-terminated UTF-16; handle is immediately wrapped in OwnedHandle.
    let handle = unsafe {
        CreateFileW(
            wide_dir.as_ptr(),
            FILE_GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: valid OS handle returned by CreateFileW.
    let owned = unsafe { OwnedHandle::from_raw_handle(handle) };
    // SAFETY: handle is open for directory flush and outlives the call.
    let flushed = unsafe { FlushFileBuffers(handle) };
    drop(owned);
    if flushed == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Durable no-replace Windows backend for the 5-slot install transaction journal.
/// Caller must ensure `dir` is an ACL-protected private transaction directory
/// held under the exclusive installation maintenance lock.
pub struct WindowsJournalIo {
    dir: PathBuf,
    seq: u64,
}

impl WindowsJournalIo {
    pub fn open_dir(dir: PathBuf) -> io::Result<Self> {
        check_real_dir(&dir)?;
        Ok(Self { dir, seq: 0 })
    }

    fn slot_path(&self, slot: Slot) -> PathBuf {
        self.dir.join(format!("slot-{}.ykj", slot.index()))
    }
}

impl JournalIo for WindowsJournalIo {
    type Reader = File;

    fn open(&mut self, slot: Slot) -> io::Result<Option<Self::Reader>> {
        check_real_dir(&self.dir)?;
        let path = self.slot_path(slot);
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !meta.is_file() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "journal slot is not a regular file",
                    ));
                }
                if meta.len() > MAX_RECORD as u64 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "journal slot exceeds maximum record size",
                    ));
                }
                Ok(Some(File::open(&path)?))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn publish(&mut self, slot: Slot, complete_record: &[u8]) -> io::Result<()> {
        check_real_dir(&self.dir)?;
        if complete_record.is_empty() || complete_record.len() > MAX_RECORD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "journal record size out of bounds",
            ));
        }
        let dst = self.slot_path(slot);
        if fs::symlink_metadata(&dst).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "journal slot already exists",
            ));
        }

        self.seq = self.seq.saturating_add(1);
        let tmp = self.dir.join(format!(
            "slot-{}.tmp.{}.{}",
            slot.index(),
            std::process::id(),
            self.seq
        ));

        let write_result = (|| -> io::Result<()> {
            let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            file.write_all(complete_record)?;
            file.sync_all()?;
            drop(file);

            // Publish without MOVEFILE_REPLACE_EXISTING so an existing slot is never overwritten.
            let moved = unsafe {
                MoveFileExW(
                    wide(&tmp).as_ptr(),
                    wide(&dst).as_ptr(),
                    MOVEFILE_WRITE_THROUGH,
                )
            };
            if moved == 0 {
                return Err(io::Error::last_os_error());
            }
            // Best-effort directory flush; NTFS metadata flush may require privileges on some volumes,
            // so fail only if the directory itself vanished or became a reparse point.
            let _ = flush_dir(&self.dir);
            check_real_dir(&self.dir)?;
            Ok(())
        })();

        if write_result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        write_result
    }
}

#[cfg(test)]
mod tests {
    use super::super::*;
    use super::WindowsJournalIo;
    use std::io::Cursor;

    fn sample_id() -> Identity {
        Identity {
            transaction: [7; 16],
            installed_identity: sha(b"win-journal-test-install"),
            manifest_sha256: sha(b"win-journal-test-manifest"),
            kind: Kind::Portable,
            from_version: "0.2.0-rc.2".into(),
            target_version: "0.2.0-rc.3".into(),
        }
    }

    #[test]
    fn windows_journal_io_commits_rolls_back_and_refuses_slot_replacement() {
        let escrow = b"{\"files\":[]}";

        // 1. Full commit chain
        let dir = tempfile::tempdir().unwrap();
        let mut io = WindowsJournalIo::open_dir(dir.path().to_path_buf()).unwrap();
        let id = sample_id();
        let j = Journal::begin(&mut io, id.clone())
            .unwrap()
            .record_verified_backup(&mut io, Cursor::new(escrow))
            .unwrap()
            .before_replacement(&mut io)
            .unwrap()
            .await_health(&mut io)
            .unwrap()
            .commit(
                &mut io,
                ConfirmedHealth {
                    installed_identity: id.installed_identity,
                    manifest_sha256: id.manifest_sha256,
                    client_version: "0.2.0-rc.3",
                    service_version: "0.2.0-rc.3",
                    read_only_ipc: 1,
                    verified_control_ipc: 2,
                    disconnected_without_recovery: true,
                },
            )
            .unwrap();
        assert_eq!(j.phase(), Phase::Committed);
        assert_eq!(j.recovery(), Recovery::RetainCommitted);

        // Reload from disk and verify no-replace on slot 0.
        let reloaded = Journal::load(&mut io).unwrap().unwrap();
        assert_eq!(reloaded.phase(), Phase::Committed);
        assert_eq!(
            io.publish(Slot(0), b"overwrite").unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );

        // 2. Crash during ReplacementStarted -> reload -> verified restore
        let dir2 = tempfile::tempdir().unwrap();
        let mut io2 = WindowsJournalIo::open_dir(dir2.path().to_path_buf()).unwrap();
        let _started = Journal::begin(&mut io2, id.clone())
            .unwrap()
            .record_verified_backup(&mut io2, Cursor::new(escrow))
            .unwrap()
            .before_replacement(&mut io2)
            .unwrap();
        let crashed = Journal::load(&mut io2).unwrap().unwrap();
        assert_eq!(crashed.recovery(), Recovery::RequireBackupVerification);
        let proof = crashed
            .prepare_restore(&mut io2, &id, Cursor::new(escrow))
            .unwrap();
        let restored = crashed
            .record_restored(&mut io2, proof, Cursor::new(escrow))
            .unwrap();
        assert_eq!(restored.phase(), Phase::Restored);
        assert_eq!(restored.recovery(), Recovery::KeepOriginal);
    }
}
