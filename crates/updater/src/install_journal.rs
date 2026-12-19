//! Offline transaction evidence for a future, independently trusted helper.
//! This module does not own Windows storage, authenticate a caller, invoke an
//! installer, or infer that the OS reached a state merely from journal bytes.

use std::{
    io::{self, Read},
    num::NonZeroU64,
};

use ring::digest::{self, SHA256};
use semver::Version;
use serde::{Deserialize, Serialize};

const MAGIC: &[u8; 8] = b"YKINST01";
const MAX_RECORD: usize = 2048;
const SHA_BYTES: usize = 32;
const MAX_VERSION: usize = 128;
const MAX_SNAPSHOT: usize = 64 * 1024;
const SLOT_COUNT: u8 = 5;
pub type Hash = [u8; SHA_BYTES];

#[cfg(windows)]
#[allow(unsafe_code)]
#[path = "win_journal.rs"]
mod win_journal;
#[cfg(windows)]
pub use win_journal::WindowsJournalIo;

fn sha(bytes: &[u8]) -> Hash {
    digest::digest(&SHA256, bytes).as_ref().try_into().unwrap()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Msi,
    Portable,
}

/// External checks must bind 'installed_identity' to the exact product/scope
/// and owned service, not a path or a claim originating in the GUI.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub transaction: [u8; 16],
    pub installed_identity: Hash,
    pub manifest_sha256: Hash,
    pub kind: Kind,
    pub from_version: String,
    pub target_version: String,
}

impl Identity {
    fn check(&self) -> Result<(), Error> {
        fn version(s: &str) -> Result<Version, Error> {
            if s.is_empty() || s.len() > MAX_VERSION {
                return Err(Error::BadIdentity);
            }
            let v = Version::parse(s).map_err(|_| Error::BadIdentity)?;
            if !v.build.is_empty() || v.to_string() != s {
                return Err(Error::BadIdentity);
            }
            Ok(v)
        }
        let from = version(&self.from_version)?;
        let to = version(&self.target_version)?;
        if self.transaction == [0; 16]
            || self.installed_identity == [0; SHA_BYTES]
            || self.manifest_sha256 == [0; SHA_BYTES]
            || !to.cmp_precedence(&from).is_gt()
        {
            return Err(Error::BadIdentity);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Seal {
    size: NonZeroU64,
    sha256: Hash,
}

impl Seal {
    /// Hashes a bounded **descriptor**, not the package/backup blobs. The
    /// helper must verify each ACL-protected backup blob against the descriptor
    /// before handing these bytes to this model.
    fn read(source: impl Read) -> Result<Self, Error> {
        let bytes = bounded(source, MAX_SNAPSHOT)?;
        Ok(Self {
            size: NonZeroU64::new(bytes.len() as u64).ok_or(Error::BadSnapshot)?,
            sha256: sha(&bytes),
        })
    }

    fn check(self) -> Result<(), Error> {
        if self.size.get() > MAX_SNAPSHOT as u64 {
            return Err(Error::BadSnapshot);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Staged,
    BackupVerified,
    ReplacementStarted,
    AwaitingHealth,
    Committed,
    Restored,
    NoMutation,
}

impl Phase {
    fn can_follow(self, previous: Self) -> bool {
        use Phase::*;
        matches!(
            (previous, self),
            (Staged, BackupVerified | NoMutation)
                | (BackupVerified, ReplacementStarted | NoMutation)
                | (ReplacementStarted, AwaitingHealth | Restored)
                | (AwaitingHealth, Committed | Restored)
        )
    }
}

/// One of five finite immutable record slots; no names or paths enter the API.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Slot(u8);

impl Slot {
    /// Backends map this to fixed names in their pre-opened transaction store.
    pub fn index(self) -> u8 {
        self.0
    }
}

/// Contracts of the *native*/protected storage (not guaranteed by this trait):
/// one guard for all writers and restore/commit; stable directory ownership;
/// no symlink/reparse traversal, replacement or slot deletion; bounded I/O;
/// no-replace whole-record publication with durability across host interruption.
/// An error from publish is ambiguous. Reload; never start the next mutation
/// on an ambiguous or unreadable journal even if an earlier slot remains valid.
pub trait JournalIo {
    type Reader: Read;
    fn open(&mut self, slot: Slot) -> io::Result<Option<Self::Reader>>;
    fn publish(&mut self, slot: Slot, complete_record: &[u8]) -> io::Result<()>;
}

#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    TooLarge,
    Corrupt,
    Gap,
    BadIdentity,
    BadSnapshot,
    BackupMismatch,
    Stale,
    BadPhase,
    HealthMismatch,
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    index: u8,
    previous: Option<Hash>,
    identity: Identity,
    phase: Phase,
    backup: Option<Seal>,
}

fn bounded(source: impl Read, max: usize) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    source.take(max as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > max {
        return Err(Error::TooLarge);
    }
    Ok(bytes)
}

fn encode(record: &Record) -> Result<(Vec<u8>, Hash), Error> {
    let payload = serde_json::to_vec(record).map_err(|_| Error::Corrupt)?;
    if payload.len() > MAX_RECORD - MAGIC.len() - SHA_BYTES {
        return Err(Error::TooLarge);
    }
    let mut bytes = Vec::with_capacity(MAGIC.len() + payload.len() + SHA_BYTES);
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(&payload);
    let digest = sha(&bytes);
    bytes.extend_from_slice(&digest);
    Ok((bytes, digest))
}

fn decode(source: impl Read) -> Result<(Record, Hash), Error> {
    let bytes = bounded(source, MAX_RECORD)?;
    let end = bytes.len().checked_sub(SHA_BYTES).ok_or(Error::Corrupt)?;
    if end <= MAGIC.len() || !bytes.starts_with(MAGIC) || sha(&bytes[..end]) != bytes[end..] {
        return Err(Error::Corrupt);
    }
    let record = serde_json::from_slice(&bytes[MAGIC.len()..end]).map_err(|_| Error::Corrupt)?;
    // Fixed v1 canonical encoding protects the format from serde differences
    // such as repeated keys, alternate numeric representations or whitespace.
    let (canonical, hash) = encode(&record)?;
    if canonical != bytes {
        return Err(Error::Corrupt);
    }
    Ok((record, hash))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Recovery {
    /// No replacement could have started under the documented writer contract.
    KeepOriginal,
    /// Recovery requires independently verified backup and installed identity.
    RequireBackupVerification,
    /// Last publication was Committed. Do not silently downgrade.
    RetainCommitted,
}

/// Values authenticated by the native helper, never from a GUI or the local
/// journal. A version match alone is insufficient to identify a live service.
pub struct ConfirmedHealth<'a> {
    pub installed_identity: Hash,
    pub manifest_sha256: Hash,
    pub client_version: &'a str,
    pub service_version: &'a str,
    pub read_only_ipc: u16,
    pub verified_control_ipc: u16,
    pub disconnected_without_recovery: bool,
}

/// Validated tail of one transaction. The native caller still holds install
/// and service maintenance guards and verifies the actual installed state.
#[derive(Debug)]
pub struct Journal {
    tail: Record,
    digest: Hash,
}

/// Fail closed when any slot reports I/O/integrity errors or appears after a
/// missing slot. A caller must not recover merely from the last readable prefix.
impl Journal {
    pub fn load(io: &mut impl JournalIo) -> Result<Option<Self>, Error> {
        let mut tail: Option<Self> = None;
        let mut saw_gap = false;
        for index in 0..SLOT_COUNT {
            let Some(reader) = io.open(Slot(index))? else {
                saw_gap = true;
                continue;
            };
            if saw_gap {
                return Err(Error::Gap);
            }
            let (record, digest) = decode(reader)?;
            if record.index != index {
                return Err(Error::Corrupt);
            }
            record.identity.check()?;
            if let Some(seal) = record.backup {
                seal.check()?;
            }
            match &tail {
                None if record.index == 0
                    && record.phase == Phase::Staged
                    && record.previous.is_none()
                    && record.backup.is_none() => {}
                None => return Err(Error::Corrupt),
                Some(prior) => prior.check_next(&record)?,
            }
            tail = Some(Self {
                tail: record,
                digest,
            });
        }
        Ok(tail)
    }

    fn check_next(&self, next: &Record) -> Result<(), Error> {
        if next.previous != Some(self.digest) || next.identity != self.tail.identity {
            return Err(Error::Corrupt);
        }
        if !next.phase.can_follow(self.tail.phase) {
            return Err(Error::BadPhase);
        }
        let correct_backup = if next.phase == Phase::BackupVerified {
            next.backup.is_some()
        } else {
            next.backup == self.tail.backup
        };
        if !correct_backup {
            return Err(Error::BadSnapshot);
        }
        Ok(())
    }

    pub fn begin(io: &mut impl JournalIo, identity: Identity) -> Result<Self, Error> {
        identity.check()?;
        if Self::load(io)?.is_some() {
            return Err(Error::Stale);
        }
        Self::publish(
            io,
            Record {
                index: 0,
                previous: None,
                identity,
                phase: Phase::Staged,
                backup: None,
            },
        )
    }

    fn publish(io: &mut impl JournalIo, record: Record) -> Result<Self, Error> {
        let (bytes, digest) = encode(&record)?;
        io.publish(Slot(record.index), &bytes)?;
        let confirmed = Self::load(io)?.ok_or(Error::Corrupt)?;
        if confirmed.digest != digest {
            return Err(Error::Stale);
        }
        Ok(confirmed)
    }

    pub fn phase(&self) -> Phase {
        self.tail.phase
    }

    pub fn identity(&self) -> &Identity {
        &self.tail.identity
    }

    pub fn recovery(&self) -> Recovery {
        match self.phase() {
            Phase::Staged | Phase::BackupVerified | Phase::NoMutation | Phase::Restored => {
                Recovery::KeepOriginal
            }
            Phase::ReplacementStarted | Phase::AwaitingHealth => {
                Recovery::RequireBackupVerification
            }
            Phase::Committed => Recovery::RetainCommitted,
        }
    }

    fn advance(
        self,
        io: &mut impl JournalIo,
        phase: Phase,
        backup: Option<Seal>,
    ) -> Result<Self, Error> {
        let next = Record {
            index: self.tail.index + 1,
            previous: Some(self.digest),
            identity: self.tail.identity.clone(),
            phase,
            backup,
        };
        self.check_next(&next)?;
        if next.index >= SLOT_COUNT {
            return Err(Error::BadPhase);
        }
        if Self::load(io)?.is_none_or(|current| current.digest != self.digest) {
            return Err(Error::Stale);
        }
        Self::publish(io, next)
    }

    /// The external helper already verified the captured state against the
    /// actual installation and its escrowed files; these are descriptor bytes.
    pub fn record_verified_backup(
        self,
        io: &mut impl JournalIo,
        descriptor: impl Read,
    ) -> Result<Self, Error> {
        let seal = Seal::read(descriptor)?;
        self.advance(io, Phase::BackupVerified, Some(seal))
    }

    /// UAC cancellation/no mutation is allowed only before replacement starts.
    pub fn record_no_mutation(self, io: &mut impl JournalIo) -> Result<Self, Error> {
        let backup = self.tail.backup;
        self.advance(io, Phase::NoMutation, backup)
    }

    /// Requires independently authenticated UAC/consent + effective guards.
    /// Flush this checkpoint successfully BEFORE any installation mutation.
    pub fn before_replacement(self, io: &mut impl JournalIo) -> Result<Self, Error> {
        let backup = self.tail.backup;
        self.advance(io, Phase::ReplacementStarted, backup)
    }

    pub fn await_health(self, io: &mut impl JournalIo) -> Result<Self, Error> {
        let backup = self.tail.backup;
        self.advance(io, Phase::AwaitingHealth, backup)
    }

    /// Do not commit unless the native helper observed the authenticated new
    /// client and SCM-bound service with both v1 query and v2 control.
    pub fn commit(
        self,
        io: &mut impl JournalIo,
        evidence: ConfirmedHealth<'_>,
    ) -> Result<Self, Error> {
        let target = self.identity();
        if evidence.installed_identity != target.installed_identity
            || evidence.manifest_sha256 != target.manifest_sha256
            || evidence.client_version != target.target_version
            || evidence.service_version != target.target_version
            || evidence.read_only_ipc != 1
            || evidence.verified_control_ipc != 2
            || !evidence.disconnected_without_recovery
        {
            return Err(Error::HealthMismatch);
        }
        let backup = self.tail.backup;
        self.advance(io, Phase::Committed, backup)
    }

    /// Authorizes nothing at the OS layer. Merely matches already checked
    /// escrow evidence to this specific incomplete replacement/transaction.
    pub fn prepare_restore(
        &self,
        io: &mut impl JournalIo,
        expected: &Identity,
        verified_escrow: impl Read,
    ) -> Result<RestoreProof, Error> {
        if self.recovery() != Recovery::RequireBackupVerification {
            return Err(Error::BadPhase);
        }
        if expected != self.identity() {
            return Err(Error::BadIdentity);
        }
        if Self::load(io)?.is_none_or(|current| current.digest != self.digest) {
            return Err(Error::Stale);
        }
        let seal = self.tail.backup.ok_or(Error::BadSnapshot)?;
        if seal != Seal::read(verified_escrow)? {
            return Err(Error::BackupMismatch);
        }
        Ok(RestoreProof {
            tail: self.digest,
            seal,
        })
    }

    /// Call only after native restoration and reconciliation. Independently
    /// measured, still-owned live state must match the verified old descriptor.
    /// The proof does not let the caller set arbitrary target paths.
    pub fn record_restored(
        self,
        io: &mut impl JournalIo,
        proof: RestoreProof,
        restored_readback: impl Read,
    ) -> Result<Self, Error> {
        if self.digest != proof.tail || self.tail.backup != Some(proof.seal) {
            return Err(Error::Stale);
        }
        if proof.seal != Seal::read(restored_readback)? {
            return Err(Error::BackupMismatch);
        }
        self.advance(io, Phase::Restored, Some(proof.seal))
    }
}

/// In-memory evidence only; not IPC, not serializable, not a license to
/// restore an untrusted target or bypass the service guard.
pub struct RestoreProof {
    tail: Hash,
    seal: Seal,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        io::{Cursor, Write},
        path::PathBuf,
    };

    fn owner() -> Identity {
        Identity {
            transaction: [9; 16],
            installed_identity: sha(b"MSI family + product instance + SCM identity fixture"),
            manifest_sha256: sha(b"trusted synthetic release manifest"),
            kind: Kind::Msi,
            from_version: "0.2.0-rc.1".into(),
            target_version: "0.2.0-rc.2".into(),
        }
    }

    const SNAP: &[u8] = b"fixture: canonical escrow inventory only; never credentials or paths";

    struct Disk {
        dir: tempfile::TempDir,
    }

    impl Disk {
        fn new() -> Self {
            Self {
                dir: tempfile::tempdir().unwrap(),
            }
        }

        fn path(&self, slot: Slot) -> PathBuf {
            self.dir.path().join(format!("test-slot-{}", slot.0))
        }
    }

    impl JournalIo for Disk {
        type Reader = fs::File;
        fn open(&mut self, slot: Slot) -> io::Result<Option<Self::Reader>> {
            match fs::File::open(self.path(slot)) {
                Ok(r) => Ok(Some(r)),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            }
        }

        fn publish(&mut self, slot: Slot, complete_record: &[u8]) -> io::Result<()> {
            let mut candidate = tempfile::NamedTempFile::new_in(self.dir.path())?;
            candidate.write_all(complete_record)?;
            candidate.as_file_mut().sync_all()?;
            // Local same-volume fixture, not a Windows native durability proof.
            // No final name links incomplete bytes; hard_link refuses replace.
            fs::hard_link(candidate.path(), self.path(slot))
        }
    }

    #[derive(Default)]
    struct Memory {
        slots: [Option<Vec<u8>>; SLOT_COUNT as usize],
        fault: Option<Fault>,
    }

    enum Fault {
        Before,
        After,
        Torn,
        NoWrite,
    }

    impl JournalIo for Memory {
        type Reader = Cursor<Vec<u8>>;
        fn open(&mut self, slot: Slot) -> io::Result<Option<Self::Reader>> {
            Ok(self.slots[slot.index() as usize].clone().map(Cursor::new))
        }

        fn publish(&mut self, slot: Slot, bytes: &[u8]) -> io::Result<()> {
            let target = &mut self.slots[slot.index() as usize];
            if target.is_some() {
                return Err(io::Error::from(io::ErrorKind::AlreadyExists));
            }
            match self.fault.take() {
                None => *target = Some(bytes.to_vec()),
                Some(Fault::Before) => return Err(io::Error::other("before publish")),
                Some(Fault::After) => {
                    *target = Some(bytes.to_vec());
                    return Err(io::Error::other("uncertain publish completion"));
                }
                Some(Fault::Torn) => {
                    *target = Some(bytes[..bytes.len() / 2].to_vec());
                    return Err(io::Error::other("violated atomic storage contract"));
                }
                Some(Fault::NoWrite) => {}
            }
            Ok(())
        }
    }

    fn replacement(io: &mut impl JournalIo) -> Journal {
        Journal::begin(io, owner())
            .unwrap()
            .record_verified_backup(io, SNAP)
            .unwrap()
            .before_replacement(io)
            .unwrap()
    }

    fn healthy(identity: &Identity) -> ConfirmedHealth<'_> {
        ConfirmedHealth {
            installed_identity: identity.installed_identity,
            manifest_sha256: identity.manifest_sha256,
            client_version: &identity.target_version,
            service_version: &identity.target_version,
            read_only_ipc: 1,
            verified_control_ipc: 2,
            disconnected_without_recovery: true,
        }
    }

    #[test]
    fn install_journal_committed_temp_file_prefix_has_exact_expected_chain() {
        let mut io = Disk::new();
        let original = owner();
        assert!(Journal::load(&mut io).unwrap().is_none());
        let updating = replacement(&mut io);
        assert_eq!(updating.phase(), Phase::ReplacementStarted);
        assert_eq!(updating.recovery(), Recovery::RequireBackupVerification);
        let done = updating
            .await_health(&mut io)
            .unwrap()
            .commit(&mut io, healthy(&original))
            .unwrap();
        assert_eq!(done.phase(), Phase::Committed);
        let reloaded = Journal::load(&mut io).unwrap().unwrap();
        assert_eq!(reloaded.identity(), &original);
        assert_eq!(reloaded.recovery(), Recovery::RetainCommitted);
        for sequence in 0..SLOT_COUNT {
            assert!(io.path(Slot(sequence)).is_file());
        }
        let bytes = fs::read(io.path(Slot(4))).unwrap();
        assert!(io.publish(Slot(4), b"cannot replace").is_err());
        assert_eq!(fs::read(io.path(Slot(4))).unwrap(), bytes);
        assert!(matches!(
            reloaded.prepare_restore(&mut io, &original, SNAP),
            Err(Error::BadPhase)
        ));
    }

    #[test]
    fn install_journal_recovery_uses_matching_escrow_and_independent_readback() {
        let mut io = Disk::new();
        let stalled = replacement(&mut io);
        let mut other = owner();
        other.kind = Kind::Portable;
        assert!(matches!(
            stalled.prepare_restore(&mut io, &other, SNAP),
            Err(Error::BadIdentity)
        ));
        assert!(matches!(
            stalled.prepare_restore(&mut io, &owner(), &b"different verified snapshot"[..]),
            Err(Error::BackupMismatch),
        ));
        let proof = stalled.prepare_restore(&mut io, &owner(), SNAP).unwrap();
        assert!(matches!(
            stalled.record_restored(&mut io, proof, &b"different observed state"[..]),
            Err(Error::BackupMismatch),
        ));

        let stalled = Journal::load(&mut io).unwrap().unwrap();
        assert_eq!(stalled.recovery(), Recovery::RequireBackupVerification);
        let proof = stalled.prepare_restore(&mut io, &owner(), SNAP).unwrap();
        let restored = stalled.record_restored(&mut io, proof, SNAP).unwrap();
        assert_eq!(restored.phase(), Phase::Restored);
        assert_eq!(
            Journal::load(&mut io).unwrap().unwrap().recovery(),
            Recovery::KeepOriginal
        );
    }

    #[test]
    fn install_journal_cancel_before_start_never_offers_restore() {
        let mut io = Memory::default();
        let x = Journal::begin(&mut io, owner())
            .unwrap()
            .record_verified_backup(&mut io, SNAP)
            .unwrap()
            .record_no_mutation(&mut io)
            .unwrap();
        assert_eq!(x.phase(), Phase::NoMutation);
        assert_eq!(x.recovery(), Recovery::KeepOriginal);
        assert!(matches!(
            x.prepare_restore(&mut io, &owner(), SNAP),
            Err(Error::BadPhase)
        ));
        let mut late = Memory::default();
        assert!(matches!(
            replacement(&mut late).record_no_mutation(&mut late),
            Err(Error::BadPhase)
        ));
        assert_eq!(
            Journal::load(&mut late).unwrap().unwrap().recovery(),
            Recovery::RequireBackupVerification
        );
    }

    #[test]
    fn install_journal_mismatched_protocol_and_health_do_not_commit() {
        let mut io = Memory::default();
        let id = owner();
        replacement(&mut io).await_health(&mut io).unwrap();
        for case in 0..8 {
            let mut h = healthy(&id);
            match case {
                0 => h.service_version = "0.2.0-rc.1",
                1 => h.client_version = "0.2.0-rc.3",
                2 => h.read_only_ipc = 2,
                3 => h.verified_control_ipc = 1,
                4 => h.disconnected_without_recovery = false,
                5 => h.installed_identity[3] ^= 1,
                6 => h.manifest_sha256[5] ^= 1,
                _ => {}
            }
            let state = Journal::load(&mut io).unwrap().unwrap();
            assert_eq!(state.phase(), Phase::AwaitingHealth);
            let result = state.commit(&mut io, h);
            if case < 7 {
                assert!(matches!(result, Err(Error::HealthMismatch)));
            } else {
                assert_eq!(result.unwrap().phase(), Phase::Committed);
            }
        }
    }

    #[test]
    fn install_journal_declines_missing_middle_corrupt_and_wrong_chain() {
        let mut missing = Memory::default();
        replacement(&mut missing)
            .await_health(&mut missing)
            .unwrap();
        missing.slots[2] = None;
        assert!(matches!(Journal::load(&mut missing), Err(Error::Gap)));

        let mut corrupt = Memory::default();
        replacement(&mut corrupt);
        corrupt.slots[2].as_mut().unwrap()[10] ^= 1;
        assert!(matches!(Journal::load(&mut corrupt), Err(Error::Corrupt)));

        let mut chain = Memory::default();
        let running = replacement(&mut chain);
        let mut forged = running.tail;
        forged.previous = Some([255; SHA_BYTES]);
        chain.slots[2] = Some(encode(&forged).unwrap().0);
        assert!(matches!(Journal::load(&mut chain), Err(Error::Corrupt)));
    }

    #[test]
    fn install_journal_declines_stale_proof_and_writer() {
        let mut io = Memory::default();
        let updating = replacement(&mut io);
        let old = Journal::load(&mut io).unwrap().unwrap();
        let proof = updating.prepare_restore(&mut io, &owner(), SNAP).unwrap();
        let new = updating.await_health(&mut io).unwrap();
        assert!(matches!(
            new.record_restored(&mut io, proof, SNAP),
            Err(Error::Stale)
        ));
        assert!(matches!(
            old.prepare_restore(&mut io, &owner(), SNAP),
            Err(Error::Stale)
        ));
        assert!(matches!(old.await_health(&mut io), Err(Error::Stale)));
    }

    #[test]
    fn install_journal_fault_before_and_after_cannot_enter_replacement_from_error() {
        for (fault, persisted) in [
            (Fault::Before, Phase::BackupVerified),
            (Fault::After, Phase::ReplacementStarted),
            (Fault::NoWrite, Phase::BackupVerified),
        ] {
            let mut io = Memory::default();
            let saved = Journal::begin(&mut io, owner())
                .unwrap()
                .record_verified_backup(&mut io, SNAP)
                .unwrap();
            io.fault = Some(fault);
            assert!(saved.before_replacement(&mut io).is_err());
            let reopened = Journal::load(&mut io).unwrap().unwrap();
            assert_eq!(reopened.phase(), persisted);
            if persisted == Phase::ReplacementStarted {
                assert_eq!(reopened.recovery(), Recovery::RequireBackupVerification);
            }
        }
    }

    #[test]
    fn install_journal_torn_latest_and_bounded_reads_never_fall_back() {
        let mut io = Memory::default();
        let saved = Journal::begin(&mut io, owner())
            .unwrap()
            .record_verified_backup(&mut io, SNAP)
            .unwrap();
        io.fault = Some(Fault::Torn);
        assert!(matches!(
            saved.before_replacement(&mut io),
            Err(Error::Io(_))
        ));
        assert!(matches!(Journal::load(&mut io), Err(Error::Corrupt)));
        io.slots[2] = Some(vec![0; MAX_RECORD + 1]);
        assert!(matches!(Journal::load(&mut io), Err(Error::TooLarge)));
        assert!(matches!(Seal::read(io::repeat(0)), Err(Error::TooLarge)));
        assert!(matches!(Seal::read(io::empty()), Err(Error::BadSnapshot)));
    }

    #[test]
    fn install_journal_bad_versions_downward_target_and_reuse_are_rejected() {
        let mut io = Memory::default();
        for version in [
            "0.2.0-rc.1",
            "0.1.0",
            "0.2.0-rc.3+build",
            "v0.2.0",
            "0.02.0",
        ] {
            let mut id = owner();
            id.target_version = version.into();
            assert!(matches!(
                Journal::begin(&mut io, id),
                Err(Error::BadIdentity)
            ));
        }
        Journal::begin(&mut io, owner()).unwrap();
        assert!(matches!(
            Journal::begin(&mut io, owner()),
            Err(Error::Stale)
        ));
    }
}
