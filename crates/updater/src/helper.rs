use crate::{ApplyOutcome, Checkpoint, Gate, LinkState, PackageKind, Recovery, StagedPackage};
use semver::Version;
use std::io::Read;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HelperError {
    NotProvisioned,
    UacRejected,
    InvalidPackage,
    Journal,
    Interrupted,
    UnsupportedVersion,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplyResult {
    Deferred(Gate),
    VerifiedButUnavailable,
    FailedBeforeReplacement(HelperError),
    Installed,
    RolledBack,
    ManualRecovery,
}

pub struct ConfirmedHealth {
    pub outcome: ApplyOutcome,
    pub client: Version,
    pub service: Version,
    pub ipc: u32,
}

/// A trusted in-process implementation, NOT a message accepted from GUI or a
/// general process invocation API. Tests use an in-memory implementation. The
/// release build has no native implementation and cannot invoke an installer.
pub trait ApplyBackend {
    type InstallLock;
    fn acquire_exclusive(&mut self) -> Result<Option<Self::InstallLock>, HelperError>;
    /// Must be OS/service-confirmed; do not infer service state from the GUI.
    fn link_state(&mut self) -> LinkState;
    fn installed(&mut self) -> Result<(Version, PackageKind), HelperError>;
    fn available_space(&mut self) -> Result<(u64, u64), HelperError>;
    fn verify_backup(&mut self, target: &Version) -> Result<(), HelperError>;
    fn checkpoint(&mut self, phase: Checkpoint) -> Result<(), HelperError>;
    /// A native future implementation must check independent trust, architecture,
    /// package internals and ACLs before giving bytes execution authority.
    /// Acquire explicit privilege or confirmation without replacing anything.
    /// Only this pre-mutation boundary may map UacRejected to NoMutation.
    fn authorize_pre_mutation(&mut self) -> Result<(), HelperError> {
        Err(HelperError::NotProvisioned)
    }

    /// No arbitrary helper/image paths or CLI arguments are ever accepted here.
    /// All failures after ReplacementStarted take the recovery path.
    fn replace(
        &mut self,
        manifest: &crate::VerifiedManifest,
        target: &Version,
        kind: PackageKind,
        verified_stream: &mut dyn Read,
    ) -> Result<ConfirmedHealth, HelperError>;
    fn restore_verified_backup(&mut self) -> Result<(), HelperError>;
}

/// Object-safe bridge for an independently verified apply backend injected by
/// the host application. Default `ReleasePortConfig::foreground` leaves this
/// unset (`None`), preserving fail-closed behavior.
pub trait UpdateApplier: Send + 'static {
    fn apply_staged(&mut self, staged: &mut StagedPackage) -> ApplyResult;
}

impl<B: ApplyBackend + Send + 'static> UpdateApplier for B {
    fn apply_staged(&mut self, staged: &mut StagedPackage) -> ApplyResult {
        staged.apply(self)
    }
}

impl StagedPackage {
    /// Explicit install request; a busy, active, unknown or recovery-pending
    /// tunnel never calls replace. Backup cleanup is deliberately not automatic.
    pub fn apply(&mut self, backend: &mut impl ApplyBackend) -> ApplyResult {
        let _lock = match backend.acquire_exclusive() {
            Ok(Some(lock)) => lock,
            Ok(None) => return ApplyResult::Deferred(Gate::DeferBusy),
            Err(HelperError::NotProvisioned) => return ApplyResult::VerifiedButUnavailable,
            Err(error) => return ApplyResult::FailedBeforeReplacement(error),
        };
        let (current, kind) = match backend.installed() {
            Ok(r) => r,
            Err(e) => return ApplyResult::FailedBeforeReplacement(e),
        };
        let (free, reserve) = match backend.available_space() {
            Ok(r) => r,
            Err(e) => return ApplyResult::FailedBeforeReplacement(e),
        };
        let target = self.verified.manifest.version().clone();
        if !self.verified.manifest.permits_current(&current)
            || !target.cmp_precedence(&current).is_gt()
        {
            return ApplyResult::FailedBeforeReplacement(HelperError::UnsupportedVersion);
        }
        let assessment = self
            .verified
            .assess(backend.link_state(), false, free, reserve, kind);
        if assessment != Gate::NeedTrustedHelper {
            return ApplyResult::Deferred(assessment);
        }
        if self.revalidate().is_err() {
            return ApplyResult::FailedBeforeReplacement(HelperError::InvalidPackage);
        }
        if let Err(e) = backend
            .verify_backup(&target)
            .and_then(|_| backend.checkpoint(Checkpoint::BackupVerified))
        {
            return ApplyResult::FailedBeforeReplacement(e);
        }
        match backend.authorize_pre_mutation() {
            Ok(()) => {}
            Err(HelperError::NotProvisioned) => return ApplyResult::VerifiedButUnavailable,
            Err(HelperError::UacRejected) => {
                return if backend.checkpoint(Checkpoint::NoMutation).is_ok() {
                    ApplyResult::FailedBeforeReplacement(HelperError::UacRejected)
                } else {
                    ApplyResult::ManualRecovery
                };
            }
            Err(error) => return ApplyResult::FailedBeforeReplacement(error),
        }
        // Never perform an implicit disconnect. The native backend must also
        // hold its service-side guard across this last check and replacement.
        if backend.link_state() != LinkState::ConfirmedDisconnected {
            return ApplyResult::Deferred(Gate::DeferVpn);
        }
        if let Err(e) = backend.checkpoint(Checkpoint::ReplacementStarted) {
            return ApplyResult::FailedBeforeReplacement(e);
        }
        let (manifest, reader) = self.install_evidence();
        let result = backend.replace(manifest, &target, kind, reader);
        if let Ok(health) = result {
            if backend.checkpoint(Checkpoint::AwaitingHealth).is_ok()
                && self.verified.health_decision(
                    health.outcome,
                    &health.client,
                    &health.service,
                    health.ipc,
                    true,
                ) == Recovery::RetainNew
                && backend.checkpoint(Checkpoint::Committed).is_ok()
            {
                return ApplyResult::Installed;
            }
        }
        if backend
            .restore_verified_backup()
            .and_then(|_| backend.checkpoint(Checkpoint::Restored))
            .is_ok()
        {
            ApplyResult::RolledBack
        } else {
            ApplyResult::ManualRecovery
        }
    }
}
