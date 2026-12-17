use crate::{Channel, PackageKind, VerifiedStream};
use semver::Version;

#[derive(Clone, Debug)]
pub struct Release {
    pub id: u64,
    pub tag: String,
    pub draft: bool,
    pub prerelease: bool,
}

/// Metadata selection only. An API result does not authorize applying a release.
pub fn eligible(r: &Release, current: &Version, channel: Channel) -> Option<Version> {
    if r.id == 0 || r.draft || r.tag.len() > 128 {
        return None;
    }
    let v = Version::parse(r.tag.strip_prefix('v')?).ok()?;
    if !v.build.is_empty()
        || !v.cmp_precedence(current).is_gt()
        || r.prerelease == v.pre.is_empty()
        || (r.prerelease && channel == Channel::Stable)
    {
        return None;
    }
    Some(v)
}

/// Use all release pages, not only the latest stable endpoint.
pub fn newest<'a>(
    releases: &'a [Release],
    current: &Version,
    channel: Channel,
) -> Option<&'a Release> {
    releases
        .iter()
        .filter_map(|r| eligible(r, current, channel).map(|v| (v, r)))
        .max_by(|a, b| a.0.cmp_precedence(&b.0))
        .map(|(_, r)| r)
}

/// Same-origin redirects must still be re-authorized by a future transport.
/// This conservative offline policy permits no credential forwarding.
pub fn release_path(page: u32) -> Option<String> {
    (page > 0).then(|| format!("/repos/scarexx/yokaze/releases?per_page=100&page={page}"))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PollResult {
    Fresh,
    NotModified,
    Revoked,
    Forbidden,
    RateLimited { retry_after_s: u64 },
    TemporaryFailure,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PollPlan {
    After(u64),
    AwaitAuthorization,
    ManualReview,
}

/// Delay for the background scheduler (seconds). No network operation here.
pub fn next_poll(result: PollResult, failures: u32) -> PollPlan {
    match result {
        PollResult::Fresh | PollResult::NotModified => PollPlan::After(6 * 3600),
        PollResult::Revoked => PollPlan::AwaitAuthorization,
        PollResult::Forbidden => PollPlan::ManualReview,
        PollResult::RateLimited { retry_after_s } => PollPlan::After(retry_after_s.max(60)),
        PollResult::TemporaryFailure => PollPlan::After((60u64 << failures.min(7)).min(3600)),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkState {
    Unknown,
    Active,
    RecoveryPending,
    ConfirmedDisconnected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    DeferVpn,
    DeferBusy,
    NoSpace,
    WrongKind,
    NeedTrustedHelper,
}

impl VerifiedStream {
    /// An assessment only. Re-open and re-verify in a trusted helper before
    /// any mutation; do not infer executable trust from a past stream.
    pub fn assess(
        &self,
        link: LinkState,
        busy: bool,
        free: u64,
        reserve: u64,
        installed: PackageKind,
    ) -> Gate {
        if self.manifest.kind() != installed {
            Gate::WrongKind
        } else if busy {
            Gate::DeferBusy
        } else if link != LinkState::ConfirmedDisconnected {
            Gate::DeferVpn
        } else if self.manifest.require_space(free, reserve).is_err() {
            Gate::NoSpace
        } else {
            Gate::NeedTrustedHelper
        }
    }
}

/// Recovery intent for a future durable helper journal; no writes or process launching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Checkpoint {
    Staged,
    BackupVerified,
    ReplacementStarted,
    AwaitingHealth,
    Committed,
    Restored,
    NoMutation,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recovery {
    KeepOriginal,
    RestoreVerifiedBackup,
    RequireManualRecovery,
    RetainNew,
}

pub fn recover(at: Checkpoint, backup_valid: bool) -> Recovery {
    match at {
        Checkpoint::Staged
        | Checkpoint::BackupVerified
        | Checkpoint::Restored
        | Checkpoint::NoMutation => Recovery::KeepOriginal,
        Checkpoint::Committed => Recovery::RetainNew,
        _ if backup_valid => Recovery::RestoreVerifiedBackup,
        _ => Recovery::RequireManualRecovery,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyOutcome {
    Confirmed,
    LaunchFailed,
    IpcFailed,
    Rejected,
    Cancelled,
    Interrupted,
}

impl VerifiedStream {
    pub fn health_decision(
        &self,
        outcome: ApplyOutcome,
        client: &Version,
        service: &Version,
        ipc: u32,
        backup_valid: bool,
    ) -> Recovery {
        if outcome == ApplyOutcome::Confirmed
            && *client == self.manifest.target
            && *service == self.manifest.target
            && ipc == crate::IPC_VERSION
        {
            Recovery::RetainNew
        } else {
            recover(Checkpoint::AwaitingHealth, backup_valid)
        }
    }
}
