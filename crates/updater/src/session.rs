use crate::releases::ManifestIdentity;
use crate::{
    AccessToken, ApplyBackend, ApplyResult, AuthError, AuthPoll, DeviceFlow, DeviceTransport, Gate,
    PackageKind, ReleaseCandidate, ReleaseClient, ReleaseTransport, SourceError, StagedPackage,
    TokenVault, UpdateActions, UpdateError, UpdateSettings, UpdateSnapshot, UpdateState,
    stage_package,
};
use semver::Version;
use std::path::Path;

/// Actor-owned state. A future provisioned GUI worker owns this on a
/// background thread and supplies real bounded transports. This is not a
/// network-enabled UpdatePort; the shipped port is still OfflineUpdatePort.
pub struct UpdateSession<V> {
    snapshot: UpdateSnapshot,
    flow: Option<DeviceFlow>,
    token: Option<AccessToken>,
    vault: V,
    releases: ReleaseClient,
    candidate: Option<ReleaseCandidate>,
    selected_identity: Option<ManifestIdentity>,
    staged: Option<StagedPackage>,
    local_logout: bool,
    vault_loaded: bool,
}

impl<V: TokenVault> UpdateSession<V> {
    pub fn new(vault: V, settings: UpdateSettings) -> Self {
        Self {
            snapshot: UpdateSnapshot {
                settings,
                state: UpdateState::NeverChecked,
                ..Default::default()
            },
            flow: None,
            token: None,
            vault,
            releases: ReleaseClient::default(),
            candidate: None,
            selected_identity: None,
            staged: None,
            local_logout: false,
            vault_loaded: false,
        }
    }
    #[cfg(test)]
    pub(crate) fn set_test_keys(&mut self, keys: Vec<(&'static str, [u8; 32])>) {
        self.releases.set_test_keys(keys);
    }
    pub fn snapshot(&self) -> UpdateSnapshot {
        let mut s = self.snapshot.clone();
        let connected = self.token.is_some();
        let installing = s.state == UpdateState::Installing;
        let installed = s.state == UpdateState::Installed;
        let ready_to_install = self.staged.is_some()
            && matches!(s.state, UpdateState::Ready | UpdateState::DeferredVpn);
        s.actions = UpdateActions {
            check: !installing,
            connect: !connected && self.flow.is_none() && !installing,
            disconnect: connected && !installing,
            download: self.candidate.is_some() && !ready_to_install && !installing && !installed,
            cancel: (self.flow.is_some() || self.staged.is_some()) && !installing,
            install: ready_to_install,
            configure: !installing,
        };
        s
    }
    fn begin_operation(&mut self, operation_id: u64) -> bool {
        if operation_id <= self.snapshot.operation_id {
            return false;
        }
        self.snapshot.operation_id = operation_id;
        true
    }
    fn clear_candidate(&mut self) {
        self.candidate = None;
        self.selected_identity = None;
        self.staged = None;
        self.snapshot.target_version = None;
        self.snapshot.notes = None;
        self.snapshot.total = None;
        self.snapshot.downloaded = 0;
    }
    pub fn load_credential(&mut self, now_unix: u64) -> Result<(), AuthError> {
        if self.local_logout {
            return Err(AuthError::Cancelled);
        }
        let token = self.vault.load(now_unix)?;
        self.releases.clear();
        self.clear_candidate();
        self.token = token;
        self.vault_loaded = true;
        self.snapshot.state = UpdateState::NeverChecked;
        Ok(())
    }
    pub fn configure(&mut self, operation_id: u64, settings: UpdateSettings) {
        if !self.begin_operation(operation_id) {
            return;
        }
        if self.snapshot.settings.channel != settings.channel {
            self.clear_candidate();
            self.snapshot.state = UpdateState::NeverChecked;
        }
        self.snapshot.settings = settings;
    }
    pub fn disconnect(&mut self, operation_id: u64) -> Result<(), AuthError> {
        if !self.begin_operation(operation_id) {
            return Err(AuthError::Cancelled);
        }
        self.cancel_inner();
        self.clear_candidate();
        self.token = None;
        self.local_logout = true;
        self.vault_loaded = true;
        self.releases.clear();
        self.snapshot.last_checked_unix = None;
        self.snapshot.username = None;
        self.snapshot.state = UpdateState::NeverChecked;
        self.vault.clear()
    }
    fn cancel_inner(&mut self) {
        if let Some(mut flow) = self.flow.take() {
            flow.cancel();
        }
        self.snapshot.device_authorization = None;
    }
    pub fn cancel(&mut self, operation_id: u64) {
        if !self.begin_operation(operation_id) {
            return;
        }
        self.cancel_inner();
        self.clear_candidate();
        self.snapshot.state = UpdateState::Cancelled;
    }
    pub fn authorize(
        &mut self,
        operation_id: u64,
        client_id: &str,
        now_s: u64,
        transport: &mut impl DeviceTransport,
    ) -> Result<(), AuthError> {
        if !self.begin_operation(operation_id) {
            return Err(AuthError::Cancelled);
        }
        self.cancel_inner();
        self.clear_candidate();
        self.release_identity()?;
        match DeviceFlow::begin(client_id, now_s, transport) {
            Ok(flow) => {
                self.snapshot.device_authorization = flow.prompt(now_s);
                self.snapshot.state = UpdateState::Authorizing;
                self.flow = Some(flow);
                Ok(())
            }
            Err(error) => {
                self.snapshot.state = if error == AuthError::Network {
                    UpdateState::NetworkError
                } else {
                    UpdateState::AuthRequired
                };
                Err(error)
            }
        }
    }
    fn release_identity(&mut self) -> Result<(), AuthError> {
        self.releases.clear();
        self.snapshot.last_checked_unix = None;
        self.snapshot.username = None;
        self.local_logout = true;
        self.vault_loaded = true;
        if self.token.take().is_some() {
            self.vault.clear()?;
        }
        Ok(())
    }
    pub fn poll_auth(
        &mut self,
        operation_id: u64,
        now_s: u64,
        transport: &mut impl DeviceTransport,
    ) -> Result<(), AuthError> {
        self.poll_auth_guarded(operation_id, now_s, transport, || true)
    }

    pub(crate) fn auth_wait(&self, now_s: u64) -> Option<u64> {
        self.flow.as_ref()?.wait_s(now_s)
    }

    pub(crate) fn poll_auth_guarded(
        &mut self,
        operation_id: u64,
        now_s: u64,
        transport: &mut impl DeviceTransport,
        may_commit: impl Fn() -> bool,
    ) -> Result<(), AuthError> {
        if operation_id != self.snapshot.operation_id || operation_id == 0 {
            return Err(AuthError::Cancelled);
        }
        let flow = self.flow.as_mut().ok_or(AuthError::Cancelled)?;
        match flow.poll(now_s, transport) {
            Ok(AuthPoll::Wait { .. }) => {
                self.snapshot.device_authorization = flow.prompt(now_s);
                Ok(())
            }
            Ok(AuthPoll::Complete(token)) => {
                self.cancel_inner();
                if !may_commit() {
                    return Err(AuthError::Cancelled);
                }
                self.snapshot.state = UpdateState::AuthRequired;
                self.vault.store(&token)?;
                if !may_commit() {
                    let _ = self.vault.clear();
                    return Err(AuthError::Cancelled);
                }
                self.local_logout = false;
                self.vault_loaded = true;
                self.token = Some(token);
                self.snapshot.state = UpdateState::NeverChecked;
                Ok(())
            }
            Err(AuthError::Network) => Err(AuthError::Network), // poll retains backoff.
            Err(error) => {
                self.cancel_inner();
                self.snapshot.state = UpdateState::AuthRequired;
                Err(error)
            }
        }
    }
    pub(crate) fn ensure_credential(
        &mut self,
        client_id: Option<&str>,
        transport: &mut impl DeviceTransport,
        now_unix: u64,
        may_commit: impl Fn() -> bool,
    ) -> Result<(), AuthError> {
        if self.token.is_none() && !self.local_logout && !self.vault_loaded {
            if !may_commit() {
                return Err(AuthError::Cancelled);
            }
            self.load_credential(now_unix)?;
        }
        let Some(token) = self.token.as_ref() else {
            return Ok(());
        };
        if !token.refresh_due(now_unix) {
            return token.bearer(now_unix).map(|_| ());
        }
        let Some(refresh) = token.refresh_value(now_unix) else {
            if token.bearer(now_unix).is_ok() {
                return Ok(());
            }
            let _ = self.release_identity();
            self.clear_candidate();
            self.snapshot.state = UpdateState::NeverChecked;
            return Ok(());
        };
        let Some(client_id) = client_id else {
            if token.bearer(now_unix).is_ok() {
                return Ok(());
            }
            let _ = self.release_identity();
            self.clear_candidate();
            self.snapshot.state = UpdateState::NeverChecked;
            return Ok(());
        };
        if !may_commit() {
            return Err(AuthError::Cancelled);
        }
        let reply = transport.request_refresh(client_id, refresh);
        // Any accepted refresh invalidates the previous pairing. Persist both
        // new strings together; if refresh is expired/rejected, clear the stale
        // token and fall back cleanly to anonymous public releases.
        let token = match reply {
            Ok(token) => token,
            Err(error @ (AuthError::Cancelled | AuthError::Network)) => {
                return Err(error);
            }
            Err(_) => {
                let _ = self.release_identity();
                self.clear_candidate();
                self.snapshot.state = UpdateState::NeverChecked;
                return Ok(());
            }
        };
        self.releases.clear();
        // Keep only the user's target/tag intent, not the old token binding.
        self.candidate = None;
        self.token = None;
        self.local_logout = true;
        if !may_commit() {
            let _ = self.vault.clear();
            return Err(AuthError::Cancelled);
        }
        if let Err(error) = self.vault.store(&token) {
            let _ = self.vault.clear();
            return Err(error);
        }
        if !may_commit() {
            let _ = self.vault.clear();
            return Err(AuthError::Cancelled);
        }
        self.token = Some(token);
        self.local_logout = false;
        self.vault_loaded = true;
        Ok(())
    }

    pub(crate) fn selection(&self) -> Option<ManifestIdentity> {
        self.selected_identity
    }

    pub fn check(
        &mut self,
        operation_id: u64,
        transport: &mut impl ReleaseTransport,
        now_unix: u64,
        current: &Version,
        kind: PackageKind,
    ) -> Result<(), SourceError> {
        if !self.begin_operation(operation_id) {
            return Err(SourceError::Invalid);
        }
        self.cancel_inner();
        self.clear_candidate();
        self.snapshot.state = UpdateState::Checking;
        if self.snapshot.username.is_none()
            && let Some(token) = &self.token
        {
            match self.releases.account_login(transport, token, now_unix) {
                Ok(name) => self.snapshot.username = name,
                Err(error @ (SourceError::AuthRequired | SourceError::Forbidden)) => {
                    self.source_error(error);
                    return Err(error);
                }
                // Metadata/release availability remains independently useful.
                Err(_) => {}
            }
        }
        let token = self.token.as_ref();
        let result = self
            .releases
            .find(
                transport,
                token,
                now_unix,
                current,
                self.snapshot.settings.channel,
            )
            .and_then(|candidate| match candidate {
                Some(candidate) => {
                    let valid = self.releases.prepare(
                        transport,
                        &candidate,
                        token,
                        now_unix,
                        current,
                        self.snapshot.settings.channel,
                        kind,
                    )?;
                    Ok(Some((candidate, valid.identity())))
                }
                None => Ok(None),
            });
        match result {
            Ok(candidate) => {
                self.snapshot.last_checked_unix = Some(now_unix);
                self.snapshot.target_version = candidate
                    .as_ref()
                    .map(|(r, _)| r.tag().trim_start_matches('v').to_owned());
                self.snapshot.state = if candidate.is_some() {
                    UpdateState::Available
                } else {
                    UpdateState::UpToDate
                };
                if let Some((candidate, identity)) = candidate {
                    self.candidate = Some(candidate);
                    self.selected_identity = Some(identity);
                }
                Ok(())
            }
            Err(error) => {
                self.source_error(error);
                Err(error)
            }
        }
    }

    pub fn download(
        &mut self,
        operation_id: u64,
        transport: &mut impl ReleaseTransport,
        now_unix: u64,
        current: &Version,
        kind: PackageKind,
        base: &Path,
        budget: (u64, u64),
        mut progress: impl FnMut(u64, u64) -> bool,
    ) -> Result<(), SessionDownloadError> {
        if !self.begin_operation(operation_id) {
            return Err(SessionDownloadError::Source(SourceError::Invalid));
        }
        self.staged = None;
        self.snapshot.downloaded = 0;
        self.snapshot.total = None;
        self.snapshot.state = UpdateState::Verifying;
        let result = (|| {
            let token = self.token.as_ref();
            let candidate = self.candidate.as_ref().ok_or(SourceError::WrongRelease)?;
            let package = self.releases.prepare(
                transport,
                candidate,
                token,
                now_unix,
                current,
                self.snapshot.settings.channel,
                kind,
            )?;
            if self.selected_identity != Some(package.identity()) {
                return Err(SourceError::ReleaseChanged);
            }
            self.releases
                .stream_package(transport, package, token, now_unix)
        })();
        let (manifest, reader) = match result {
            Ok(pair) => pair,
            Err(error) => {
                self.source_error(error);
                return Err(SessionDownloadError::Source(error));
            }
        };
        self.snapshot.state = UpdateState::Downloading;
        self.snapshot.total = Some(manifest.size());
        match stage_package(manifest, reader, base, budget.0, budget.1, |sent, total| {
            self.snapshot.downloaded = sent;
            progress(sent, total)
        }) {
            Ok(staged) => {
                self.staged = Some(staged);
                self.snapshot.state = UpdateState::Ready;
                Ok(())
            }
            Err(error) => {
                self.snapshot.state = match error {
                    UpdateError::Cancelled => UpdateState::Cancelled,
                    UpdateError::NoSpace => UpdateState::NoSpace,
                    UpdateError::Interrupted => UpdateState::NetworkError,
                    _ => UpdateState::SignatureError,
                };
                Err(SessionDownloadError::Stage(error))
            }
        }
    }

    pub fn install(
        &mut self,
        operation_id: u64,
        backend: &mut impl ApplyBackend,
    ) -> Option<ApplyResult> {
        self.install_inner(operation_id, |stage| stage.apply(backend))
    }

    pub fn install_with(
        &mut self,
        operation_id: u64,
        applier: &mut dyn crate::UpdateApplier,
    ) -> Option<ApplyResult> {
        self.install_inner(operation_id, |stage| applier.apply_staged(stage))
    }

    fn install_inner(
        &mut self,
        operation_id: u64,
        run: impl FnOnce(&mut StagedPackage) -> ApplyResult,
    ) -> Option<ApplyResult> {
        if !self.begin_operation(operation_id)
            || !matches!(
                self.snapshot.state,
                UpdateState::Ready | UpdateState::DeferredVpn
            )
        {
            return None;
        }
        let stage = self.staged.as_mut()?;
        self.snapshot.state = UpdateState::Installing;
        let result = run(stage);
        let retain_stage = matches!(
            result,
            ApplyResult::Deferred(_)
                | ApplyResult::FailedBeforeReplacement(crate::HelperError::UacRejected)
        );
        self.snapshot.state = match result {
            ApplyResult::Deferred(Gate::DeferVpn) => UpdateState::DeferredVpn,
            ApplyResult::Deferred(Gate::DeferBusy) => UpdateState::Ready,
            ApplyResult::Deferred(Gate::NoSpace) => UpdateState::NoSpace,
            ApplyResult::FailedBeforeReplacement(crate::HelperError::UacRejected) => {
                self.snapshot.notes =
                    Some("Administrator confirmation was cancelled. No files were changed.".into());
                UpdateState::Ready
            }
            ApplyResult::Installed => UpdateState::Installed,
            ApplyResult::RolledBack => UpdateState::RolledBack,
            _ => UpdateState::Unavailable,
        };
        if !retain_stage {
            self.staged = None;
        }
        Some(result)
    }

    fn source_error(&mut self, error: SourceError) {
        self.snapshot.state = match error {
            SourceError::ReleaseChanged => {
                self.clear_candidate();
                self.snapshot.notes =
                    Some("The release changed; check the new package before downloading.".into());
                UpdateState::NeverChecked
            }
            SourceError::AuthRequired | SourceError::Forbidden => {
                self.clear_candidate();
                self.releases.clear();
                if self.token.take().is_some() {
                    self.local_logout = true;
                    self.vault_loaded = true;
                    // Do not recover a revoked bearer on the next launch. A
                    // protected-store failure does not reactivate this session.
                    let _ = self.vault.clear();
                }
                self.snapshot.username = None;
                UpdateState::AuthRequired
            }
            SourceError::Untrusted
            | SourceError::BadRedirect
            | SourceError::Invalid
            | SourceError::WrongRelease => UpdateState::SignatureError,
            _ => UpdateState::NetworkError,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionDownloadError {
    Source(SourceError),
    Stage(UpdateError),
}
