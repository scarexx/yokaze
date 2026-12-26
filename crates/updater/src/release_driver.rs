use crate::{
    ApplyResult, AssetReply, AuthError, BackgroundPolicy, CatalogReply, DeviceCodeReply,
    DeviceTransport, DriverReply, HelperError, PackageKind, Provisioning, ReleaseTransport,
    SourceError, TokenReply, TokenVault, UpdateActions, UpdateApplier, UpdateCommand, UpdateDriver,
    UpdateSession, UpdateSettings, UpdateSnapshot, UpdateState, Work, WorkControl,
};
use semver::Version;
use std::io;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Current-user app integration must establish ACLs, reject reparse points,
/// and account for its own disk budget before returning a location. This
/// provider is not accepted over IPC or from release metadata. No elevated
/// helper may reuse the user staging path as execution authority.
pub trait ProtectedStaging: Send + 'static {
    fn download_budget(&mut self, kind: PackageKind) -> io::Result<StagingBudget>;
}
pub struct StagingBudget {
    pub verified_private_dir: PathBuf,
    pub free_bytes: u64,
    pub reserve_bytes: u64,
}

/// Explicit opt-in owner provisioning, not a syscfg read by the UI.
pub struct ReleasePortConfig {
    pub settings: UpdateSettings,
    pub background: BackgroundPolicy,
    pub package_kind: PackageKind,
    pub staging: Option<Box<dyn ProtectedStaging>>,
    pub apply: Option<Box<dyn UpdateApplier>>,
}

impl ReleasePortConfig {
    pub fn foreground(package_kind: PackageKind, settings: UpdateSettings) -> Self {
        Self {
            settings,
            package_kind,
            background: BackgroundPolicy::default(),
            staging: None,
            apply: None,
        }
    }
}

pub struct ReleaseDriver<D, T, V> {
    device: D,
    transport: T,
    session: UpdateSession<V>,
    config: ReleasePortConfig,
    version: Version,
    seq: u64,
    clock_start: Instant,
    last_source_error: Option<SourceError>,
    last_auth_error: Option<AuthError>,
    manual_download_required: bool,
    oauth_configured: bool,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl<D: DeviceTransport, T: ReleaseTransport, V: TokenVault> ReleaseDriver<D, T, V> {
    pub fn new(
        device: D,
        transport: T,
        vault: V,
        config: ReleasePortConfig,
    ) -> Result<Self, semver::Error> {
        Ok(Self {
            device,
            transport,
            session: UpdateSession::new(vault, config.settings.clone()),
            config,
            version: Version::parse(env!("CARGO_PKG_VERSION"))?,
            seq: 0,
            clock_start: Instant::now(),
            last_source_error: None,
            last_auth_error: None,
            manual_download_required: false,
            oauth_configured: false,
        })
    }

    #[cfg(test)]
    pub(crate) fn set_test_keys(&mut self, keys: Vec<(&'static str, [u8; 32])>) {
        self.session.set_test_keys(keys);
    }

    fn next_id(&mut self) -> u64 {
        self.seq = self.seq.saturating_add(1);
        self.seq
    }
    fn capture(&self) -> UpdateSnapshot {
        let mut s = self.session.snapshot();
        if s.state != UpdateState::Installing {
            s.actions.check = true;
        }
        if !self.oauth_configured {
            s.actions.connect = false;
        }
        if self.config.staging.is_none() {
            s.actions.download = false;
        }
        if self.config.apply.is_none() {
            s.actions.install = false;
        }
        if self.manual_download_required {
            s.actions.download = false;
            s.actions.install = false;
            s.notes =
                Some("The release changed. Check again before confirming the new download.".into());
        }
        if s.state == UpdateState::Ready && self.config.apply.is_none() {
            s.notes =
                Some("Verified download; installation remains a separate manual action.".into());
        }
        if let Some(error) = self.last_auth_error {
            s.state = match error {
                AuthError::Network => UpdateState::NetworkError,
                AuthError::Cancelled => UpdateState::Cancelled,
                _ => UpdateState::AuthRequired,
            };
            s.actions.check = s.state != UpdateState::Installing;
            s.actions.download = false;
            s.actions.connect = self.oauth_configured && error != AuthError::Cancelled;
        }
        s
    }
    fn check(&mut self, client_id: Option<&str>, control: &WorkControl<'_>) {
        let now = unix_now();
        let mut device = GuardDevice {
            inner: &mut self.device,
            control,
        };
        if let Err(e) = self
            .session
            .ensure_credential(client_id, &mut device, now, || !control.cancelled())
        {
            self.last_auth_error = Some(e);
            return;
        }
        let id = self.next_id();
        let mut releases = GuardReleases {
            inner: &mut self.transport,
            control,
        };
        self.last_source_error = self
            .session
            .check(
                id,
                &mut releases,
                now,
                &self.version,
                self.config.package_kind,
            )
            .err();
    }
    fn download(
        &mut self,
        client_id: Option<&str>,
        control: &WorkControl<'_>,
        publish: &mut dyn FnMut(UpdateSnapshot),
    ) {
        let expected = self.session.selection();
        if expected.is_none() || self.config.staging.is_none() {
            return;
        }
        // Fresh check rebinds the candidate if a refresh rotated the token.
        // Do not silently download a newer release than the submitted intent.
        self.check(client_id, control);
        if self.last_auth_error.is_some() || self.last_source_error.is_some() || control.cancelled()
        {
            return;
        }
        if self.session.selection() != expected {
            self.manual_download_required = true;
            self.last_source_error = Some(SourceError::ReleaseChanged);
            return;
        }
        let Some(staging) = &mut self.config.staging else {
            return;
        };
        let Ok(budget) = staging.download_budget(self.config.package_kind) else {
            self.last_source_error = Some(SourceError::Interrupted);
            return;
        };
        let id = self.next_id();
        let mut template = self.capture();
        template.state = UpdateState::Downloading;
        template.actions = UpdateActions {
            cancel: true,
            ..Default::default()
        };
        let mut transport = GuardReleases {
            inner: &mut self.transport,
            control,
        };
        let result = self.session.download(
            id,
            &mut transport,
            unix_now(),
            &self.version,
            self.config.package_kind,
            &budget.verified_private_dir,
            (budget.free_bytes, budget.reserve_bytes),
            |n, total| {
                if control.cancelled() {
                    return false;
                }
                let mut progress = template.clone();
                progress.downloaded = n;
                progress.total = Some(total);
                publish(progress);
                true
            },
        );
        if let Err(crate::SessionDownloadError::Source(e)) = result {
            if e == SourceError::ReleaseChanged {
                self.manual_download_required = true;
            }
            self.last_source_error = Some(e);
        } else if result.is_ok() {
            self.manual_download_required = false;
        }
    }
}

impl<
    D: DeviceTransport + Send + 'static,
    T: ReleaseTransport + Send + 'static,
    V: TokenVault + Send + 'static,
> UpdateDriver for ReleaseDriver<D, T, V>
{
    fn execute(
        &mut self,
        provision: &Provisioning,
        work: Work,
        control: &WorkControl<'_>,
        publish: &mut dyn FnMut(UpdateSnapshot),
    ) -> DriverReply {
        self.oauth_configured = provision.client_id().is_some();
        if control.cancelled() {
            return DriverReply {
                snapshot: self.capture(),
                auth_poll_after: None,
                check_after: None,
            };
        }
        self.last_source_error = None;
        self.last_auth_error = None;
        let now_s = self.clock_start.elapsed().as_secs();
        match work {
            Work::Foreground(UpdateCommand::Connect) => {
                if let Some(client_id) = provision.client_id() {
                    let id = self.next_id();
                    self.last_auth_error = self
                        .session
                        .authorize(
                            id,
                            client_id,
                            now_s,
                            &mut GuardDevice {
                                inner: &mut self.device,
                                control,
                            },
                        )
                        .err();
                } else {
                    self.last_auth_error = Some(AuthError::NotConfigured);
                }
            }
            Work::AuthorizationPoll => {
                let id = self.session.snapshot().operation_id;
                let result = self.session.poll_auth_guarded(
                    id,
                    now_s,
                    &mut GuardDevice {
                        inner: &mut self.device,
                        control,
                    },
                    || !control.cancelled(),
                );
                // Temporary transport failure leaves the challenge valid and its own backoff.
                self.last_auth_error = result.err().filter(|e| *e != AuthError::Network);
            }
            Work::Foreground(UpdateCommand::Configure(settings)) => {
                let id = self.next_id();
                self.session.configure(id, settings);
            }
            Work::Foreground(UpdateCommand::Cancel) => {
                let id = self.next_id();
                self.session.cancel(id);
            }
            Work::Foreground(UpdateCommand::Disconnect) => {
                let id = self.next_id();
                self.last_auth_error = self.session.disconnect(id).err();
            }
            Work::Foreground(UpdateCommand::Check) => {
                self.check(provision.client_id(), control);
                if self.last_auth_error.is_none()
                    && self.last_source_error.is_none()
                    && self.session.selection().is_some()
                    && !control.cancelled()
                {
                    self.manual_download_required = false;
                }
            }
            Work::BackgroundCheck => {
                let previous = self.session.selection();
                self.check(provision.client_id(), control);
                if !control.cancelled()
                    && previous.is_some()
                    && self.session.selection() != previous
                {
                    self.manual_download_required = true;
                }
            }
            Work::Foreground(UpdateCommand::Download) if !self.manual_download_required => {
                self.download(provision.client_id(), control, publish)
            }
            Work::Foreground(UpdateCommand::Download) => {}
            Work::BackgroundDownload if !self.manual_download_required => {
                self.download(provision.client_id(), control, publish)
            }
            Work::BackgroundDownload => {}
            Work::Foreground(UpdateCommand::Install) if !self.manual_download_required => {
                if self.config.apply.is_some() {
                    let mut installing = self.capture();
                    installing.state = UpdateState::Installing;
                    installing.actions = UpdateActions::default();
                    publish(installing);
                    let id = self.next_id();
                    if let Some(applier) = self.config.apply.as_mut()
                        && let Some(result) = self.session.install_with(id, applier.as_mut())
                        && matches!(
                            result,
                            ApplyResult::ManualRecovery
                                | ApplyResult::FailedBeforeReplacement(HelperError::Journal)
                        )
                    {
                        self.last_source_error = None;
                    }
                }
            }
            Work::Foreground(UpdateCommand::Install) => {}
        }
        let mut snapshot = self.capture();
        if matches!(self.last_source_error, Some(SourceError::Interrupted)) {
            snapshot.state = UpdateState::NetworkError;
        }
        let check_after = if let Some(SourceError::RateLimited(delay)) = self.last_source_error {
            Some(Duration::from_secs(delay.max(60)))
        } else {
            None
        };
        DriverReply {
            snapshot,
            auth_poll_after: self.session.auth_wait(now_s).map(Duration::from_secs),
            check_after,
        }
    }
    fn shutdown(&mut self) {
        let id = self.next_id();
        self.session.cancel(id);
        // Keep the user credential (normal app close is not logout).
    }
}

struct GuardDevice<'a, 'b, D> {
    inner: &'a mut D,
    control: &'a WorkControl<'b>,
}
impl<D: DeviceTransport> DeviceTransport for GuardDevice<'_, '_, D> {
    fn request_code(&mut self, client_id: &str) -> Result<DeviceCodeReply, AuthError> {
        if self.control.cancelled() {
            return Err(AuthError::Cancelled);
        }
        self.inner.request_code(client_id)
    }
    fn request_token(&mut self, client_id: &str, code: &str) -> Result<TokenReply, AuthError> {
        if self.control.cancelled() {
            return Err(AuthError::Cancelled);
        }
        self.inner.request_token(client_id, code)
    }
    fn request_refresh(
        &mut self,
        client_id: &str,
        refresh: &str,
    ) -> Result<crate::AccessToken, AuthError> {
        if self.control.cancelled() {
            return Err(AuthError::Cancelled);
        }
        self.inner.request_refresh(client_id, refresh)
    }
}
struct GuardReleases<'a, 'b, T> {
    inner: &'a mut T,
    control: &'a WorkControl<'b>,
}
impl<T: ReleaseTransport> ReleaseTransport for GuardReleases<'_, '_, T> {
    fn account_login(&mut self, bearer: &str) -> Result<Option<String>, SourceError> {
        if self.control.cancelled() {
            return Err(SourceError::Interrupted);
        }
        let reply = self.inner.account_login(bearer);
        if self.control.cancelled() {
            return Err(SourceError::Interrupted);
        }
        reply
    }
    fn list(
        &mut self,
        page: u32,
        etag: Option<&str>,
        bearer: Option<&str>,
        limit: usize,
    ) -> Result<CatalogReply, SourceError> {
        if self.control.cancelled() {
            return Err(SourceError::Interrupted);
        }
        let reply = self.inner.list(page, etag, bearer, limit);
        if self.control.cancelled() {
            return Err(SourceError::Interrupted);
        }
        reply
    }
    fn get_asset(&mut self, id: u64, bearer: Option<&str>) -> Result<AssetReply, SourceError> {
        if self.control.cancelled() {
            return Err(SourceError::Interrupted);
        }
        let reply = self.inner.get_asset(id, bearer);
        if self.control.cancelled() {
            return Err(SourceError::Interrupted);
        }
        reply
    }
    fn get_anonymous(
        &mut self,
        url: &url::Url,
    ) -> Result<Box<dyn std::io::Read + Send>, SourceError> {
        if self.control.cancelled() {
            return Err(SourceError::Interrupted);
        }
        let reply = self.inner.get_anonymous(url);
        if self.control.cancelled() {
            return Err(SourceError::Interrupted);
        }
        reply
    }
}
