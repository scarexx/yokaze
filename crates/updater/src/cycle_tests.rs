use super::*;
use semver::Version;
use std::collections::VecDeque;
use std::io::{Cursor, Read};

struct Device {
    polls: VecDeque<Result<TokenReply, AuthError>>,
    calls: usize,
    uri: &'static str,
}
impl DeviceTransport for Device {
    fn request_code(&mut self, client: &str) -> Result<DeviceCodeReply, AuthError> {
        assert_eq!(client, "example_app");
        Ok(DeviceCodeReply::new(
            "one_device_code".into(),
            "AAAA-BBBB".into(),
            self.uri.into(),
            30,
            5,
        ))
    }
    fn request_token(&mut self, client: &str, code: &str) -> Result<TokenReply, AuthError> {
        assert_eq!(client, "example_app");
        assert_eq!(code, "one_device_code");
        self.calls += 1;
        self.polls.pop_front().unwrap_or(Ok(TokenReply::Pending))
    }
}
#[test]
fn mock_device_interval_slowdown_and_expiry() {
    let mut device = Device {
        calls: 0,
        uri: DEVICE_VERIFY_URI,
        polls: [Ok(TokenReply::Pending), Ok(TokenReply::SlowDown)].into(),
    };
    let mut flow = DeviceFlow::begin("example_app", 100, &mut device).unwrap();
    assert_eq!(
        flow.prompt(100).unwrap().verification_uri,
        DEVICE_VERIFY_URI
    );
    assert!(matches!(
        flow.poll(104, &mut device),
        Ok(AuthPoll::Wait { until_s: 105 })
    ));
    assert_eq!(device.calls, 0);
    assert!(matches!(
        flow.poll(105, &mut device),
        Ok(AuthPoll::Wait { until_s: 110 })
    ));
    assert!(matches!(
        flow.poll(110, &mut device),
        Ok(AuthPoll::Wait { until_s: 120 })
    ));
    assert!(matches!(
        flow.poll(119, &mut device),
        Ok(AuthPoll::Wait { until_s: 120 })
    ));
    assert_eq!(device.calls, 2);
    assert!(matches!(
        flow.poll(130, &mut device),
        Err(AuthError::Expired)
    ));
    assert!(flow.prompt(130).is_none());
}
#[test]
fn mock_device_cancel_untrusted_url_and_token_expiry() {
    let mut device = Device {
        calls: 0,
        polls: VecDeque::new(),
        uri: "https://github.com.invalid/login/device",
    };
    assert!(matches!(
        DeviceFlow::begin("example_app", 10, &mut device),
        Err(AuthError::InvalidResponse)
    ));
    device.uri = DEVICE_VERIFY_URI;
    let mut flow = DeviceFlow::begin("example_app", 10, &mut device).unwrap();
    flow.cancel();
    assert!(matches!(
        flow.poll(20, &mut device),
        Err(AuthError::Cancelled)
    ));
    assert_eq!(device.calls, 0);
    device.polls.push_back(Ok(TokenReply::Complete(
        AccessToken::from_response("synthetic_value".into(), 70).unwrap(),
    )));
    let mut flow = DeviceFlow::begin("example_app", 15, &mut device).unwrap();
    let Ok(AuthPoll::Complete(token)) = flow.poll(20, &mut device) else {
        panic!("missing synthetic token")
    };
    assert!(token.bearer(69).is_ok());
    assert_eq!(token.bearer(70).unwrap_err(), AuthError::Expired);
    assert!(AccessToken::from_response("header\r\nvariable".into(), 70).is_err());
}
#[derive(Default)]
struct GitHub {
    etags: Vec<Option<String>>,
    result: Option<SourceError>,
    redirect: Option<String>,
    redirects: usize,
}
impl ReleaseTransport for GitHub {
    fn list(
        &mut self,
        page: u32,
        etag: Option<&str>,
        _bearer: &str,
        cap: usize,
    ) -> Result<CatalogReply, SourceError> {
        assert_eq!(page, 1);
        assert!(cap >= 4096);
        self.etags.push(etag.map(str::to_owned));
        if let Some(e) = self.result {
            return Err(e);
        }
        if etag.is_some() {
            return Ok(CatalogReply::NotModified);
        }
        let body=br#"[{"id":11,"tag_name":"v0.2.0-rc.2","draft":false,"prerelease":true,"assets":[{"id":21,"state":"uploaded","size":2,"name":"update-manifest.json"},{"id":22,"state":"uploaded","size":64,"name":"update-manifest.sig"}]}]"#.to_vec();
        Ok(CatalogReply::Json {
            body,
            etag: Some("\"etag\"".into()),
            more: false,
        })
    }
    fn get_asset(&mut self, id: u64, _bearer: &str) -> Result<AssetReply, SourceError> {
        if id == 21
            && let Some(redir) = &self.redirect
        {
            return Ok(AssetReply::Redirect(redir.to_owned()));
        }
        Ok(AssetReply::Body(Box::new(Cursor::new(if id == 21 {
            b"{}".to_vec()
        } else {
            vec![0; 64]
        }))))
    }
    fn get_anonymous(&mut self, url: &url::Url) -> Result<Box<dyn Read + Send>, SourceError> {
        assert_eq!(url.host_str(), Some("release-assets.githubusercontent.com"));
        self.redirects += 1;
        Ok(Box::new(Cursor::new(b"{}")))
    }
}
fn rc1() -> Version {
    Version::parse("0.2.0-rc.1").unwrap()
}
#[test]
fn auth_binds_catalog_and_never_grants_trust() {
    let token = AccessToken::from_response("synthetic_1".into(), 100).unwrap();
    let other = AccessToken::from_response("synthetic_2".into(), 100).unwrap();
    let mut github = GitHub::default();
    let mut c = ReleaseClient::default();
    let first = c
        .find(&mut github, &token, 10, &rc1(), Channel::Prerelease)
        .unwrap()
        .unwrap();
    assert_eq!(first.id(), 11);
    assert!(
        c.find(&mut github, &token, 11, &rc1(), Channel::Prerelease)
            .unwrap()
            .is_some()
    );
    assert!(matches!(
        c.prepare(
            &mut github,
            &first,
            &other,
            11,
            &rc1(),
            Channel::Prerelease,
            PackageKind::Msi
        ),
        Err(SourceError::AuthRequired)
    ));
    let second = c
        .find(&mut github, &other, 11, &rc1(), Channel::Prerelease)
        .unwrap()
        .unwrap();
    assert_eq!(github.etags, [None, Some("\"etag\"".into()), None]);
    assert!(matches!(
        c.prepare(
            &mut github,
            &second,
            &other,
            11,
            &rc1(),
            Channel::Prerelease,
            PackageKind::Msi
        ),
        Err(SourceError::Untrusted)
    ));
    github.result = Some(SourceError::AuthRequired);
    assert!(
        c.find(&mut github, &other, 12, &rc1(), Channel::Prerelease)
            .is_err()
    );
    assert!(matches!(
        c.prepare(
            &mut github,
            &second,
            &other,
            12,
            &rc1(),
            Channel::Prerelease,
            PackageKind::Msi
        ),
        Err(SourceError::AuthRequired)
    ));
}
#[test]
fn redirects_outside_pin_rejected_before_fetch() {
    let token = AccessToken::from_response("synthetic".into(), 50).unwrap();
    let mut github = GitHub::default();
    let mut c = ReleaseClient::default();
    let candidate = c
        .find(&mut github, &token, 1, &rc1(), Channel::Prerelease)
        .unwrap()
        .unwrap();
    for host in [
        "https://release-assets.githubusercontent.com.invalid/s",
        "https://victim@release-assets.githubusercontent.com/s",
        "https://release-assets.githubusercontent.com:8443/s",
        "http://release-assets.githubusercontent.com/s",
        "https://release-assets.githubusercontent.com/s#fragment",
    ] {
        github.redirect = Some(host.into());
        assert!(matches!(
            c.prepare(
                &mut github,
                &candidate,
                &token,
                2,
                &rc1(),
                Channel::Prerelease,
                PackageKind::Msi
            ),
            Err(SourceError::BadRedirect)
        ));
    }
    assert_eq!(github.redirects, 0);
    github.redirect = Some("https://release-assets.githubusercontent.com/s".into());
    assert!(matches!(
        c.prepare(
            &mut github,
            &candidate,
            &token,
            2,
            &rc1(),
            Channel::Prerelease,
            PackageKind::Msi
        ),
        Err(SourceError::Untrusted)
    ));
    assert_eq!(github.redirects, 1);
}

struct Installer {
    busy: bool,
    missing: bool,
    link: VecDeque<LinkState>,
    phase: Vec<Checkpoint>,
    result: ApplyOutcome,
    restored: usize,
    replaced: usize,
}
impl Installer {
    fn new(result: ApplyOutcome) -> Self {
        Self {
            result,
            busy: false,
            missing: false,
            link: VecDeque::new(),
            phase: vec![],
            restored: 0,
            replaced: 0,
        }
    }
}
impl ApplyBackend for Installer {
    type InstallLock = ();
    fn acquire_exclusive(&mut self) -> Result<Option<Self::InstallLock>, HelperError> {
        if self.missing {
            return Err(HelperError::NotProvisioned);
        }
        Ok((!self.busy).then_some(()))
    }
    fn link_state(&mut self) -> LinkState {
        self.link
            .pop_front()
            .unwrap_or(LinkState::ConfirmedDisconnected)
    }
    fn installed(&mut self) -> Result<(Version, PackageKind), HelperError> {
        Ok((rc1(), PackageKind::Portable))
    }
    fn available_space(&mut self) -> Result<(u64, u64), HelperError> {
        Ok((1000, 0))
    }
    fn authorize_pre_mutation(&mut self) -> Result<(), HelperError> {
        if self.result == ApplyOutcome::Rejected {
            Err(HelperError::UacRejected)
        } else {
            Ok(())
        }
    }
    fn verify_backup(&mut self, _: &Version) -> Result<(), HelperError> {
        Ok(())
    }
    fn checkpoint(&mut self, c: Checkpoint) -> Result<(), HelperError> {
        self.phase.push(c);
        Ok(())
    }
    fn replace(
        &mut self,
        manifest: &VerifiedManifest,
        v: &Version,
        k: PackageKind,
        data: &mut dyn Read,
    ) -> Result<ConfirmedHealth, HelperError> {
        assert!(!manifest.signed_bytes().0.is_empty());
        self.replaced += 1;
        let mut b = vec![];
        data.read_to_end(&mut b).unwrap();
        assert_eq!(b, super::tests::ZIP);
        assert_eq!(k, PackageKind::Portable);
        Ok(ConfirmedHealth {
            outcome: self.result,
            client: v.clone(),
            service: v.clone(),
            ipc: IPC_VERSION,
        })
    }
    fn restore_verified_backup(&mut self) -> Result<(), HelperError> {
        self.restored += 1;
        Ok(())
    }
}
#[test]
fn staging_cancel_deletes_partials_and_rechecks_before_apply() {
    let dir = tempfile::tempdir().unwrap();
    let err = stage_package(
        super::tests::zip(),
        super::tests::ZIP,
        dir.path(),
        1000,
        0,
        |n, _| n < 4,
    );
    assert!(matches!(err, Err(UpdateError::Cancelled)));
    assert_eq!(dir.path().read_dir().unwrap().count(), 0);
    let mut staged = stage_package(
        super::tests::zip(),
        super::tests::ZIP,
        dir.path(),
        1000,
        0,
        |_, _| true,
    )
    .unwrap();
    let mut state = Installer::new(ApplyOutcome::Confirmed);
    state.link = [LinkState::ConfirmedDisconnected, LinkState::Active].into();
    assert_eq!(
        staged.apply(&mut state),
        ApplyResult::Deferred(Gate::DeferVpn)
    );
    assert_eq!(state.phase, [Checkpoint::BackupVerified]);
    assert_eq!(state.replaced, 0);
    assert_eq!(staged.apply(&mut state), ApplyResult::Installed);
    assert_eq!(state.replaced, 1);
    drop(staged);
    assert_eq!(dir.path().read_dir().unwrap().count(), 0);
}
#[test]
fn helper_busy_no_native_execution_and_verified_restore() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = stage_package(
        super::tests::zip(),
        super::tests::ZIP,
        dir.path(),
        1000,
        0,
        |_, _| true,
    )
    .unwrap();
    let mut backend = Installer::new(ApplyOutcome::Rejected);
    backend.missing = true;
    assert_eq!(s.apply(&mut backend), ApplyResult::VerifiedButUnavailable);
    backend.missing = false;
    backend.busy = true;
    assert_eq!(
        s.apply(&mut backend),
        ApplyResult::Deferred(Gate::DeferBusy)
    );
    backend.busy = false;
    assert_eq!(
        s.apply(&mut backend),
        ApplyResult::FailedBeforeReplacement(HelperError::UacRejected)
    );
    assert_eq!(backend.phase.last(), Some(&Checkpoint::NoMutation));
    assert_eq!((backend.replaced, backend.restored), (0, 0));
    backend.result = ApplyOutcome::Interrupted;
    assert_eq!(s.apply(&mut backend), ApplyResult::RolledBack);
    assert_eq!((backend.replaced, backend.restored), (1, 1));
    assert_eq!(backend.phase.last(), Some(&Checkpoint::Restored));
}
