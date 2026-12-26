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
    bearers: Vec<Option<String>>,
    result: Option<SourceError>,
    redirect: Option<String>,
    redirects: usize,
}
impl ReleaseTransport for GitHub {
    fn list(
        &mut self,
        page: u32,
        etag: Option<&str>,
        bearer: Option<&str>,
        cap: usize,
    ) -> Result<CatalogReply, SourceError> {
        assert_eq!(page, 1);
        assert!(cap >= 4096);
        self.etags.push(etag.map(str::to_owned));
        self.bearers.push(bearer.map(str::to_owned));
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
    fn get_asset(&mut self, id: u64, _bearer: Option<&str>) -> Result<AssetReply, SourceError> {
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
        .find(&mut github, Some(&token), 10, &rc1(), Channel::Prerelease)
        .unwrap()
        .unwrap();
    assert_eq!(first.id(), 11);
    assert!(
        c.find(&mut github, Some(&token), 11, &rc1(), Channel::Prerelease)
            .unwrap()
            .is_some()
    );
    assert!(matches!(
        c.prepare(
            &mut github,
            &first,
            Some(&other),
            11,
            &rc1(),
            Channel::Prerelease,
            PackageKind::Msi
        ),
        Err(SourceError::AuthRequired)
    ));
    let second = c
        .find(&mut github, Some(&other), 11, &rc1(), Channel::Prerelease)
        .unwrap()
        .unwrap();
    assert_eq!(github.etags, [None, Some("\"etag\"".into()), None]);
    assert!(matches!(
        c.prepare(
            &mut github,
            &second,
            Some(&other),
            11,
            &rc1(),
            Channel::Prerelease,
            PackageKind::Msi
        ),
        Err(SourceError::Untrusted)
    ));
    github.result = Some(SourceError::AuthRequired);
    assert!(
        c.find(&mut github, Some(&other), 12, &rc1(), Channel::Prerelease)
            .is_err()
    );
    assert!(matches!(
        c.prepare(
            &mut github,
            &second,
            Some(&other),
            12,
            &rc1(),
            Channel::Prerelease,
            PackageKind::Msi
        ),
        Err(SourceError::AuthRequired)
    ));
}
#[test]
fn switching_between_anonymous_and_authenticated_clears_etags_and_isolates_binding() {
    let token = AccessToken::from_response("synthetic_1".into(), 100).unwrap();
    let mut github = GitHub::default();
    let mut c = ReleaseClient::default();

    let anon = c
        .find(&mut github, None, 10, &rc1(), Channel::Prerelease)
        .unwrap()
        .unwrap();
    assert!(
        c.find(&mut github, None, 11, &rc1(), Channel::Prerelease)
            .unwrap()
            .is_some()
    );
    assert!(matches!(
        c.prepare(
            &mut github,
            &anon,
            Some(&token),
            11,
            &rc1(),
            Channel::Prerelease,
            PackageKind::Msi
        ),
        Err(SourceError::AuthRequired)
    ));

    let authed = c
        .find(&mut github, Some(&token), 12, &rc1(), Channel::Prerelease)
        .unwrap()
        .unwrap();
    assert!(matches!(
        c.prepare(
            &mut github,
            &authed,
            None,
            12,
            &rc1(),
            Channel::Prerelease,
            PackageKind::Msi
        ),
        Err(SourceError::AuthRequired)
    ));
    assert!(
        c.find(&mut github, Some(&token), 13, &rc1(), Channel::Prerelease)
            .unwrap()
            .is_some()
    );

    let anon_again = c
        .find(&mut github, None, 14, &rc1(), Channel::Prerelease)
        .unwrap()
        .unwrap();
    assert_eq!(anon_again.id(), 11);
    assert_eq!(
        github.etags,
        [
            None,
            Some("\"etag\"".into()),
            None,
            Some("\"etag\"".into()),
            None,
        ]
    );
    assert_eq!(
        github.bearers,
        [
            None,
            None,
            Some("synthetic_1".into()),
            Some("synthetic_1".into()),
            None,
        ]
    );
}
#[test]
fn redirects_outside_pin_rejected_before_fetch() {
    let token = AccessToken::from_response("synthetic".into(), 50).unwrap();
    let mut github = GitHub::default();
    let mut c = ReleaseClient::default();
    let candidate = c
        .find(&mut github, Some(&token), 1, &rc1(), Channel::Prerelease)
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
                Some(&token),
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
            Some(&token),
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

#[derive(Default)]
struct MemoryVault {
    saved: Option<AccessToken>,
    loads: usize,
    clears: usize,
}
impl TokenVault for MemoryVault {
    fn store(&mut self, _: &AccessToken) -> Result<(), AuthError> {
        Ok(())
    }
    fn load(&mut self, _: u64) -> Result<Option<AccessToken>, AuthError> {
        self.loads += 1;
        Ok(self.saved.take())
    }
    fn clear(&mut self) -> Result<(), AuthError> {
        self.clears += 1;
        self.saved = None;
        Ok(())
    }
}

struct SignedPublicGitHub {
    manifest_raw: Vec<u8>,
    manifest_sig: Vec<u8>,
    package_bytes: Vec<u8>,
    list_error: Option<SourceError>,
}

impl SignedPublicGitHub {
    fn new(version_str: &str, release_id: u64, key_seed: u8) -> (Self, [u8; 32]) {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use serde_json::json;

        let pair = Ed25519KeyPair::from_seed_unchecked(&[key_seed; 32]).unwrap();
        let pubkey: [u8; 32] = pair.public_key().as_ref().try_into().unwrap();
        let msi = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1fixture";
        let zip = super::tests::ZIP;
        let sha = |b: &[u8]| -> String {
            ring::digest::digest(&ring::digest::SHA256, b)
                .as_ref()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect()
        };
        let manifest_json = json!({
            "schema": 1,
            "key_id": "test-v1",
            "repository": "scarexx/yokaze",
            "release_id": release_id,
            "version": version_str,
            "channel": "prerelease",
            "platform": "windows",
            "arch": "x64",
            "min_version": "0.2.0-rc.1",
            "compatibility": {
                "client": version_str,
                "service": version_str,
                "ipc": 1
            },
            "packages": [
                {
                    "kind": "msi",
                    "name": format!("yokaze-{version_str}-windows-x64.msi"),
                    "size": msi.len(),
                    "sha256": sha(msi)
                },
                {
                    "kind": "portable",
                    "name": format!("yokaze-{version_str}-windows-x64-portable.zip"),
                    "size": zip.len(),
                    "sha256": sha(zip)
                }
            ]
        });
        let manifest_raw = serde_json::to_vec(&manifest_json).unwrap();
        let manifest_sig = pair.sign(&manifest_raw).as_ref().to_vec();
        (
            Self {
                manifest_raw,
                manifest_sig,
                package_bytes: zip.to_vec(),
                list_error: None,
            },
            pubkey,
        )
    }
}

impl ReleaseTransport for SignedPublicGitHub {
    fn account_login(&mut self, _: &str) -> Result<Option<String>, SourceError> {
        panic!("account_login must not be called in anonymous mode")
    }
    fn list(
        &mut self,
        page: u32,
        _etag: Option<&str>,
        bearer: Option<&str>,
        _cap: usize,
    ) -> Result<CatalogReply, SourceError> {
        assert_eq!(page, 1);
        assert!(bearer.is_none(), "expected anonymous public request");
        if let Some(err) = self.list_error {
            return Err(err);
        }
        let body = serde_json::json!([{
            "id": 11,
            "tag_name": "v0.2.0-rc.2",
            "draft": false,
            "prerelease": true,
            "assets": [
                {"id": 21, "state": "uploaded", "size": self.manifest_raw.len(), "name": "update-manifest.json"},
                {"id": 22, "state": "uploaded", "size": self.manifest_sig.len(), "name": "update-manifest.sig"},
                {"id": 23, "state": "uploaded", "size": self.package_bytes.len(), "name": "yokaze-0.2.0-rc.2-windows-x64-portable.zip"}
            ]
        }])
        .to_string()
        .into_bytes();
        Ok(CatalogReply::Json {
            body,
            etag: Some("\"anon-etag\"".into()),
            more: false,
        })
    }
    fn get_asset(&mut self, id: u64, bearer: Option<&str>) -> Result<AssetReply, SourceError> {
        assert!(bearer.is_none(), "expected anonymous asset request");
        match id {
            21 => Ok(AssetReply::Body(Box::new(Cursor::new(
                self.manifest_raw.clone(),
            )))),
            22 => Ok(AssetReply::Body(Box::new(Cursor::new(
                self.manifest_sig.clone(),
            )))),
            23 => Ok(AssetReply::Redirect(
                "https://release-assets.githubusercontent.com/public-zip".into(),
            )),
            _ => Err(SourceError::WrongRelease),
        }
    }
    fn get_anonymous(&mut self, url: &url::Url) -> Result<Box<dyn Read + Send>, SourceError> {
        assert_eq!(url.host_str(), Some("release-assets.githubusercontent.com"));
        Ok(Box::new(Cursor::new(self.package_bytes.clone())))
    }
}

struct RefreshDevice {
    reply: Option<Result<AccessToken, AuthError>>,
}
impl DeviceTransport for RefreshDevice {
    fn request_code(&mut self, _: &str) -> Result<DeviceCodeReply, AuthError> {
        panic!("unexpected request_code")
    }
    fn request_token(&mut self, _: &str, _: &str) -> Result<TokenReply, AuthError> {
        panic!("unexpected request_token")
    }
    fn request_refresh(&mut self, _: &str, _: &str) -> Result<AccessToken, AuthError> {
        self.reply.take().unwrap()
    }
}

#[test]
fn anonymous_check_ed25519_verify_download_and_stage_without_token() {
    let (mut github, pubkey) = SignedPublicGitHub::new("0.2.0-rc.2", 11, 7);
    let mut session = UpdateSession::new(MemoryVault::default(), UpdateSettings::default());
    session.set_test_keys(vec![("test-v1", pubkey)]);

    session.load_credential(100).unwrap();
    let initial = session.snapshot();
    assert_eq!(initial.state, UpdateState::NeverChecked);
    assert!(initial.actions.check);
    assert!(!initial.actions.download);
    assert_eq!(initial.username, None);

    let mut device = RefreshDevice { reply: None };
    session
        .ensure_credential(None, &mut device, 100, || true)
        .unwrap();

    session
        .check(1, &mut github, 100, &rc1(), PackageKind::Portable)
        .unwrap();
    let avail = session.snapshot();
    assert_eq!(avail.state, UpdateState::Available);
    assert_eq!(avail.target_version.as_deref(), Some("0.2.0-rc.2"));
    assert_eq!(avail.username, None);
    assert!(avail.actions.check);
    assert!(avail.actions.download);

    let dir = tempfile::tempdir().unwrap();
    let mut seen_bytes = Vec::new();
    session
        .download(
            2,
            &mut github,
            101,
            &rc1(),
            PackageKind::Portable,
            dir.path(),
            (4096, 0),
            |n, _| {
                seen_bytes.push(n);
                true
            },
        )
        .unwrap();
    let ready = session.snapshot();
    assert_eq!(ready.state, UpdateState::Ready);
    assert_eq!(ready.username, None);
    assert!(ready.actions.install);
    assert!(!ready.actions.download);
    assert_eq!(ready.downloaded, super::tests::ZIP.len() as u64);
    assert_eq!(ready.total, Some(super::tests::ZIP.len() as u64));
    assert!(!seen_bytes.is_empty());

    let mut defer_backend = Installer::new(ApplyOutcome::Confirmed);
    defer_backend.link = [LinkState::Active].into();
    assert_eq!(
        session.install(3, &mut defer_backend),
        Some(ApplyResult::Deferred(Gate::DeferVpn))
    );
    let deferred = session.snapshot();
    assert_eq!(deferred.state, UpdateState::DeferredVpn);
    assert!(deferred.actions.install);
    assert!(!deferred.actions.download);

    let mut backend = Installer::new(ApplyOutcome::Confirmed);
    assert_eq!(
        session.install(4, &mut backend),
        Some(ApplyResult::Installed)
    );
    let installed = session.snapshot();
    assert_eq!(installed.state, UpdateState::Installed);
    assert!(!installed.actions.download);
    assert!(!installed.actions.install);
}

#[test]
fn anonymous_auth_required_error_transitions_to_auth_required() {
    let (mut github, pubkey) = SignedPublicGitHub::new("0.2.0-rc.2", 11, 7);
    github.list_error = Some(SourceError::AuthRequired);
    let mut session = UpdateSession::new(MemoryVault::default(), UpdateSettings::default());
    session.set_test_keys(vec![("test-v1", pubkey)]);

    let err = session
        .check(1, &mut github, 100, &rc1(), PackageKind::Portable)
        .unwrap_err();
    assert_eq!(err, SourceError::AuthRequired);
    let snap = session.snapshot();
    assert_eq!(snap.state, UpdateState::AuthRequired);
    assert_eq!(snap.username, None);
    assert!(!snap.actions.download);
    assert!(snap.actions.check);
}

#[test]
fn disconnect_channel_change_and_expired_refresh_fall_back_to_anonymous() {
    let expired = AccessToken::from_response("expired_tok".into(), 50)
        .unwrap()
        .with_refresh("stale_refresh".into(), 200)
        .unwrap();
    let vault = MemoryVault {
        saved: Some(expired),
        ..Default::default()
    };
    let mut session = UpdateSession::new(vault, UpdateSettings::default());

    // Network error during refresh must propagate without clearing the stored token.
    let mut net_fail = RefreshDevice {
        reply: Some(Err(AuthError::Network)),
    };
    assert_eq!(
        session.ensure_credential(Some("app_1"), &mut net_fail, 100, || true),
        Err(AuthError::Network)
    );

    // Expired refresh falls back cleanly to anonymous public releases.
    let mut expired_refresh = RefreshDevice {
        reply: Some(Err(AuthError::Expired)),
    };
    assert_eq!(
        session.ensure_credential(Some("app_1"), &mut expired_refresh, 100, || true),
        Ok(())
    );
    let snap = session.snapshot();
    assert_eq!(snap.state, UpdateState::NeverChecked);
    assert!(snap.actions.check);
    assert!(!snap.actions.disconnect);

    // Channel switch without token keeps NeverChecked (not AuthRequired).
    let mut stable = UpdateSettings::default();
    stable.channel = Channel::Stable;
    session.configure(1, stable);
    assert_eq!(session.snapshot().state, UpdateState::NeverChecked);

    // Explicit disconnect resets to NeverChecked so anonymous public checks still work.
    session.disconnect(2).unwrap();
    let after_disconnect = session.snapshot();
    assert_eq!(after_disconnect.state, UpdateState::NeverChecked);
    assert!(after_disconnect.actions.check);
    assert!(!after_disconnect.actions.disconnect);
}
