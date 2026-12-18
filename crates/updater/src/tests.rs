use super::*;
use crate::manifest::verify_pinned;
use ring::signature::{Ed25519KeyPair, KeyPair};
use semver::Version;
use serde_json::{Value, json};

const MSI: &[u8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1fixture";
pub(crate) const ZIP: &[u8] = b"PK\x03\x04fixture";
fn version(n: u32) -> Version {
    Version::parse(&format!("0.2.0-rc.{n}")).unwrap()
}
fn release(n: u32) -> Release {
    Release {
        id: n as u64,
        tag: format!("v{}", version(n)),
        draft: false,
        prerelease: true,
    }
}
fn hash(data: &[u8]) -> String {
    ring::digest::digest(&ring::digest::SHA256, data)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}
fn data(n: u32) -> Value {
    let v = version(n).to_string();
    json!({
        "schema":1,"key_id":"test-v1","repository":"scarexx/yokaze","release_id":n,"version":v,
        "channel":"prerelease","platform":"windows","arch":"x64","min_version":"0.2.0-rc.1",
        "compatibility":{"client":v,"service":v,"ipc":1},
        "packages":[{"kind":"msi","name":format!("yokaze-{v}-windows-x64.msi"),"size":MSI.len(),"sha256":hash(MSI)},
        {"kind":"portable","name":format!("yokaze-{v}-windows-x64-portable.zip"),"size":ZIP.len(),"sha256":hash(ZIP)}]
    })
}
// Deterministic unit-test key only. Never linked into the library in production.
fn key(n: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[n; 32]).unwrap()
}
fn pin(n: u8) -> [u8; 32] {
    key(n).public_key().as_ref().try_into().unwrap()
}
fn validated(value: Value, n: u32, kind: PackageKind) -> Result<VerifiedManifest, UpdateError> {
    let raw = serde_json::to_vec(&value).unwrap();
    verify_pinned(
        &raw,
        key(1).sign(&raw).as_ref(),
        &release(n),
        &version(n - 1),
        Channel::Prerelease,
        kind,
        &[("old-v0", pin(0)), ("test-v1", pin(1))],
    )
}
pub(crate) fn zip() -> VerifiedManifest {
    validated(data(2), 2, PackageKind::Portable).unwrap()
}
fn checked() -> VerifiedStream {
    zip().verify_stream(ZIP, |_, _| true).unwrap()
}

#[test]
fn selects_rc_and_stable_without_downgrade_or_drafts() {
    let list = [
        release(2),
        release(10),
        Release {
            draft: true,
            ..release(11)
        },
        release(1),
    ];
    assert_eq!(
        newest(&list, &version(1), Channel::Prerelease).unwrap().id,
        10
    );
    assert!(newest(&list, &version(1), Channel::Stable).is_none());
    assert!(newest(&list, &version(10), Channel::Prerelease).is_none());
    let stable = Release {
        id: 12,
        tag: "v0.2.0".into(),
        prerelease: false,
        draft: false,
    };
    assert!(eligible(&stable, &version(10), Channel::Prerelease).is_some());
    assert!(eligible(&release(10), &Version::new(0, 2, 0), Channel::Prerelease).is_none());
    assert!(
        eligible(
            &Release {
                prerelease: false,
                ..release(2)
            },
            &version(1),
            Channel::Stable
        )
        .is_none()
    );
}
#[test]
fn rc1_to_rc2_msi_and_portable_metadata_only() {
    let msi = validated(data(2), 2, PackageKind::Msi).unwrap();
    assert!(msi.file_name().ends_with(".msi"));
    assert_eq!(msi.release_id(), 2);
    assert!(msi.verify_stream(MSI, |_, _| true).is_ok());
    let portable = checked();
    assert_eq!(
        portable.assess(
            LinkState::ConfirmedDisconnected,
            false,
            1000,
            10,
            PackageKind::Msi
        ),
        Gate::WrongKind
    );
}
#[test]
fn next_rc_still_needs_trusted_helper() {
    let p = validated(data(3), 3, PackageKind::Portable).unwrap();
    assert_eq!(p.version(), &version(3));
    let stream = p.verify_stream(ZIP, |_, _| true).unwrap();
    assert_eq!(
        stream.assess(
            LinkState::ConfirmedDisconnected,
            false,
            1000,
            10,
            PackageKind::Portable
        ),
        Gate::NeedTrustedHelper
    );
}
#[test]
fn unsigned_tampered_revoked_and_rotated_keys() {
    let mut raw = serde_json::to_vec(&data(2)).unwrap();
    let sig = key(1).sign(&raw);
    assert_eq!(
        verify_manifest(
            &raw,
            sig.as_ref(),
            &release(2),
            &version(1),
            Channel::Prerelease,
            PackageKind::Msi
        )
        .unwrap_err(),
        UpdateError::NoTrustedKeys
    );
    let verify = |bytes: &[u8], sig: &[u8], pins: &[(&str, [u8; 32])]| {
        verify_pinned(
            bytes,
            sig,
            &release(2),
            &version(1),
            Channel::Prerelease,
            PackageKind::Msi,
            pins,
        )
    };
    let good = [("test-v1", pin(1))];
    assert!(verify(&raw, sig.as_ref(), &good).is_ok());
    assert!(verify(&raw, sig.as_ref(), &[("test-v1", pin(2))]).is_err());
    assert!(verify(&raw, sig.as_ref(), &[("alternate", pin(1))]).is_err());
    assert!(verify(&raw, &[], &good).is_err());
    raw.push(b' ');
    assert_eq!(
        verify(&raw, sig.as_ref(), &good).unwrap_err(),
        UpdateError::BadSignature
    );
}
#[test]
fn signed_but_mismatched_metadata_is_rejected() {
    for (field, val) in [
        ("/release_id", json!(6)),
        ("/schema", json!(2)),
        ("/repository", json!("other")),
        ("/platform", json!("other")),
        ("/arch", json!("arm64")),
        ("/min_version", json!("0.3.0")),
        ("/compatibility/ipc", json!(9)),
        ("/compatibility/service", json!("0.2.0-rc.1")),
        ("/packages/1/kind", json!("msi")),
        ("/packages/0/size", json!(MAX_PACKAGE_BYTES + 1)),
        ("/packages/1/name", json!("../other.zip")),
        ("/packages/0/sha256", json!("bad")),
        ("/channel", json!("stable")),
    ] {
        let mut d = data(2);
        *d.pointer_mut(field).unwrap() = val;
        assert!(validated(d, 2, PackageKind::Portable).is_err(), "{field}");
    }
    let mut d = data(2);
    d["command"] = json!("not permitted");
    assert!(validated(d, 2, PackageKind::Portable).is_err());
}
#[test]
fn stream_truncated_corrupt_wrong_magic_oversized_cancelled() {
    for (bytes, error) in [
        (&ZIP[..4], UpdateError::WrongSize),
        (&b"PK\x03\x04changed"[..], UpdateError::BadDigest),
        (&b"PK\x03\x04too-long"[..], UpdateError::TooLarge),
    ] {
        assert_eq!(zip().verify_stream(bytes, |_, _| true).unwrap_err(), error);
    }
    assert_eq!(
        zip().verify_stream(ZIP, |_, _| false).unwrap_err(),
        UpdateError::Cancelled
    );
    let mut d = data(2);
    let bogus = b"not-archive";
    d["packages"][1]["sha256"] = json!(hash(bogus));
    let manifest = validated(d, 2, PackageKind::Portable).unwrap();
    assert_eq!(
        manifest.verify_stream(&bogus[..], |_, _| true).unwrap_err(),
        UpdateError::BadFormat
    );
}
#[test]
fn interrupted_and_fragmented_input() {
    struct Broken;
    impl std::io::Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::UnexpectedEof.into())
        }
    }
    assert_eq!(
        zip().verify_stream(Broken, |_, _| true).unwrap_err(),
        UpdateError::Interrupted
    );
    use std::io::Read;
    let mut counts = vec![];
    zip()
        .verify_stream(ZIP[..1].chain(&ZIP[1..]), |n, total| {
            counts.push(n);
            n <= total
        })
        .unwrap();
    assert_eq!(counts, [0, 1, ZIP.len() as u64]);
}
#[test]
fn active_recovery_unknown_busy_and_disk_constraints_defer() {
    let s = checked();
    for state in [
        LinkState::Unknown,
        LinkState::Active,
        LinkState::RecoveryPending,
    ] {
        assert_eq!(
            s.assess(state, false, 1000, 0, PackageKind::Portable),
            Gate::DeferVpn
        );
    }
    assert_eq!(
        s.assess(
            LinkState::ConfirmedDisconnected,
            true,
            1000,
            0,
            PackageKind::Portable
        ),
        Gate::DeferBusy
    );
    assert_eq!(
        s.assess(
            LinkState::ConfirmedDisconnected,
            false,
            1,
            u64::MAX,
            PackageKind::Portable
        ),
        Gate::NoSpace
    );
}
#[test]
fn before_replacement_no_rollback_after_replacement_only_verified_backup() {
    assert_eq!(
        recover(Checkpoint::BackupVerified, false),
        Recovery::KeepOriginal
    );
    assert_eq!(
        recover(Checkpoint::ReplacementStarted, true),
        Recovery::RestoreVerifiedBackup
    );
    assert_eq!(
        recover(Checkpoint::AwaitingHealth, false),
        Recovery::RequireManualRecovery
    );
    assert_eq!(recover(Checkpoint::Committed, true), Recovery::RetainNew);
}
#[test]
fn rollback_after_failed_start_cancel_decline_or_incompatible_ipc() {
    let s = checked();
    for outcome in [
        ApplyOutcome::LaunchFailed,
        ApplyOutcome::IpcFailed,
        ApplyOutcome::Cancelled,
        ApplyOutcome::Rejected,
        ApplyOutcome::Interrupted,
    ] {
        assert_eq!(
            s.health_decision(outcome, &version(2), &version(2), 1, true),
            Recovery::RestoreVerifiedBackup
        );
    }
    assert_eq!(
        s.health_decision(ApplyOutcome::Confirmed, &version(2), &version(1), 1, true),
        Recovery::RestoreVerifiedBackup
    );
    assert_eq!(
        s.health_decision(ApplyOutcome::Confirmed, &version(2), &version(2), 2, false),
        Recovery::RequireManualRecovery
    );
    assert_eq!(
        s.health_decision(ApplyOutcome::Confirmed, &version(2), &version(2), 1, true),
        Recovery::RetainNew
    );
}
#[test]
fn retry_and_auth_have_explicit_bounds() {
    assert_eq!(
        next_poll(PollResult::Revoked, 0),
        PollPlan::AwaitAuthorization
    );
    assert_eq!(
        next_poll(
            PollResult::RateLimited {
                retry_after_s: 4800
            },
            8
        ),
        PollPlan::After(4800)
    );
    assert_eq!(
        next_poll(PollResult::TemporaryFailure, u32::MAX),
        PollPlan::After(3600)
    );
    assert_eq!(
        next_poll(PollResult::NotModified, 0),
        PollPlan::After(21600)
    );
}
#[test]
fn disconnected_ui_does_not_authorize_or_accept_obsolete_results() {
    let mut snapshot = UpdateSnapshot::default();
    assert_eq!(snapshot.state, UpdateState::Unavailable);
    assert!(!snapshot.allows(&UpdateCommand::Install));
    assert!(!snapshot.accept(UpdateSnapshot::default()));
    snapshot.operation_id = 3;
    let mut done = UpdateSnapshot {
        operation_id: 2,
        state: UpdateState::Available,
        ..Default::default()
    };
    assert!(!snapshot.accept(done.clone()));
    done.operation_id = 3;
    assert!(snapshot.accept(done));
}
