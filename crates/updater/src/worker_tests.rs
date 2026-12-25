use super::*;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

struct SyntheticDriver {
    work: Sender<&'static str>,
    unblock: Receiver<()>,
}
impl UpdateDriver for SyntheticDriver {
    fn execute(
        &mut self,
        provision: &Provisioning,
        work: Work,
        control: &WorkControl<'_>,
        publish: &mut dyn FnMut(UpdateSnapshot),
    ) -> DriverReply {
        assert_eq!(provision.client_id(), Some("fixture_only_non_network"));
        let (label, state) = match work {
            Work::Foreground(UpdateCommand::Check) => {
                self.work.send("foreground-checking").unwrap();
                publish(UpdateSnapshot {
                    state: UpdateState::Checking,
                    actions: UpdateActions {
                        cancel: true,
                        ..Default::default()
                    },
                    ..Default::default()
                });
                self.unblock.recv_timeout(Duration::from_secs(3)).unwrap();
                assert!(control.cancelled());
                // Deliberately submit two late fake completions after cancel.
                publish(UpdateSnapshot {
                    state: UpdateState::Available,
                    ..Default::default()
                });
                ("stale", UpdateState::Available)
            }
            Work::Foreground(UpdateCommand::Cancel) => ("cancel", UpdateState::Cancelled),
            Work::BackgroundCheck => ("background-check", UpdateState::Available),
            Work::BackgroundDownload => ("background-download", UpdateState::Ready),
            _ => panic!("unexpected work"),
        };
        self.work.send(label).unwrap();
        DriverReply {
            snapshot: UpdateSnapshot {
                state,
                actions: UpdateActions {
                    download: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            auth_poll_after: None,
            check_after: None,
        }
    }

    fn shutdown(&mut self) {
        let _ = self.work.send("shutdown");
    }
}
fn initial() -> UpdateSnapshot {
    UpdateSnapshot {
        state: UpdateState::NeverChecked,
        actions: UpdateActions {
            check: true,
            ..Default::default()
        },
        ..Default::default()
    }
}

#[test]
fn no_release_provision_no_live_worker() {
    assert!(Provisioning::release().is_none());
    assert_eq!(
        release_update_port().snapshot().state,
        UpdateState::Unavailable
    );
}
#[test]
fn provisioning_allows_anonymous_public_when_trusted_keys_present() {
    assert!(Provisioning::test_build(false, None).is_none());
    assert!(Provisioning::test_build(false, Some("valid_app_1")).is_none());

    let anonymous = Provisioning::test_build(true, None).unwrap();
    assert_eq!(anonymous.client_id(), None);

    let with_oauth = Provisioning::test_build(true, Some("valid_app_1")).unwrap();
    assert_eq!(with_oauth.client_id(), Some("valid_app_1"));

    assert!(Provisioning::test_build(true, Some("invalid-client-id")).is_none());
    assert!(Provisioning::test_build(true, Some("")).is_none());
}
#[test]
fn worker_nonblocking_cancel_discards_old_result() {
    let (send, events) = mpsc::channel();
    let (release, unblock) = mpsc::channel();
    let mut port = QueuedUpdatePort::start(
        Provisioning::fixture(),
        BackgroundPolicy::default(),
        initial(),
        SyntheticDriver {
            work: send,
            unblock,
        },
    )
    .unwrap();
    let check = port.dispatch(UpdateRequest {
        operation_id: 7,
        command: UpdateCommand::Check,
    });
    assert_eq!(check.operation_id, 7);
    assert_eq!(
        events.recv_timeout(Duration::from_secs(2)).unwrap(),
        "foreground-checking"
    );
    let requested = port.dispatch(UpdateRequest {
        operation_id: 8,
        command: UpdateCommand::Cancel,
    });
    assert_eq!(requested.operation_id, 8);
    release.send(()).unwrap();
    assert_eq!(
        events.recv_timeout(Duration::from_secs(2)).unwrap(),
        "stale"
    );
    assert_eq!(
        events.recv_timeout(Duration::from_secs(2)).unwrap(),
        "cancel"
    );
    let due = Instant::now() + Duration::from_secs(2);
    while port.snapshot().state != UpdateState::Cancelled {
        assert!(Instant::now() < due);
        assert_ne!(port.snapshot().state, UpdateState::Available);
        std::thread::yield_now();
    }
    assert_eq!(port.snapshot().operation_id, 8);
    port.stop().unwrap().join().unwrap();
    assert_eq!(
        events.recv_timeout(Duration::from_secs(1)).unwrap(),
        "shutdown"
    );
}
#[test]
fn opted_in_scheduler_checks_downloads_but_never_installs() {
    let (send, events) = mpsc::channel();
    let (_keep, unblock) = mpsc::channel();
    let mut port = QueuedUpdatePort::start(
        Provisioning::fixture(),
        BackgroundPolicy {
            allow_checks: true,
            allow_downloads: true,
        },
        initial(),
        SyntheticDriver {
            work: send,
            unblock,
        },
    )
    .unwrap();
    assert_eq!(
        events.recv_timeout(Duration::from_secs(2)).unwrap(),
        "background-check"
    );
    assert_eq!(
        events.recv_timeout(Duration::from_secs(2)).unwrap(),
        "background-download"
    );
    port.stop().unwrap().join().unwrap();
    assert_eq!(
        events.recv_timeout(Duration::from_secs(1)).unwrap(),
        "shutdown"
    );
}
