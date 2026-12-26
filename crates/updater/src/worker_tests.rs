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

#[test]
fn dispatch_transitions_immediately_without_echoing_stale_actions() {
    struct BlockingTransferDriver {
        events: Sender<&'static str>,
        unblock: Receiver<()>,
    }
    impl UpdateDriver for BlockingTransferDriver {
        fn execute(
            &mut self,
            _provision: &Provisioning,
            work: Work,
            _control: &WorkControl<'_>,
            _publish: &mut dyn FnMut(UpdateSnapshot),
        ) -> DriverReply {
            match work {
                Work::Foreground(UpdateCommand::Download) => {
                    self.events.send("download-started").unwrap();
                    self.unblock.recv_timeout(Duration::from_secs(2)).unwrap();
                    DriverReply {
                        snapshot: UpdateSnapshot {
                            state: UpdateState::Ready,
                            target_version: Some("0.2.0-rc.6".into()),
                            actions: UpdateActions {
                                check: true,
                                cancel: true,
                                install: true,
                                ..Default::default()
                            },
                            ..Default::default()
                        },
                        auth_poll_after: None,
                        check_after: None,
                    }
                }
                Work::Foreground(UpdateCommand::Install) => {
                    self.events.send("install-started").unwrap();
                    self.unblock.recv_timeout(Duration::from_secs(2)).unwrap();
                    DriverReply {
                        snapshot: UpdateSnapshot {
                            state: UpdateState::Installed,
                            target_version: Some("0.2.0-rc.6".into()),
                            ..Default::default()
                        },
                        auth_poll_after: None,
                        check_after: None,
                    }
                }
                other => panic!("unexpected work: {other:?}"),
            }
        }
    }

    let (tx, events) = mpsc::channel();
    let (release, unblock) = mpsc::channel();
    let mut port = QueuedUpdatePort::start(
        Provisioning::fixture(),
        BackgroundPolicy::default(),
        UpdateSnapshot {
            operation_id: 1,
            state: UpdateState::Available,
            target_version: Some("0.2.0-rc.6".into()),
            actions: UpdateActions {
                check: true,
                download: true,
                ..Default::default()
            },
            ..Default::default()
        },
        BlockingTransferDriver {
            events: tx,
            unblock,
        },
    )
    .unwrap();

    let downloading = port.dispatch(UpdateRequest {
        operation_id: 2,
        command: UpdateCommand::Download,
    });
    assert_eq!(downloading.operation_id, 2);
    assert_eq!(downloading.state, UpdateState::Downloading);
    assert!(downloading.actions.cancel);
    assert!(!downloading.actions.download);
    assert!(!downloading.actions.install);
    assert!(!downloading.actions.check);

    assert_eq!(
        events.recv_timeout(Duration::from_secs(2)).unwrap(),
        "download-started"
    );
    release.send(()).unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let view = port.snapshot();
        if view.state == UpdateState::Ready {
            assert!(view.actions.install);
            assert!(!view.actions.download);
            break;
        }
        assert!(Instant::now() < deadline);
        std::thread::yield_now();
    }

    let installing = port.dispatch(UpdateRequest {
        operation_id: 3,
        command: UpdateCommand::Install,
    });
    assert_eq!(installing.operation_id, 3);
    assert_eq!(installing.state, UpdateState::Installing);
    assert_eq!(installing.actions, UpdateActions::default());

    assert_eq!(
        events.recv_timeout(Duration::from_secs(2)).unwrap(),
        "install-started"
    );
    release.send(()).unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    while port.snapshot().state != UpdateState::Installed {
        assert!(Instant::now() < deadline);
        std::thread::yield_now();
    }
    port.stop().unwrap().join().unwrap();
}

#[test]
fn foreground_check_preempts_background_check_and_ready_skips_background_checks() {
    struct PreemptDriver {
        events: Sender<&'static str>,
        unblock_bg: Receiver<()>,
    }
    impl UpdateDriver for PreemptDriver {
        fn execute(
            &mut self,
            _provision: &Provisioning,
            work: Work,
            control: &WorkControl<'_>,
            _publish: &mut dyn FnMut(UpdateSnapshot),
        ) -> DriverReply {
            match work {
                Work::BackgroundCheck => {
                    self.events.send("bg-check-started").unwrap();
                    self.unblock_bg
                        .recv_timeout(Duration::from_secs(2))
                        .unwrap();
                    assert!(control.cancelled());
                    self.events.send("bg-check-cancelled").unwrap();
                    DriverReply {
                        snapshot: UpdateSnapshot {
                            state: UpdateState::NetworkError,
                            ..Default::default()
                        },
                        auth_poll_after: None,
                        check_after: None,
                    }
                }
                Work::Foreground(UpdateCommand::Check) => {
                    self.events.send("fg-check").unwrap();
                    DriverReply {
                        snapshot: UpdateSnapshot {
                            state: UpdateState::UpToDate,
                            actions: UpdateActions {
                                check: true,
                                ..Default::default()
                            },
                            ..Default::default()
                        },
                        auth_poll_after: None,
                        check_after: None,
                    }
                }
                other => panic!("unexpected work: {other:?}"),
            }
        }
    }

    let (tx, events) = mpsc::channel();
    let (release_bg, unblock_bg) = mpsc::channel();
    let mut port = QueuedUpdatePort::start(
        Provisioning::fixture(),
        BackgroundPolicy {
            allow_checks: true,
            allow_downloads: false,
        },
        initial(),
        PreemptDriver {
            events: tx,
            unblock_bg,
        },
    )
    .unwrap();

    assert_eq!(
        events.recv_timeout(Duration::from_secs(2)).unwrap(),
        "bg-check-started"
    );
    let ack = port.dispatch(UpdateRequest {
        operation_id: 2,
        command: UpdateCommand::Check,
    });
    assert_eq!(ack.operation_id, 2);
    assert_eq!(ack.state, UpdateState::Checking);
    release_bg.send(()).unwrap();
    assert_eq!(
        events.recv_timeout(Duration::from_secs(2)).unwrap(),
        "bg-check-cancelled"
    );
    assert_eq!(
        events.recv_timeout(Duration::from_secs(2)).unwrap(),
        "fg-check"
    );
    let deadline = Instant::now() + Duration::from_secs(2);
    while port.snapshot().state != UpdateState::UpToDate {
        assert!(Instant::now() < deadline);
        std::thread::yield_now();
    }
    port.stop().unwrap().join().unwrap();

    // Ready state must not be overwritten by automatic background checks.
    let (ready_tx, ready_events) = mpsc::channel();
    let (_keep, ready_unblock) = mpsc::channel();
    let mut ready_port = QueuedUpdatePort::start(
        Provisioning::fixture(),
        BackgroundPolicy {
            allow_checks: true,
            allow_downloads: true,
        },
        UpdateSnapshot {
            operation_id: 5,
            state: UpdateState::Ready,
            target_version: Some("0.2.0-rc.6".into()),
            actions: UpdateActions {
                check: true,
                cancel: true,
                install: true,
                ..Default::default()
            },
            ..Default::default()
        },
        PreemptDriver {
            events: ready_tx,
            unblock_bg: ready_unblock,
        },
    )
    .unwrap();
    assert!(
        ready_events
            .recv_timeout(Duration::from_millis(120))
            .is_err()
    );
    assert_eq!(ready_port.snapshot().state, UpdateState::Ready);
    ready_port.stop().unwrap().join().unwrap();
}
