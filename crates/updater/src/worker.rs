use crate::{UpdateActions, UpdateCommand, UpdatePort, UpdateRequest, UpdateSnapshot, UpdateState};
use std::io;
use std::sync::{
    Arc, Condvar, Mutex, MutexGuard,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const APP_CLIENT_ID: Option<&str> = crate::provisioning::COMPILED_APP_CLIENT_ID;
const INTERVAL: Duration = Duration::from_secs(6 * 3600);
const MAX_DELAY: Duration = Duration::from_secs(7 * 24 * 3600);

/// Shipping grant. Constructed only from compile-time trusted verifier pins
/// (with an optional GitHub App client ID for OAuth Device Flow), never from a
/// GUI request or a URL.
pub struct Provisioning {
    client_id: Option<&'static str>,
}
impl Provisioning {
    fn build(has_keys: bool, raw_client_id: Option<&'static str>) -> Option<Self> {
        if !has_keys {
            return None;
        }
        let client_id = match raw_client_id {
            Some(raw) => Some(crate::provisioning::parse_client_id(raw).ok()?),
            None => None,
        };
        Some(Self { client_id })
    }
    pub fn release() -> Option<Self> {
        Self::build(crate::manifest::has_trusted_keys(), APP_CLIENT_ID)
    }
    pub fn client_id(&self) -> Option<&'static str> {
        self.client_id
    }
    #[cfg(test)]
    pub(crate) fn fixture() -> Self {
        Self {
            client_id: Some("fixture_only_non_network"),
        }
    }
    #[cfg(test)]
    pub(crate) fn fixture_anonymous() -> Self {
        Self { client_id: None }
    }
    #[cfg(test)]
    pub(crate) fn test_build(has_keys: bool, raw_client_id: Option<&'static str>) -> Option<Self> {
        Self::build(has_keys, raw_client_id)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct BackgroundPolicy {
    /// These opt-ins are independent of saved, non-operational preferences.
    pub allow_checks: bool,
    pub allow_downloads: bool,
}
#[derive(Clone, Debug)]
pub enum Work {
    Foreground(UpdateCommand),
    AuthorizationPoll,
    BackgroundCheck,
    BackgroundDownload,
}
#[derive(Debug)]
pub struct DriverReply {
    pub snapshot: UpdateSnapshot,
    pub auth_poll_after: Option<Duration>,
    pub check_after: Option<Duration>,
}
struct Signals {
    latest: AtomicU64,
    stop: AtomicBool,
}
pub struct WorkControl<'a> {
    signals: &'a Signals,
    id: u64,
}
impl WorkControl<'_> {
    pub fn operation_id(&self) -> u64 {
        self.id
    }
    pub fn cancelled(&self) -> bool {
        self.signals.stop.load(Ordering::Acquire)
            || self.signals.latest.load(Ordering::Acquire) != self.id
    }
}
/// Worker-only bridge. The driver owns I/O deadlines and must honor
/// cancelled during transfers and before committing sensitive state.
pub trait UpdateDriver: Send + 'static {
    fn execute(
        &mut self,
        provision: &Provisioning,
        work: Work,
        control: &WorkControl<'_>,
        publish: &mut dyn FnMut(UpdateSnapshot),
    ) -> DriverReply;
    fn shutdown(&mut self) {}
}

struct State {
    view: UpdateSnapshot,
    pending: Option<UpdateRequest>,
    cancellable: Option<bool>,
    background_running: bool,
}
struct Shared {
    data: Mutex<State>,
    wake: Condvar,
    signal: Signals,
}
fn lock(s: &Shared) -> MutexGuard<'_, State> {
    s.data.lock().unwrap_or_else(|e| e.into_inner())
}

pub struct QueuedUpdatePort {
    shared: Arc<Shared>,
    handle: Option<JoinHandle<()>>,
}
impl QueuedUpdatePort {
    pub fn start(
        provision: Provisioning,
        policy: BackgroundPolicy,
        initial: UpdateSnapshot,
        driver: impl UpdateDriver,
    ) -> io::Result<Self> {
        let shared = Arc::new(Shared {
            signal: Signals {
                latest: AtomicU64::new(initial.operation_id),
                stop: AtomicBool::new(false),
            },
            data: Mutex::new(State {
                view: initial,
                pending: None,
                cancellable: None,
                background_running: false,
            }),
            wake: Condvar::new(),
        });
        let owner = Arc::clone(&shared);
        let handle = thread::Builder::new()
            .name("yokaze-updater".into())
            .spawn(move || drive(owner, provision, policy, driver))?;
        Ok(Self {
            shared,
            handle: Some(handle),
        })
    }
    /// Signals cancellation and returns a join handle; the UI must not wait
    /// on the returned handle. A stuck HTTP read ends at its transport deadline.
    pub fn stop(&mut self) -> Option<JoinHandle<()>> {
        self.shared.signal.stop.store(true, Ordering::Release);
        let mut state = lock(&self.shared);
        state.pending = None;
        state.view.actions = UpdateActions::default();
        self.shared.wake.notify_all();
        self.handle.take()
    }
}
impl Drop for QueuedUpdatePort {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
impl UpdatePort for QueuedUpdatePort {
    fn snapshot(&self) -> UpdateSnapshot {
        lock(&self.shared).view.clone()
    }
    /// Acknowledges an intent immediately; no network or disk on this path.
    /// A bounded slot never queues two normal commands behind one another.
    fn dispatch(&mut self, request: UpdateRequest) -> UpdateSnapshot {
        let mut state = lock(&self.shared);
        let is_cancel = matches!(request.command, UpdateCommand::Cancel);
        let preempt_background = state.background_running
            && state.cancellable == Some(true)
            && state.pending.is_none()
            && matches!(
                request.command,
                UpdateCommand::Check | UpdateCommand::Connect
            );
        let interrupt =
            is_cancel || matches!(request.command, UpdateCommand::Disconnect) || preempt_background;
        let protected = state.cancellable == Some(false)
            || state
                .pending
                .as_ref()
                .is_some_and(|p| matches!(p.command, UpdateCommand::Install));
        if self.shared.signal.stop.load(Ordering::Acquire)
            || request.operation_id <= state.view.operation_id
            || protected
            || (!state.view.allows(&request.command)
                && !(state.cancellable == Some(true) && is_cancel))
            || ((state.pending.is_some() || state.cancellable.is_some()) && !interrupt)
        {
            return state.view.clone();
        }
        self.shared
            .signal
            .latest
            .store(request.operation_id, Ordering::Release);
        state.view.operation_id = request.operation_id;
        match &request.command {
            UpdateCommand::Check => {
                state.view.state = UpdateState::Checking;
                state.view.actions = UpdateActions {
                    cancel: true,
                    ..Default::default()
                };
            }
            UpdateCommand::Download => {
                state.view.state = UpdateState::Downloading;
                state.view.downloaded = 0;
                state.view.total = None;
                state.view.actions = UpdateActions {
                    cancel: true,
                    ..Default::default()
                };
            }
            UpdateCommand::Install => {
                state.view.state = UpdateState::Installing;
                state.view.actions = UpdateActions::default();
            }
            UpdateCommand::Cancel => {
                state.view.actions = UpdateActions::default();
            }
            _ => {}
        }
        state.pending = Some(request);
        self.shared.wake.notify_one();
        state.view.clone()
    }
}

fn bounded_delay(delay: Duration) -> Duration {
    delay.clamp(Duration::from_secs(1), MAX_DELAY)
}
fn drive(
    shared: Arc<Shared>,
    provision: Provisioning,
    policy: BackgroundPolicy,
    mut driver: impl UpdateDriver,
) {
    let mut next_check = Instant::now();
    let mut auth_wake: Option<(u64, Instant)> = None;
    let mut download: Option<u64> = None;
    let mut check_errors = 0_u32;
    while !shared.signal.stop.load(Ordering::Acquire) {
        let Some((id, work)) = ({
            let mut s = lock(&shared);
            loop {
                if shared.signal.stop.load(Ordering::Acquire) {
                    break None;
                }
                if let Some(req) = s.pending.take() {
                    s.cancellable = Some(!matches!(req.command, UpdateCommand::Install));
                    s.background_running = false;
                    auth_wake = None;
                    download = None;
                    break Some((req.operation_id, Work::Foreground(req.command)));
                }
                let now = Instant::now();
                let generation = s.view.operation_id;
                if let Some((id, due)) = auth_wake {
                    if id != generation || s.view.state != UpdateState::Authorizing {
                        auth_wake = None;
                    } else if now >= due {
                        auth_wake = None;
                        s.cancellable = Some(true);
                        s.background_running = false;
                        break Some((id, Work::AuthorizationPoll));
                    }
                }
                if download.take().is_some_and(|id| id == generation)
                    && s.view.actions.download
                    && s.view.settings.background_download
                    && policy.allow_downloads
                {
                    s.cancellable = Some(true);
                    s.background_running = true;
                    s.view.state = UpdateState::Downloading;
                    s.view.downloaded = 0;
                    s.view.total = None;
                    s.view.actions = UpdateActions {
                        cancel: true,
                        ..Default::default()
                    };
                    break Some((generation, Work::BackgroundDownload));
                }
                let checks = policy.allow_checks
                    && s.view.settings.auto_check
                    && s.view.actions.check
                    && !matches!(
                        s.view.state,
                        UpdateState::Authorizing
                            | UpdateState::Ready
                            | UpdateState::DeferredVpn
                            | UpdateState::Installed
                    );
                if checks && now >= next_check {
                    s.cancellable = Some(true);
                    s.background_running = true;
                    break Some((generation, Work::BackgroundCheck));
                }
                let delay = auth_wake
                    .map(|(_, due)| due.saturating_duration_since(now))
                    .unwrap_or(INTERVAL)
                    .min(if checks {
                        next_check.saturating_duration_since(now)
                    } else {
                        INTERVAL
                    });
                let (state, _) = shared
                    .wake
                    .wait_timeout(s, delay)
                    .unwrap_or_else(|e| e.into_inner());
                s = state;
            }
        }) else {
            break;
        };
        let control = WorkControl {
            signals: &shared.signal,
            id,
        };
        if control.cancelled() {
            let mut s = lock(&shared);
            s.cancellable = None;
            s.background_running = false;
            continue;
        }
        let check = matches!(
            work,
            Work::BackgroundCheck | Work::Foreground(UpdateCommand::Check)
        );
        let reply = driver.execute(&provision, work, &control, &mut |mut view| {
            if control.cancelled() {
                return;
            }
            let mut state = lock(&shared);
            if !control.cancelled() {
                view.operation_id = id;
                state.view = view;
            }
        });
        let mut s = lock(&shared);
        s.cancellable = None;
        s.background_running = false;
        if control.cancelled() {
            continue;
        }
        let mut view = reply.snapshot;
        view.operation_id = id;
        if view.state == UpdateState::Authorizing {
            auth_wake = reply
                .auth_poll_after
                .map(|after| (id, Instant::now() + bounded_delay(after)));
        }
        if check {
            let errored = view.state == UpdateState::NetworkError;
            check_errors = if errored {
                check_errors.saturating_add(1)
            } else {
                0
            };
            let planned = match (reply.check_after, errored) {
                (Some(delay), _) => bounded_delay(delay),
                (None, true) => Duration::from_secs((60_u64 << check_errors.min(7)).min(3600)),
                _ => INTERVAL,
            };
            next_check = Instant::now() + planned;
            if view.state == UpdateState::Available
                && view.actions.download
                && policy.allow_downloads
            {
                download = Some(id);
            }
        }
        s.view = view;
    }
    driver.shutdown();
}
