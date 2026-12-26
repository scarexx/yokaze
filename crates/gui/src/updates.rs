//! Capability-gated updates. The production port stays offline until configured.
//! Never infer trust, GitHub authorization or progress from UI state.
use super::*;
use vpn_updater::{
    Channel, DeviceAuthorization, Provisioning, UpdateCommand, UpdatePort, UpdateRequest,
    UpdateSettings, UpdateSnapshot, UpdateState, release_update_port,
    release_update_port_with_config,
};

pub(crate) type UpdateSender = std::sync::mpsc::SyncSender<UpdateRequest>;

pub(crate) enum UpdateEvent {
    Snapshot(UpdateSnapshot),
    Reply(u64, UpdateSnapshot),
}

const DEVICE_URI: &str = "https://github.com/login/device";

fn valid_device_code(code: &str) -> bool {
    code.len() == 9
        && code.as_bytes()[4] == b'-'
        && code
            .bytes()
            .enumerate()
            .all(|(i, b)| i == 4 || b.is_ascii_uppercase() || b.is_ascii_digit())
}

fn still_allowed(s: &UpdateSnapshot, request: &UpdateRequest) -> bool {
    s.operation_id.checked_add(1) == Some(request.operation_id)
        && s.allows(&request.command)
        && (!matches!(request.command, UpdateCommand::Install) || installable(s))
}

fn installable(s: &UpdateSnapshot) -> bool {
    matches!(s.state, UpdateState::Ready | UpdateState::DeferredVpn)
        && s.target_version.as_ref().is_some_and(|v| !v.is_empty())
}

fn can_restart_after_update(state: UpdateState, readonly: bool) -> bool {
    state == UpdateState::Installed && !readonly
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PrimaryUpdateAction {
    Install,
    Download,
}

fn primary_update_action(
    snapshot: &UpdateSnapshot,
    install_after_vpn_disconnect: bool,
) -> Option<PrimaryUpdateAction> {
    if install_after_vpn_disconnect {
        return None;
    }
    if snapshot.allows(&UpdateCommand::Install) && installable(snapshot) {
        Some(PrimaryUpdateAction::Install)
    } else if snapshot.allows(&UpdateCommand::Download) {
        Some(PrimaryUpdateAction::Download)
    } else {
        None
    }
}

fn poll(s: &UpdateSnapshot) -> bool {
    matches!(
        s.state,
        UpdateState::Checking
            | UpdateState::Authorizing
            | UpdateState::Downloading
            | UpdateState::Verifying
            | UpdateState::Installing
    )
}

// No ordinary IPC commands are accepted here. When unprovisioned, the concrete
// production port is offline/fail-closed. When provisioned, the backend makes
// dispatch nonblocking w.r.t. long jobs so cancellation and authoritative state
// sampling continue smoothly on this worker.
#[cfg(test)]
fn run_worker(
    port: &mut dyn UpdatePort,
    requests: std::sync::mpsc::Receiver<UpdateRequest>,
    events: tokio::sync::mpsc::UnboundedSender<Event>,
) {
    run_worker_with(port, requests, events, |_| {});
}

fn run_worker_with(
    port: &mut dyn UpdatePort,
    requests: std::sync::mpsc::Receiver<UpdateRequest>,
    events: tokio::sync::mpsc::UnboundedSender<Event>,
    mut on_settings: impl FnMut(&UpdateSettings),
) {
    use std::{sync::mpsc::RecvTimeoutError, time::Duration};
    let mut previous = port.snapshot();
    let mut saved_settings = previous.settings.clone();
    let mut fast_poll_until: Option<Instant> = None;
    if events
        .send(Event::Update(UpdateEvent::Snapshot(previous.clone())))
        .is_err()
    {
        return;
    }
    loop {
        let request = if previous.state == UpdateState::Unavailable {
            requests.recv().map_err(|_| RecvTimeoutError::Disconnected)
        } else if poll(&previous) || fast_poll_until.is_some_and(|until| Instant::now() < until) {
            requests.recv_timeout(Duration::from_millis(200))
        } else {
            requests.recv_timeout(Duration::from_millis(1000))
        };
        match request {
            Err(RecvTimeoutError::Disconnected) => return,
            Err(RecvTimeoutError::Timeout) => {
                let snapshot = port.snapshot();
                if snapshot != previous {
                    if snapshot.state != UpdateState::Unavailable
                        && snapshot.settings != saved_settings
                    {
                        saved_settings = snapshot.settings.clone();
                        on_settings(&saved_settings);
                    }
                    if events
                        .send(Event::Update(UpdateEvent::Snapshot(snapshot.clone())))
                        .is_err()
                    {
                        return;
                    }
                    previous = snapshot;
                }
            }
            Ok(request) => {
                let id = request.operation_id;
                let current = port.snapshot();
                let allowed = still_allowed(&current, &request);
                let snapshot = if allowed {
                    port.dispatch(request)
                } else {
                    current
                };
                if allowed && snapshot.state != UpdateState::Unavailable {
                    fast_poll_until = Some(Instant::now() + Duration::from_secs(5));
                }
                if snapshot.state != UpdateState::Unavailable && snapshot.settings != saved_settings
                {
                    saved_settings = snapshot.settings.clone();
                    on_settings(&saved_settings);
                }
                previous = snapshot.clone();
                if events
                    .send(Event::Update(UpdateEvent::Reply(id, snapshot)))
                    .is_err()
                {
                    return;
                }
            }
        }
    }
}

pub(super) fn start_worker(
    events: tokio::sync::mpsc::UnboundedSender<Event>,
) -> Option<UpdateSender> {
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("yokaze-updater".into())
        .spawn(move || {
            if let Ok(exe) = std::env::current_exe()
                && let Some(dir) = exe.parent()
            {
                let _ = crate::update_apply::cleanup_stale_old_binaries(dir);
            }
            let mut port = if Provisioning::release().is_some() {
                crate::update_apply::reconcile_incomplete_transactions();
                release_update_port_with_config(Some(
                    crate::update_host::build_release_port_config(),
                ))
            } else {
                release_update_port()
            };
            run_worker_with(port.as_mut(), receiver, events, |settings| {
                let _ = crate::update_host::save_update_settings(settings);
            });
        })
        .ok()?;
    Some(sender)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PendingInstall {
    operation_id: u64,
    version: String,
}

impl PendingInstall {
    fn new(snapshot: &UpdateSnapshot) -> Option<Self> {
        if installable(snapshot) && snapshot.allows(&UpdateCommand::Install) {
            Some(Self {
                operation_id: snapshot.operation_id,
                version: snapshot.target_version.clone()?,
            })
        } else {
            None
        }
    }

    fn matches(&self, snapshot: &UpdateSnapshot) -> bool {
        Self::new(snapshot).as_ref() == Some(self)
    }
}

pub(super) struct UpdateView {
    snapshot: UpdateSnapshot,
    preview: bool,
    notes_open: bool,
    waiting: Option<u64>,
    confirmation: Option<PendingInstall>,
    auto_install_when_ready: bool,
    auto_install_awaiting_snapshot: bool,
    pub(super) install_after_vpn_disconnect: bool,
    dismissed_banner_version: Option<String>,
    auto_relaunch_attempted: bool,
    action_rejected: bool,
    device_expires_at: Option<Instant>,
    pub(super) enter: Slide,
}

fn version_label(version: &str) -> String {
    if let Some((base, rc)) = version.split_once("-rc.")
        && !rc.is_empty()
        && rc.bytes().all(|n| n.is_ascii_digit())
    {
        return format!("{base} RC{rc}");
    }
    version.to_owned()
}

fn github_account_subtitle<'a>(snapshot: &'a UpdateSnapshot, en: bool) -> &'a str {
    if let Some(username) = snapshot.username.as_deref() {
        username
    } else if snapshot.actions.disconnect {
        if en {
            "Signed in"
        } else {
            "Подключено"
        }
    } else if snapshot.actions.connect {
        if en {
            "Public releases (no sign-in)"
        } else {
            "Публичные релизы (без входа)"
        }
    } else if en {
        "Public releases"
    } else {
        "Публичные релизы"
    }
}

fn progress(snapshot: &UpdateSnapshot) -> Option<u8> {
    let n = snapshot.total?;
    if snapshot.state != UpdateState::Downloading || n == 0 || snapshot.downloaded > n {
        return None;
    }
    Some(((u128::from(snapshot.downloaded) * 100) / u128::from(n)) as u8)
}

fn copy(state: UpdateState, en: bool) -> (&'static str, u32) {
    use UpdateState::*;
    let (ru, eng, color) = match state {
        Unavailable => (
            "В этой сборке проверка обновлений недоступна",
            "Update checks are unavailable in this build",
            MUTED,
        ),
        NeverChecked => ("Проверок ещё не было", "Not checked yet", MUTED),
        Checking => ("Проверяем обновления…", "Checking for updates…", LAVENDER),
        UpToDate => ("Установлена последняя версия", "You're up to date", GREEN),
        Available => ("Доступна новая версия", "An update is available", LAVENDER),
        Downloading => ("Скачиваем обновление…", "Downloading update…", LAVENDER),
        Verifying => ("Проверяем подлинность…", "Verifying signature…", LAVENDER),
        Ready => ("Готово к установке", "Ready to install", GREEN),
        DeferredVpn => (
            "Установка отложена до отключения VPN",
            "Installation postponed until VPN disconnects",
            WARM,
        ),
        AuthRequired => (
            "Для проверки нужен доступ к GitHub",
            "GitHub authorization required",
            WARM,
        ),
        NetworkError => (
            "Нет связи с GitHub. Повторите попытку позже.",
            "GitHub is unreachable. Try again later.",
            WARM,
        ),
        SignatureError => (
            "Подпись не подтверждена. Установка заблокирована.",
            "Signature verification failed. Installation blocked.",
            CORAL,
        ),
        NoSpace => (
            "Недостаточно места. Освободите место на диске.",
            "Not enough storage. Free up disk space.",
            WARM,
        ),
        RolledBack => (
            "Восстановлена предыдущая версия",
            "Previous version restored",
            WARM,
        ),
        Installed => ("Обновление установлено", "Update installed", GREEN),
        Cancelled => ("Обновление отменено", "Update cancelled", MUTED),
        Authorizing => (
            "Ожидаем подтверждения в GitHub",
            "Waiting for GitHub authorization",
            LAVENDER,
        ),
        Installing => ("Устанавливаем обновление…", "Installing update…", LAVENDER),
    };
    (if en { eng } else { ru }, color)
}

fn preview_state(scene: &str) -> Option<UpdateState> {
    use UpdateState::*;
    Some(match scene.strip_prefix("update_")? {
        "never" => NeverChecked,
        "checking" => Checking,
        "latest" => UpToDate,
        "available" => Available,
        "download" => Downloading,
        "verify" => Verifying,
        "ready" => Ready,
        "deferred" => DeferredVpn,
        "auth" => AuthRequired,
        "device" => Authorizing,
        "installing" => Installing,
        "network" => NetworkError,
        "signature" => SignatureError,
        "space" => NoSpace,
        "rollback" => RolledBack,
        "installed" => Installed,
        "cancelled" => Cancelled,
        _ => return None,
    })
}

impl UpdateView {
    pub(super) fn new(scene: Option<&str>) -> Self {
        let mut snapshot = UpdateSnapshot::default();
        let state = scene.and_then(preview_state);
        if let Some(state) = state {
            snapshot.state = state;
            if state == UpdateState::Authorizing {
                snapshot.device_authorization = Some(DeviceAuthorization {
                    verification_uri: DEVICE_URI,
                    user_code: "MOCK-CODE".into(),
                    expires_in_s: 120,
                });
            }
            if state == UpdateState::Downloading {
                snapshot.downloaded = 9_000_000;
                snapshot.total = Some(15_000_000);
            }
            if matches!(
                state,
                UpdateState::Available | UpdateState::Downloading | UpdateState::Ready
            ) {
                snapshot.target_version = Some("0.2.0-rc.3".into());
                snapshot.notes = Some("yokaze · RC3 · Preview / Пример".into());
            }
        }
        let device_expires_at = Self::device_deadline(&snapshot);
        Self {
            snapshot,
            preview: state.is_some(),
            notes_open: false,
            waiting: None,
            confirmation: None,
            auto_install_when_ready: false,
            auto_install_awaiting_snapshot: false,
            install_after_vpn_disconnect: false,
            dismissed_banner_version: None,
            auto_relaunch_attempted: false,
            action_rejected: false,
            device_expires_at,
            enter: Slide::new(1.),
        }
    }
}

impl UpdateView {
    fn device_deadline(snapshot: &UpdateSnapshot) -> Option<Instant> {
        let auth = snapshot.device_authorization.as_ref()?;
        if snapshot.state != UpdateState::Authorizing
            || auth.verification_uri != DEVICE_URI
            || !valid_device_code(&auth.user_code)
            || auth.expires_in_s == 0
        {
            return None;
        }
        Instant::now().checked_add(std::time::Duration::from_secs(auth.expires_in_s.min(900)))
    }

    fn device(&self, now: Instant) -> Option<&DeviceAuthorization> {
        self.device_expires_at.filter(|at| *at > now)?;
        self.snapshot.device_authorization.as_ref()
    }

    pub(super) fn receive(&mut self, event: UpdateEvent) {
        if self.preview {
            return;
        }
        let snapshot = match event {
            UpdateEvent::Snapshot(snapshot)
                if self.waiting.is_none()
                    && snapshot.operation_id >= self.snapshot.operation_id =>
            {
                self.auto_install_awaiting_snapshot = false;
                snapshot
            }
            UpdateEvent::Reply(id, snapshot) if self.waiting == Some(id) => {
                self.waiting = None;
                self.action_rejected = snapshot.operation_id != id;
                if self.action_rejected {
                    self.auto_install_when_ready = false;
                    self.auto_install_awaiting_snapshot = false;
                }
                if snapshot.operation_id < self.snapshot.operation_id {
                    return;
                }
                snapshot
            }
            _ => return,
        };
        let deadline = Self::device_deadline(&snapshot);
        let same_episode = self.snapshot.operation_id == snapshot.operation_id
            && self
                .snapshot
                .device_authorization
                .as_ref()
                .map(|d| d.user_code.as_str())
                == snapshot
                    .device_authorization
                    .as_ref()
                    .map(|d| d.user_code.as_str());
        self.device_expires_at = match (deadline, self.device_expires_at) {
            (Some(current), Some(previous)) if same_episode => Some(current.min(previous)),
            (d, _) => d,
        };
        if !self
            .confirmation
            .as_ref()
            .is_some_and(|c| c.matches(&snapshot))
        {
            self.confirmation = None;
        }
        if !matches!(
            snapshot.state,
            UpdateState::Available
                | UpdateState::Downloading
                | UpdateState::Verifying
                | UpdateState::Ready
        ) {
            self.auto_install_when_ready = false;
            self.auto_install_awaiting_snapshot = false;
        }
        if !matches!(
            snapshot.state,
            UpdateState::Ready | UpdateState::DeferredVpn
        ) {
            self.install_after_vpn_disconnect = false;
        }
        if matches!(
            snapshot.state,
            UpdateState::Cancelled
                | UpdateState::RolledBack
                | UpdateState::NetworkError
                | UpdateState::SignatureError
                | UpdateState::NoSpace
                | UpdateState::AuthRequired
        ) {
            crate::update_apply::clear_reconnect_after_update_marker();
        }
        if snapshot.state != UpdateState::Installed {
            self.auto_relaunch_attempted = false;
        }
        self.snapshot = snapshot;
    }

    fn take_auto_install_if_ready(&mut self) -> bool {
        if self.auto_install_when_ready
            && !self.auto_install_awaiting_snapshot
            && self.waiting.is_none()
            && matches!(
                self.snapshot.state,
                UpdateState::Ready | UpdateState::DeferredVpn
            )
            && installable(&self.snapshot)
            && self.snapshot.allows(&UpdateCommand::Install)
        {
            self.auto_install_when_ready = false;
            true
        } else {
            false
        }
    }

    fn request(&mut self, sender: &UpdateSender, command: UpdateCommand) {
        let Some(operation_id) = self.snapshot.operation_id.checked_add(1) else {
            return;
        };
        let request = UpdateRequest {
            operation_id,
            command,
        };
        if self.waiting.is_some() || !still_allowed(&self.snapshot, &request) {
            return;
        }
        self.action_rejected = sender.try_send(request).is_err();
        if !self.action_rejected {
            self.waiting = Some(operation_id);
        }
    }
}

impl Ui {
    fn updater_action(&self, command: &UpdateCommand) -> bool {
        !self.readonly
            && self.update_requests.is_some()
            && self.update_view.waiting.is_none()
            && self.update_view.snapshot.allows(command)
    }

    pub(super) fn handle_update_event(&mut self, event: UpdateEvent, cx: &mut Context<Self>) {
        self.update_view.receive(event);
        if self.readonly || self.update_view.preview {
            return;
        }
        if self.update_view.take_auto_install_if_ready() {
            self.updater_install_now();
            return;
        }
        if can_restart_after_update(self.update_view.snapshot.state, self.readonly)
            && !self.update_view.auto_relaunch_attempted
        {
            self.update_view.auto_relaunch_attempted = true;
            self.relaunch_after_update(cx);
        }
    }

    fn updater_request(&mut self, command: UpdateCommand) {
        if !self.updater_action(&command) {
            return;
        }
        // Install never runs from ordinary button dispatch or settings changes.
        if matches!(command, UpdateCommand::Install) {
            return;
        }
        if matches!(command, UpdateCommand::Cancel) {
            self.update_view.auto_install_when_ready = false;
            self.update_view.auto_install_awaiting_snapshot = false;
            self.update_view.install_after_vpn_disconnect = false;
            crate::update_apply::clear_reconnect_after_update_marker();
        }
        if let Some(sender) = &self.update_requests {
            self.update_view.request(sender, command);
        }
    }

    fn vpn_active_for_update(&self) -> bool {
        self.online()
            || self.is_connecting()
            || self.status.as_ref().is_some_and(|s| {
                matches!(
                    s.network,
                    NetworkState::Connected | NetworkState::Connecting | NetworkState::Stopping
                )
            })
    }

    pub(super) fn updater_one_click(&mut self) {
        self.update_view.dismissed_banner_version = None;
        if self.readonly || self.update_requests.is_none() || self.update_view.waiting.is_some() {
            return;
        }
        match primary_update_action(
            &self.update_view.snapshot,
            self.update_view.install_after_vpn_disconnect,
        ) {
            Some(PrimaryUpdateAction::Install) => self.updater_install_now(),
            Some(PrimaryUpdateAction::Download) => self.updater_download_and_install(),
            None => {}
        }
    }

    fn updater_download_and_install(&mut self) {
        if !self.updater_action(&UpdateCommand::Download) {
            return;
        }
        self.update_view.dismissed_banner_version = None;
        if let Some(sender) = &self.update_requests {
            self.update_view.request(sender, UpdateCommand::Download);
            if self.update_view.waiting.is_some() {
                self.update_view.auto_install_when_ready = true;
                self.update_view.auto_install_awaiting_snapshot = true;
            }
        }
    }

    fn updater_install_now(&mut self) {
        self.update_view.auto_install_when_ready = false;
        self.update_view.auto_install_awaiting_snapshot = false;
        if !self.updater_action(&UpdateCommand::Install) || !installable(&self.update_view.snapshot)
        {
            return;
        }
        if self.vpn_active_for_update() {
            // User explicitly clicked 1-click Update while VPN is active:
            // save a short-lived auto-reconnect marker, cleanly disconnect VPN,
            // and let `continue_update_after_vpn_disconnect` start Install as soon
            // as the service confirms `NetworkState::Disconnected`.
            crate::update_apply::write_reconnect_after_update_marker();
            self.update_view.install_after_vpn_disconnect = true;
            self.send(Job::Control(Control::Disconnect));
            return;
        }
        self.updater_install_confirmed_disconnected();
    }

    fn updater_install_confirmed_disconnected(&mut self) {
        self.update_view.install_after_vpn_disconnect = false;
        self.update_view.confirmation = PendingInstall::new(&self.update_view.snapshot);
        self.updater_install();
    }

    pub(super) fn continue_update_after_vpn_disconnect(&mut self) {
        if !self.update_view.install_after_vpn_disconnect || self.busy {
            return;
        }
        match self.status.as_ref() {
            Some(st) if st.rollback_pending => {
                self.update_view.install_after_vpn_disconnect = false;
                crate::update_apply::clear_reconnect_after_update_marker();
            }
            Some(st) if st.network == NetworkState::Disconnected => {
                self.updater_install_confirmed_disconnected();
            }
            None => {
                self.updater_install_confirmed_disconnected();
            }
            _ => {}
        }
    }

    fn updater_install(&mut self) {
        let wanted = self.update_view.confirmation.take();
        if !self.updater_action(&UpdateCommand::Install)
            || !wanted.is_some_and(|c| c.matches(&self.update_view.snapshot))
        {
            return;
        }
        if let Some(sender) = &self.update_requests {
            // The updater independently rechecks trusted package and VPN state.
            // There is no request here to the VPN worker or Windows service.
            self.update_view.request(sender, UpdateCommand::Install);
        }
    }

    fn relaunch_after_update(&mut self, cx: &mut Context<Self>) {
        if !can_restart_after_update(self.update_view.snapshot.state, self.readonly) {
            return;
        }
        self.release_single_instance();
        match crate::update_apply::relaunch_current_exe() {
            Ok(()) => {
                self.tray = None;
                cx.quit();
            }
            Err(_) => {
                self.reacquire_single_instance();
                self.failed = true;
                self.feedback = Instant::now();
                self.message = self
                    .t(
                        "Не удалось перезапустить yokaze автоматически. Закройте и откройте приложение вручную.",
                        "Could not restart yokaze automatically. Close and reopen the app manually.",
                    )
                    .into();
            }
        }
    }

    fn updater_card_actions(&self, cx: &Context<Self>) -> Option<Div> {
        let s = &self.update_view.snapshot;
        let mut actions = row().gap_2().flex_wrap();
        let mut present = false;
        for (command, id, label, primary) in [
            (
                UpdateCommand::Check,
                "update-check",
                if matches!(
                    s.state,
                    UpdateState::NetworkError | UpdateState::Cancelled | UpdateState::NoSpace
                ) {
                    self.t("Повторить проверку", "Retry check")
                } else {
                    self.t("Проверить обновления", "Check for updates")
                },
                false,
            ),
            (
                UpdateCommand::Cancel,
                "update-cancel",
                self.t("Отменить", "Cancel"),
                false,
            ),
        ] {
            if self.updater_action(&command) {
                present = true;
                actions = actions.child(button(cx, id, label, primary, move |ui, _| {
                    ui.updater_request(command.clone())
                }));
            }
        }
        if can_restart_after_update(s.state, self.readonly) {
            present = true;
            actions = actions.child(button(
                cx,
                "update-restart",
                self.t("Перезапустить yokaze", "Restart yokaze"),
                true,
                |ui, cx| ui.relaunch_after_update(cx),
            ));
        } else if !self.readonly
            && self.update_requests.is_some()
            && self.update_view.waiting.is_none()
        {
            match primary_update_action(s, self.update_view.install_after_vpn_disconnect) {
                Some(PrimaryUpdateAction::Install) => {
                    present = true;
                    actions = actions.child(button(
                        cx,
                        "update-install",
                        self.t("Установить", "Install"),
                        true,
                        |ui, _| ui.updater_install_now(),
                    ));
                }
                Some(PrimaryUpdateAction::Download) => {
                    present = true;
                    actions = actions.child(button(
                        cx,
                        "update-download",
                        self.t("Обновить", "Update"),
                        true,
                        |ui, _| ui.updater_download_and_install(),
                    ));
                }
                None => {}
            }
        }
        present.then_some(actions.py_2())
    }

    fn update_install_card(&self, cx: &Context<Self>) -> Option<Div> {
        let confirmed = self.update_view.confirmation.as_ref()?;
        if !confirmed.matches(&self.update_view.snapshot)
            || !self.updater_action(&UpdateCommand::Install)
        {
            return None;
        }
        Some(col().gap_2().py_2().child(text(
            format!("{} · {}",self.t("Установить версию","Install version"),version_label(&confirmed.version)),
            14.,FG).font_weight(FontWeight::MEDIUM))
            .child(caption(self.t(
                "Установка может перезапустить приложение. Пока VPN подключён или его состояние неизвестно, она будет отложена.",
                "Installation may restart the app. It is deferred while the VPN is connected or its status is unknown.")))
            .child(row().gap_2().flex_wrap()
                .child(button(cx,"update-install-confirm",self.t("Установить","Install"),true,|ui,_|ui.updater_install()))
                .child(button(cx,"update-install-later",self.t("Позже","Later"),false,|ui,_|ui.update_view.confirmation=None))))
    }

    fn device_panel(&self, cx: &Context<Self>) -> Option<Div> {
        if self.update_view.snapshot.state != UpdateState::Authorizing {
            return None;
        }
        let Some(auth) = self.update_view.device(self.now) else {
            return Some(
                caption(self.t(
                    "Код недоступен или срок истёк. Запросите новый.",
                    "Code unavailable or expired. Request a new one.",
                ))
                .py_2(),
            );
        };
        let mut panel=col().gap_2().py_2().child(caption(self.t(
            "Откройте адрес в браузере и введите код. Приложение не запрашивает пароль.",
            "Open the address in a browser and enter the code. The app does not ask for your password.")))
            .child(text(auth.verification_uri,13.,LAVENDER))
            .child(text(auth.user_code.clone(),16.,FG).font_family("Consolas"));
        if !self.readonly {
            let id = self.update_view.snapshot.operation_id;
            panel = panel.child(
                row()
                    .gap_2()
                    .flex_wrap()
                    .child(button(
                        cx,
                        "update-device-copy",
                        self.t("Копировать код", "Copy code"),
                        false,
                        move |ui, cx| {
                            if !ui.readonly
                                && ui.update_view.snapshot.operation_id == id
                                && let Some(auth) = ui.update_view.device(Instant::now())
                            {
                                cx.write_to_clipboard(ClipboardItem::new_string(
                                    auth.user_code.clone(),
                                ));
                            }
                        },
                    ))
                    .child(button(
                        cx,
                        "update-uri-copy",
                        self.t("Копировать адрес", "Copy address"),
                        false,
                        move |ui, cx| {
                            if !ui.readonly
                                && ui.update_view.snapshot.operation_id == id
                                && let Some(auth) = ui.update_view.device(Instant::now())
                            {
                                cx.write_to_clipboard(ClipboardItem::new_string(
                                    auth.verification_uri.to_owned(),
                                ));
                            }
                        },
                    )),
            );
        }
        Some(panel)
    }
}

impl Ui {
    /// Compact floating bottom-right update toast with a single 1-click "Обновить" action
    /// (works even while VPN is connected) and live download/disconnect/install progress.
    pub(super) fn floating_update_toast(&self, cx: &Context<Self>) -> Option<Div> {
        if self.readonly || self.update_view.preview {
            return None;
        }
        // Avoid duplicating the same CTA when the user is already viewing Settings -> Updates.
        if self.page == 6 && self.settings_sub == 4 {
            return None;
        }
        let s = &self.update_view.snapshot;
        let in_flight = self.update_view.install_after_vpn_disconnect
            || matches!(
                s.state,
                UpdateState::Downloading | UpdateState::Verifying | UpdateState::Installing
            );
        let actionable = matches!(
            s.state,
            UpdateState::Available | UpdateState::Ready | UpdateState::DeferredVpn
        ) && s.target_version.as_ref().is_some_and(|v| !v.is_empty())
            && primary_update_action(s, self.update_view.install_after_vpn_disconnect).is_some();

        if !in_flight && !actionable {
            return None;
        }
        if !in_flight
            && let Some(target) = s.target_version.as_deref()
            && self.update_view.dismissed_banner_version.as_deref() == Some(target)
        {
            return None;
        }

        let target_ver = s.target_version.as_deref().map(version_label);
        let pct = progress(s);
        let headline = if self.update_view.install_after_vpn_disconnect {
            self.t(
                "Отключаем VPN для обновления…",
                "Disconnecting VPN to update…",
            )
            .to_owned()
        } else {
            match s.state {
                UpdateState::Downloading => match pct {
                    Some(p) => format!(
                        "{} · {p}%",
                        self.t("Скачиваем обновление", "Downloading update")
                    ),
                    None => self
                        .t("Скачиваем обновление…", "Downloading update…")
                        .to_owned(),
                },
                UpdateState::Verifying => self
                    .t("Проверяем подпись…", "Verifying signature…")
                    .to_owned(),
                UpdateState::Installing => self
                    .t("Устанавливаем обновление…", "Installing update…")
                    .to_owned(),
                _ => match target_ver.as_deref() {
                    Some(ver) => format!("{} · {ver}", self.t("Обновление", "Update")),
                    None => self.t("Доступно обновление", "Update available").to_owned(),
                },
            }
        };

        let mut header = row()
            .gap(px(10.))
            .min_w_0()
            .child(if in_flight && !self.reduced {
                art::signal(self.phase).into_any_element()
            } else {
                art::icon(30, 13.5, LAVENDER).into_any_element()
            })
            .child(
                text(headline, 12.5, FG)
                    .font_weight(FontWeight::MEDIUM)
                    .min_w_0()
                    .flex_shrink_1(),
            );

        if actionable && !in_flight {
            let btn_label = self.t("Обновить", "Update");
            header = header.child(
                interactive(
                    row()
                        .h(px(26.))
                        .px(px(11.))
                        .rounded_full()
                        .flex_shrink_0()
                        .bg(rgb(LAVENDER)),
                    "floating-update-now",
                    btn_label,
                    Role::Button,
                    true,
                )
                .hover(|h| h.bg(rgb(0xcac4ff)))
                .active(|h| h.bg(rgb(0xa39ae8)))
                .child(
                    text(btn_label, 12., 0x111216)
                        .font_weight(FontWeight::SEMIBOLD)
                        .whitespace_nowrap(),
                )
                .on_click(cx.listener(|ui, _, _, cx| {
                    ui.updater_one_click();
                    cx.notify();
                })),
            );
            let dismiss_ver = s.target_version.clone();
            header = header.child(
                interactive(
                    row()
                        .justify_center()
                        .size(px(24.))
                        .flex_shrink_0()
                        .rounded_full()
                        .text_color(rgb(MUTED))
                        .text_size(px(13.)),
                    "floating-update-dismiss",
                    self.t("Скрыть уведомление об обновлении", "Dismiss update notice"),
                    Role::Button,
                    false,
                )
                .hover(|h| h.bg(rgb(PANEL_ACTIVE)).text_color(rgb(FG)))
                .child("×")
                .on_click(cx.listener(move |ui, _, _, cx| {
                    ui.update_view.dismissed_banner_version = dismiss_ver.clone();
                    cx.notify();
                })),
            );
        } else if in_flight && self.updater_action(&UpdateCommand::Cancel) {
            header = header.child(
                interactive(
                    row()
                        .justify_center()
                        .size(px(24.))
                        .flex_shrink_0()
                        .rounded_full()
                        .text_color(rgb(MUTED))
                        .text_size(px(13.)),
                    "floating-update-cancel",
                    self.t("Отменить обновление", "Cancel update"),
                    Role::Button,
                    false,
                )
                .hover(|h| h.bg(rgb(PANEL_ACTIVE)).text_color(rgb(FG)))
                .child("×")
                .on_click(cx.listener(|ui, _, _, cx| {
                    ui.updater_request(UpdateCommand::Cancel);
                    cx.notify();
                })),
            );
        }

        Some(
            col()
                .relative()
                .overflow_hidden()
                .gap(px(7.))
                .max_w(px(360.))
                .bg(rgb(PANEL_HI))
                .border(px(1.25))
                .border_color(rgb(if in_flight { LAVENDER } else { BORDER_CTRL }))
                .rounded(px(13.))
                .pl(px(12.))
                .pr(px(9.))
                .py(px(8.))
                .child(header)
                .when_some(pct, |c, p| {
                    c.child(
                        div().w_full().h(px(3.)).rounded_full().bg(rgb(LINE)).child(
                            div()
                                .h(px(3.))
                                .w(relative(f32::from(p) / 100.))
                                .rounded_full()
                                .bg(rgb(LAVENDER)),
                        ),
                    )
                }),
        )
    }

    pub(super) fn updates_entry(&self, cx: &Context<Self>) -> Div {
        surface().child(
            item()
                .border_b_0()
                .gap_3()
                .child(
                    col()
                        .flex_1()
                        .min_w_0()
                        .gap_1()
                        .child(
                            text(self.t("Обновления", "Updates"), 14., FG)
                                .font_weight(FontWeight::MEDIUM),
                        )
                        .child(caption(format!(
                            "yokaze · {}",
                            version_label(env!("CARGO_PKG_VERSION"))
                        ))),
                )
                .child(button(
                    cx,
                    "open-updates",
                    self.t("Открыть", "Open"),
                    false,
                    |ui, _| ui.go_settings(6, 4),
                )),
        )
    }

    pub(super) fn updates_panel(&self, cx: &Context<Self>) -> Div {
        use UpdateState::*;
        let view = &self.update_view;
        let s = &view.snapshot;
        let (message, tone) = if view.install_after_vpn_disconnect {
            (
                self.t(
                    "Отключаем VPN для установки обновления…",
                    "Disconnecting VPN to install update…",
                ),
                LAVENDER,
            )
        } else {
            copy(s.state, self.en)
        };
        let mut title = col()
            .min_w_0()
            .flex_1()
            .gap_1()
            .child(
                text(
                    format!("yokaze   {}", version_label(env!("CARGO_PKG_VERSION"))),
                    15.,
                    FG,
                )
                .font_weight(FontWeight::SEMIBOLD),
            )
            .child(text(message, 13., tone));
        if let Some(target) = &s.target_version {
            title = title.child(caption(version_label(target)));
        }
        let mut header = item().gap_3().min_h(px(76.)).child(title);
        // The progress affordance uses bytes confirmed by the updater.
        if s.state == Downloading {
            let percent = progress(s);
            let detail = percent.map_or_else(|| format!("{} B", s.downloaded), |p| format!("{p}%"));
            header = header.child(
                col()
                    .w(px(144.))
                    .gap_1()
                    .flex_shrink_0()
                    .child(text(detail, 13., LAVENDER))
                    .when_some(percent, |c, p| {
                        c.child(
                            div().h(px(4.)).rounded_full().bg(rgb(LINE)).child(
                                div()
                                    .h(px(4.))
                                    .w(px(144. * f32::from(p) / 100.))
                                    .rounded_full()
                                    .bg(rgb(LAVENDER)),
                            ),
                        )
                    }),
            );
        }
        let last = s
            .last_checked_unix
            .filter(|v| *v <= 253_402_300_799)
            .map(|t| {
                format!(
                    "{} · {:02}:{:02} UTC",
                    setup::format_utc_date(t),
                    t / 3600 % 24,
                    t / 60 % 60
                )
            })
            .unwrap_or_else(|| self.t("Нет данных", "No data").to_owned());
        let mut card =
            surface()
                .when(view.preview, |c| {
                    c.child(
                        text(
                            self.t("Демонстрация · Тестовые данные", "Preview · Test data"),
                            12.,
                            WARM,
                        )
                        .py_2(),
                    )
                })
                .child(header)
                .when(s.state == Unavailable, |c| {
                    c.child(caption(self.t(
                "Источник обновлений не настроен. Установка и вход выключены.",
                "No update source is configured. Installation and sign-in are disabled.")).pb_2())
                })
                .when(s.state == Installed, |c| {
                    c.child(
                        caption(self.t(
                            "Перезапустите приложение, чтобы применить новую версию.",
                            "Restart the app to apply the new version.",
                        ))
                        .pb_2(),
                    )
                })
                .when(view.action_rejected, |c| {
                    c.child(
                        text(
                            self.t(
                                "Действие больше недоступно. Проверьте текущий статус.",
                                "Action no longer available. Check the current status.",
                            ),
                            12.,
                            WARM,
                        )
                        .py_2(),
                    )
                })
                .when(view.waiting.is_some(), |c| {
                    c.child(caption(self.t("Ожидаем ответа…", "Waiting for a response…")).py_2())
                })
                .when_some(self.device_panel(cx), |c, p| c.child(p))
                .when_some(self.updater_card_actions(cx), |c, p| c.child(p))
                .when_some(self.update_install_card(cx), |c, p| c.child(p))
                .child(
                    item()
                        .gap_2()
                        .border_b_0()
                        .child(caption(self.t("Последняя проверка", "Last checked")))
                        .child(text(last, 13., PEARL)),
                );
        if let Some(notes) = s.notes.as_ref().filter(|n| !n.trim().is_empty()) {
            card = card.child(row().pb_2().child(button(
                cx,
                "show-update-notes",
                if view.notes_open {
                    self.t("Скрыть изменения", "Hide changes")
                } else {
                    self.t("Показать изменения", "Show changes")
                },
                false,
                |ui, _| {
                    let view = &mut ui.update_view;
                    view.notes_open = !view.notes_open;
                    let now = Instant::now();
                    view.enter
                        .target(if view.notes_open { 0. } else { 1. }, 0.16, now);
                },
            )));
            let visible = 1. - view.enter.value(self.now);
            if visible > 0. {
                card = card.child(
                    caption(notes.chars().take(4096).collect::<String>())
                        .pb_2()
                        .opacity(visible),
                );
            }
        }
        let mut prefs = surface();
        for (i, (name, on)) in [
            (
                self.t("Автоматически проверять обновления", "Check automatically"),
                s.settings.auto_check,
            ),
            (
                self.t("Скачивать в фоне", "Download in background"),
                s.settings.background_download,
            ),
            (
                self.t(
                    "Устанавливать при следующем запуске",
                    "Install on next launch",
                ),
                s.settings.install_on_startup,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let mut desired: UpdateSettings = s.settings.clone();
            match i {
                0 => desired.auto_check = !on,
                1 => desired.background_download = !on,
                _ => desired.install_on_startup = !on,
            }
            let command = UpdateCommand::Configure(desired);
            let mut line = item()
                .gap_3()
                .child(text(name, 13., PEARL).flex_1().min_w_0());
            if self.updater_action(&command) {
                line = line.child(
                    interactive(
                        row()
                            .h(px(32.))
                            .w(px(46.))
                            .rounded_full()
                            .justify_center()
                            .flex_shrink_0(),
                        ("update-setting", i),
                        name,
                        Role::Switch,
                        false,
                    )
                    .aria_toggled(Toggled::from(on))
                    .child(
                        div()
                            .relative()
                            .w(px(40.))
                            .h(px(22.))
                            .rounded_full()
                            .bg(rgb(if on { LAVENDER } else { 0x383842 }))
                            .child(
                                div()
                                    .absolute()
                                    .top(px(3.))
                                    .left(px(if on { 21. } else { 3. }))
                                    .size(px(16.))
                                    .rounded_full()
                                    .bg(rgb(if on { BG } else { FG })),
                            ),
                    )
                    .on_click(cx.listener(move |ui, _, _, cx| {
                        ui.updater_request(command.clone());
                        cx.notify();
                    })),
                );
            } else {
                line = line.child(caption(if s.state == Unavailable {
                    self.t("Недоступно", "Unavailable")
                } else if on {
                    self.t("Вкл.", "On")
                } else {
                    self.t("Выкл.", "Off")
                }));
            }
            prefs = prefs.child(line);
        }
        let stable = self.t("Стабильный", "Stable");
        let preview = self.t("Предварительный", "Prerelease");
        let mut desired = s.settings.clone();
        let other_channel = match s.settings.channel {
            Channel::Stable => {
                desired.channel = Channel::Prerelease;
                preview
            }
            Channel::Prerelease => {
                desired.channel = Channel::Stable;
                stable
            }
        };
        let channel = match s.settings.channel {
            Channel::Stable => stable,
            Channel::Prerelease => preview,
        };
        let command = UpdateCommand::Configure(desired);
        let mut channel_line = item().gap_2().child(
            col()
                .min_w_0()
                .flex_1()
                .gap_1()
                .child(text(self.t("Канал обновлений", "Channel"), 13., PEARL))
                .child(caption(if s.state == Unavailable {
                    self.t("Не настроен", "Not configured")
                } else {
                    channel
                })),
        );
        if self.updater_action(&command) {
            channel_line = channel_line.child(button(
                cx,
                "update-channel",
                other_channel,
                false,
                move |ui, _| ui.updater_request(command.clone()),
            ));
        }
        let mut account_line = item().gap_2().border_b_0().child(
            col()
                .min_w_0()
                .flex_1()
                .gap_1()
                .child(text("GitHub", 13., PEARL))
                .child(tip_text(
                    "update-account",
                    github_account_subtitle(s, self.en),
                    13.,
                    MUTED,
                )),
        );
        let (command, label) = if s.username.is_some() || s.actions.disconnect {
            (UpdateCommand::Disconnect, self.t("Отключить", "Disconnect"))
        } else {
            (UpdateCommand::Connect, self.t("Подключить…", "Connect…"))
        };
        if self.updater_action(&command) {
            account_line = account_line.child(button(
                cx,
                "update-account-action",
                label,
                false,
                move |ui, _| ui.updater_request(command.clone()),
            ));
        }
        prefs = prefs.child(channel_line).child(account_line);
        col()
            .gap_3()
            .child(
                split()
                    .child(section_title(self.t("Обновления", "Updates")))
                    .child(button(
                        cx,
                        "updates-general",
                        self.t("К общим настройкам", "Back to General"),
                        false,
                        |ui, _| ui.go_settings(6, 0),
                    )),
            )
            .child(card)
            .child(prefs)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DEVICE_URI, PendingInstall, PrimaryUpdateAction, UpdateEvent, UpdateView,
        can_restart_after_update, copy, github_account_subtitle, primary_update_action, progress,
        run_worker, run_worker_with, still_allowed, valid_device_code, version_label,
    };
    use crate::worker::Event;
    use std::time::Instant;
    use vpn_updater::{
        Channel, DeviceAuthorization, UpdateActions, UpdateCommand, UpdatePort, UpdateRequest,
        UpdateSettings, UpdateSnapshot, UpdateState,
    };

    #[test]
    fn version_label_uses_the_compiled_version() {
        assert_eq!(version_label("0.2.0-rc.2"), "0.2.0 RC2");
        assert_eq!(version_label("0.2.0"), "0.2.0");
        assert_eq!(version_label("1.0.0-rc.x"), "1.0.0-rc.x");
    }
    #[test]
    fn offline_is_not_up_to_date() {
        let v = UpdateView::new(None);
        assert!(!v.preview);
        assert_eq!(v.snapshot.state, UpdateState::Unavailable);
        assert!(!v.snapshot.actions.install && !v.snapshot.actions.check);
        assert_eq!(
            UpdateView::new(Some("other")).snapshot.state,
            UpdateState::Unavailable
        );
    }
    #[test]
    fn no_invented_progress() {
        let mut s = UpdateSnapshot::default();
        s.state = UpdateState::Downloading;
        assert_eq!(progress(&s), None);
        s.total = Some(0);
        assert_eq!(progress(&s), None);
        s.total = Some(4);
        s.downloaded = 5;
        assert_eq!(progress(&s), None);
        s.total = Some(u64::MAX);
        s.downloaded = u64::MAX;
        assert_eq!(progress(&s), Some(100));
        s.state = UpdateState::Verifying;
        assert_eq!(progress(&s), None);
    }
    #[test]
    fn disabled_and_stale_requests_never_pass_worker_gate() {
        let mut snapshot = UpdateSnapshot::default();
        let request = UpdateRequest {
            operation_id: 1,
            command: UpdateCommand::Install,
        };
        assert!(!still_allowed(&snapshot, &request));
        snapshot.state = UpdateState::Ready;
        snapshot.actions.install = true;
        assert!(!still_allowed(&snapshot, &request));
        snapshot.target_version = Some("0.2.0-rc.3".into());
        assert!(still_allowed(&snapshot, &request));
        snapshot.operation_id = 1;
        assert!(!still_allowed(&snapshot, &request));
        snapshot.operation_id = u64::MAX;
        assert!(!still_allowed(&snapshot, &request));
    }

    #[test]
    fn confirmation_and_old_replies_cannot_target_another_release() {
        let s = UpdateSnapshot {
            operation_id: 5,
            state: UpdateState::Ready,
            target_version: Some("0.2.0-rc.3".into()),
            actions: UpdateActions {
                install: true,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut view = UpdateView::new(None);
        view.receive(UpdateEvent::Snapshot(s.clone()));
        view.confirmation = PendingInstall::new(&view.snapshot);
        assert!(view.confirmation.is_some());
        view.waiting = Some(6);
        view.receive(UpdateEvent::Reply(4, UpdateSnapshot::default()));
        assert_eq!(view.waiting, Some(6));
        let next = UpdateSnapshot {
            operation_id: 6,
            target_version: Some("0.2.0-rc.4".into()),
            state: UpdateState::DeferredVpn,
            ..s.clone()
        };
        view.receive(UpdateEvent::Reply(6, next));
        assert!(view.waiting.is_none());
        assert!(view.confirmation.is_none());
        view.receive(UpdateEvent::Snapshot(s));
        assert_eq!(view.snapshot.operation_id, 6);
        assert_eq!(view.snapshot.state, UpdateState::DeferredVpn);
    }

    #[test]
    fn only_a_current_finite_github_device_code_is_presented() {
        assert!(valid_device_code("ABCD-1234"));
        assert!(!valid_device_code("abc!-1234"));
        let mut s = UpdateSnapshot {
            operation_id: 4,
            state: UpdateState::Authorizing,
            device_authorization: Some(DeviceAuthorization {
                verification_uri: DEVICE_URI,
                user_code: "ABCD-1234".into(),
                expires_in_s: 120,
            }),
            ..Default::default()
        };
        let mut view = UpdateView::new(None);
        view.receive(UpdateEvent::Snapshot(s.clone()));
        let initial_deadline = view.device_expires_at.unwrap();
        assert!(view.device(Instant::now()).is_some());
        assert!(view.device(initial_deadline).is_none());
        view.receive(UpdateEvent::Snapshot(s.clone()));
        assert_eq!(view.device_expires_at, Some(initial_deadline));
        s.device_authorization.as_mut().unwrap().verification_uri = "https://invalid.example";
        view.receive(UpdateEvent::Snapshot(s));
        assert!(view.device(Instant::now()).is_none());
    }

    #[test]
    fn mock_port_dispatches_only_authorized_commands_and_defers_install() {
        #[derive(Default)]
        struct Mock {
            snapshot: UpdateSnapshot,
        }
        impl UpdatePort for Mock {
            fn snapshot(&self) -> UpdateSnapshot {
                self.snapshot.clone()
            }
            fn dispatch(&mut self, request: UpdateRequest) -> UpdateSnapshot {
                assert!(matches!(request.command, UpdateCommand::Install));
                self.snapshot.operation_id = request.operation_id;
                self.snapshot.state = UpdateState::DeferredVpn;
                self.snapshot.clone()
            }
        }
        let mut mock = Mock::default();
        mock.snapshot.state = UpdateState::Ready;
        mock.snapshot.target_version = Some("0.2.0-rc.3".into());
        mock.snapshot.actions.install = true;
        let (sender, receiver) = std::sync::mpsc::sync_channel(2);
        let (events, mut rx) = tokio::sync::mpsc::unbounded_channel();
        sender
            .send(UpdateRequest {
                operation_id: 1,
                command: UpdateCommand::Download,
            })
            .unwrap();
        sender
            .send(UpdateRequest {
                operation_id: 1,
                command: UpdateCommand::Install,
            })
            .unwrap();
        drop(sender);
        run_worker(&mut mock, receiver, events);
        assert!(
            matches!(rx.try_recv().unwrap(),Event::Update(UpdateEvent::Snapshot(ref s))
            if s.state==UpdateState::Ready && s.operation_id==0)
        );
        assert!(
            matches!(rx.try_recv().unwrap(),Event::Update(UpdateEvent::Reply(1,ref s))
            if s.state==UpdateState::Ready && s.operation_id==0)
        );
        assert!(
            matches!(rx.try_recv().unwrap(),Event::Update(UpdateEvent::Reply(1,ref s))
            if s.state==UpdateState::DeferredVpn && s.operation_id==1)
        );
    }

    #[test]
    fn observer_states_are_distinct_in_both_languages() {
        let mut ru = std::collections::BTreeSet::new();
        let mut en = std::collections::BTreeSet::new();
        for suffix in [
            "never",
            "checking",
            "latest",
            "available",
            "download",
            "verify",
            "ready",
            "deferred",
            "auth",
            "device",
            "installing",
            "network",
            "signature",
            "space",
            "rollback",
            "installed",
            "cancelled",
        ] {
            let scene = format!("update_{suffix}");
            let v = UpdateView::new(Some(&scene));
            assert!(v.preview);
            let state = v.snapshot.state;
            assert!(ru.insert(copy(state, false).0));
            assert!(en.insert(copy(state, true).0));
        }
    }

    #[test]
    fn live_worker_polls_async_transitions_and_persists_confirmed_settings() {
        use std::sync::{Arc, Mutex};
        use std::time::Duration;

        struct AsyncPort {
            state: Arc<Mutex<UpdateSnapshot>>,
        }
        impl UpdatePort for AsyncPort {
            fn snapshot(&self) -> UpdateSnapshot {
                self.state.lock().unwrap().clone()
            }
            fn dispatch(&mut self, request: UpdateRequest) -> UpdateSnapshot {
                let mut s = self.state.lock().unwrap();
                s.operation_id = request.operation_id;
                let reply = s.clone();
                let shared = Arc::clone(&self.state);
                match request.command {
                    UpdateCommand::Check => {
                        std::thread::spawn(move || {
                            std::thread::sleep(Duration::from_millis(30));
                            let mut s = shared.lock().unwrap();
                            s.state = UpdateState::Available;
                            s.target_version = Some("0.2.0-rc.3".into());
                        });
                    }
                    UpdateCommand::Configure(next) => {
                        std::thread::spawn(move || {
                            std::thread::sleep(Duration::from_millis(30));
                            let mut s = shared.lock().unwrap();
                            s.settings = next;
                        });
                    }
                    _ => {}
                }
                reply
            }
        }

        let initial = UpdateSnapshot {
            state: UpdateState::NeverChecked,
            actions: UpdateActions {
                check: true,
                configure: true,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut port = AsyncPort {
            state: Arc::new(Mutex::new(initial)),
        };
        let (sender, receiver) = std::sync::mpsc::sync_channel(4);
        let (events, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let saved = Arc::new(Mutex::new(Vec::<UpdateSettings>::new()));
        let saved_cb = Arc::clone(&saved);
        let handle = std::thread::spawn(move || {
            run_worker_with(&mut port, receiver, events, move |s| {
                saved_cb.lock().unwrap().push(s.clone());
            });
        });

        // Initial snapshot
        assert!(matches!(
            rx.blocking_recv().unwrap(),
            Event::Update(UpdateEvent::Snapshot(s)) if s.state == UpdateState::NeverChecked
        ));

        // Non-blocking Check returns NeverChecked ack, then async thread publishes Available.
        sender
            .send(UpdateRequest {
                operation_id: 1,
                command: UpdateCommand::Check,
            })
            .unwrap();
        assert!(matches!(
            rx.blocking_recv().unwrap(),
            Event::Update(UpdateEvent::Reply(1, s)) if s.state == UpdateState::NeverChecked
        ));
        assert!(matches!(
            rx.blocking_recv().unwrap(),
            Event::Update(UpdateEvent::Snapshot(s)) if s.state == UpdateState::Available
        ));

        // Async Configure persists settings once confirmed in snapshot.
        let desired = UpdateSettings {
            auto_check: false,
            background_download: false,
            install_on_startup: true,
            channel: Channel::Stable,
        };
        sender
            .send(UpdateRequest {
                operation_id: 2,
                command: UpdateCommand::Configure(desired.clone()),
            })
            .unwrap();
        assert!(matches!(
            rx.blocking_recv().unwrap(),
            Event::Update(UpdateEvent::Reply(2, _))
        ));
        assert!(matches!(
            rx.blocking_recv().unwrap(),
            Event::Update(UpdateEvent::Snapshot(s)) if s.settings == desired
        ));

        drop(sender);
        handle.join().unwrap();
        assert_eq!(saved.lock().unwrap().as_slice(), &[desired]);
    }

    #[test]
    fn restart_action_only_enabled_after_install_in_interactive_mode() {
        assert!(can_restart_after_update(UpdateState::Installed, false));
        assert!(!can_restart_after_update(UpdateState::Installed, true));
        assert!(!can_restart_after_update(UpdateState::Ready, false));
        assert!(!can_restart_after_update(UpdateState::UpToDate, false));
    }

    #[test]
    fn one_click_auto_install_fires_once_on_ready_and_clears_on_defer_or_error() {
        let mut view = UpdateView::new(None);
        view.auto_install_when_ready = true;
        view.receive(UpdateEvent::Snapshot(UpdateSnapshot {
            operation_id: 2,
            state: UpdateState::Downloading,
            target_version: Some("0.2.0-rc.3".into()),
            ..Default::default()
        }));
        assert!(!view.take_auto_install_if_ready());
        assert!(view.auto_install_when_ready);

        view.receive(UpdateEvent::Snapshot(UpdateSnapshot {
            operation_id: 3,
            state: UpdateState::Ready,
            target_version: Some("0.2.0-rc.3".into()),
            actions: UpdateActions {
                install: true,
                ..Default::default()
            },
            ..Default::default()
        }));
        assert!(view.take_auto_install_if_ready());
        assert!(!view.take_auto_install_if_ready());

        // Rollback or error clears pending auto-install and VPN disconnect wait so it never loops.
        view.auto_install_when_ready = true;
        view.install_after_vpn_disconnect = true;
        view.receive(UpdateEvent::Snapshot(UpdateSnapshot {
            operation_id: 4,
            state: UpdateState::RolledBack,
            target_version: Some("0.2.0-rc.4".into()),
            actions: UpdateActions {
                install: true,
                ..Default::default()
            },
            ..Default::default()
        }));
        assert!(!view.auto_install_when_ready);
        assert!(!view.install_after_vpn_disconnect);
    }

    #[test]
    fn github_account_subtitle_reflects_anonymous_and_signed_in_modes() {
        let mut s = UpdateSnapshot::default();
        s.state = UpdateState::NeverChecked;
        s.actions.check = true;
        s.actions.connect = true;
        assert_eq!(
            github_account_subtitle(&s, false),
            "Публичные релизы (без входа)"
        );
        assert_eq!(
            github_account_subtitle(&s, true),
            "Public releases (no sign-in)"
        );

        s.actions.connect = false;
        assert_eq!(github_account_subtitle(&s, false), "Публичные релизы");
        assert_eq!(github_account_subtitle(&s, true), "Public releases");

        s.actions.disconnect = true;
        assert_eq!(github_account_subtitle(&s, false), "Подключено");
        assert_eq!(github_account_subtitle(&s, true), "Signed in");

        s.username = Some("scarexx".into());
        assert_eq!(github_account_subtitle(&s, false), "scarexx");
        assert_eq!(github_account_subtitle(&s, true), "scarexx");
    }

    #[test]
    fn anonymous_one_click_update_works_without_github_username() {
        let mut view = UpdateView::new(None);
        let available = UpdateSnapshot {
            operation_id: 1,
            state: UpdateState::Available,
            username: None,
            target_version: Some("0.2.0-rc.3".into()),
            actions: UpdateActions {
                check: true,
                download: true,
                ..Default::default()
            },
            ..Default::default()
        };
        view.receive(UpdateEvent::Snapshot(available.clone()));
        assert!(still_allowed(
            &view.snapshot,
            &UpdateRequest {
                operation_id: 2,
                command: UpdateCommand::Download,
            }
        ));
        view.auto_install_when_ready = true;

        let ready = UpdateSnapshot {
            operation_id: 2,
            state: UpdateState::Ready,
            username: None,
            target_version: Some("0.2.0-rc.3".into()),
            actions: UpdateActions {
                check: true,
                install: true,
                ..Default::default()
            },
            ..Default::default()
        };
        view.receive(UpdateEvent::Snapshot(ready));
        assert!(view.take_auto_install_if_ready());
        assert!(PendingInstall::new(&view.snapshot).is_some());
    }

    #[test]
    fn primary_update_action_prefers_install_over_download_and_hides_during_vpn_disconnect() {
        let both_ready = UpdateSnapshot {
            operation_id: 4,
            state: UpdateState::Ready,
            target_version: Some("0.2.0-rc.6".into()),
            actions: UpdateActions {
                check: true,
                cancel: true,
                download: true,
                install: true,
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(
            primary_update_action(&both_ready, false),
            Some(PrimaryUpdateAction::Install)
        );
        assert_eq!(primary_update_action(&both_ready, true), None);

        let available = UpdateSnapshot {
            operation_id: 2,
            state: UpdateState::Available,
            target_version: Some("0.2.0-rc.6".into()),
            actions: UpdateActions {
                check: true,
                download: true,
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(
            primary_update_action(&available, false),
            Some(PrimaryUpdateAction::Download)
        );

        let installed = UpdateSnapshot {
            operation_id: 5,
            state: UpdateState::Installed,
            target_version: Some("0.2.0-rc.6".into()),
            actions: UpdateActions {
                check: true,
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(primary_update_action(&installed, false), None);
    }

    #[test]
    fn auto_install_ignores_stale_ready_reply_until_fresh_snapshot_arrives() {
        let mut view = UpdateView::new(None);
        let ready = UpdateSnapshot {
            operation_id: 2,
            state: UpdateState::Ready,
            target_version: Some("0.2.0-rc.6".into()),
            actions: UpdateActions {
                check: true,
                install: true,
                ..Default::default()
            },
            ..Default::default()
        };
        view.waiting = Some(2);
        view.auto_install_when_ready = true;
        view.auto_install_awaiting_snapshot = true;

        // Even if a port echoes Ready in Reply(2), auto-install must not fire before a fresh Snapshot.
        view.receive(UpdateEvent::Reply(2, ready.clone()));
        assert!(!view.action_rejected);
        assert!(!view.take_auto_install_if_ready());
        assert!(view.auto_install_when_ready);

        // Once the worker publishes an authoritative Snapshot(Ready), auto-install fires once.
        view.receive(UpdateEvent::Snapshot(ready.clone()));
        assert!(view.take_auto_install_if_ready());
        assert!(!view.take_auto_install_if_ready());

        // A rejected Reply clears pending auto-install intent.
        view.waiting = Some(3);
        view.auto_install_when_ready = true;
        view.auto_install_awaiting_snapshot = true;
        view.receive(UpdateEvent::Reply(3, ready));
        assert!(view.action_rejected);
        assert!(!view.auto_install_when_ready);
        assert!(!view.auto_install_awaiting_snapshot);
    }
}
