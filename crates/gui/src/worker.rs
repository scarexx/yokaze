use crate::setup::{self, Input, Plan, Result};
use std::{
    fs, io,
    os::windows::process::CommandExt,
    path::PathBuf,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use vpn_host::system_proxy;
use vpn_ipc::{
    Control, ControlStatus, GroupMember, NetworkState,
    pipe::{Client, DEFAULT_PIPE},
};

pub enum Job {
    Import(Input),
    Admin(&'static str),
    /// A queued route update must not finish the foreground task.
    Sync(Control),
    Control(Control),
    Explain {
        host: Option<String>,
        process: Option<String>,
        port: Option<u16>,
        tcp: bool,
    },
    Recover,
    Lease,
    Export(PathBuf),
    Page(usize),
    Wake,
    FetchFavicon {
        domain: String,
        persist: bool,
        proxy_addr: Option<std::net::SocketAddr>,
        allow_network: bool,
    },
}
impl Job {
    // A custom pipe is diagnostic-only. Never forward a command from
    // an observer window to the system service, even if a menu goes stale.
    pub fn allowed_in_observer(&self) -> bool {
        matches!(
            self,
            Job::Import(_)
                | Job::Page(_)
                | Job::Wake
                | Job::Explain { .. }
                | Job::FetchFavicon { persist: false, .. }
        )
    }
}
pub type Notice = (&'static str, &'static str);
pub enum Event {
    Update(crate::updates::UpdateEvent),
    Sample(
        Option<ControlStatus>,
        bool,
        bool,
        Option<setup::ServiceInfoView>,
    ),
    Explained(vpn_ipc::RouteDecision),
    Done(std::result::Result<Notice, Notice>, bool),
    Imported(Plan),
    Refreshed {
        id: u64,
        dns: bool,
    },
    FaviconLoaded {
        domain: String,
        decoded: Option<crate::site_icons::DecodedFavicon>,
        attempted_network: bool,
    },
}

enum WorkerError {
    Notice(Notice),
    Other(Box<dyn std::error::Error>),
}

impl<E: Into<Box<dyn std::error::Error>>> From<E> for WorkerError {
    fn from(error: E) -> Self {
        Self::Other(error.into())
    }
}

pub fn admin_notice(code: &str) -> Notice {
    match code {
        "uac_cancelled" => (
            "Запрос прав администратора (UAC) отменён.",
            "Administrator prompt (UAC) was cancelled.",
        ),
        "recover_first" => (
            "Остались незавершённые маршруты после прошлого сбоя. Выполните восстановление сети в Диагностике.",
            "Pending network routes from a previous crash. Run network recovery in Diagnostics.",
        ),
        "service_build_mismatch" => (
            "Версия yokaze-service.exe не совпадает с GUI. Запускайте yokaze.exe из полной папки сборки.",
            "yokaze-service.exe does not match this GUI build. Run yokaze.exe from the full build folder.",
        ),
        "wintun_missing" => (
            "Не найден или не прошёл проверку подписанный wintun.dll рядом с yokaze.exe.",
            "Official signed wintun.dll is missing or failed verification next to yokaze.exe.",
        ),
        "uplink_unavailable" => (
            "Выбранный сетевой адаптер неактивен. Выберите активный интерфейс в Настройках → Соединение.",
            "Selected network adapter is unavailable. Pick an active interface in Settings → Network.",
        ),
        "foreign_installation" => (
            "Обнаружена сторонняя служба Yokaze. Удалите её перед переустановкой.",
            "A foreign Yokaze service installation was detected. Remove it before reinstalling.",
        ),
        "stop_first" => (
            "Служба ещё останавливается. Подождите пару секунд и повторите.",
            "The service is still stopping. Wait a moment and retry.",
        ),
        "awg_requires_tun" => (
            "Для AmneziaWG требуется режим Full TUN.",
            "AmneziaWG requires Full TUN mode.",
        ),
        "profile_invalid" => (
            "Профиль содержит ошибки или устарел. Переимпортируйте профиль в Настройках → Профили.",
            "The profile is invalid or outdated. Re-import it in Settings → Profiles.",
        ),
        "access_denied" => (
            "Нет прав администратора для управления службой Windows.",
            "Administrator permission is required to manage the Windows service.",
        ),
        "service_start_failed" => (
            "Служба Windows не запустилась. Откройте Настройки → Диагностика для восстановления.",
            "Windows service failed to start. Open Settings → Diagnostics to recover.",
        ),
        _ => (
            "Операция службы не выполнена. Откройте Настройки → Диагностика.",
            "Service operation failed. Open Settings → Diagnostics.",
        ),
    }
}

pub fn explain_reason(code: &str) -> Notice {
    match code {
        "adapter_conflict" => (
            "Конфликт адаптера Wintun. Удалите старый адаптер или выполните восстановление в диагностике.",
            "Wintun adapter conflict. Remove the stale adapter or run recovery in Diagnostics.",
        ),
        "uplink_unavailable" => (
            "Физический интерфейс недоступен. Выберите активный адаптер в настройках.",
            "Physical uplink unavailable. Select an active adapter in Settings.",
        ),
        "route_conflict" => (
            "Конфликт маршрутов Windows. Выполните откат маршрутов и DNS в диагностике.",
            "Windows route conflict. Run route and DNS recovery in Diagnostics.",
        ),
        "wintun_error" => (
            "Ошибка драйвера Wintun. Проверьте права службы и файл wintun.dll.",
            "Wintun driver error. Check service permissions and wintun.dll.",
        ),
        "awg_handshake_timeout" => (
            "Тайм-аут рукопожатия AmneziaWG. Проверьте доступность сервера и ключи профиля.",
            "AmneziaWG handshake timed out. Check server reachability and profile keys.",
        ),
        "policy_error" => (
            "Ошибка политики маршрутизации. Проверьте правила профиля в разделе Маршруты.",
            "Routing policy error. Check profile rules in Routing.",
        ),
        "core_start_failed" => (
            "Не удалось запустить транспортное ядро. Проверьте конфигурацию профиля в диагностике.",
            "Transport core failed to start. Check profile configuration in Diagnostics.",
        ),
        _ => (
            "Сбой операции службы. Подробности доступны в диагностике.",
            "Service operation failed. Check Diagnostics for details.",
        ),
    }
}
// Never expose raw provider errors, response bodies or subscription tokens.
fn import_notice(error: &str) -> Notice {
    match error {
        "subscription HTTP 502" => (
            "HTTP 502. Шлюз подписки не получил ответ. Проверьте полную ссылку или повторите позже.",
            "HTTP 502. Check the full subscription URL or retry later.",
        ),
        "subscription HTTP 401" | "subscription HTTP 403" => (
            "Доступ к подписке запрещён. Проверьте срок действия и права устройства.",
            "Access denied. Check subscription expiry and device access.",
        ),
        "subscription HTTP 404" | "subscription HTTP 410" => (
            "Подписка не найдена. Скопируйте полную ссылку из личного кабинета.",
            "Subscription not found. Copy the full link from your account.",
        ),
        "subscription returned markup" | "empty subscription" => (
            "Вместо профиля получена страница или пустой ответ. Скопируйте прямую ссылку подписки (Mihomo, Base64 или Happ).",
            "Page or empty response. Copy the direct subscription URL (Mihomo, Base64, or Happ).",
        ),
        "subscription download failed" => (
            "Не удалось загрузить подписку. Проверьте соединение и доступность сервера.",
            "Download failed. Check your connection and server availability.",
        ),
        s if s.starts_with("subscription HTTP 3") => (
            "Сервер перенаправляет запрос. Нужна прямая HTTPS-ссылка на подписку.",
            "Redirect refused. Use a direct HTTPS subscription URL.",
        ),
        s if s.starts_with("subscription HTTP ") => (
            "Сервер вернул ошибку HTTP. Проверьте ссылку и доступность подписки.",
            "HTTP error. Check subscription URL and availability.",
        ),
        "profile includes unsupported proxy transports or providers"
        | "unsupported VLESS carrier"
        | "unsupported VLESS options"
        | "unsupported proxy carrier"
        | "unsupported proxy options"
        | "unsupported proxy protocol" => (
            "В профиле есть неподдерживаемые узлы или параметры транспорта.",
            "Unsupported nodes or transport options.",
        ),
        _ => (
            "Не удалось импортировать профиль. Проверьте формат и параметры узлов.",
            "Import failed. Check profile format and node settings.",
        ),
    }
}

fn completion(job: &Job) -> Notice {
    match job {
        Job::Import(Input::Refresh(_)) => ("Подписка обновлена", "Subscription updated"),
        Job::Import(_) => ("Профиль добавлен", "Profile added"),
        Job::Admin("install" | "start") => (
            "Проверяем доступность службы",
            "Checking service availability",
        ),
        Job::Control(Control::SetDomainRules { .. }) => (
            "Служба приняла правила сайтов",
            "Service accepted website rules",
        ),
        Job::Control(Control::SetAppRules { .. }) => (
            "Служба приняла правила программ",
            "Service accepted app rules",
        ),
        Job::Control(Control::SetRouteMode { .. }) => (
            "Служба приняла режим маршрутизации",
            "Service accepted routing mode",
        ),
        Job::Control(Control::SelectGroup { .. } | Control::Select { .. }) => (
            "Служба приняла выбор сервера",
            "Service accepted server selection",
        ),
        Job::Control(Control::SetAwgExperiments { .. }) => (
            "Настройки сохранены. Состояние туннеля не изменилось.",
            "Settings saved. Tunnel unchanged.",
        ),
        Job::Control(Control::CheckPrimary) => ("Проверка запущена", "Check started"),
        Job::Control(Control::CancelCheck) => ("Проверка отменена", "Check cancelled"),
        Job::Control(Control::ProbeGroups) => (
            "Запрос на HTTP-проверку узлов отправлен",
            "Node HTTP check requested",
        ),
        Job::Control(Control::Connect { .. }) => ("Туннель подключён", "Tunnel connected"),
        Job::Control(Control::Disconnect) => {
            ("Запрос на отключение принят", "Disconnect request accepted")
        }
        _ => ("Запрос выполнен", "Request completed"),
    }
}
fn explain(job: &Job) -> Notice {
    match job {
        Job::Control(Control::SetAwgExperiments { .. }) => (
            "Настройки не подтверждены. Проверьте состояние службы.",
            "Settings not confirmed. Check service status.",
        ),
        Job::Import(_) => (
            "Проверьте ссылку и формат профиля.",
            "Check the subscription link and profile format.",
        ),
        Job::Admin("install") => (
            "Проверьте профиль, права и комплект сборки службы.",
            "Check profile, permissions and matching service build.",
        ),
        Job::Admin(_) => (
            "Проверьте права и состояние службы Windows.",
            "Check permissions and Windows service state.",
        ),
        Job::Control(Control::SelectGroup { .. } | Control::Select { .. }) => (
            "Узел не выбран. Проверьте селектор и доступность узла.",
            "Selection failed. Check selector and node availability.",
        ),
        Job::Control(Control::Disconnect) => (
            "Не удалось отключиться. Проверьте откат в диагностике.",
            "Disconnect failed. Check recovery in Diagnostics.",
        ),
        Job::Control(Control::Connect { .. }) | Job::Lease => (
            "Проверьте подключение и прокси Windows в диагностике.",
            "Check the connection and Windows proxy in Diagnostics.",
        ),
        Job::Control(Control::SetMode { .. }) => (
            "Не удалось переключить режим. Отключите VPN и проверьте диагностику.",
            "Could not switch mode. Disconnect VPN and check Diagnostics.",
        ),
        Job::Control(Control::SetRouteMode { .. }) => (
            "Не удалось переключить маршрутизацию. Проверьте состояние службы.",
            "Could not switch routing mode. Check service state.",
        ),
        Job::Control(Control::SetDomainRules { .. }) => (
            "Не удалось применить правила сервисов. Проверьте состояние службы.",
            "Could not apply service rules. Check service state.",
        ),
        Job::Control(Control::SetAppRules { .. }) => (
            "Не удалось применить правила приложений. Проверьте состояние службы.",
            "Could not apply app rules. Check service state.",
        ),
        Job::Control(Control::CheckPrimary) => (
            "Нужны активный узел и адрес проверки. Проверьте версию службы.",
            "Check the selected node, health URL and service version.",
        ),
        Job::Control(Control::ProbeGroups) => (
            "Не удалось запросить проверку узлов. Проверьте связь со службой.",
            "Could not request a node check. Check the service connection.",
        ),
        Job::Export(_) => (
            "Выберите новое имя файла и проверьте доступ.",
            "Choose a new file name and check permissions.",
        ),
        _ => (
            "Команда не выполнена. Откройте диагностику.",
            "Request failed. Open Diagnostics.",
        ),
    }
}
async fn call(pipe: &str, pid: u32, c: Control) -> io::Result<ControlStatus> {
    Client::connect_verified(pipe, pid).await?.control(c).await
}
pub fn journal() -> PathBuf {
    setup::home().join("proxy-lease.json")
}
async fn lease(pid: u32, endpoint: std::net::SocketAddr) -> Result<()> {
    fs::create_dir_all(setup::home())?;
    let mut child = Command::new(std::env::current_exe()?)
        .creation_flags(0x08000000)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .arg("--system-proxy-lease")
        .arg("--server-pid")
        .arg(pid.to_string())
        .arg("--journal")
        .arg(journal())
        .spawn()?;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if child.try_wait()?.is_some() {
            break;
        }
        if system_proxy::matches_endpoint(endpoint)? {
            return Ok(());
        }
    }
    Err("proxy not confirmed".into())
}
const VISIBLE_POLL_INTERVAL: Duration = Duration::from_secs(1);
const OFFLINE_POLL_INTERVAL: Duration = Duration::from_secs(3);
const HIDDEN_POLL_INTERVAL: Duration = Duration::from_secs(15);
const GROUPS_REFRESH_INTERVAL: Duration = Duration::from_secs(10);
const ENV_CHECK_INTERVAL: Duration = Duration::from_secs(10);

fn poll_interval(ipc_online: bool, window_visible: bool) -> Duration {
    if !window_visible {
        HIDDEN_POLL_INTERVAL
    } else if ipc_online {
        VISIBLE_POLL_INTERVAL
    } else {
        OFFLINE_POLL_INTERVAL
    }
}

pub fn set_window_visible(
    window_visible: &AtomicBool,
    jobs: &UnboundedSender<Job>,
    visible: bool,
) -> bool {
    let was_visible = window_visible.swap(visible, Ordering::AcqRel);
    if visible && !was_visible {
        let _ = jobs.send(Job::Wake);
    }
    was_visible
}

enum PollWake {
    Closed,
    Job(Job),
    Timer,
}

async fn wait_next_job(
    jobs: &mut UnboundedReceiver<Job>,
    ipc_online: bool,
    window_visible: &AtomicBool,
) -> PollWake {
    let interval = poll_interval(ipc_online, window_visible.load(Ordering::Acquire));
    match tokio::time::timeout(interval, jobs.recv()).await {
        Ok(None) => PollWake::Closed,
        Ok(Some(job)) => PollWake::Job(job),
        Err(_) => PollWake::Timer,
    }
}

fn clone_group_member(m: &GroupMember) -> GroupMember {
    GroupMember {
        group: m.group.clone(),
        kind: m.kind.clone(),
        member: m.member.clone(),
        selected: m.selected,
        resolved: m.resolved.clone(),
        delay_ms: m.delay_ms,
        hidden: m.hidden,
    }
}

fn clone_members(list: &[GroupMember]) -> Vec<GroupMember> {
    list.iter().map(clone_group_member).collect()
}

fn job_mutates_groups(job: &Job) -> bool {
    match job {
        Job::Import(_) | Job::Admin(_) => true,
        Job::Control(c) | Job::Sync(c) => matches!(
            c,
            Control::Connect { .. }
                | Control::Disconnect
                | Control::Select { .. }
                | Control::UseProfile { .. }
                | Control::SelectGroup { .. }
                | Control::RefreshSubscription
                | Control::ApplySubscription
                | Control::ProbeGroups
                | Control::SetRouteMode { .. }
                | Control::SetDomainRules { .. }
                | Control::SetAppRules { .. }
                | Control::SetMode { .. }
        ),
        Job::Explain { .. }
        | Job::Recover
        | Job::Lease
        | Job::Export(_)
        | Job::Page(_)
        | Job::Wake
        | Job::FetchFavicon { .. } => false,
    }
}

fn job_mutates_env(job: &Job) -> bool {
    match job {
        Job::Admin(_) | Job::Recover | Job::Lease => true,
        Job::Control(c) | Job::Sync(c) => matches!(
            c,
            Control::Connect { .. } | Control::Disconnect | Control::SetMode { .. }
        ),
        _ => false,
    }
}

#[derive(Default)]
struct GroupsCache {
    last_session: Option<u64>,
    last_rule_revision: Option<u64>,
    last_groups_at: Option<Instant>,
    cached_members: Vec<GroupMember>,
    cached_more: bool,
    force_refresh: bool,
}

impl GroupsCache {
    fn mark_force_refresh(&mut self) {
        self.force_refresh = true;
    }

    fn clear(&mut self) {
        self.last_session = None;
        self.last_rule_revision = None;
        self.last_groups_at = None;
        self.cached_members.clear();
        self.cached_more = false;
        self.force_refresh = false;
    }

    fn should_prefetch(&self, window_visible: bool, now: Instant) -> bool {
        if self.force_refresh {
            return true;
        }
        if !window_visible {
            return false;
        }
        let Some(last_at) = self.last_groups_at else {
            return true;
        };
        now.saturating_duration_since(last_at) >= GROUPS_REFRESH_INTERVAL
    }

    fn should_refresh(
        &self,
        session: u64,
        rule_revision: Option<u64>,
        window_visible: bool,
        now: Instant,
    ) -> bool {
        if self.force_refresh {
            return true;
        }
        if !window_visible {
            return false;
        }
        self.should_prefetch(window_visible, now)
            || self.last_session != Some(session)
            || self.last_rule_revision != rule_revision
    }

    fn store(
        &mut self,
        session: u64,
        rule_revision: Option<u64>,
        members: &[GroupMember],
        more: bool,
        now: Instant,
    ) {
        self.last_session = Some(session);
        self.last_rule_revision = rule_revision;
        self.last_groups_at = Some(now);
        self.cached_members = clone_members(members);
        self.cached_more = more;
        self.force_refresh = false;
    }

    fn apply_cached(&self, details: &mut vpn_ipc::Details) {
        details.members = clone_members(&self.cached_members);
        details.more = self.cached_more;
    }
}

#[derive(Default)]
struct EnvCheckCache {
    last_env_check: Option<Instant>,
    last_ipc_online: Option<bool>,
    last_network_state: Option<NetworkState>,
    last_proxy_endpoint: Option<std::net::SocketAddr>,
    force_refresh: bool,
    cached_proxy: bool,
    cached_service_info: Option<setup::ServiceInfoView>,
}

impl EnvCheckCache {
    fn mark_force_refresh(&mut self) {
        self.force_refresh = true;
    }

    fn should_refresh(
        &self,
        ipc_online: bool,
        network_state: Option<NetworkState>,
        proxy_endpoint: Option<std::net::SocketAddr>,
        window_visible: bool,
        now: Instant,
    ) -> bool {
        if !window_visible {
            return false;
        }
        if self.force_refresh {
            return true;
        }
        let Some(last_at) = self.last_env_check else {
            return true;
        };
        if self.last_ipc_online != Some(ipc_online)
            || self.last_network_state != network_state
            || self.last_proxy_endpoint != proxy_endpoint
        {
            return true;
        }
        now.saturating_duration_since(last_at) >= ENV_CHECK_INTERVAL
    }

    fn store(
        &mut self,
        ipc_online: bool,
        network_state: Option<NetworkState>,
        proxy_endpoint: Option<std::net::SocketAddr>,
        proxy: bool,
        service_info: Option<setup::ServiceInfoView>,
        now: Instant,
    ) {
        self.last_env_check = Some(now);
        self.last_ipc_online = Some(ipc_online);
        self.last_network_state = network_state;
        self.last_proxy_endpoint = proxy_endpoint;
        self.force_refresh = false;
        self.cached_proxy = proxy;
        self.cached_service_info = service_info;
    }
}

async fn paginate_groups(
    pipe: &str,
    pid: u32,
    page: usize,
    d: &mut vpn_ipc::Details,
) -> io::Result<()> {
    if matches!(page, 1 | 2 | 4 | 6) {
        while d.more && d.members.len() < 1024 {
            let Some(next) = call(
                pipe,
                pid,
                Control::Groups {
                    offset: d.members.len(),
                },
            )
            .await?
            .details
            else {
                break;
            };
            if d.session != next.session || next.members.is_empty() {
                break;
            }
            d.members.extend(next.members);
            d.more = next.more;
        }
    }
    Ok(())
}

async fn sample(
    pipe: &str,
    pid: u32,
    page: usize,
    window_visible: bool,
    groups_cache: &mut GroupsCache,
) -> io::Result<ControlStatus> {
    let now = Instant::now();
    let wants_groups_page = window_visible && !matches!(page, 3 | 7);
    let prefetch_groups = if window_visible {
        wants_groups_page && groups_cache.should_prefetch(true, now)
    } else {
        groups_cache.force_refresh
    };
    let command = if !window_visible {
        if prefetch_groups {
            Control::Groups { offset: 0 }
        } else {
            Control::Diagnostics
        }
    } else {
        match page {
            3 => Control::Profiles,
            7 => Control::Diagnostics,
            _ if prefetch_groups => Control::Groups { offset: 0 },
            _ => Control::Diagnostics,
        }
    };
    let mut s = call(pipe, pid, command).await?;
    let online = s.network == NetworkState::Connected;
    if let Some(d) = s.details.as_mut() {
        if prefetch_groups {
            if window_visible {
                paginate_groups(pipe, pid, page, d).await?;
            }
            groups_cache.store(d.session, d.metrics.rule_revision, &d.members, d.more, now);
        } else if wants_groups_page
            && groups_cache.should_refresh(d.session, d.metrics.rule_revision, window_visible, now)
        {
            if let Some(first) = call(pipe, pid, Control::Groups { offset: 0 })
                .await?
                .details
                && d.session == first.session
            {
                d.members = first.members;
                d.more = first.more;
                paginate_groups(pipe, pid, page, d).await?;
                groups_cache.store(d.session, d.metrics.rule_revision, &d.members, d.more, now);
            }
        } else if groups_cache.last_session == Some(d.session) {
            groups_cache.apply_cached(d);
        } else if !window_visible && groups_cache.last_session.is_some() {
            // Session changed while hidden in tray; drop stale cached members instead of
            // pulling full group pages in the background.
            groups_cache.clear();
        }
        if online && window_visible && page == 1 {
            if let Ok(resp) = call(pipe, pid, Control::Connections { after: 0 }).await
                && let Some(next) = resp.details
                && d.session == next.session
            {
                let skip = next.connections.len().saturating_sub(16);
                d.connections = next.connections.into_iter().skip(skip).collect();
            }
        } else if online && window_visible && page == 5 {
            let mut after = 0;
            loop {
                let Some(next) = call(pipe, pid, Control::Connections { after })
                    .await?
                    .details
                else {
                    break;
                };
                if d.session != next.session {
                    break;
                }
                let Some(last) = next.connections.last() else {
                    break;
                };
                if last.id <= after {
                    break;
                }
                after = last.id;
                d.connections.extend(next.connections);
                d.more = next.more;
                if !d.more || d.connections.len() >= 512 {
                    break;
                }
            }
        }
    }
    Ok(s)
}
async fn run(
    job: Job,
    tx: &UnboundedSender<Event>,
    active_proxy: Option<std::net::SocketAddr>,
    can_control_service: bool,
) -> std::result::Result<(), WorkerError> {
    match job {
        Job::Import(i) => {
            let refresh_id = match &i {
                Input::Refresh(id) => Some(*id),
                _ => None,
            };
            let p = setup::import(i, active_proxy).await?;
            if let Some(id) = refresh_id {
                if can_control_service
                    && setup::plan().profile == id
                    && let Some(pid) = setup::pid()
                {
                    let _ = call(DEFAULT_PIPE, pid, Control::RefreshSubscription).await;
                }
                let _ = tx.send(Event::Refreshed {
                    id: p.profile,
                    dns: p.dns,
                });
            } else {
                let _ = tx.send(Event::Imported(p));
            }
        }
        Job::Admin(a) => setup::elevate(a).map_err(|e| {
            WorkerError::Notice(admin_notice(setup::classify_admin_error(&e.to_string())))
        })?,
        Job::Recover => system_proxy::recover(&journal())?,
        Job::Page(_) | Job::Wake | Job::FetchFavicon { .. } => {}
        job => {
            let pid = setup::pid().ok_or("offline")?;
            match job {
                Job::Export(file) => {
                    let s = call(DEFAULT_PIPE, pid, Control::Diagnostics).await?;
                    let d = s.details.ok_or("no data")?;
                    let report = serde_json::json!({"network":s.network,"protection":s.protection,"rollback_pending":s.rollback_pending,"metrics":d.metrics,"events":d.events,"full_tun":d.full_tun});
                    serde_json::to_writer_pretty(fs::File::create_new(file)?, &report)?;
                }
                Job::Control(c) => {
                    let connect = matches!(c, Control::Connect { .. });
                    match call(DEFAULT_PIPE, pid, c).await {
                        Ok(s) => {
                            if connect && s.network != NetworkState::Connected {
                                if let Ok(diag) =
                                    call(DEFAULT_PIPE, pid, Control::Diagnostics).await
                                    && let Some(code) = diag.details.and_then(|d| d.last_error)
                                {
                                    return Err(WorkerError::Notice(explain_reason(&code)));
                                }
                                return Err(WorkerError::Other("connect failed".into()));
                            }
                            if connect
                                && let Some(addr) = s.proxy_address
                                && s.network == NetworkState::Connected
                            {
                                lease(pid, addr).await?;
                            }
                        }
                        Err(e) => {
                            if connect
                                && let Ok(diag) =
                                    call(DEFAULT_PIPE, pid, Control::Diagnostics).await
                                && let Some(code) = diag.details.and_then(|d| d.last_error)
                            {
                                return Err(WorkerError::Notice(explain_reason(&code)));
                            }
                            return Err(WorkerError::Other(e.into()));
                        }
                    }
                }
                Job::Lease => {
                    let s = call(DEFAULT_PIPE, pid, Control::Diagnostics).await?;
                    lease(pid, s.proxy_address.ok_or("no proxy")?).await?
                }
                _ => unreachable!(),
            }
        }
    }
    Ok(())
}
fn is_safe_public_https_favicon_url(url: &url::Url) -> bool {
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port().is_some_and(|p| p != 443)
    {
        return false;
    }
    let Some(url::Host::Domain(host)) = url.host() else {
        return false;
    };
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    lower.contains('.')
        && lower != "localhost"
        && !lower.ends_with(".local")
        && !lower.ends_with(".internal")
        && !lower.ends_with(".lan")
        && !lower.ends_with(".home.arpa")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FaviconFetchRoute {
    SkipOffline,
    ViaProxy(std::net::SocketAddr),
    DirectFullTun,
}

fn resolve_favicon_fetch_route(
    allow_network: bool,
    vpn_connected: bool,
    vpn_full_tun: bool,
    active_proxy: Option<std::net::SocketAddr>,
    requested_proxy: Option<std::net::SocketAddr>,
) -> FaviconFetchRoute {
    if !allow_network || !vpn_connected {
        return FaviconFetchRoute::SkipOffline;
    }
    if let Some(proxy) = active_proxy
        .or(requested_proxy)
        .filter(|addr| addr.ip().is_loopback())
    {
        return FaviconFetchRoute::ViaProxy(proxy);
    }
    if vpn_full_tun {
        FaviconFetchRoute::DirectFullTun
    } else {
        // Connected in System Proxy mode without a loopback proxy endpoint: fail closed
        // instead of leaking custom domains directly to the ISP.
        FaviconFetchRoute::SkipOffline
    }
}

async fn fetch_favicon_candidate(
    raw_url: &str,
    proxy_addr: Option<std::net::SocketAddr>,
) -> Option<Vec<u8>> {
    const MAX_FAVICON_BYTES: usize = 128 * 1024;
    let mut current = vpn_host::http::parse_url(raw_url).ok()?;
    for _ in 0..=3 {
        if !is_safe_public_https_favicon_url(&current) {
            return None;
        }
        if let Some(proxy) = proxy_addr {
            let target = current.clone();
            let fetched = tokio::time::timeout(
                Duration::from_millis(3500),
                tokio::task::spawn_blocking(move || {
                    setup::fetch_https_via_proxy_blocking(&target, proxy, MAX_FAVICON_BYTES)
                }),
            )
            .await
            .ok()?
            .ok()??;
            if (300..400).contains(&fetched.status_code) {
                let loc = fetched.location?;
                current = current.join(loc.trim()).ok()?;
                continue;
            }
            if (200..300).contains(&fetched.status_code)
                && crate::site_icons::looks_like_supported_image(&fetched.body)
            {
                return Some(fetched.body);
            }
            return None;
        }

        let resp = tokio::time::timeout(
            Duration::from_millis(3200),
            vpn_host::http::fetch(&current, None, None, None, None, None, MAX_FAVICON_BYTES),
        )
        .await
        .ok()?
        .ok()?;

        if resp.status.is_redirection() {
            let loc = resp.location?;
            current = current.join(loc.trim()).ok()?;
            continue;
        }
        if resp.status.is_success() && crate::site_icons::looks_like_supported_image(&resp.body) {
            return Some(resp.body.to_vec());
        }
        return None;
    }
    None
}

async fn fetch_favicon_bytes(
    domain: &str,
    proxy_addr: Option<std::net::SocketAddr>,
) -> Option<Vec<u8>> {
    let clean = crate::services::sanitize_domain_suffix(domain)?;
    let candidates = [
        format!(
            "https://t2.gstatic.com/faviconV2?client=SOCIAL&type=FAVICON&fallback_opts=TYPE,SIZE,URL&url=https://{clean}&size=64"
        ),
        format!("https://icons.duckduckgo.com/ip3/{clean}.ico"),
        format!("https://www.google.com/s2/favicons?domain={clean}&sz=64"),
        format!("https://{clean}/favicon.ico"),
    ];
    for url in &candidates {
        if let Some(bytes) = fetch_favicon_candidate(url, proxy_addr).await {
            return Some(bytes);
        }
    }
    None
}

pub fn start(
    pipe: String,
    observe: Option<u32>,
    readonly: bool,
    window_visible: Arc<AtomicBool>,
) -> (
    UnboundedSender<Job>,
    UnboundedReceiver<Event>,
    Option<crate::updates::UpdateSender>,
) {
    let (send, mut jobs) = unbounded_channel();
    let (tx, rx) = unbounded_channel();
    let updates = if readonly {
        None
    } else {
        crate::updates::start_worker(tx.clone())
    };
    std::thread::Builder::new()
        .stack_size(12 << 20)
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let mut page = 1;
                let favicon_sem = Arc::new(tokio::sync::Semaphore::new(4));
                let mut groups_cache = GroupsCache::default();
                let mut env_cache = EnvCheckCache::default();
                loop {
                    let is_window_visible = window_visible.load(Ordering::Acquire);
                    let pid = if pipe == DEFAULT_PIPE {
                        setup::pid()
                    } else {
                        observe
                    };
                    let s = if let Some(pid) = pid {
                        sample(&pipe, pid, page, is_window_visible, &mut groups_cache)
                            .await
                            .ok()
                    } else {
                        None
                    };
                    if s.is_none() {
                        groups_cache.clear();
                    }
                    let vpn_connected = s
                        .as_ref()
                        .is_some_and(|v| v.network == NetworkState::Connected);
                    let vpn_full_tun = s
                        .as_ref()
                        .and_then(|v| v.details.as_deref())
                        .is_some_and(|d| d.full_tun);
                    let active_proxy = s
                        .as_ref()
                        .filter(|v| v.network == NetworkState::Connected)
                        .and_then(|v| v.proxy_address)
                        .filter(|addr| addr.ip().is_loopback());
                    let ipc_online = s.is_some()
                        || async {
                            let mut c = Client::connect(&pipe).await?;
                            c.request(vpn_ipc::Command::GetStatus).await
                        }
                        .await
                        .is_ok();
                    let network_state = s.as_ref().map(|v| v.network);
                    let proxy_endpoint = s.as_ref().and_then(|v| v.proxy_address);
                    let now = Instant::now();
                    let (proxy, service_info) = if env_cache.should_refresh(
                        ipc_online,
                        network_state,
                        proxy_endpoint,
                        is_window_visible,
                        now,
                    ) {
                        let proxy = proxy_endpoint.is_some_and(|endpoint| {
                            system_proxy::matches_endpoint(endpoint).unwrap_or(false)
                        });
                        let info = if pipe == DEFAULT_PIPE {
                            setup::service_info()
                        } else {
                            None
                        };
                        env_cache.store(
                            ipc_online,
                            network_state,
                            proxy_endpoint,
                            proxy,
                            info,
                            now,
                        );
                        (proxy, info)
                    } else {
                        (env_cache.cached_proxy, env_cache.cached_service_info)
                    };
                    if tx
                        .send(Event::Sample(s, ipc_online, proxy, service_info))
                        .is_err()
                    {
                        break;
                    }
                    match wait_next_job(&mut jobs, ipc_online, &window_visible).await {
                        PollWake::Closed => break,
                        PollWake::Job(Job::Wake) => {
                            if window_visible.load(Ordering::Acquire) {
                                groups_cache.mark_force_refresh();
                                env_cache.mark_force_refresh();
                            }
                        }
                        PollWake::Job(Job::Page(p)) => page = p,
                        PollWake::Job(Job::FetchFavicon {
                            domain,
                            persist,
                            proxy_addr,
                            allow_network,
                        }) => {
                            let sem = favicon_sem.clone();
                            let tx_fav = tx.clone();
                            let allow_persist = persist && pipe == DEFAULT_PIPE;
                            let route = resolve_favicon_fetch_route(
                                allow_network,
                                vpn_connected,
                                vpn_full_tun,
                                active_proxy,
                                proxy_addr,
                            );
                            tokio::spawn(async move {
                                let _permit = sem.acquire_owned().await.ok();
                                let dom_disk = domain.clone();
                                if let Ok(Some(cached)) = tokio::task::spawn_blocking(move || {
                                    crate::site_icons::load_disk_cached_favicon(&dom_disk)
                                })
                                .await
                                {
                                    let _ = tx_fav.send(Event::FaviconLoaded {
                                        domain,
                                        decoded: Some(cached),
                                        attempted_network: false,
                                    });
                                    return;
                                }
                                let fetch_proxy = match route {
                                    FaviconFetchRoute::SkipOffline => {
                                        let _ = tx_fav.send(Event::FaviconLoaded {
                                            domain,
                                            decoded: None,
                                            attempted_network: false,
                                        });
                                        return;
                                    }
                                    FaviconFetchRoute::ViaProxy(addr) => Some(addr),
                                    FaviconFetchRoute::DirectFullTun => None,
                                };
                                let raw_bytes = fetch_favicon_bytes(&domain, fetch_proxy).await;
                                let decoded = if let Some(raw) = raw_bytes {
                                    let dom_persist = domain.clone();
                                    tokio::task::spawn_blocking(move || {
                                        let decoded =
                                            crate::site_icons::decode_favicon_background(&raw);
                                        if allow_persist && decoded.is_some() {
                                            crate::site_icons::persist_favicon_bytes(
                                                &dom_persist,
                                                &raw,
                                            );
                                        }
                                        decoded
                                    })
                                    .await
                                    .ok()
                                    .flatten()
                                } else {
                                    None
                                };
                                let _ = tx_fav.send(Event::FaviconLoaded {
                                    domain,
                                    decoded,
                                    attempted_network: true,
                                });
                            });
                        }
                        PollWake::Job(Job::Explain {
                            host,
                            process,
                            port,
                            tcp,
                        }) => {
                            let target_pid = if pipe == DEFAULT_PIPE {
                                setup::pid()
                            } else {
                                observe
                            };
                            if let Some(pid) = target_pid
                                && let Ok(resp) = call(
                                    &pipe,
                                    pid,
                                    Control::ExplainRoute {
                                        host,
                                        process,
                                        port,
                                        tcp,
                                    },
                                )
                                .await
                                && let Some(decision) =
                                    resp.details.and_then(|d| d.route_explanation)
                            {
                                let _ = tx.send(Event::Explained(decision));
                            }
                        }
                        PollWake::Job(job) => {
                            let (job, background) = match job {
                                Job::Sync(command) => (Job::Control(command), true),
                                other => (other, false),
                            };
                            let mutates_groups = job_mutates_groups(&job);
                            let mutates_env = job_mutates_env(&job);
                            let importing = matches!(&job, Job::Import(_));
                            let success = completion(&job);
                            let reason = explain(&job);
                            let result = if pipe == DEFAULT_PIPE || job.allowed_in_observer() {
                                run(job, &tx, active_proxy, pipe == DEFAULT_PIPE)
                                    .await
                                    .map_err(|e| match e {
                                        WorkerError::Notice(notice) => notice,
                                        WorkerError::Other(err) => {
                                            if importing {
                                                import_notice(&err.to_string())
                                            } else {
                                                reason
                                            }
                                        }
                                    })
                            } else {
                                Err(reason)
                            };
                            if mutates_groups {
                                groups_cache.mark_force_refresh();
                            }
                            if mutates_env {
                                env_cache.mark_force_refresh();
                            }
                            let _ = tx.send(Event::Done(result.map(|_| success), background));
                        }
                        PollWake::Timer => {}
                    }
                }
            })
        })
        .expect("IPC worker");
    (send, rx, updates)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_errors_keep_secrets_private() {
        assert!(import_notice("subscription HTTP 502").0.contains("502"));
        assert!(
            !import_notice("https://example.test/secret")
                .0
                .contains("secret")
        );
    }
    #[test]
    fn observer_cannot_mutate_the_system_or_export_from_the_default_pipe() {
        for job in [
            Job::Admin("stop"),
            Job::Admin("install"),
            Job::Lease,
            Job::Recover,
            Job::Export(PathBuf::new()),
            Job::Control(Control::Connect { outbound: None }),
            Job::Control(Control::Disconnect),
            Job::Sync(Control::Disconnect),
            Job::Control(Control::Preferences {
                gaming: true,
                auto_connect: true,
            }),
        ] {
            assert!(!job.allowed_in_observer());
        }
        assert!(
            !Job::FetchFavicon {
                domain: "kinopoisk.ru".into(),
                persist: true,
                proxy_addr: None,
                allow_network: false,
            }
            .allowed_in_observer()
        );
        assert!(
            Job::FetchFavicon {
                domain: "kinopoisk.ru".into(),
                persist: false,
                proxy_addr: None,
                allow_network: false,
            }
            .allowed_in_observer()
        );
        assert!(Job::Page(2).allowed_in_observer());
        assert!(Job::Wake.allowed_in_observer());
    }

    #[test]
    fn favicon_fetch_route_blocks_offline_leaks_and_enforces_local_proxy_in_split_mode() {
        let local_proxy: std::net::SocketAddr = "127.0.0.1:17871".parse().unwrap();
        let remote_proxy: std::net::SocketAddr = "198.51.100.10:8080".parse().unwrap();

        // Disconnected: never leak custom domains directly to ISP.
        assert_eq!(
            resolve_favicon_fetch_route(true, false, false, Some(local_proxy), Some(local_proxy)),
            FaviconFetchRoute::SkipOffline
        );
        assert_eq!(
            resolve_favicon_fetch_route(true, false, true, None, None),
            FaviconFetchRoute::SkipOffline
        );

        // Connected in System Proxy / Split mode: must route via loopback HTTP CONNECT proxy.
        assert_eq!(
            resolve_favicon_fetch_route(true, true, false, Some(local_proxy), None),
            FaviconFetchRoute::ViaProxy(local_proxy)
        );
        assert_eq!(
            resolve_favicon_fetch_route(true, true, false, None, Some(local_proxy)),
            FaviconFetchRoute::ViaProxy(local_proxy)
        );

        // System Proxy mode without a loopback proxy fails closed instead of going direct.
        assert_eq!(
            resolve_favicon_fetch_route(true, true, false, None, None),
            FaviconFetchRoute::SkipOffline
        );
        assert_eq!(
            resolve_favicon_fetch_route(true, true, false, Some(remote_proxy), Some(remote_proxy)),
            FaviconFetchRoute::SkipOffline
        );

        // Full TUN mode routes automatically via Wintun when no explicit proxy is active.
        assert_eq!(
            resolve_favicon_fetch_route(true, true, true, None, None),
            FaviconFetchRoute::DirectFullTun
        );

        // Explicit offline/no-network request skips network even when connected.
        assert_eq!(
            resolve_favicon_fetch_route(false, true, true, None, None),
            FaviconFetchRoute::SkipOffline
        );
    }

    #[test]
    fn favicon_url_guard_blocks_http_loopback_and_ip_literals() {
        for ok_url in [
            "https://t2.gstatic.com/faviconV2?url=https://kinopoisk.ru&size=64",
            "https://icons.duckduckgo.com/ip3/habr.com.ico",
            "https://kinopoisk.ru/favicon.ico",
        ] {
            let parsed = url::Url::parse(ok_url).unwrap();
            assert!(is_safe_public_https_favicon_url(&parsed), "{ok_url}");
        }
        for blocked in [
            "http://kinopoisk.ru/favicon.ico",
            "https://127.0.0.1/favicon.ico",
            "https://192.168.1.1/favicon.ico",
            "https://[::1]/favicon.ico",
            "https://localhost/favicon.ico",
            "https://router.local/favicon.ico",
            "https://kinopoisk.ru:8443/favicon.ico",
        ] {
            let parsed = url::Url::parse(blocked).unwrap();
            assert!(!is_safe_public_https_favicon_url(&parsed), "{blocked}");
        }
    }

    #[test]
    fn explain_reason_covers_redacted_codes_without_secrets() {
        for code in [
            "adapter_conflict",
            "uplink_unavailable",
            "route_conflict",
            "wintun_error",
            "awg_handshake_timeout",
            "policy_error",
            "core_start_failed",
            "unknown_code",
        ] {
            let (ru, en) = explain_reason(code);
            assert!(!ru.is_empty());
            assert!(!en.is_empty());
            assert!(!ru.contains("C:\\"));
            assert!(!en.contains("C:\\"));
        }
        assert!(explain_reason("adapter_conflict").1.contains("Wintun"));
        assert!(
            explain_reason("awg_handshake_timeout")
                .1
                .contains("AmneziaWG")
        );
    }

    #[test]
    fn poll_interval_slows_down_when_hidden_in_tray() {
        assert_eq!(poll_interval(true, true), Duration::from_secs(1));
        assert_eq!(poll_interval(false, true), Duration::from_secs(3));
        assert_eq!(poll_interval(true, false), Duration::from_secs(15));
        assert_eq!(poll_interval(false, false), Duration::from_secs(15));
    }

    #[test]
    fn hidden_window_poll_wakes_immediately_when_window_becomes_visible() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let visible = Arc::new(AtomicBool::new(false));
            let (tx, mut rx) = unbounded_channel();

            // Already hidden -> hiding again must not send a spurious wake job.
            assert!(!set_window_visible(&visible, &tx, false));
            assert!(rx.try_recv().is_err());

            let visible_bg = Arc::clone(&visible);
            let tx_bg = tx.clone();
            let started = Instant::now();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(25)).await;
                let was_visible = set_window_visible(&visible_bg, &tx_bg, true);
                assert!(!was_visible);
            });

            let wake = wait_next_job(&mut rx, true, &visible).await;
            let elapsed = started.elapsed();
            assert!(matches!(wake, PollWake::Job(Job::Wake)));
            assert!(visible.load(Ordering::Acquire));
            assert!(
                elapsed < Duration::from_secs(1),
                "expected immediate wake on reopen instead of 15s tray sleep, got {elapsed:?}"
            );

            // Already visible -> repeated visibility set must not queue duplicate wakes.
            assert!(set_window_visible(&visible, &tx, true));
            assert!(rx.try_recv().is_err());
        });
    }

    #[test]
    fn groups_cache_reuses_snapshot_and_refreshes_on_revision_session_force_or_ttl() {
        let t0 = Instant::now();
        let mut cache = GroupsCache::default();
        assert!(cache.should_prefetch(true, t0));
        assert!(cache.should_refresh(10, Some(1), true, t0));
        assert!(!cache.should_prefetch(false, t0));
        assert!(!cache.should_refresh(10, Some(1), false, t0));

        let member = GroupMember {
            group: "PROXY".into(),
            kind: "select".into(),
            member: "NL-1".into(),
            selected: true,
            resolved: None,
            delay_ms: Some(32),
            hidden: false,
        };
        cache.store(10, Some(1), &[member], false, t0);

        // Steady state within 10s hits cache when visible or hidden.
        let t_5s = t0 + Duration::from_secs(5);
        assert!(!cache.should_prefetch(true, t_5s));
        assert!(!cache.should_refresh(10, Some(1), true, t_5s));
        assert!(!cache.should_refresh(10, Some(1), false, t_5s));

        // Session or rule_revision change triggers immediate refresh when visible,
        // but skips background group pagination while hidden in tray.
        assert!(cache.should_refresh(11, Some(1), true, t_5s));
        assert!(cache.should_refresh(10, Some(2), true, t_5s));
        assert!(!cache.should_refresh(11, Some(1), false, t_5s));
        assert!(!cache.should_refresh(10, Some(2), false, t_5s));

        // 10s elapsed refreshes only while visible, stays cached when hidden in tray.
        let t_10s = t0 + Duration::from_secs(10);
        assert!(cache.should_prefetch(true, t_10s));
        assert!(cache.should_refresh(10, Some(1), true, t_10s));
        assert!(!cache.should_prefetch(false, t_10s));
        assert!(!cache.should_refresh(10, Some(1), false, t_10s));

        // Mutating command forces refresh even when hidden or within 10s.
        cache.mark_force_refresh();
        assert!(cache.should_prefetch(false, t_5s));
        assert!(cache.should_refresh(10, Some(1), false, t_5s));

        // Clearing cache restores empty state and refreshes once visible (not while hidden).
        cache.clear();
        assert!(cache.cached_members.is_empty());
        assert!(!cache.should_prefetch(false, t_5s));
        assert!(cache.should_prefetch(true, t_5s));
    }

    #[test]
    fn env_check_cache_throttles_steady_state_and_refreshes_on_transitions_and_force() {
        let t0 = Instant::now();
        let addr: std::net::SocketAddr = "127.0.0.1:17871".parse().unwrap();
        let mut cache = EnvCheckCache::default();
        assert!(!cache.should_refresh(true, Some(NetworkState::Connected), Some(addr), false, t0));
        assert!(cache.should_refresh(true, Some(NetworkState::Connected), Some(addr), true, t0));

        let info = setup::ServiceInfoView {
            installed: true,
            auto: true,
            stopped: false,
            binary_outdated: false,
        };
        cache.store(
            true,
            Some(NetworkState::Connected),
            Some(addr),
            true,
            Some(info),
            t0,
        );

        let t_4s = t0 + Duration::from_secs(4);
        assert!(!cache.should_refresh(true, Some(NetworkState::Connected), Some(addr), true, t_4s));

        // IPC online/offline flip refreshes immediately while visible.
        assert!(cache.should_refresh(false, Some(NetworkState::Connected), Some(addr), true, t_4s));
        // NetworkState transition refreshes immediately while visible.
        assert!(cache.should_refresh(
            true,
            Some(NetworkState::Disconnected),
            Some(addr),
            true,
            t_4s
        ));
        // Proxy endpoint change refreshes immediately while visible.
        assert!(cache.should_refresh(true, Some(NetworkState::Connected), None, true, t_4s));

        // 10s steady-state TTL refreshes only while visible; skips SCM/registry while hidden.
        let t_10s = t0 + Duration::from_secs(10);
        assert!(cache.should_refresh(true, Some(NetworkState::Connected), Some(addr), true, t_10s));
        assert!(!cache.should_refresh(
            true,
            Some(NetworkState::Connected),
            Some(addr),
            false,
            t_10s
        ));

        // Forced refresh (e.g. after Admin / Recover / Lease / Wake) waits until visible.
        cache.mark_force_refresh();
        assert!(!cache.should_refresh(
            true,
            Some(NetworkState::Connected),
            Some(addr),
            false,
            t_4s
        ));
        assert!(cache.should_refresh(true, Some(NetworkState::Connected), Some(addr), true, t_4s));
    }

    #[test]
    fn mutating_jobs_flag_groups_and_env_cache_refresh() {
        for job in [
            Job::Control(Control::Connect { outbound: None }),
            Job::Control(Control::Disconnect),
            Job::Control(Control::Select {
                outbound: "NL".into(),
            }),
            Job::Control(Control::UseProfile {
                profile: "default".into(),
            }),
            Job::Control(Control::SelectGroup {
                group: "PROXY".into(),
                member: "NL".into(),
            }),
            Job::Control(Control::RefreshSubscription),
            Job::Control(Control::ApplySubscription),
            Job::Control(Control::ProbeGroups),
            Job::Control(Control::SetRouteMode {
                mode: vpn_ipc::RouteMode::Global,
            }),
            Job::Control(Control::SetDomainRules { rules: vec![] }),
            Job::Control(Control::SetAppRules { rules: vec![] }),
        ] {
            assert!(job_mutates_groups(&job));
        }
        assert!(!job_mutates_groups(&Job::Page(1)));
        assert!(!job_mutates_groups(&Job::Wake));
        assert!(!job_mutates_groups(&Job::Control(Control::CheckPrimary)));

        assert!(job_mutates_env(&Job::Admin("install")));
        assert!(job_mutates_env(&Job::Recover));
        assert!(job_mutates_env(&Job::Lease));
        assert!(job_mutates_env(&Job::Control(Control::Disconnect)));
        assert!(!job_mutates_env(&Job::Wake));
        assert!(!job_mutates_env(&Job::Control(Control::ProbeGroups)));
    }
}
