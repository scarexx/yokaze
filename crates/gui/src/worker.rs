use crate::setup::{self, Input, Plan, Result};
use std::{
    fs, io,
    os::windows::process::CommandExt,
    path::PathBuf,
    process::{Command, Stdio},
    time::Duration,
};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use vpn_host::system_proxy;
use vpn_ipc::{
    Control, ControlStatus, NetworkState,
    pipe::{Client, DEFAULT_PIPE},
};

pub enum Job {
    Import(Input),
    Admin(&'static str),
    Control(Control),
    Recover,
    Lease,
    Export(PathBuf),
    Page(usize),
}
impl Job {
    // A custom pipe is diagnostic-only. Never forward a command from
    // an observer window to the system service, even if a menu goes stale.
    pub fn allowed_in_observer(&self) -> bool {
        matches!(self, Job::Import(_) | Job::Page(_))
    }
}
type Notice = (&'static str, &'static str);
pub enum Event {
    Sample(
        Option<ControlStatus>,
        bool,
        bool,
        Option<setup::ServiceInfoView>,
    ),
    Done(std::result::Result<(), Notice>),
    Imported(Plan),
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
            "Вместо профиля получена страница или пустой ответ. Скопируйте ссылку подписки для Mihomo.",
            "Page or empty response. Copy the Mihomo subscription URL.",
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
        | "unsupported VLESS options" => (
            "В профиле есть неподдерживаемые узлы или параметры VLESS.",
            "Unsupported nodes or VLESS options.",
        ),
        _ => (
            "Не удалось импортировать профиль. Проверьте формат и параметры узлов.",
            "Import failed. Check profile format and node settings.",
        ),
    }
}

fn explain(job: &Job) -> Notice {
    match job {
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
    let mut child = Command::new(std::env::current_exe()?.with_file_name("yokaze-cli.exe"))
        .creation_flags(0x08000000)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .arg("--server-pid")
        .arg(pid.to_string())
        .arg("system-proxy")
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
async fn sample(pipe: &str, pid: u32, page: usize) -> io::Result<ControlStatus> {
    let mut s = call(
        pipe,
        pid,
        match page {
            3 => Control::Profiles,
            7 => Control::Diagnostics,
            _ => Control::Groups { offset: 0 },
        },
    )
    .await?;
    let online = s.network == NetworkState::Connected;
    if let Some(d) = s.details.as_mut() {
        if online && page == 2 {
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
        if online && page == 5 {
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
async fn run(job: Job, tx: &UnboundedSender<Event>) -> Result<()> {
    match job {
        Job::Import(i) => {
            let p = setup::import(i).await?;
            let _ = tx.send(Event::Imported(p));
        }
        Job::Admin(a) => setup::elevate(a)?,
        Job::Recover => system_proxy::recover(&journal())?,
        Job::Page(_) => {}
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
                    let s = call(DEFAULT_PIPE, pid, c).await?;
                    if connect
                        && let Some(addr) = s.proxy_address
                        && s.network == NetworkState::Connected
                    {
                        lease(pid, addr).await?;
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
pub fn start(
    pipe: String,
    observe: Option<u32>,
) -> (UnboundedSender<Job>, UnboundedReceiver<Event>) {
    let (send, mut jobs) = unbounded_channel();
    let (tx, rx) = unbounded_channel();
    std::thread::Builder::new()
        .stack_size(12 << 20)
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let mut page = 1;
                loop {
                    let pid = if pipe == DEFAULT_PIPE {
                        setup::pid()
                    } else {
                        observe
                    };
                    let s = if let Some(pid) = pid {
                        sample(&pipe, pid, page).await.ok()
                    } else {
                        None
                    };
                    let proxy = s
                        .as_ref()
                        .and_then(|v| v.proxy_address)
                        .is_some_and(|endpoint| {
                            system_proxy::matches_endpoint(endpoint).unwrap_or(false)
                        });
                    let visible = s.is_some()
                        || async {
                            let mut c = Client::connect(&pipe).await?;
                            c.request(vpn_ipc::Command::GetStatus).await
                        }
                        .await
                        .is_ok();
                    if tx
                        .send(Event::Sample(
                            s,
                            visible,
                            proxy,
                            if pipe == DEFAULT_PIPE {
                                setup::service_info()
                            } else {
                                None
                            },
                        ))
                        .is_err()
                    {
                        break;
                    }
                    match tokio::time::timeout(
                        Duration::from_secs(if visible { 1 } else { 3 }),
                        jobs.recv(),
                    )
                    .await
                    {
                        Ok(None) => break,
                        Ok(Some(Job::Page(p))) => page = p,
                        Ok(Some(job)) => {
                            let importing = matches!(&job, Job::Import(_));
                            let reason = explain(&job);
                            let result = if pipe == DEFAULT_PIPE || job.allowed_in_observer() {
                                run(job, &tx).await.map_err(|e| {
                                    if importing {
                                        import_notice(&e.to_string())
                                    } else {
                                        reason
                                    }
                                })
                            } else {
                                Err(reason)
                            };
                            let _ = tx.send(Event::Done(result));
                        }
                        Err(_) => {}
                    }
                }
            })
        })
        .expect("IPC worker");
    (send, rx)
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
            Job::Control(Control::Preferences {
                gaming: true,
                auto_connect: true,
            }),
        ] {
            assert!(!job.allowed_in_observer());
        }
        assert!(Job::Page(2).allowed_in_observer());
    }
}
