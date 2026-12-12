#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod art;
mod dashboard;
mod motion;
mod ribbon;
mod shell;
use motion::Slide;
mod mark;
mod pages;
mod setup;
mod tray;
mod worker;
use clap::Parser;
use gpui::{prelude::*, *};
use setup::{Input, Plan};
use std::{fs, sync::Arc, time::Instant};
use vpn_ipc::{Control, ControlStatus, Details, NetworkState, pipe::DEFAULT_PIPE};
use worker::{Event, Job};
const BG: u32 = 0;
const FG: u32 = 0xf8f8f8;
const MUTED: u32 = 0xa4a4a8;
const LINE: u32 = 0x292929;
const PANEL: u32 = 0x121212;
const PEARL: u32 = 0xe7e7ea;
const WARM: u32 = 0xffbb81;
const GREEN: u32 = 0x87e8ac;
#[derive(Parser)]
struct Args {
    #[arg(long)]
    lang: Option<String>,
    #[arg(long,default_value=DEFAULT_PIPE)]
    pipe: String,
    #[arg(long)]
    diagnostics: bool,
    #[arg(long, hide = true)]
    observe_pid: Option<u32>,
    #[arg(long, default_value_t = 1)]
    page: usize,
    #[arg(long, hide = true)]
    admin: Option<String>,
}
struct Ui {
    en: bool,
    reduced: bool,
    page: usize,
    focus: FocusHandle,
    compact: bool,
    readonly: bool,
    tray: Option<tray_icon::TrayIcon>,
    menu: Vec<(String, String)>,
    quick: Vec<(String, String)>,
    jobs: tokio::sync::mpsc::UnboundedSender<Job>,
    status: Option<ControlStatus>,
    visible: bool,
    proxy: bool,
    busy: bool,
    message: String,
    plan: Plan,
    awg_profile: bool,
    ids: Vec<u64>,
    groups: Vec<(String, String, String, bool)>,
    rules: Vec<String>,
    query: String,
    filter: usize,
    inspect: Option<(u64, u64)>,
    ask: String,
    logo: Arc<RenderImage>,
    font: &'static str,
    ribbon: ribbon::Ribbon,
    ribbon_time: f32,
    start: Instant,
    feedback: Instant,
    nav_pos: Slide,
    mode_pos: Slide,
    filter_pos: Slide,
    charge: Slide,

    now: Instant,
    phase: f32,
    offset: f32,
    speed: Option<(u64, u64)>,
    sample: Option<(Instant, u64, u64, u64)>,
    history: Vec<(u64, u64)>,
    scm: Option<setup::ServiceInfoView>,
    failed: bool,
    draft_groups: bool,
    outbound: String,
}
fn row() -> Div {
    div().flex().flex_row().items_center().gap_3()
}
fn col() -> Div {
    div().flex().flex_col()
}
fn text(label: impl Into<String>, n: f32, c: u32) -> Div {
    div()
        .text_size(px(n))
        .line_height(px(n * 1.4))
        .text_color(rgb(c))
        .child(label.into())
}
fn caption(s: impl Into<String>) -> Div {
    text(s, 13., MUTED)
}
fn split() -> Div {
    row().justify_between().w_full()
}
fn item() -> Div {
    split()
        .min_h(px(58.))
        .py_2()
        .flex_shrink_0()
        .border_b_1()
        .border_color(rgb(LINE))
}
fn surface() -> Div {
    col()
        .min_w_0()
        .bg(rgb(PANEL))
        .rounded(px(18.))
        .px_5()
        .py_2()
}
fn interactive(d: Div, id: impl Into<ElementId>) -> Stateful<Div> {
    d.id(id)
        .tab_index(0)
        .cursor_pointer()
        .border_1()
        .border_color(transparent_black())
        .focus_visible(|s| s.border_color(rgb(PEARL)))
}
#[track_caller]
fn button(
    cx: &Context<Ui>,
    label: impl Into<String>,
    primary: bool,
    action: impl Fn(&mut Ui, &mut Context<Ui>) + 'static,
) -> Stateful<Div> {
    let label = label.into();
    let enabled = matches!(label.as_str(), "Вкл" | "On");
    let switch = enabled || matches!(label.as_str(), "Выкл" | "Off");
    let d = row()
        .justify_center()
        .flex_shrink_0()
        .gap_2()
        .min_h(px(if primary { 39. } else { 35. }))
        .px(px(if primary { 17. } else { 14. }))
        .rounded_full()
        .bg(rgb(if primary { FG } else { 0x252525 }))
        .text_color(rgb(if primary { BG } else { FG }))
        .text_size(px(14.))
        .font_weight(FontWeight::MEDIUM);
    interactive(
        d,
        SharedString::from(std::panic::Location::caller().to_string()),
    )
    .hover(move |s| s.bg(rgb(if primary { 0xdadada } else { 0x383838 })))
    .active(|s| s.bg(rgb(0x858585)))
    .when(switch, |s| {
        s.min_w(px(95.)).child(
            div()
                .w(px(27.))
                .h(px(16.))
                .rounded_full()
                .bg(rgb(if enabled { GREEN } else { 0x68686a }))
                .flex()
                .items_center()
                .p(px(2.))
                .when(enabled, |s| s.justify_end())
                .child(
                    div()
                        .size(px(12.))
                        .rounded_full()
                        .bg(rgb(if enabled { BG } else { FG })),
                ),
        )
    })
    .child(label)
    .on_click(cx.listener(move |ui, _, _, cx| {
        action(ui, cx);
        cx.notify()
    }))
}
impl Ui {
    fn new(args: Args, w: &mut Window, cx: &mut Context<Self>) -> Self {
        let focus = cx.focus_handle();
        focus.focus(w, cx);
        let readonly = args.pipe != DEFAULT_PIPE;
        let (jobs, mut events) = worker::start(args.pipe, args.observe_pid);
        let prefs = fs::read(setup::home().join("ui")).unwrap_or_default();
        let mut ui = Self {
            en: args.lang.map_or(prefs.first() == Some(&1), |s| s == "en"),
            reduced: prefs.get(1) == Some(&1),
            page: 1,
            focus,
            compact: false,
            readonly,
            tray: tray::attach(),
            menu: vec![],
            quick: vec![],
            jobs,
            status: None,
            visible: false,
            proxy: false,
            busy: false,
            message: String::new(),
            plan: setup::plan(),
            awg_profile: false,
            ids: vec![],
            groups: vec![],
            rules: vec![],
            query: String::new(),
            filter: 0,
            inspect: None,
            ask: String::new(),
            logo: art::logo(),
            font: if cx
                .text_system()
                .all_font_names()
                .iter()
                .any(|f| f == "Gilroy")
            {
                "Gilroy"
            } else {
                "Segoe UI"
            },
            ribbon: ribbon::Ribbon::default(),
            ribbon_time: 0.,
            start: Instant::now(),
            feedback: Instant::now(),
            nav_pos: Slide::new(0.),
            mode_pos: Slide::new(0.),
            filter_pos: Slide::new(0.),
            charge: Slide::new(0.),

            now: Instant::now(),
            phase: 0.,
            offset: 0.,
            speed: None,
            sample: None,
            history: vec![],
            scm: None,
            failed: false,
            draft_groups: false,
            outbound: String::new(),
        };
        ui.load();
        ui.go(if args.diagnostics {
            7
        } else {
            args.page.clamp(1, 7)
        });
        ui.mode_pos = Slide::new(ui.plan.tun as u8 as f32);
        ui.nav_pos = Slide::new(Self::tab_index(ui.page));
        ui.start -= std::time::Duration::from_secs(1);
        ui.listen_tray(w, cx);
        ui.sync_tray();
        cx.spawn(async move |entity, cx| {
            while let Some(event) = events.recv().await {
                if entity
                    .update(cx, |ui, cx| {
                        ui.event(event);
                        cx.notify()
                    })
                    .is_err()
                {
                    break;
                }
            }
        })
        .detach();
        ui
    }
    fn t(&self, ru: &'static str, en: &'static str) -> &'static str {
        if self.en { en } else { ru }
    }
    fn details(&self) -> Option<&Details> {
        self.status.as_ref()?.details.as_deref()
    }
    fn online(&self) -> bool {
        self.status
            .as_ref()
            .is_some_and(|s| s.network == NetworkState::Connected)
    }
    fn go(&mut self, n: usize) {
        self.nav_pos
            .target(Self::tab_index(n), 0.34, Instant::now());
        self.page = n;
        self.query.clear();
        self.draft_groups = false;
        self.outbound.clear();
        self.ask.clear();
        self.filter = 0;
        self.filter_pos = Slide::new(0.);

        self.inspect = None;
        self.start = Instant::now();
        let _ = self.jobs.send(Job::Page(n));
    }
    fn prefs(&mut self) {
        let dir = setup::home();
        if fs::create_dir_all(&dir)
            .and_then(|_| fs::write(dir.join("ui"), [self.en as u8, self.reduced as u8]))
            .is_err()
        {
            self.fail()
        }
        self.sync_tray()
    }
    fn fail(&mut self) {
        self.failed = true;
        self.message = self
            .t("Не удалось сохранить настройки", "Could not save settings")
            .into()
    }
    fn save(&mut self) {
        if setup::save(&self.plan).is_err() {
            self.fail()
        }
    }
    fn load(&mut self) {
        self.ids = setup::list();
        self.awg_profile = setup::path(self.plan.profile).join("awg.conf").is_file();
        self.rules.clear();
        self.groups.clear();
        if let Ok(s) = setup::source(self.plan.profile) {
            self.rules = s.rule_lines().to_vec();
            if let Ok((groups, _)) = s.outbounds() {
                self.groups = groups
                    .members()
                    .map(|(g, k, m, v)| (g.into(), k.into(), m.into(), v))
                    .collect()
            }
        }
        let adapters = setup::uplinks();
        if !adapters.iter().any(|a| a.0 == self.plan.uplink) {
            self.plan.uplink = adapters.first().map_or(0, |(i, _)| *i)
        }
    }
    fn send(&mut self, job: Job) {
        if self.busy {
            return;
        }
        self.failed = false;
        self.ask.clear();
        self.message.clear();
        self.feedback = Instant::now();
        if self.readonly && !job.allowed_in_observer() {
            self.failed = true;
            self.message = self
                .t(
                    "Режим наблюдения. Управление службой отключено.",
                    "Observer mode. Service controls are disabled.",
                )
                .into();
            return;
        }
        self.busy = self.jobs.send(job).is_ok();
        if !self.busy {
            self.failed = true;
            self.message = self
                .t("Канал управления закрыт", "Control channel closed")
                .into()
        }
    }
    fn toggle(&mut self) {
        if self.busy {
            return;
        }
        if self.status.is_none() {
            self.go(if self.visible || self.scm.is_some() {
                7
            } else if self.plan.profile == 0 {
                3
            } else {
                6
            });
            return;
        }
        if !self.can_toggle() {
            self.go(7);
            return;
        }
        self.send(Job::Control(
            if self.online() || self.status.as_ref().is_some_and(|s| s.rollback_pending) {
                Control::Disconnect
            } else {
                Control::Connect { outbound: None }
            },
        ))
    }
    fn select(&mut self, group: String, member: String) {
        if self.online() && !self.draft_groups {
            self.send(Job::Control(Control::SelectGroup { group, member }))
        } else {
            self.plan.choices.insert(group, member);
            self.save();
        }
    }

    fn event(&mut self, e: Event) {
        match e {
            Event::Imported(mut p) => {
                if self.plan.profile == 0 {
                    p.tun |= self.plan.tun;
                    p.auto = self.plan.auto;
                    p.game = self.plan.game.clone();
                    p.service = self.plan.service.clone();
                    p.guard = self.plan.guard.clone();
                    p.uplink = self.plan.uplink;
                }
                self.plan = p;
                self.load();
                self.save();
                self.go(if self.groups.is_empty() { 6 } else { 2 });
                self.draft_groups = true;
            }
            Event::Done(result) => {
                self.busy = false;
                if self.failed && result.is_ok() {
                    return;
                }
                self.feedback = Instant::now();
                self.failed = result.is_err();
                self.message = match result {
                    Ok(()) => self.t("Запрос выполнен", "Request completed"),
                    Err((ru, en)) => self.t(ru, en),
                }
                .into()
            }
            Event::Sample(s, v, p, scm) => {
                self.scm = scm;
                if self.details().map(|d| d.session)
                    != s.as_ref()
                        .and_then(|s| s.details.as_ref())
                        .map(|d| d.session)
                {
                    self.inspect = None;
                    self.history.clear();
                    self.sample = None
                }
                self.status = s;
                self.visible = v;
                self.proxy = p;
                let next = self.details().filter(|_| self.online()).map(|d| {
                    (
                        Instant::now(),
                        d.session,
                        d.metrics.received,
                        d.metrics.sent,
                    )
                });
                let too_soon =
                    self.sample
                        .zip(next)
                        .is_some_and(|((t, old, _, _), (now, new, _, _))| {
                            old == new && now.duration_since(t).as_secs_f32() < 0.5
                        });
                if too_soon {
                    self.sync_tray();
                    return;
                }
                self.speed = self
                    .sample
                    .zip(next)
                    .and_then(|((old, a, x, y), (now, b, i, j))| {
                        let dt = (now - old).as_secs_f64();
                        (a == b && dt > 0.1 && i >= x && j >= y)
                            .then(|| (((i - x) as f64 / dt) as u64, ((j - y) as f64 / dt) as u64))
                    });
                if let Some(speed) = self.speed {
                    self.history.push(speed);
                    if self.history.len() > 60 {
                        self.history.remove(0);
                    }
                } else if next.is_none() {
                    self.history.clear()
                }
                self.sample = next;
                self.sync_tray();
            }
        }
    }
    fn pick(&mut self, kind: usize, cx: &mut Context<Self>) {
        let pick = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: None,
        });
        cx.spawn(async move |ui, cx| {
            if let Ok(Ok(Some(mut files))) = pick.await
                && let Some(file) = files.pop()
            {
                let _ = ui.update(cx, |ui, cx| {
                    if kind == 0 {
                        ui.send(Job::Import(Input::File(file)))
                    } else if file
                        .extension()
                        .is_some_and(|x| x.eq_ignore_ascii_case("exe"))
                    {
                        if kind == 1 {
                            ui.plan.game = Some(file)
                        } else {
                            ui.plan.guard = Some(file)
                        }
                        ui.save()
                    } else {
                        ui.failed = true;
                        ui.message = ui.t("Выберите .exe", "Choose an .exe").into()
                    }
                    cx.notify()
                });
            }
        })
        .detach()
    }
    fn export(&self, cx: &mut Context<Self>) {
        let pick = cx.prompt_for_new_path(&setup::home(), Some("yokaze-report.json"));
        cx.spawn(async move |ui, cx| {
            if let Ok(Ok(Some(p))) = pick.await {
                let _ = ui.update(cx, |ui, cx| {
                    ui.send(Job::Export(p));
                    cx.notify()
                });
            }
        })
        .detach()
    }
    fn keys(&mut self, e: &KeyDownEvent, w: &mut Window, cx: &mut Context<Self>) {
        let k = &e.keystroke;
        match k.key.as_str() {
            "tab" => {
                if k.modifiers.shift {
                    w.focus_prev(cx)
                } else {
                    w.focus_next(cx)
                }
            }
            "escape" => {
                self.focus.focus(w, cx);
                self.query.clear();
                self.ask.clear();
                self.message.clear();
                self.inspect = None
            }
            key if k.modifiers.control => {
                if let Ok(n @ 1..=7) = key.parse() {
                    self.go(n);
                    self.focus.focus(w, cx)
                } else if key == "v"
                    && matches!(self.page, 2 | 4 | 5)
                    && let Some(s) = cx.read_from_clipboard().and_then(|i| i.text())
                {
                    self.query = s.trim().chars().take(128).collect()
                }
            }
            "backspace" => {
                self.query.pop();
            }
            "enter" | "space" if !self.focus.is_focused(w) => {}
            _ if matches!(self.page, 2 | 4 | 5) => {
                if let Some(c) = &k.key_char
                    && self.query.len() < 128
                    && !c.chars().any(char::is_control)
                {
                    self.query.push_str(c)
                }
            }
            _ => {}
        }
        cx.notify()
    }
    fn title(&self, i: usize) -> &'static str {
        [
            ("", ""),
            ("Обзор", "Overview"),
            ("Серверы", "Servers"),
            ("Профили", "Profiles"),
            ("Маршруты", "Routing"),
            ("Соединения", "Connections"),
            ("Настройки", "Settings"),
            ("Диагностика", "Diagnostics"),
        ]
        .get(i)
        .map(|&(a, b)| self.t(a, b))
        .unwrap_or_default()
    }
}
fn main() {
    let args = Args::parse();
    if let Some(a) = args.admin.as_deref() {
        std::process::exit(if setup::admin(a).is_ok() { 0 } else { 1 })
    }
    gpui_platform::application().run(move |cx: &mut App| {
        let bounds = Bounds::centered(None, size(px(1040.), px(720.)), cx);
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(860.), px(570.))),
                ..Default::default()
            },
            |w, cx| {
                w.set_window_title("yokaze");
                cx.new(|cx| Ui::new(args, w, cx))
            },
        )
        .detach_and_log_err(cx);
        cx.on_window_closed(|cx, _| {
            if cx.windows().is_empty() {
                cx.quit()
            }
        })
        .detach();
        cx.activate(true);
    })
}
