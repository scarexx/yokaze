#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod app_icons;
mod art;
mod catalog_art;
mod dashboard;
mod experiments;
mod input;
mod mark;
mod motion;
mod pages;
mod routing_map;
mod services;
mod services_ui;
mod setup;
mod shell;
mod site_icons;
mod tray;
mod update_apply;
mod update_archive;
mod update_host;
mod updates;
mod worker;

use clap::Parser;
use gpui::{
    accesskit::{Role, Toggled},
    prelude::*,
    *,
};
use input::TextInputState;
use motion::Slide;
use setup::{Input, Plan};
use std::{
    collections::HashMap,
    fs,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};
use vpn_ipc::{
    BackendMode, Control, ControlStatus, Details, NetworkState, RouteDecision, RouteMode,
    pipe::DEFAULT_PIPE,
};
use worker::{Event, Job};

pub(crate) const RAIL_BG: u32 = 0x0c0d10;
const PAGE_WIDTH: f32 = 904.;
const HOME_WIDTH: f32 = 460.;
const LAVENDER: u32 = 0xb9b2ff;
const SELECTED: u32 = 0x38354e;
const TONAL: u32 = 0x292837;
fn page_title(label: &str) -> Div {
    text(label, 26., FG).font_weight(FontWeight::SEMIBOLD)
}
fn section_title(label: &str) -> Div {
    text(label, 17., FG).font_weight(FontWeight::SEMIBOLD)
}
pub(crate) const BG: u32 = 0x08090b;
pub(crate) const PANEL: u32 = 0x111216;
pub(crate) const PANEL_HI: u32 = 0x1d1e25;
pub(crate) const PANEL_ACTIVE: u32 = 0x292a34;
pub(crate) const FG: u32 = 0xf5f5f7;
pub(crate) const PEARL: u32 = 0xdadbe4;
pub(crate) const MUTED: u32 = 0xb8bac9;
pub(crate) const LINE: u32 = 0x2a2c35;
pub(crate) const BORDER_CTRL: u32 = 0x3e3e49;
pub(crate) const BORDER_CTRL_HOVER: u32 = 0x5c5c6b;
pub(crate) const CYAN: u32 = 0x5ac8fa;
pub(crate) const GREEN: u32 = 0x30d158;
pub(crate) const WARM: u32 = 0xff9f0a;
pub(crate) const CORAL: u32 = 0xff453a;
pub(crate) const DANGER_BG: u32 = 0x231012;
pub(crate) const DANGER_BORDER: u32 = 0x7d292d;
pub(crate) const SUCCESS_BG: u32 = 0x0b1f12;
pub(crate) const SUCCESS_BORDER: u32 = 0x1d5e32;
pub(crate) const WARN_BG: u32 = 0x231a0b;
pub(crate) const WARN_BORDER: u32 = 0x734e15;
pub(crate) const FOCUS_LIGHT: u32 = 0x0a84ff;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ServerModalTarget {
    FullMode,
    Service(String),
    App(String),
}

#[derive(Clone, Debug)]
pub(crate) struct ServerOption {
    pub group: String,
    pub member: String,
    pub display_name: String,
    pub country: Option<String>,
    pub iso: Option<String>,
    pub delay_ms: Option<u64>,
    pub selected: bool,
    pub recommended: bool,
}

#[derive(Parser)]
struct Args {
    #[arg(long)]
    lang: Option<String>,
    #[arg(long, default_value = DEFAULT_PIPE)]
    pipe: String,
    #[arg(long)]
    diagnostics: bool,
    #[arg(long, hide = true)]
    observe_pid: Option<u32>,
    #[arg(long, default_value_t = 1)]
    page: usize,
    #[arg(long, default_value_t = 0, hide = true)]
    sub: usize,
    #[arg(long, hide = true)]
    admin: Option<String>,
    #[arg(long, hide = true)]
    update_helper: Option<std::path::PathBuf>,
    #[arg(long, hide = true)]
    caller_sid: Option<String>,
    #[arg(long, hide = true)]
    caller_home: Option<std::path::PathBuf>,
    #[arg(long, hide = true)]
    caller_handoff: Option<std::path::PathBuf>,
    /// Start directly in the system tray without opening the main window.
    #[arg(long)]
    minimized: bool,
    /// Read-only visual QA scene preview (only honored on non-default observer pipes).
    #[arg(long, hide = true)]
    scene: Option<String>,
}

pub(crate) struct Ui {
    en: bool,
    reduced: bool,
    oled: bool,
    larger_text: bool,
    catalog_filter: Option<services::ServiceCategory>,
    rail_open: Option<bool>,
    rail_wide: bool,
    rail_toggle: bool,
    rail_pos: Slide,
    page_enter: Slide,
    show_guide: bool,
    setup_routes: bool,
    modal_focus: FocusHandle,
    modal_return: Option<FocusHandle>,
    was_picking: bool,
    pending_label: &'static str,
    guide_help: bool,
    favorites: std::collections::BTreeSet<String>,
    server_cursor: Option<String>,
    server_scroll: ScrollHandle,
    page: usize,
    settings_sub: usize,
    routing_tab: usize,
    focus: FocusHandle,
    scroll: ScrollHandle,
    compact: bool,
    readonly: bool,
    preview_scene: Option<String>,
    close_hovered: bool,
    tray: Option<tray_icon::TrayIcon>,
    tray_icons: tray::TrayIcons,
    tray_badge: Option<tray::TrayBadge>,
    tray_tooltip: String,
    tray_close_notified: bool,
    gui_autostart: bool,
    pending_reconnect: Option<experiments::Reconnect>,
    update_view: updates::UpdateView,
    update_requests: Option<updates::UpdateSender>,
    reconnect_after_service_update: bool,
    menu: Vec<(String, String)>,
    quick: Vec<(String, String)>,
    jobs: tokio::sync::mpsc::UnboundedSender<Job>,
    window_visible: Arc<AtomicBool>,
    tray_trim: TrayTrimState,
    opening_window: bool,
    single_instance: Option<SingleInstanceGuard>,
    status: Option<ControlStatus>,
    visible: bool,
    proxy: bool,
    busy: bool,
    message: String,
    plan: Plan,
    awg_profile: bool,
    ids: Vec<u64>,
    profile_meta: HashMap<u64, setup::ProfileSummary>,
    groups: Vec<(String, String, String, bool)>,
    hidden_groups: std::collections::HashSet<String>,
    rules: Vec<String>,
    trace_input: TextInputState,
    trace_tcp: bool,
    trace_live: Option<(String, bool, RouteDecision)>,
    proxies_input: TextInputState,
    rules_input: TextInputState,
    connections_input: TextInputState,
    services_search: TextInputState,
    app_input: TextInputState,
    custom_name_input: TextInputState,
    custom_domains_input: TextInputState,
    server_modal_search: TextInputState,
    adding_custom: bool,
    new_app_target: &'static str,
    custom_svc_target: &'static str,
    open_proxy_group: Option<String>,
    show_hidden_groups: bool,
    running_apps: Vec<app_icons::RunningApp>,
    uplink_adapters: Vec<(u32, String)>,
    server_modal: Option<ServerModalTarget>,
    overflow_popover: Option<String>,
    alert_dismissed: bool,
    dismissed_announce: Option<String>,
    filter: usize,
    inspect: Option<(u64, u64)>,
    ask: String,
    font: &'static str,
    started_at: Instant,
    feedback: Instant,
    toast_timer_stamp: Option<Instant>,
    toast_enter: Slide,
    mode_pos: Slide,
    route_pos: Slide,
    canvas_mode_pos: Slide,
    filter_pos: Slide,
    modal_enter: Slide,
    toggle_slides: HashMap<&'static str, Slide>,
    connect_pulse: Option<Instant>,
    was_online: bool,
    now: Instant,
    phase: f32,
    speed: Option<(u64, u64)>,
    speed_history: Vec<f32>,
    sample: Option<(Instant, u64, u64, u64)>,
    scm: Option<setup::ServiceInfoView>,
    failed: bool,
    draft_groups: bool,
    sort_latency: bool,
    outbound: String,
}

struct TooltipLabel(SharedString);

impl Render for TooltipLabel {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        div()
            .max_w(px(360.))
            .px_3()
            .py_1()
            .rounded(px(8.))
            .bg(rgb(PANEL_HI))
            .border_1()
            .border_color(rgb(BORDER_CTRL))
            .text_size(px(12.))
            .line_height(px(16.))
            .text_color(rgb(FG))
            .child(self.0.clone())
    }
}

pub(crate) fn tooltip_text(
    label: impl Into<SharedString>,
) -> impl Fn(&mut Window, &mut App) -> AnyView + 'static {
    let text = label.into();
    move |_, cx| cx.new(|_| TooltipLabel(text.clone())).into()
}

pub(crate) fn row() -> Div {
    div().flex().flex_row().items_center().gap_3()
}

pub(crate) fn col() -> Div {
    div().flex().flex_col()
}

pub(crate) fn text(label: impl Into<String>, n: f32, c: u32) -> Div {
    let n = if n < 15. { (n + 1.25).max(14.0) } else { n };
    div()
        .text_size(rems(n / 16.))
        .line_height(rems(n * 1.45 / 16.))
        .text_color(rgb(c))
        .child(label.into())
}

pub(crate) fn tip_text(
    id: impl Into<ElementId>,
    label: impl Into<String>,
    n: f32,
    c: u32,
) -> Stateful<Div> {
    let value = label.into();
    let tip = SharedString::from(value.clone());
    text(value, n, c)
        .id(id)
        .min_w_0()
        .truncate()
        .tooltip(tooltip_text(tip))
}

pub(crate) fn caption(s: impl Into<String>) -> Div {
    text(s, 13., MUTED)
}

pub(crate) fn split() -> Div {
    row().justify_between().w_full()
}

pub(crate) fn item() -> Div {
    split()
        .min_h(px(56.))
        .py_2()
        .flex_shrink_0()
        .border_b_1()
        .border_color(rgb(LINE))
}

pub(crate) fn surface() -> Div {
    col()
        .min_w_0()
        .bg(rgb(PANEL))
        .border(px(1.25))
        .border_color(rgb(LINE))
        .rounded(px(14.))
        .px_4()
        .py_2()
}

pub(crate) fn interactive(
    d: Div,
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    role: Role,
    light_surface: bool,
) -> Stateful<Div> {
    let ring = if light_surface { FOCUS_LIGHT } else { LAVENDER };
    d.id(id)
        .tab_index(0)
        .cursor_pointer()
        .role(role)
        .aria_label(label)
        .focus_visible(move |s| s.border_2().border_color(rgb(ring)))
}

pub(crate) fn button(
    cx: &Context<Ui>,
    id: impl Into<ElementId>,
    label: impl Into<String>,
    primary: bool,
    action: impl Fn(&mut Ui, &mut Context<Ui>) + 'static,
) -> Stateful<Div> {
    let label = label.into();
    let d = row()
        .justify_center()
        .flex_shrink_0()
        .gap_2()
        .min_h(px(40.))
        .px(px(if primary { 18. } else { 14. }))
        .rounded(px(18.))
        .bg(rgb(if primary { FG } else { TONAL }))
        .text_color(rgb(if primary { BG } else { 0xe5e5ea }))
        .text_size(px(14.))
        .font_weight(FontWeight::MEDIUM);
    interactive(d, id, label.clone(), Role::Button, primary)
        .hover(move |s| s.bg(rgb(if primary { 0xe5e8f0 } else { SELECTED })))
        .active(move |s| s.bg(rgb(if primary { 0xd0d5e0 } else { 0x2a2a33 })))
        .child(label)
        .on_click(cx.listener(move |ui, _, _, cx| {
            action(ui, cx);
            cx.notify()
        }))
}

pub(crate) fn primary_cta(
    cx: &Context<Ui>,
    id: impl Into<ElementId>,
    label: impl Into<String>,
    trailing_icon: Option<usize>,
    action: impl Fn(&mut Ui, &mut Context<Ui>) + 'static,
) -> Stateful<Div> {
    let label = label.into();
    let d = row()
        .justify_center()
        .flex_shrink_0()
        .gap_2()
        .min_h(px(48.))
        .px(px(26.))
        .rounded_full()
        .bg(rgb(FG))
        .text_color(rgb(0x000000))
        .text_size(px(14.))
        .font_weight(FontWeight::SEMIBOLD);
    interactive(d, id, label.clone(), Role::Button, true)
        .hover(|s| s.bg(rgb(0xe5e5ea)))
        .active(|s| s.bg(rgb(0xd1ccff)).rounded(px(16.)))
        .child(label)
        .when_some(trailing_icon, |r, icon_id| {
            r.child(art::icon(icon_id, 13., 0x000000))
        })
        .on_click(cx.listener(move |ui, _, _, cx| {
            action(ui, cx);
            cx.notify()
        }))
}

pub(crate) fn secondary_pill_btn(
    cx: &Context<Ui>,
    id: impl Into<ElementId>,
    label: impl Into<String>,
    leading_icon: Option<usize>,
    action: impl Fn(&mut Ui, &mut Context<Ui>) + 'static,
) -> Stateful<Div> {
    let label = label.into();
    let d = row()
        .justify_center()
        .flex_shrink_0()
        .gap_2()
        .min_h(px(46.))
        .px(px(24.))
        .rounded_full()
        .bg(rgb(TONAL))
        .text_color(rgb(FG))
        .text_size(px(14.))
        .font_weight(FontWeight::MEDIUM);
    interactive(d, id, label.clone(), Role::Button, false)
        .hover(|s| s.bg(rgb(SELECTED)))
        .active(|s| s.bg(rgb(0x45415c)).rounded(px(15.)))
        .when_some(leading_icon, |r, icon_id| {
            r.child(art::icon(icon_id, 13., PEARL))
        })
        .child(label)
        .on_click(cx.listener(move |ui, _, _, cx| {
            action(ui, cx);
            cx.notify()
        }))
}

pub(crate) fn danger_button(
    cx: &Context<Ui>,
    id: impl Into<ElementId>,
    label: impl Into<String>,
    action: impl Fn(&mut Ui, &mut Context<Ui>) + 'static,
) -> Stateful<Div> {
    let label = label.into();
    let d = row()
        .justify_center()
        .flex_shrink_0()
        .gap_2()
        .min_h(px(34.))
        .px(px(14.))
        .rounded(px(10.))
        .bg(rgb(DANGER_BG))
        .border_1()
        .border_color(rgb(DANGER_BORDER))
        .text_color(rgb(CORAL))
        .text_size(px(13.))
        .font_weight(FontWeight::MEDIUM);
    interactive(d, id, label.clone(), Role::Button, false)
        .hover(|s| s.bg(rgb(0x36181e)).border_color(rgb(CORAL)))
        .active(|s| s.bg(rgb(0x471e26)))
        .child(label)
        .on_click(cx.listener(move |ui, _, _, cx| {
            action(ui, cx);
            cx.notify()
        }))
}

pub(crate) fn toggle(
    cx: &Context<Ui>,
    id: &'static str,
    aria_label: impl Into<SharedString>,
    checked: bool,
    pos: f32,
    action: impl Fn(&mut Ui, &mut Context<Ui>) + 'static,
) -> Stateful<Div> {
    let p = pos.clamp(0., 1.);
    let stretch = motion::stretch(p, 3.);
    let track_col = motion::lerp_rgb(0x383842, LAVENDER, p);
    let thumb_col = motion::lerp_rgb(FG, BG, p);
    let track = div()
        .relative()
        .w(px(40.))
        .h(px(22.))
        .rounded_full()
        .bg(rgb(track_col))
        .child(
            div()
                .absolute()
                .top(px(3.))
                .left(px(3. + 18. * p - stretch))
                .w(px(16. + stretch * 2.))
                .h(px(16.))
                .rounded_full()
                .bg(rgb(thumb_col)),
        );
    interactive(
        row()
            .min_h(px(28.))
            .px(px(2.))
            .rounded_full()
            .flex_shrink_0(),
        id,
        aria_label,
        Role::Switch,
        false,
    )
    .aria_toggled(Toggled::from(checked))
    .child(track)
    .on_click(cx.listener(move |ui, _, _, cx| {
        ui.animate_toggle(id, !checked);
        action(ui, cx);
        cx.notify()
    }))
}

fn os_prefers_reduced_motion() -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SPI_GETCLIENTAREAANIMATION, SystemParametersInfoW,
    };
    let mut enabled: i32 = 1;
    let ok = unsafe {
        SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, (&raw mut enabled).cast(), 0)
    };
    ok != 0 && enabled == 0
}

const TRAY_WORKING_SET_TRIM_DELAY: std::time::Duration = std::time::Duration::from_secs(20);

fn should_trim_tray_working_set(
    window_visible: bool,
    hidden_elapsed: std::time::Duration,
    already_trimmed: bool,
) -> bool {
    !window_visible && !already_trimmed && hidden_elapsed >= TRAY_WORKING_SET_TRIM_DELAY
}

#[derive(Default)]
struct TrayTrimState {
    hidden_since: Option<Instant>,
    trimmed: bool,
}

impl TrayTrimState {
    fn on_hidden(&mut self, now: Instant) {
        if self.hidden_since.is_none() {
            self.hidden_since = Some(now);
            self.trimmed = false;
        }
    }

    fn on_visible(&mut self) {
        self.hidden_since = None;
        self.trimmed = false;
    }

    fn take_trim_due(&mut self, window_visible: bool, now: Instant) -> bool {
        if window_visible {
            self.on_visible();
            return false;
        }
        let hidden_since = *self.hidden_since.get_or_insert(now);
        let elapsed = now.saturating_duration_since(hidden_since);
        if should_trim_tray_working_set(window_visible, elapsed, self.trimmed) {
            self.trimmed = true;
            true
        } else {
            false
        }
    }
}

#[cfg(all(windows, not(test)))]
fn soft_trim_process_working_set() {
    use windows_sys::Win32::{Foundation::HANDLE, System::Threading::GetCurrentProcess};

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetProcessWorkingSetSizeEx(
            hprocess: HANDLE,
            dwminimumworkingsetsize: usize,
            dwmaximumworkingsetsize: usize,
            flags: u32,
        ) -> i32;
    }

    unsafe {
        let _ = SetProcessWorkingSetSizeEx(GetCurrentProcess(), usize::MAX, usize::MAX, 0);
    }
}

#[cfg(not(all(windows, not(test))))]
fn soft_trim_process_working_set() {}

impl Ui {
    fn new(
        args: Args,
        attach_tray: bool,
        start_minimized: bool,
        single_instance: Option<SingleInstanceGuard>,
        cx: &mut Context<Self>,
    ) -> Self {
        let focus = cx.focus_handle();
        let readonly =
            args.pipe != DEFAULT_PIPE || args.observe_pid.is_some() || args.scene.is_some();
        let update_view = updates::UpdateView::new(if args.pipe != DEFAULT_PIPE && readonly {
            args.scene.as_deref()
        } else {
            None
        });
        let preview_scene = if readonly { args.scene.clone() } else { None };
        let now = Instant::now();
        let tray_icons = if attach_tray && !readonly {
            tray::TrayIcons::build(&cx.svg_renderer())
        } else {
            tray::TrayIcons::default()
        };
        let tray = if attach_tray && !readonly {
            tray::attach(&tray_icons)
        } else {
            None
        };
        let start_hidden = start_minimized && tray.is_some();
        let window_visible = Arc::new(AtomicBool::new(!start_hidden));
        let mut tray_trim = TrayTrimState::default();
        if start_hidden {
            tray_trim.on_hidden(now);
        }
        let (jobs, mut events, update_requests) = worker::start(
            args.pipe,
            args.observe_pid,
            readonly,
            Arc::clone(&window_visible),
        );
        let ui_prefs_path = setup::home().join("ui");
        let prefs = fs::read(&ui_prefs_path).ok();
        let default_en = prefs
            .as_ref()
            .and_then(|p| p.first().copied())
            .is_some_and(|v| v == 1);
        let reduced = prefs
            .as_ref()
            .and_then(|p| p.get(1).copied())
            .map_or_else(os_prefers_reduced_motion, |v| v == 1);

        let all_fonts = cx.text_system().all_font_names();
        let font = if all_fonts.iter().any(|f| f == "Segoe UI Variable Display") {
            "Segoe UI Variable Display"
        } else if all_fonts.iter().any(|f| f == "Segoe UI Variable") {
            "Segoe UI Variable"
        } else {
            "Segoe UI"
        };

        let mut plan = setup::plan();
        // Migrate legacy single Gaming EXE into the unified AppRule list once.
        if plan.app_rules.is_empty()
            && let Some(game_path) = &plan.game
        {
            plan.app_rules.push(vpn_ipc::AppRule {
                app: game_path.to_string_lossy().into_owned(),
                target: "DIRECT".into(),
            });
        }
        // Only seed demo services in read-only synthetic preview scenes without a local profile.
        if preview_scene.as_deref() == Some("connected") && plan.service_routes.is_empty() {
            plan.service_routes = services::default_popular_routes();
        }
        let gui_autostart = if !readonly {
            setup::gui_autostart_enabled()
        } else {
            false
        };

        let reconnect_after_update =
            !readonly && crate::update_apply::consume_reconnect_after_update_marker();
        let mut ui = Self {
            en: args.lang.map_or(default_en, |s| s == "en"),
            oled: prefs.as_ref().and_then(|v| v.get(2)) == Some(&1),
            larger_text: prefs.as_ref().and_then(|v| v.get(3)) == Some(&1),
            catalog_filter: None,
            setup_routes: false,
            modal_focus: cx.focus_handle(),
            modal_return: None,
            rail_open: None,
            rail_wide: false,
            rail_toggle: false,
            rail_pos: Slide::new(0.),
            was_picking: false,
            pending_label: "",
            page_enter: Slide::new(1.),
            show_guide: false,
            guide_help: false,
            favorites: Default::default(),
            server_cursor: None,
            server_scroll: ScrollHandle::new(),
            reduced,
            page: 1,
            settings_sub: 0,
            routing_tab: 0,
            focus,
            scroll: ScrollHandle::new(),
            compact: false,
            readonly,
            preview_scene,
            close_hovered: false,
            tray,
            tray_icons,
            tray_badge: None,
            tray_tooltip: String::new(),
            tray_close_notified: false,
            gui_autostart,
            pending_reconnect: None,
            update_view,
            update_requests,
            reconnect_after_service_update: reconnect_after_update,
            menu: vec![],
            quick: vec![],
            jobs,
            window_visible,
            tray_trim,
            opening_window: false,
            single_instance,
            status: None,
            visible: false,
            proxy: false,
            busy: false,
            message: String::new(),
            plan,
            awg_profile: false,
            ids: vec![],
            profile_meta: HashMap::new(),
            groups: vec![],
            hidden_groups: std::collections::HashSet::new(),
            rules: vec![],
            trace_input: TextInputState::new(cx),
            trace_tcp: true,
            trace_live: None,
            proxies_input: TextInputState::new(cx),
            rules_input: TextInputState::new(cx),
            connections_input: TextInputState::new(cx),
            services_search: TextInputState::new(cx),
            app_input: TextInputState::new(cx),
            custom_name_input: TextInputState::new(cx),
            custom_domains_input: TextInputState::new(cx),
            server_modal_search: TextInputState::new(cx),
            adding_custom: false,
            new_app_target: "DIRECT",
            custom_svc_target: "AUTO",
            open_proxy_group: None,
            show_hidden_groups: false,
            running_apps: vec![],
            uplink_adapters: vec![],
            server_modal: None,
            overflow_popover: None,
            alert_dismissed: false,
            dismissed_announce: None,
            filter: 0,
            inspect: None,
            ask: String::new(),
            font,
            started_at: now,
            feedback: now - std::time::Duration::from_secs(2),
            toast_timer_stamp: None,
            toast_enter: Slide::new(1.),
            mode_pos: Slide::new(0.),
            route_pos: Slide::new(0.),
            canvas_mode_pos: Slide::new(0.),
            filter_pos: Slide::new(0.),
            modal_enter: Slide::new(1.),
            toggle_slides: HashMap::new(),
            connect_pulse: None,
            was_online: false,
            now,
            phase: 0.4,
            speed: None,
            speed_history: Vec::new(),
            sample: None,
            scm: None,
            failed: false,
            draft_groups: false,
            sort_latency: false,
            outbound: String::new(),
        };
        ui.load();
        if !ui.readonly
            && ui.plan.profile != 0
            && ui.is_smart_subscription()
            && ui.plan.service_routes == services::default_popular_routes()
        {
            ui.plan.service_routes.clear();
            ui.save();
        }
        if ui.preview_scene.as_deref() == Some("modal") {
            ui.server_modal = Some(ServerModalTarget::FullMode);
        } else if matches!(
            ui.preview_scene.as_deref(),
            Some("routing_demo" | "custom_domain")
        ) {
            if ui.preview_scene.as_deref() == Some("custom_domain") {
                ui.adding_custom = true;
            }
            if ui.plan.app_rules.is_empty() {
                ui.plan.app_rules = vec![
                    vpn_ipc::AppRule {
                        app: r"D:\SteamLibrary\steamapps\common\".into(),
                        target: "DIRECT".into(),
                    },
                    vpn_ipc::AppRule {
                        app: "steam.exe".into(),
                        target: "DIRECT".into(),
                    },
                    vpn_ipc::AppRule {
                        app: "discord.exe".into(),
                        target: "AUTO".into(),
                    },
                    vpn_ipc::AppRule {
                        app: "cs2.exe".into(),
                        target: "DIRECT".into(),
                    },
                ];
            }
            if ui.plan.service_routes.is_empty() {
                ui.plan
                    .service_routes
                    .insert("steam".into(), "DIRECT".into());
                ui.plan
                    .service_routes
                    .insert("discord".into(), "AUTO".into());
                ui.plan
                    .service_routes
                    .insert("chatgpt".into(), "AUTO".into());
                ui.plan
                    .service_routes
                    .insert("youtube".into(), "AUTO".into());
            }
            // Include a real user-added custom domain in the read-only visual QA scene
            // so live HTTPS favicon fetching & rendering are verified end-to-end.
            for (dom, tgt) in [("kinopoisk.ru", "DIRECT"), ("habr.com", "DIRECT")] {
                if let Some(svc) = services::parse_custom_service("", dom) {
                    let id = svc.id.clone();
                    if !ui.plan.custom_services.iter().any(|c| c.id == id) {
                        ui.plan.custom_services.push(svc);
                    }
                    ui.plan
                        .service_routes
                        .entry(id)
                        .or_insert_with(|| tgt.into());
                }
            }
            if ui.rules.is_empty() {
                ui.rules = vec![
                    "DOMAIN-SUFFIX,discord.com,PROXY".into(),
                    "DOMAIN-SUFFIX,discordapp.net,PROXY".into(),
                    "DOMAIN-SUFFIX,steampowered.com,DIRECT".into(),
                    "DOMAIN-SUFFIX,steamcontent.com,DIRECT".into(),
                    "RULE-SET,ai-services,PROXY".into(),
                    "GEOIP,RU,DIRECT".into(),
                    "IP-CIDR,192.168.0.0/16,DIRECT".into(),
                    "DOMAIN-SUFFIX,doubleclick.net,REJECT".into(),
                    "MATCH,PROXY".into(),
                ];
            }
        }
        ui.go(if args.diagnostics {
            7
        } else {
            args.page.clamp(1, 7)
        });
        if ui.page == 6 {
            ui.settings_sub = args.sub.min(4);
        } else if ui.page == 2 {
            ui.routing_tab = args.sub.min(2);
        }
        match ui.preview_scene.as_deref() {
            Some("import_error") => {
                ui.show_guide = true;
                ui.failed = true;
                ui.feedback = Instant::now();
                ui.message = ui
                    .t(
                        "Не удалось добавить профиль. Проверьте ссылку и формат файла.",
                        "Could not add the profile. Check the link and file format.",
                    )
                    .into();
            }
            Some("import_busy") => {
                ui.show_guide = true;
                ui.busy = true;
                ui.pending_label = ui.t("Проверяем профиль…", "Checking profile…");
            }
            Some("setup_routes") => ui.setup_routes = true,
            Some("catalog") => ui.plan.service_routes.clear(),
            Some("guide_help") => {
                ui.show_guide = true;
                ui.guide_help = true;
            }

            Some("expanded") => ui.open_proxy_group = ui.groups.first().map(|g| g.0.clone()),
            Some("trace") => ui.trace_input.set_text("example.org"),
            Some("custom_domain") => ui.services_search.set_text("example.org"),
            Some("site_picker") => {
                ui.open_server_modal(ServerModalTarget::Service("discord".into()))
            }
            Some("app_picker") => ui.open_server_modal(ServerModalTarget::App("steam.exe".into())),
            _ => {}
        }
        ui.rail_pos = Slide::new(ui.rail_index());
        ui.mode_pos = Slide::new(ui.plan.tun as u8 as f32);
        ui.canvas_mode_pos = Slide::new(ui.active_route_mode() as u8 as f32);
        ui.listen_tray(cx);
        ui.sync_tray();
        cx.spawn(async move |entity, cx| {
            while let Some(event) = events.recv().await {
                if entity
                    .update(cx, |ui, cx| {
                        ui.event(event, cx);
                        if ui.window_visible.load(Ordering::Acquire) {
                            cx.notify();
                        }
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

    fn mark_window_visible(&mut self) {
        worker::set_window_visible(&self.window_visible, &self.jobs, true);
        self.tray_trim.on_visible();
    }

    fn mark_window_hidden(&mut self, now: Instant) {
        worker::set_window_visible(&self.window_visible, &self.jobs, false);
        self.tray_trim.on_hidden(now);
    }

    pub(crate) fn release_single_instance(&mut self) {
        self.single_instance = None;
    }

    pub(crate) fn reacquire_single_instance(&mut self) {
        if self.single_instance.is_none() && !self.readonly {
            self.single_instance = try_acquire_single_instance_mutex();
        }
    }

    fn t(&self, ru: &'static str, en: &'static str) -> &'static str {
        if self.en { en } else { ru }
    }

    fn details(&self) -> Option<&Details> {
        self.status.as_ref()?.details.as_deref()
    }

    fn startup_recovery_blocked(&self) -> bool {
        matches!(
            self.details()
                .and_then(|details| details.last_error.as_deref()),
            Some("wintun_lease_adapter_missing" | "wintun_lease_recovery_required")
        )
    }

    fn online(&self) -> bool {
        self.status
            .as_ref()
            .is_some_and(|s| s.network == NetworkState::Connected)
    }

    pub(crate) fn active_proxy_addr(&self) -> Option<std::net::SocketAddr> {
        self.status
            .as_ref()
            .filter(|s| s.network == NetworkState::Connected)
            .and_then(|s| s.proxy_address)
            .filter(|addr| addr.ip().is_loopback())
    }

    pub(crate) fn favicon_request(&self, allow_network: bool) -> site_icons::FaviconRequest<'_> {
        site_icons::FaviconRequest {
            jobs: &self.jobs,
            proxy_addr: self.active_proxy_addr(),
            allow_network: allow_network && self.online(),
            persist_cache: !self.readonly,
        }
    }

    fn is_connecting(&self) -> bool {
        self.status
            .as_ref()
            .is_some_and(|s| s.network == NetworkState::Connecting)
    }

    fn go(&mut self, n: usize) {
        if self.page != n {
            self.page_enter = Slide::from_to(0., 1., 0.22, Instant::now());
        }
        self.page = n;
        self.show_guide = false;
        self.setup_routes = false;
        if n != 6 {
            self.settings_sub = 0;
        }
        self.scroll.set_offset(point(px(0.), px(0.)));
        self.draft_groups = false;
        self.outbound.clear();
        self.ask.clear();
        self.filter = 0;
        self.filter_pos = Slide::new(0.);
        self.inspect = None;
        self.overflow_popover = None;
        if n == 2 {
            self.refresh_running_apps();
        } else if n == 6 {
            self.uplink_adapters = setup::uplinks();
        }
        let _ = self.jobs.send(Job::Page(n));
    }

    fn go_settings(&mut self, page: usize, sub: usize) {
        if self.page == page && self.settings_sub != sub {
            self.page_enter = Slide::from_to(0., 1., 0.18, Instant::now());
        }
        self.go(page);
        self.settings_sub = sub;
    }

    pub(crate) fn go_routing(&mut self, tab: usize) {
        self.routing_tab = tab.min(2);
        self.go(2);
    }

    fn canvas_color(&self) -> u32 {
        if self.oled { 0 } else { BG }
    }
    fn prefs(&mut self) {
        let dir = setup::home();
        if fs::create_dir_all(&dir)
            .and_then(|_| {
                fs::write(
                    dir.join("ui"),
                    [
                        self.en as u8,
                        self.reduced as u8,
                        self.oled as u8,
                        self.larger_text as u8,
                    ],
                )
            })
            .is_err()
        {
            self.fail()
        }
        self.sync_tray()
    }

    fn fail(&mut self) {
        self.failed = true;
        self.feedback = Instant::now();
        self.message = self
            .t("Не удалось сохранить настройки", "Could not save settings")
            .into()
    }

    pub(crate) fn apply_pending_subscription_refresh(&mut self) {
        if self.readonly || self.busy {
            return;
        }
        if self.online() {
            self.send(Job::Control(Control::ApplySubscription));
        } else {
            self.connect_with_route_mode(self.active_route_mode());
        }
    }

    pub(crate) fn toggle_gui_autostart(&mut self) {
        if self.readonly {
            return;
        }
        let target = !self.gui_autostart;
        match setup::set_gui_autostart(target) {
            Ok(()) => {
                self.gui_autostart = target;
                self.failed = false;
                self.feedback = Instant::now();
                self.message = if target {
                    self.t(
                        "Приложение будет запускаться в трее с Windows",
                        "App will launch in the tray with Windows",
                    )
                } else {
                    self.t(
                        "Автозапуск приложения отключён",
                        "App launch on startup disabled",
                    )
                }
                .into();
            }
            Err(_) => {
                self.failed = true;
                self.feedback = Instant::now();
                self.message = self
                    .t(
                        "Не удалось обновить автозапуск Windows",
                        "Could not update Windows startup entry",
                    )
                    .into();
            }
        }
    }

    pub(crate) fn toggle_pos(&self, key: &'static str, checked: bool) -> f32 {
        self.toggle_slides
            .get(key)
            .map_or(if checked { 1. } else { 0. }, |s| s.value(self.now))
    }

    pub(crate) fn animate_toggle(&mut self, key: &'static str, next_checked: bool) {
        let now = Instant::now();
        let target = if next_checked { 1. } else { 0. };
        let start = self.toggle_pos(key, !next_checked);
        self.toggle_slides
            .insert(key, Slide::from_to(start, target, 0.16, now));
    }

    pub(crate) fn open_server_modal(&mut self, target: ServerModalTarget) {
        self.server_modal = Some(target);
        self.server_modal_search.clear();
        self.server_cursor = None;
        self.server_scroll.set_offset(point(px(0.), px(0.)));
        self.modal_enter = Slide::from_to(0., 1., 0.24, Instant::now());
    }

    fn save(&mut self) {
        if setup::save(&self.plan).is_err() {
            self.fail()
        }
    }

    pub(crate) fn sync_domain_rules(&mut self) {
        self.save();
        if self.status.is_some() && !self.readonly && !self.awg_profile {
            let rules = services::build_domain_rules(&self.plan);
            let _ = self.jobs.send(Job::Sync(Control::SetDomainRules { rules }));
        }
    }

    pub(crate) fn sync_app_rules(&mut self) {
        self.save();
        if self.status.is_some() && !self.readonly && !self.awg_profile {
            let rules = self.plan.app_rules.clone();
            let _ = self.jobs.send(Job::Sync(Control::SetAppRules { rules }));
        }
    }

    pub(crate) fn set_app_rule(&mut self, app: String, target: String) {
        let trimmed = app.trim();
        if trimmed.is_empty() || trimmed.len() > 260 || trimmed.chars().any(char::is_control) {
            return;
        }
        let clean_app = trimmed.to_owned();
        if let Some(existing) = self
            .plan
            .app_rules
            .iter_mut()
            .find(|r| r.app.eq_ignore_ascii_case(&clean_app))
        {
            existing.target = target;
        } else if self.plan.app_rules.len() < 128 {
            self.plan.app_rules.push(vpn_ipc::AppRule {
                app: clean_app,
                target,
            });
        }
        self.sync_app_rules();
    }

    pub(crate) fn remove_app_rule(&mut self, app: &str) {
        self.plan
            .app_rules
            .retain(|r| !r.app.eq_ignore_ascii_case(app));
        self.sync_app_rules();
    }

    pub(crate) fn quick_override_domain(&mut self, domain: &str, target: &str) {
        let Some(clean) = services::sanitize_domain_suffix(domain) else {
            return;
        };
        if let Some(existing) = services::all_services(&self.plan)
            .into_iter()
            .find(|s| s.domains.iter().any(|d| d.eq_ignore_ascii_case(&clean)))
        {
            self.plan
                .service_routes
                .insert(existing.id, target.to_owned());
        } else if let Some(svc) = services::parse_custom_service("", &clean) {
            let id = svc.id.clone();
            self.plan.custom_services.retain(|c| c.id != id);
            self.plan.custom_services.push(svc);
            self.plan.service_routes.insert(id, target.to_owned());
        }
        self.sync_domain_rules();
    }

    pub(crate) fn refresh_running_apps(&mut self) {
        let mut apps = app_icons::discover_running_apps();
        if let Some(d) = self.details() {
            for proc_name in d.connections.iter().filter_map(|c| c.process.as_deref()) {
                let base = proc_name.rsplit(['\\', '/']).next().unwrap_or(proc_name);
                let lower = base.to_ascii_lowercase();
                if lower.ends_with(".exe")
                    && !lower.contains("webhelper")
                    && !lower.contains("crashhandler")
                    && !apps.iter().any(|a| a.exe_name.eq_ignore_ascii_case(base))
                {
                    apps.push(app_icons::RunningApp {
                        exe_name: base.to_owned(),
                        full_path: base.to_owned(),
                        display_name: app_icons::friendly_app_title(base, self.en),
                        default_target: app_icons::default_target_for_exe(&lower),
                    });
                }
            }
        }
        apps.sort_by(|a, b| {
            a.display_name
                .to_ascii_lowercase()
                .cmp(&b.display_name.to_ascii_lowercase())
        });
        self.running_apps = apps;
    }

    pub(crate) fn submit_app_input(&mut self) {
        let raw = self.app_input.text.trim().to_owned();
        if raw.is_empty() {
            return;
        }
        let is_folder_input = raw.ends_with(['\\', '/'])
            || (raw.contains(['\\', '/']) && !raw.to_ascii_lowercase().ends_with(".exe"));
        let normalized = if is_folder_input {
            let clean = raw.trim_end_matches(['\\', '/']);
            format!("{clean}\\")
        } else if raw.to_ascii_lowercase().ends_with(".exe") {
            raw
        } else {
            format!("{raw}.exe")
        };
        let valid = normalized.len() <= 260
            && !normalized.chars().any(char::is_control)
            && !normalized.contains("..")
            && !normalized.contains("://");
        if valid {
            let target = self.new_app_target.to_owned();
            self.set_app_rule(normalized, target);
            self.app_input.clear();
        } else {
            self.failed = true;
            self.feedback = Instant::now();
            self.message = self
                .t(
                    "Укажите корректное имя программы (cs2.exe) или путь к папке",
                    "Enter a valid executable name (cs2.exe) or folder path",
                )
                .into();
        }
    }

    pub(crate) fn connect_with_route_mode(&mut self, route_mode: RouteMode) {
        if self.busy {
            return;
        }
        if self.startup_recovery_blocked() {
            self.go(7);
            return;
        }
        let full_mode = route_mode == RouteMode::Global;
        if self.status.is_none() {
            if !self.readonly && self.scm.is_some_and(|s| s.stopped) {
                if self.plan.profile != 0 {
                    self.plan.full_mode = full_mode;
                    self.plan.welcome_done = true;
                    if setup::save(&self.plan).is_err() {
                        self.fail();
                        return;
                    }
                }
                self.send(Job::Admin("start"));
                return;
            }
            if self.visible || self.scm.is_some() {
                self.go(7);
            } else if self.plan.profile == 0 {
                self.go(3);
            } else {
                self.go_settings(6, 1);
            }
            return;
        }
        if !self.can_toggle() {
            self.go(7);
            return;
        }
        self.plan.full_mode = full_mode;
        self.plan.welcome_done = true;
        self.save();
        let (pre_controls, outbound) = build_connect_controls(
            route_mode,
            self.awg_profile,
            self.online(),
            &self.plan,
            &self.groups,
        );
        for control in pre_controls {
            let _ = self.jobs.send(Job::Sync(control));
        }
        if full_mode
            && let Some(target_member) = self.plan.full_server.clone()
            && let Some(srv) = self
                .available_servers()
                .into_iter()
                .find(|s| s.member == target_member)
        {
            self.plan
                .choices
                .insert(srv.group.clone(), srv.member.clone());
            self.save();
            if self.online() {
                self.send(Job::Control(Control::SelectGroup {
                    group: srv.group,
                    member: srv.member,
                }));
                return;
            }
        }
        if !self.online() {
            self.send(Job::Control(Control::Connect { outbound }));
        }
    }

    pub(crate) fn is_smart_subscription(&self) -> bool {
        if self.awg_profile {
            return false;
        }
        if !self.rules.is_empty() {
            return true;
        }
        self.visible_subscription_groups().len() > 1
    }

    /// Returns deduplicated visible (non-`hidden`) subscription groups in YAML declaration order:
    /// `(group_name, active_member)`.
    pub(crate) fn visible_subscription_groups(&self) -> Vec<(String, String)> {
        let live = self.online() && !self.draft_groups;
        let mut out: Vec<(String, String)> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        if live && let Some(d) = self.details() {
            for m in &d.members {
                if m.hidden {
                    continue;
                }
                if seen.insert(m.group.clone()) {
                    let active = d
                        .members
                        .iter()
                        .find(|x| x.group == m.group && x.selected)
                        .unwrap_or(m);
                    out.push((m.group.clone(), active.member.clone()));
                }
            }
        } else {
            for (g, _, m, _) in &self.groups {
                if self.hidden_groups.contains(g.as_str()) {
                    continue;
                }
                if seen.insert(g.clone()) {
                    let chosen = self
                        .plan
                        .choices
                        .get(g)
                        .cloned()
                        .or_else(|| {
                            self.groups
                                .iter()
                                .find(|(gg, _, _, def)| gg == g && *def)
                                .map(|(_, _, mm, _)| mm.clone())
                        })
                        .unwrap_or_else(|| m.clone());
                    out.push((g.clone(), chosen));
                }
            }
        }
        out
    }

    fn toggle_favorite(&mut self, member: &str) {
        let mut next = self.favorites.clone();
        if !next.remove(member) {
            next.insert(member.to_owned());
        }
        if !self.readonly
            && (self.plan.profile == 0
                || fs::write(
                    setup::path(self.plan.profile).join("favorites.json"),
                    serde_json::to_vec(&next).expect("server names are strings"),
                )
                .is_err())
        {
            self.fail();
            return;
        }
        self.favorites = next;
        self.server_cursor = None;
        self.server_scroll.set_offset(point(px(0.), px(0.)));
    }
    fn picker_servers(&self) -> Vec<ServerOption> {
        let mut servers = self.available_servers();
        servers.sort_by_key(|s| !self.favorites.contains(&s.member));
        servers
    }
    pub(crate) fn available_servers(&self) -> Vec<ServerOption> {
        let mut list = if let Some(d) = self.details()
            && !d.members.is_empty()
        {
            let rows: Vec<ServerMemberRow<'_>> = d
                .members
                .iter()
                .map(|m| {
                    (
                        m.group.as_str(),
                        m.kind.as_str(),
                        m.member.as_str(),
                        m.selected,
                        m.resolved.as_deref(),
                        m.delay_ms,
                        m.hidden,
                    )
                })
                .collect();
            collect_available_servers(&rows, self.en)
        } else {
            let rows: Vec<ServerMemberRow<'_>> = self
                .groups
                .iter()
                .map(|(g, k, m, default_sel)| {
                    let selected = self.plan.choices.get(g).map_or(*default_sel, |x| x == m);
                    let hidden = self.hidden_groups.contains(g.as_str());
                    (
                        g.as_str(),
                        k.as_str(),
                        m.as_str(),
                        selected,
                        None,
                        None,
                        hidden,
                    )
                })
                .collect();
            collect_available_servers(&rows, self.en)
        };

        // In read-only preview scenes when offline without a profile, show realistic synthetic preview nodes.
        if list.is_empty() && self.preview_scene.is_some() {
            for (member, display, country, iso, ms, sel) in [
                ("SE-Stockholm-01", "Швеция", "Швеция", "SE", Some(34), true),
                (
                    "DE-Frankfurt-02",
                    "Германия",
                    "Германия",
                    "DE",
                    Some(33),
                    false,
                ),
                (
                    "NL-Amsterdam-01",
                    "Нидерланды",
                    "Нидерланды",
                    "NL",
                    Some(39),
                    false,
                ),
                (
                    "FI-Helsinki-01",
                    "Финляндия",
                    "Финляндия",
                    "FI",
                    Some(38),
                    false,
                ),
            ] {
                list.push(ServerOption {
                    group: "Proxy".into(),
                    member: member.into(),
                    display_name: if self.en {
                        match iso {
                            "SE" => "Sweden",
                            "DE" => "Germany",
                            "NL" => "Netherlands",
                            _ => "Finland",
                        }
                    } else {
                        display
                    }
                    .into(),
                    country: Some(country.into()),
                    iso: Some(iso.into()),
                    delay_ms: ms,
                    selected: sel,
                    recommended: false,
                });
            }
            if let Some((best_idx, _)) = list
                .iter()
                .enumerate()
                .filter_map(|(i, s)| s.delay_ms.map(|ms| (i, ms)))
                .min_by_key(|&(_, ms)| ms)
            {
                list[best_idx].recommended = true;
            }
        }

        list
    }

    pub(crate) fn default_server_label(&self) -> (Option<String>, String) {
        let servers = self.available_servers();
        if let Some(sel) = servers
            .iter()
            .find(|s| s.selected)
            .or_else(|| servers.first())
        {
            return (sel.iso.clone(), sel.display_name.clone());
        }
        (None, self.t("Автовыбор", "Auto").to_owned())
    }

    pub(crate) fn resolve_target_badge(&self, target: &str) -> (Option<String>, String) {
        if target.eq_ignore_ascii_case("DIRECT") {
            return (None, self.t("Напрямую", "Direct").to_owned());
        }
        if target.eq_ignore_ascii_case("REJECT") {
            return (None, self.t("Блокировать", "Block").to_owned());
        }
        if target.eq_ignore_ascii_case("AUTO")
            || target.eq_ignore_ascii_case("PROXY")
            || target.is_empty()
        {
            return self.default_server_label();
        }
        let servers = self.available_servers();
        if let Some(found) = servers.iter().find(|s| s.member == target) {
            let label =
                match crate::dashboard::distinct_node_label(&found.display_name, &found.member) {
                    Some(extra) => format!("{} · {extra}", found.display_name),
                    None => found.display_name.clone(),
                };
            return (found.iso.clone(), label);
        }
        let reg = crate::dashboard::region_info(target, self.en);
        let iso = reg.as_ref().map(|(_, _, iso)| (*iso).to_owned());
        let name = match reg {
            Some((city, _, _)) => match crate::dashboard::distinct_node_label(city, target) {
                Some(extra) => format!("{city} · {extra}"),
                None => city.to_owned(),
            },
            None => crate::dashboard::display_node_name(target).to_owned(),
        };
        (iso, name)
    }

    fn load(&mut self) {
        self.favorites = fs::read(setup::path(self.plan.profile).join("favorites.json"))
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        self.ids = setup::list();
        self.profile_meta.clear();
        for &id in &self.ids {
            self.profile_meta.insert(id, setup::profile_summary(id));
        }
        self.awg_profile = setup::path(self.plan.profile).join("awg.conf").is_file();
        self.rules.clear();
        self.groups.clear();
        self.hidden_groups.clear();
        if let Ok(s) = setup::source(self.plan.profile) {
            self.rules = s.rule_lines().to_vec();
            if let Ok(compiled) = s.compiled_outbounds() {
                for (g, k, m, v) in compiled.groups.members() {
                    if compiled.groups.is_hidden(g) {
                        self.hidden_groups.insert(g.to_owned());
                    }
                    self.groups.push((g.into(), k.into(), m.into(), v));
                }
            }
        }
        let adapters = setup::uplinks();
        if self.plan.uplink != 0 && !adapters.iter().any(|a| a.0 == self.plan.uplink) {
            self.plan.uplink = 0;
        }
        self.uplink_adapters = adapters;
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
        if matches!(&job, Job::Admin("install")) && self.online() {
            self.reconnect_after_service_update = true;
        }
        self.pending_label = match &job {
            Job::Import(Input::Refresh(_)) => {
                self.t("Обновляем подписку…", "Refreshing subscription…")
            }
            Job::Import(_) => self.t("Проверяем профиль…", "Checking profile…"),
            Job::Admin("install") => self.t(
                "Настраиваем службу Windows…",
                "Setting up the Windows service…",
            ),
            Job::Admin("start") => self.t("Запускаем службу…", "Starting service…"),
            Job::Control(Control::Connect { .. }) => self.t("Подключаемся…", "Connecting…"),
            Job::Control(Control::Disconnect) => self.t("Отключаемся…", "Disconnecting…"),
            _ => self.t("Выполняется…", "Working…"),
        };
        self.busy = self.jobs.send(job).is_ok();
        if !self.busy {
            self.failed = true;
            self.message = self
                .t("Канал управления закрыт", "Control channel closed")
                .into()
        }
    }

    fn import_from_clipboard(&mut self, cx: &mut Context<Self>) {
        if let Some(s) = cx
            .read_from_clipboard()
            .and_then(|i| i.text())
            .filter(|s| !s.trim().is_empty())
        {
            self.send(Job::Import(Input::Url(s)));
        } else {
            self.failed = true;
            self.feedback = Instant::now();
            self.message = self
                .t(
                    "Скопируйте ссылку на подписку и нажмите «Вставить ссылку».",
                    "Copy your subscription link and choose Paste link.",
                )
                .into();
        }
    }

    fn run_trace(&mut self) {
        let raw = self.trace_input.text.trim().to_owned();
        if raw.is_empty() {
            self.trace_live = None;
            return;
        }
        let parsed = routing_map::parse_trace_query(&raw);
        if self.status.is_some() {
            let _ = self.jobs.send(Job::Explain {
                host: parsed.host,
                process: parsed.process,
                port: parsed.port,
                tcp: self.trace_tcp,
            });
        } else {
            self.trace_live = None;
        }
    }

    fn toggle(&mut self) {
        if self.busy {
            return;
        }
        if self.startup_recovery_blocked() {
            self.go(7);
            return;
        }
        if self.online() || self.status.as_ref().is_some_and(|s| s.rollback_pending) {
            if !self.can_toggle() {
                self.go(7);
                return;
            }
            self.send(Job::Control(Control::Disconnect));
        } else {
            self.connect_with_route_mode(self.active_route_mode());
        }
    }

    fn prune_choices(&mut self) -> bool {
        prune_plan_choices(&mut self.plan.choices, &self.groups)
    }

    fn select(&mut self, group: String, member: String) {
        if self.readonly {
            return;
        }
        self.plan.choices.insert(group.clone(), member.clone());
        self.save();
        if self.status.is_some() && !self.draft_groups && !self.awg_profile {
            self.send(Job::Control(Control::SelectGroup { group, member }));
        }
    }

    fn event(&mut self, e: Event, cx: &mut Context<Self>) {
        match e {
            Event::Update(event) => self.handle_update_event(event, cx),
            Event::FaviconLoaded {
                domain,
                decoded,
                attempted_network,
            } => {
                site_icons::store_loaded_favicon(&domain, decoded, attempted_network, cx);
            }
            Event::Imported(mut p) => {
                p.carry_settings_from(&self.plan);
                p.welcome_done = true;
                let summary = setup::profile_summary(p.profile);
                let smart_sub = !summary.is_awg_file && (summary.rules > 0 || summary.groups > 1);
                if smart_sub {
                    if p.service_routes == services::default_popular_routes() {
                        p.service_routes.clear();
                    }
                } else if !summary.is_awg_file && p.service_routes.is_empty() {
                    p.service_routes = services::default_popular_routes();
                }
                self.plan = p;
                self.open_proxy_group = None;
                self.show_hidden_groups = false;
                self.load();
                self.prune_choices();
                self.save();
                self.go(1);
                self.draft_groups = true;
            }
            Event::Refreshed { id, dns } => {
                self.load();
                if self.plan.profile == id {
                    self.plan.dns = dns;
                    self.dismissed_announce = None;
                    self.prune_choices();
                    self.save();
                }
            }
            Event::Explained(decision) => {
                let current = self.trace_input.text.trim().to_owned();
                if !current.is_empty() {
                    self.trace_live = Some((current, self.trace_tcp, decision));
                }
            }
            Event::Done(result, background) => {
                if background && self.busy {
                    if let Err((ru, en)) = result {
                        self.failed = true;
                        self.message = self.t(ru, en).into();
                        self.feedback = Instant::now();
                    }
                    return;
                }
                if !background {
                    self.busy = false;
                }
                if !background && result.is_err() {
                    self.pending_reconnect = None;
                    self.reconnect_after_service_update = false;
                }
                if self.failed && result.is_ok() && !self.message.is_empty() {
                    return;
                }
                self.feedback = Instant::now();
                self.failed = result.is_err();
                self.message = match result {
                    Ok((ru, en)) | Err((ru, en)) => self.t(ru, en),
                }
                .into()
            }
            Event::Sample(s, v, p, scm) => {
                self.track_awg_change(s.as_ref());
                let was_online_ipc = self.status.is_some();
                let prev_backend = self.details().map(|d| d.backend.clone());
                let prev_route_mode = self.details().map(|d| d.route_mode);
                self.scm = scm;
                if self.details().map(|d| d.session)
                    != s.as_ref()
                        .and_then(|s| s.details.as_ref())
                        .map(|d| d.session)
                {
                    self.inspect = None;
                    self.sample = None;
                    self.speed_history.clear();
                    self.trace_live = None;
                    self.alert_dismissed = false;
                }
                self.status = s;
                self.visible = v;
                self.proxy = p;
                let now_online = self.online();
                if now_online && !self.was_online {
                    self.connect_pulse = Some(Instant::now());
                } else if !now_online {
                    self.connect_pulse = None;
                }
                self.was_online = now_online;
                self.continue_awg_reconnect();
                self.continue_update_after_vpn_disconnect();
                if self.reconnect_after_service_update && !self.busy {
                    match self.status.as_ref() {
                        Some(st) if st.rollback_pending => {
                            self.reconnect_after_service_update = false;
                        }
                        Some(st) if st.network == NetworkState::Connected => {
                            self.reconnect_after_service_update = false;
                        }
                        Some(st) if st.network == NetworkState::Disconnected => {
                            self.reconnect_after_service_update = false;
                            self.connect_with_route_mode(self.active_route_mode());
                        }
                        _ => {}
                    }
                }
                if !self.readonly {
                    let is_online = self.online();
                    let mut plan_dirty = false;
                    if let Some(d) = self.status.as_ref().and_then(|s| s.details.as_deref()) {
                        if d.can_switch_mode
                            && (!was_online_ipc
                                || (!self.busy
                                    && prev_backend.as_deref().is_some_and(|b| b != d.backend)))
                        {
                            let live_tun = matches!(d.backend.as_str(), "wintun" | "awg");
                            if self.plan.tun != live_tun {
                                self.plan.tun = live_tun;
                                plan_dirty = true;
                            }
                        }
                        if !self.awg_profile
                            && !self.busy
                            && d.route_mode != RouteMode::Direct
                            && (!was_online_ipc
                                || prev_route_mode.is_some_and(|prev| prev != d.route_mode))
                        {
                            let live_full = d.route_mode == RouteMode::Global;
                            if self.plan.full_mode != live_full {
                                self.plan.full_mode = live_full;
                                plan_dirty = true;
                            }
                        }
                        if is_online
                            && !self.busy
                            && !self.draft_groups
                            && !self.awg_profile
                            && !d.more
                            && !d.members.is_empty()
                            && sync_live_select_choices(
                                &mut self.plan.choices,
                                &self.groups,
                                &d.members,
                            )
                        {
                            plan_dirty = true;
                        }
                    }
                    if plan_dirty {
                        self.save();
                    }
                }
                let window_visible = self.window_visible.load(Ordering::Acquire);
                if !window_visible {
                    self.speed = None;
                    self.sample = None;
                    if !self.online() {
                        self.speed_history.clear();
                    }
                    self.sync_tray();
                    if !self.readonly && self.tray_trim.take_trim_due(false, Instant::now()) {
                        soft_trim_process_working_set();
                    }
                    return;
                }
                self.tray_trim.on_visible();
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
                if let Some((rx, _)) = self.speed {
                    self.speed_history.push(rx as f32 / 125_000.0);
                    if self.speed_history.len() > 24 {
                        self.speed_history.remove(0);
                    }
                } else if !self.online() {
                    self.speed_history.clear();
                }
                self.sample = next;
                self.sync_tray();
            }
        }
    }

    fn pick(&mut self, kind: usize, cx: &mut Context<Self>) {
        let is_folder = kind == 4;
        let pick = cx.prompt_for_paths(PathPromptOptions {
            files: !is_folder,
            directories: is_folder,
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
                    } else if kind == 4 {
                        let raw_folder = file.to_string_lossy();
                        let clean = raw_folder.trim().trim_end_matches(['\\', '/']);
                        if !clean.is_empty() && clean.len() < 258 && !clean.contains("..") {
                            let target = ui.new_app_target.to_owned();
                            ui.set_app_rule(format!("{clean}\\"), target);
                        }
                    } else if file
                        .extension()
                        .is_some_and(|x| x.eq_ignore_ascii_case("exe"))
                    {
                        if kind == 1 {
                            ui.plan.game = Some(file);
                            ui.save();
                        } else if kind == 3 {
                            let path_str = file.to_string_lossy().into_owned();
                            let base_lower = file
                                .file_name()
                                .map(|s| s.to_string_lossy().to_ascii_lowercase())
                                .unwrap_or_default();
                            app_icons::remember_exe_path(&base_lower, &path_str);
                            let target = app_icons::default_target_for_exe(&base_lower).to_owned();
                            ui.set_app_rule(path_str, target);
                        } else {
                            ui.plan.guard = Some(file);
                            ui.save();
                        }
                    } else {
                        ui.failed = true;
                        ui.feedback = Instant::now();
                        ui.message = ui.t("Выберите файл .exe", "Choose an .exe file").into()
                    }
                    cx.notify()
                });
            }
        })
        .detach()
    }

    fn export(&self, cx: &Context<Self>) {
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

    fn focus_page_input(&mut self, w: &mut Window, cx: &mut Context<Self>) {
        if self.server_modal.is_some() {
            self.server_modal_search.focus.focus(w, cx);
            self.server_modal_search.select_all();
            return;
        }
        match self.page {
            2 => {
                if self.routing_tab == 0 {
                    self.app_input.focus.focus(w, cx);
                    self.app_input.select_all();
                } else if self.routing_tab == 1 {
                    self.services_search.focus.focus(w, cx);
                    self.services_search.select_all();
                } else {
                    self.proxies_input.focus.focus(w, cx);
                    self.proxies_input.select_all();
                }
            }
            4 => {
                self.trace_input.focus.focus(w, cx);
                self.trace_input.select_all();
            }
            5 => {
                self.connections_input.focus.focus(w, cx);
                self.connections_input.select_all();
            }
            _ => {}
        }
    }

    fn keys(&mut self, e: &KeyDownEvent, w: &mut Window, cx: &mut Context<Self>) {
        let k = &e.keystroke;
        if self.server_modal.is_some() {
            if k.key == "escape" {
                self.server_modal = None;
                self.server_modal_search.clear();
                self.server_cursor = None;
                cx.notify();
                return;
            }
            if matches!(k.key.as_str(), "up" | "down" | "enter")
                && (k.key != "enter"
                    || self.server_modal_search.focus.is_focused(w)
                    || self.server_cursor.is_some())
            {
                self.navigate_servers(&k.key);
                cx.notify();
                return;
            }
            if k.key != "escape" {
                self.server_cursor = None;
            }
            if k.modifiers.control && k.key.parse::<usize>().is_ok() {
                return;
            }
        }
        if k.key == "tab" {
            if k.modifiers.shift {
                w.focus_prev(cx);
            } else {
                w.focus_next(cx);
            }
            if self.server_modal.is_some() && !self.modal_focus.contains_focused(w, cx) {
                self.server_modal_search.focus.focus(w, cx);
            }
            cx.notify();
            return;
        }
        if k.modifiers.control {
            if k.key == "b"
                && self.rail_toggle
                && self.server_modal.is_none()
                && !k.modifiers.shift
                && !k.modifiers.alt
            {
                self.rail_open = Some(!self.rail_wide);
                cx.notify();
                return;
            }
            if let Ok(n @ 1..=7) = k.key.parse::<usize>() {
                self.go(n);
                self.focus.focus(w, cx);
                cx.notify();
                return;
            }
            if k.key == "f" {
                self.focus_page_input(w, cx);
                cx.notify();
                return;
            }
        }

        let focused_input = if self.trace_input.focus.is_focused(w) {
            Some(0usize)
        } else if self.proxies_input.focus.is_focused(w) {
            Some(1)
        } else if self.rules_input.focus.is_focused(w) {
            Some(2)
        } else if self.connections_input.focus.is_focused(w) {
            Some(3)
        } else if self.services_search.focus.is_focused(w) {
            Some(4)
        } else if self.custom_name_input.focus.is_focused(w) {
            Some(5)
        } else if self.custom_domains_input.focus.is_focused(w) {
            Some(6)
        } else if self.server_modal_search.focus.is_focused(w) {
            Some(7)
        } else if self.app_input.focus.is_focused(w) {
            Some(8)
        } else {
            None
        };

        if let Some(which) = focused_input {
            if k.key == "escape" {
                let empty = match which {
                    0 => {
                        let was = self.trace_input.text.is_empty();
                        self.trace_input.clear();
                        self.trace_live = None;
                        was
                    }
                    1 => {
                        let was = self.proxies_input.text.is_empty();
                        self.proxies_input.clear();
                        was
                    }
                    2 => {
                        let was = self.rules_input.text.is_empty();
                        self.rules_input.clear();
                        was
                    }
                    3 => {
                        let was = self.connections_input.text.is_empty();
                        self.connections_input.clear();
                        was
                    }
                    4 => {
                        let was = self.services_search.text.is_empty();
                        self.services_search.clear();
                        was
                    }
                    5 => {
                        let was = self.custom_name_input.text.is_empty();
                        self.custom_name_input.clear();
                        was
                    }
                    6 => {
                        let was = self.custom_domains_input.text.is_empty();
                        self.custom_domains_input.clear();
                        was
                    }
                    7 => {
                        let was = self.server_modal_search.text.is_empty();
                        self.server_modal_search.clear();
                        if was {
                            self.server_modal = None;
                        }
                        was
                    }
                    _ => {
                        let was = self.app_input.text.is_empty();
                        self.app_input.clear();
                        was
                    }
                };
                if empty {
                    self.focus.focus(w, cx);
                }
                cx.notify();
                return;
            }

            let submitted = match which {
                0 => {
                    let prev = self.trace_input.text.clone();
                    let sub = self.trace_input.handle_key(e, w, cx);
                    if self.trace_input.text != prev {
                        self.trace_live = None;
                    }
                    sub
                }
                1 => self.proxies_input.handle_key(e, w, cx),
                2 => self.rules_input.handle_key(e, w, cx),
                3 => self.connections_input.handle_key(e, w, cx),
                4 => self.services_search.handle_key(e, w, cx),
                5 => self.custom_name_input.handle_key(e, w, cx),
                6 => self.custom_domains_input.handle_key(e, w, cx),
                7 => self.server_modal_search.handle_key(e, w, cx),
                _ => self.app_input.handle_key(e, w, cx),
            };
            if submitted && which == 0 {
                self.run_trace();
            } else if submitted && which == 4 {
                let raw = self.services_search.text.trim().to_owned();
                if services::sanitize_domain_suffix(&raw).is_some() {
                    self.quick_override_domain(&raw, "AUTO");
                    self.services_search.clear();
                }
            } else if submitted && matches!(which, 5 | 6) {
                self.submit_custom_service();
            } else if submitted && which == 8 {
                self.submit_app_input();
            }
            cx.notify();
            return;
        }

        if k.modifiers.control && k.key == "v" && matches!(self.page, 1 | 3) {
            self.import_from_clipboard(cx);
            cx.notify();
            return;
        }
        if k.key == "escape" {
            self.server_modal = None;
            self.overflow_popover = None;
            self.adding_custom = false;
            self.ask.clear();
            self.inspect = None;
            self.message.clear();
            self.focus.focus(w, cx);
            cx.notify();
        }
    }

    pub(crate) fn submit_custom_service(&mut self) {
        let name = self.custom_name_input.text.clone();
        let domains = self.custom_domains_input.text.clone();
        if let Some(svc) = services::parse_custom_service(&name, &domains) {
            let id = svc.id.clone();
            self.plan.custom_services.retain(|c| c.id != id);
            self.plan.custom_services.push(svc);
            self.plan
                .service_routes
                .insert(id, self.custom_svc_target.to_owned());
            self.custom_name_input.clear();
            self.custom_domains_input.clear();
            self.adding_custom = false;
            self.sync_domain_rules();
        } else {
            self.failed = true;
            self.feedback = Instant::now();
            self.message = self
                .t(
                    "Укажите корректный домен, например example.com",
                    "Enter a valid domain, e.g. example.com",
                )
                .into();
        }
    }

    fn title(&self, i: usize) -> &'static str {
        match i {
            1 => self.t("Главная", "Home"),
            2 => self.t("Сервисы", "Services"),
            3 => self.t("Настройки / Профили", "Settings / Profiles"),
            4 => self.t("Активность / Проверка маршрута", "Flows / Trace"),
            5 => self.t("Активность", "Activity"),
            6 if self.settings_sub == 1 => self.t("Серверы и сеть", "Servers & Network"),
            6 => self.t("Настройки", "Settings"),
            7 => self.t("Настройки / Диагностика", "Settings / Diagnostics"),
            _ => self.t("Главная", "Home"),
        }
    }
}

fn prune_plan_choices(
    choices: &mut std::collections::BTreeMap<String, String>,
    groups: &[(String, String, String, bool)],
) -> bool {
    if groups.is_empty() || choices.is_empty() {
        return false;
    }
    let before = choices.len();
    choices.retain(|group, member| {
        groups
            .iter()
            .any(|(g, k, m, _)| g == group && k == "select" && m == member)
    });
    choices.len() != before
}

fn sync_live_select_choices(
    choices: &mut std::collections::BTreeMap<String, String>,
    groups: &[(String, String, String, bool)],
    live_members: &[vpn_ipc::GroupMember],
) -> bool {
    if groups.is_empty() || live_members.is_empty() {
        return false;
    }
    let mut changed = false;
    for live in live_members {
        if live.kind != "select" || !live.selected {
            continue;
        }
        let Some(&(_, _, _, is_default)) = groups
            .iter()
            .find(|(g, k, m, _)| g == &live.group && k == "select" && m == &live.member)
        else {
            continue;
        };
        match choices.get(&live.group) {
            Some(saved) if saved == &live.member => {}
            None if is_default => {}
            _ => {
                choices.insert(live.group.clone(), live.member.clone());
                changed = true;
            }
        }
    }
    changed
}

fn build_connect_controls(
    route_mode: RouteMode,
    awg_profile: bool,
    online: bool,
    plan: &Plan,
    groups: &[(String, String, String, bool)],
) -> (Vec<Control>, Option<String>) {
    let mut pre = Vec::new();
    if !awg_profile {
        pre.push(Control::SetRouteMode { mode: route_mode });
        pre.push(Control::SetDomainRules {
            rules: services::build_domain_rules(plan),
        });
        pre.push(Control::SetAppRules {
            rules: plan.app_rules.clone(),
        });
        if !online {
            for (group, member) in &plan.choices {
                let valid = groups.is_empty()
                    || groups
                        .iter()
                        .any(|(g, k, m, _)| g == group && k == "select" && m == member);
                if valid {
                    pre.push(Control::SelectGroup {
                        group: group.clone(),
                        member: member.clone(),
                    });
                }
            }
        }
    }
    let outbound = if route_mode == RouteMode::Global {
        plan.full_server.clone()
    } else {
        None
    };
    (pre, outbound)
}

fn is_builtin_route_target(name: &str) -> bool {
    matches!(
        name.to_ascii_uppercase().as_str(),
        "DIRECT" | "REJECT" | "REJECT-DROP" | "DNS-OUT" | "PASS"
    )
}

pub(crate) type ServerMemberRow<'a> = (
    &'a str,
    &'a str,
    &'a str,
    bool,
    Option<&'a str>,
    Option<u64>,
    bool,
);

pub(crate) fn collect_available_servers(
    rows: &[ServerMemberRow<'_>],
    en: bool,
) -> Vec<ServerOption> {
    let group_names: std::collections::HashSet<String> =
        rows.iter().map(|(g, ..)| g.to_ascii_lowercase()).collect();
    let mut best_delay: HashMap<&str, u64> = HashMap::new();
    for &(_, _, member, _, _, delay, _) in rows {
        if let Some(ms) = delay {
            best_delay
                .entry(member)
                .and_modify(|cur| *cur = (*cur).min(ms))
                .or_insert(ms);
        }
    }

    let is_visible_select = |name: &str| {
        rows.iter()
            .any(|&(g, k, _, _, _, _, hidden)| g == name && k == "select" && !hidden)
    };

    // Prefer a visible primary selector group:
    // 1. If a hidden `PROXY`/`GLOBAL` wrapper points at a visible `select` group (e.g. Remnawave
    //    `PROXY -> 🚫 Недоступные сайты`), bind directly to that visible group so home-screen
    //    switching actually changes the user's visible routing group.
    // 2. Otherwise prefer visible standard primary groups, then the first visible `select` group.
    let delegated_from_hidden = rows
        .iter()
        .find(|&&(g, k, m, sel, _, _, hidden)| {
            hidden
                && k == "select"
                && sel
                && matches!(
                    dashboard::clean_node_name(g).to_ascii_lowercase().as_str(),
                    "proxy" | "global" | "default"
                )
                && is_visible_select(m)
        })
        .map(|&(_, _, m, ..)| m);

    let primary_select = delegated_from_hidden
        .or_else(|| {
            rows.iter()
                .find(|&&(g, k, _, _, _, _, hidden)| {
                    if k != "select" || hidden {
                        return false;
                    }
                    let cleaned = dashboard::clean_node_name(g).to_ascii_lowercase();
                    matches!(
                        cleaned.as_str(),
                        "proxy"
                            | "global"
                            | "недоступные сайты"
                            | "остальные сайты"
                            | "выбор сервера"
                            | "default"
                    )
                })
                .map(|&(g, ..)| g)
        })
        .or_else(|| {
            rows.iter()
                .find(|&&(_, k, _, _, _, _, hidden)| k == "select" && !hidden)
                .map(|&(g, ..)| g)
        })
        .or_else(|| {
            rows.iter()
                .find(|&&(g, k, ..)| {
                    k == "select"
                        && matches!(
                            dashboard::clean_node_name(g).to_ascii_lowercase().as_str(),
                            "proxy" | "global" | "default"
                        )
                })
                .map(|&(g, ..)| g)
        })
        .or_else(|| {
            rows.iter()
                .find(|&&(_, k, ..)| k == "select")
                .map(|&(g, ..)| g)
        });

    let mut list = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let push_member = |list: &mut Vec<ServerOption>,
                       seen: &mut std::collections::HashSet<String>,
                       group: &str,
                       member: &str,
                       selected: bool,
                       delay_ms: Option<u64>| {
        if is_builtin_route_target(member)
            || group_names.contains(&member.to_ascii_lowercase())
            || !seen.insert(member.to_owned())
        {
            return;
        }
        let reg = dashboard::region_info(member, en);
        let display_name = reg
            .as_ref()
            .map_or_else(|| dashboard::clean_node_name(member), |(l, _, _)| *l)
            .to_owned();
        list.push(ServerOption {
            group: group.to_owned(),
            member: member.to_owned(),
            display_name,
            country: reg.as_ref().map(|(_, c, _)| (*c).to_owned()),
            iso: reg.as_ref().map(|(_, _, iso)| (*iso).to_owned()),
            delay_ms: best_delay.get(member).copied().or(delay_ms),
            selected,
            recommended: false,
        });
    };

    // Pass 1: Leaf members from the primary selector group first (binds primary group for FullMode switching).
    if let Some(primary) = primary_select {
        for &(g, k, m, sel, _, delay, _) in rows {
            if g == primary && k == "select" {
                push_member(&mut list, &mut seen, g, m, sel, delay);
            }
        }
    }

    // Pass 2: Any additional leaf members present in other `select` groups.
    for &(g, k, m, _, _, delay, _) in rows {
        if k == "select" && primary_select != Some(g) {
            push_member(&mut list, &mut seen, g, m, false, delay);
        }
    }

    // Pass 3: Fallback for profiles whose `select` groups only wrap `url-test`/`fallback` groups.
    if list.is_empty() {
        for &(g, _, m, sel, _, delay, _) in rows {
            push_member(&mut list, &mut seen, g, m, sel, delay);
        }
    }

    // If the primary selector points at a nested group (e.g. url-test), propagate its resolved exit node as selected.
    if !list.iter().any(|s| s.selected)
        && let Some(primary) = primary_select
        && let Some(resolved_name) = rows
            .iter()
            .find(|&&(g, _, _, sel, _, _, _)| g == primary && sel)
            .and_then(|&(_, _, _, _, res, _, _)| res)
        && let Some(found) = list.iter_mut().find(|s| s.member == resolved_name)
    {
        found.selected = true;
    }

    // Mark lowest latency (or first entry) as recommended.
    if let Some((best_idx, _)) = list
        .iter()
        .enumerate()
        .filter_map(|(i, s)| s.delay_ms.map(|ms| (i, ms)))
        .min_by_key(|&(_, ms)| ms)
    {
        list[best_idx].recommended = true;
    } else if let Some(first) = list.first_mut() {
        first.recommended = true;
    }

    list
}

fn run_embedded_modes() -> Option<i32> {
    let mut raw: Vec<std::ffi::OsString> = std::env::args_os().collect();
    if raw.get(1).is_some_and(|a| a == "--service") {
        let mut svc_args = Vec::with_capacity(raw.len().saturating_sub(1));
        svc_args.push(std::ffi::OsString::from("yokaze-service"));
        svc_args.extend(raw.drain(2..));
        return Some(match vpn_host::service_app::run_from(svc_args) {
            Ok(()) => 0,
            Err(err) => {
                eprintln!("{err}");
                1
            }
        });
    }
    if raw.get(1).is_some_and(|a| a == "--system-proxy-lease") {
        let mut pipe = DEFAULT_PIPE.to_owned();
        let mut pid: Option<u32> = None;
        let mut journal: Option<std::path::PathBuf> = None;
        let mut i = 2;
        while i < raw.len() {
            let key = raw[i].to_string_lossy();
            if key == "--pipe" && i + 1 < raw.len() {
                pipe = raw[i + 1].to_string_lossy().into_owned();
                i += 2;
            } else if key == "--server-pid" && i + 1 < raw.len() {
                pid = raw[i + 1].to_string_lossy().parse().ok();
                i += 2;
            } else if key == "--journal" && i + 1 < raw.len() {
                journal = Some(std::path::PathBuf::from(&raw[i + 1]));
                i += 2;
            } else {
                i += 1;
            }
        }
        let Some((pid, journal)) = pid.zip(journal) else {
            return Some(2);
        };
        let code = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| -> Box<dyn std::error::Error> { Box::new(e) })
            .and_then(|rt| rt.block_on(vpn_host::system_proxy::run_lease(&pipe, pid, &journal)))
            .map_or(1, |()| 0);
        return Some(code);
    }
    None
}

struct SingleInstanceGuard {
    mutex_raw: usize,
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if self.mutex_raw != 0 {
            unsafe {
                let _ = windows_sys::Win32::Foundation::CloseHandle(
                    self.mutex_raw as windows_sys::Win32::Foundation::HANDLE,
                );
            }
        }
    }
}

fn try_acquire_single_instance_mutex() -> Option<SingleInstanceGuard> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::{
        Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError},
        System::Threading::CreateMutexW,
    };

    let mutex_name: Vec<u16> = std::ffi::OsStr::new("Local\\Yokaze-Gui-SingleInstance-v1")
        .encode_wide()
        .chain([0])
        .collect();
    unsafe {
        let mutex = CreateMutexW(std::ptr::null(), 0, mutex_name.as_ptr());
        if mutex.is_null() {
            return None;
        }
        if GetLastError() == ERROR_ALREADY_EXISTS {
            let _ = CloseHandle(mutex);
            return None;
        }
        Some(SingleInstanceGuard {
            mutex_raw: mutex as usize,
        })
    }
}

fn acquire_single_instance() -> (
    SingleInstanceGuard,
    tokio::sync::mpsc::UnboundedReceiver<()>,
) {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::{
        Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, WAIT_OBJECT_0},
        System::Threading::{CreateEventW, CreateMutexW, INFINITE, SetEvent, WaitForSingleObject},
        UI::WindowsAndMessaging::{ASFW_ANY, AllowSetForegroundWindow},
    };

    let to_wide =
        |s: &str| -> Vec<u16> { std::ffi::OsStr::new(s).encode_wide().chain([0]).collect() };
    let event_name = to_wide("Local\\Yokaze-Gui-Activate-v1");
    let mutex_name = to_wide("Local\\Yokaze-Gui-SingleInstance-v1");

    unsafe {
        let event = CreateEventW(std::ptr::null(), 0, 0, event_name.as_ptr());
        let mutex = CreateMutexW(std::ptr::null(), 0, mutex_name.as_ptr());
        let err = GetLastError();
        if !mutex.is_null() && err == ERROR_ALREADY_EXISTS {
            let _ = AllowSetForegroundWindow(ASFW_ANY);
            if !event.is_null() {
                let _ = SetEvent(event);
                let _ = CloseHandle(event);
            }
            let _ = CloseHandle(mutex);
            std::process::exit(0);
        }

        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        if !event.is_null() {
            let event_raw = event as usize;
            let _ = std::thread::Builder::new()
                .name("yokaze-activate".into())
                .spawn(move || {
                    let handle = event_raw as windows_sys::Win32::Foundation::HANDLE;
                    while WaitForSingleObject(handle, INFINITE) == WAIT_OBJECT_0 {
                        if tx.send(()).is_err() {
                            break;
                        }
                    }
                    let _ = CloseHandle(handle);
                });
        }
        (
            SingleInstanceGuard {
                mutex_raw: mutex as usize,
            },
            rx,
        )
    }
}

fn quit_mode_for_tray(has_tray: bool) -> gpui::QuitMode {
    if has_tray {
        gpui::QuitMode::Explicit
    } else {
        gpui::QuitMode::LastWindowClosed
    }
}

pub(crate) fn open_or_activate_window(cx: &mut App, ui: &Entity<Ui>) {
    ui.update(cx, |ui, _| {
        ui.mark_window_visible();
    });
    if let Some(existing) = cx.windows().first().copied() {
        let _ = existing.update(cx, |_, w, cx| {
            w.activate_window();
            cx.activate(true);
        });
        return;
    }
    if ui.read(cx).opening_window {
        return;
    }
    ui.update(cx, |ui, _| {
        ui.opening_window = true;
    });
    let ui_entity = ui.clone();
    let ui_for_task = ui.clone();
    let bounds = Bounds::centered(None, size(px(1100.), px(720.)), cx);
    let open_task = cx.open_window(
        WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            window_min_size: Some(size(px(720.), px(580.))),
            titlebar: Some(TitlebarOptions {
                title: Some("yokaze".into()),
                appears_transparent: true,
                traffic_light_position: None,
            }),
            ..Default::default()
        },
        move |w, cx| {
            w.set_window_title("yokaze");
            ui_entity.update(cx, |ui, cx| {
                ui.close_hovered = false;
                ui.overflow_popover = if ui.preview_scene.as_deref() == Some("profile_more") {
                    Some(format!("profile-{}", ui.plan.profile))
                } else {
                    None
                };
                for &id in &ui.ids {
                    ui.profile_meta.insert(id, setup::profile_summary(id));
                }
                let page = ui.page;
                let _ = ui.jobs.send(Job::Page(page));
                ui.focus.focus(w, cx);
                cx.notify();
            });
            w.activate_window();
            ui_entity
        },
    );
    cx.spawn(async move |cx: &mut AsyncApp| {
        let failed = open_task.await.is_err();
        cx.update(|cx| {
            let no_windows = cx.windows().is_empty();
            ui_for_task.update(cx, |ui, _| {
                ui.opening_window = false;
                if failed && no_windows {
                    ui.mark_window_hidden(Instant::now());
                }
            });
        });
    })
    .detach();
    cx.activate(true);
}

fn enable_per_monitor_dpi_v2() {
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};

    let module: Vec<u16> = "user32.dll\0".encode_utf16().collect();
    unsafe {
        let hmod = GetModuleHandleW(module.as_ptr());
        if !hmod.is_null()
            && let Some(proc) =
                GetProcAddress(hmod, c"SetProcessDpiAwarenessContext".as_ptr().cast())
        {
            type SetDpiCtxFn = unsafe extern "system" fn(isize) -> i32;
            let set_dpi: SetDpiCtxFn = std::mem::transmute(proc);
            // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = -4
            let _ = set_dpi(-4);
        }
    }
}

fn main() {
    enable_per_monitor_dpi_v2();
    if let Some(code) = run_embedded_modes() {
        std::process::exit(code);
    }
    let args = Args::parse();
    if let Some(tx_dir) = args.update_helper.as_deref() {
        match update_apply::run_elevated_update_helper(tx_dir) {
            Ok(()) => std::process::exit(0),
            Err(_) => std::process::exit(1),
        }
    }
    if let Some(a) = args.admin.as_deref() {
        let ctx = setup::AdminContext {
            caller_sid: args.caller_sid,
            caller_home: args.caller_home,
            caller_handoff: args.caller_handoff,
        };
        match setup::admin(a, &ctx) {
            Ok(()) => std::process::exit(0),
            Err(err) => {
                setup::record_admin_error(&ctx, &err.to_string());
                std::process::exit(1);
            }
        }
    }

    let is_primary_interactive =
        args.pipe == DEFAULT_PIPE && args.observe_pid.is_none() && args.scene.is_none();
    let (single_instance_guard, activate_rx) = if is_primary_interactive {
        let (guard, rx) = acquire_single_instance();
        (Some(guard), Some(rx))
    } else {
        (None, None)
    };

    let start_minimized = args.minimized && is_primary_interactive;
    gpui_platform::application().run(move |cx: &mut App| {
        let ui = cx.new(|cx| {
            Ui::new(
                args,
                is_primary_interactive,
                start_minimized,
                single_instance_guard,
                cx,
            )
        });
        cx.set_quit_mode(quit_mode_for_tray(ui.read(cx).tray.is_some()));
        if !start_minimized || ui.read(cx).tray.is_none() {
            open_or_activate_window(cx, &ui);
        }

        if let Some(mut rx) = activate_rx {
            let ui_for_activate = ui.clone();
            cx.spawn(async move |cx: &mut AsyncApp| {
                while rx.recv().await.is_some() {
                    cx.update(|cx| {
                        open_or_activate_window(cx, &ui_for_activate);
                    });
                }
            })
            .detach();
        }

        let ui_for_quit = ui.clone();
        cx.on_app_quit(move |cx| {
            ui_for_quit.update(cx, |ui, _| {
                ui.tray = None;
                ui.release_single_instance();
            });
            std::future::ready(())
        })
        .detach();

        let ui_for_close = ui.clone();
        cx.on_window_closed(move |cx, _| {
            let keep_in_tray = ui_for_close.read(cx).tray.is_some();
            if cx.windows().is_empty() {
                if keep_in_tray {
                    ui_for_close.update(cx, |ui, _| {
                        ui.mark_window_hidden(Instant::now());
                        ui.notify_minimized_to_tray_once();
                    });
                } else {
                    cx.quit();
                }
            }
        })
        .detach();
    })
}

#[cfg(test)]
mod tests {
    use super::{
        Args, Plan, TrayTrimState, build_connect_controls, collect_available_servers,
        prune_plan_choices, quit_mode_for_tray, should_trim_tray_working_set,
        sync_live_select_choices,
    };
    use clap::Parser as _;
    use std::time::{Duration, Instant};
    use vpn_ipc::{AppRule, Control, RouteMode};

    #[test]
    fn quit_mode_stays_explicit_while_tray_is_attached() {
        assert_eq!(quit_mode_for_tray(true), gpui::QuitMode::Explicit);
        assert_eq!(quit_mode_for_tray(false), gpui::QuitMode::LastWindowClosed);
    }

    #[test]
    fn should_trim_tray_working_set_gates_visibility_delay_and_reset() {
        // Never triggers while visible, regardless of elapsed time.
        assert!(!should_trim_tray_working_set(
            true,
            Duration::from_secs(0),
            false
        ));
        assert!(!should_trim_tray_working_set(
            true,
            Duration::from_secs(60),
            false
        ));

        // Never triggers before 20s hidden.
        assert!(!should_trim_tray_working_set(
            false,
            Duration::from_secs(0),
            false
        ));
        assert!(!should_trim_tray_working_set(
            false,
            Duration::from_millis(19_999),
            false
        ));

        // Triggers once at >= 20s hidden, then stays gated while already_trimmed is true.
        assert!(should_trim_tray_working_set(
            false,
            Duration::from_secs(20),
            false
        ));
        assert!(should_trim_tray_working_set(
            false,
            Duration::from_secs(45),
            false
        ));
        assert!(!should_trim_tray_working_set(
            false,
            Duration::from_secs(20),
            true
        ));

        // Full hide -> trim once -> reopen reset -> hide again lifecycle.
        let t0 = Instant::now();
        let mut state = TrayTrimState::default();
        assert!(!state.take_trim_due(true, t0));
        state.on_hidden(t0);
        assert!(!state.take_trim_due(false, t0 + Duration::from_secs(19)));
        assert!(state.take_trim_due(false, t0 + Duration::from_secs(20)));
        assert!(!state.take_trim_due(false, t0 + Duration::from_secs(60)));

        // Reopening resets trim state so the next tray-idle session trims once again.
        state.on_visible();
        assert!(!state.take_trim_due(true, t0 + Duration::from_secs(61)));
        let t1 = t0 + Duration::from_secs(70);
        state.on_hidden(t1);
        assert!(!state.take_trim_due(false, t1 + Duration::from_secs(10)));
        assert!(state.take_trim_due(false, t1 + Duration::from_secs(20)));
        assert!(!state.take_trim_due(false, t1 + Duration::from_secs(40)));
    }

    #[test]
    fn collects_leaf_servers_prioritizing_primary_selector_and_resolved_exit() {
        let rows = [
            // Service selector appears before primary group
            (
                "💬 Discord",
                "select",
                "PROXY",
                true,
                Some("🇳🇱 Основной"),
                None,
                false,
            ),
            (
                "💬 Discord",
                "select",
                "🇳🇱 Основной",
                false,
                None,
                None,
                false,
            ),
            (
                "💬 Discord",
                "select",
                "🎮 SPB AWG",
                false,
                None,
                None,
                false,
            ),
            // Primary selector group has nested auto-group selected, plus leaf nodes & built-ins
            (
                "PROXY",
                "select",
                "🎲 Любой сервер",
                true,
                Some("🇷🇺→🇳🇱 Через SPB"),
                Some(44),
                false,
            ),
            ("PROXY", "select", "DIRECT", false, None, None, false),
            ("PROXY", "select", "DNS-OUT", false, None, None, false),
            ("PROXY", "select", "🇳🇱 Основной", false, None, None, false),
            (
                "PROXY",
                "select",
                "🇷🇺→🇳🇱 Через SPB",
                false,
                None,
                None,
                false,
            ),
            // Auto url-test group holds measured latencies
            (
                "🎲 Любой сервер",
                "url-test",
                "🇳🇱 Основной",
                false,
                None,
                Some(52),
                true,
            ),
            (
                "🎲 Любой сервер",
                "url-test",
                "🇷🇺→🇳🇱 Через SPB",
                true,
                None,
                Some(39),
                true,
            ),
            (
                "🎲 Любой сервер",
                "url-test",
                "🎮 SPB AWG",
                false,
                None,
                Some(18),
                true,
            ),
        ];

        let servers = collect_available_servers(&rows, false);
        let names: Vec<&str> = servers.iter().map(|s| s.member.as_str()).collect();
        // Nested groups (`PROXY`, `🎲 Любой сервер`) and built-ins (`DIRECT`, `DNS-OUT`) are excluded!
        assert_eq!(names, vec!["🇳🇱 Основной", "🇷🇺→🇳🇱 Через SPB", "🎮 SPB AWG"]);

        // Primary selector members bind to `PROXY` (not `💬 Discord`), and latencies merge across groups!
        assert_eq!(servers[0].group, "PROXY");
        assert_eq!(servers[0].delay_ms, Some(52));
        assert_eq!(servers[0].iso.as_deref(), Some("NL"));

        assert_eq!(servers[1].group, "PROXY");
        assert_eq!(servers[1].delay_ms, Some(39));
        assert_eq!(servers[1].iso.as_deref(), Some("NL"));
        assert_eq!(servers[1].display_name, "Через SPB");
        // Resolved exit node from selected auto-group is highlighted as active!
        assert!(servers[1].selected);

        // Extra leaf node from other select group is included with lowest measured latency -> recommended!
        assert_eq!(servers[2].group, "💬 Discord");
        assert_eq!(servers[2].delay_ms, Some(18));
        assert_eq!(servers[2].display_name, "SPB AWG");
        assert!(servers[2].recommended);
    }

    #[test]
    fn hidden_proxy_wrapper_delegates_primary_selector_to_visible_target_group() {
        let rows = [
            (
                "PROXY",
                "select",
                "🚫 Недоступные сайты",
                true,
                None,
                None,
                true,
            ),
            ("PROXY", "select", "🇳🇱 Основной", false, None, None, true),
            (
                "🎮 Игры · Fortnite",
                "select",
                "🎮 SPB AWG",
                true,
                None,
                Some(12),
                false,
            ),
            (
                "🚫 Недоступные сайты",
                "select",
                "🇳🇱 Основной",
                true,
                None,
                Some(42),
                false,
            ),
            (
                "🚫 Недоступные сайты",
                "select",
                "🇳🇱 Запасной",
                false,
                None,
                Some(50),
                false,
            ),
        ];

        let servers = collect_available_servers(&rows, false);
        assert_eq!(servers[0].group, "🚫 Недоступные сайты");
        assert_eq!(servers[0].member, "🇳🇱 Основной");
        assert!(servers[0].selected);
        assert_eq!(servers[1].group, "🚫 Недоступные сайты");
        assert_eq!(servers[1].member, "🇳🇱 Запасной");
    }

    #[test]
    fn connect_controls_sync_route_mode_rules_choices_and_full_server_outbound() {
        let mut plan = Plan {
            full_mode: true,
            full_server: Some("DE-Frankfurt-02".into()),
            app_rules: vec![AppRule {
                app: "cs2.exe".into(),
                target: "DIRECT".into(),
            }],
            choices: std::collections::BTreeMap::from([
                ("YouTube".into(), "NL-Amsterdam-01".into()),
                ("RemovedGroup".into(), "GhostNode".into()),
            ]),
            ..Plan::default()
        };
        plan.service_routes
            .insert("discord".into(), "NL-Amsterdam-01".into());
        let groups = vec![
            (
                "YouTube".into(),
                "select".into(),
                "DE-Frankfurt-02".into(),
                true,
            ),
            (
                "YouTube".into(),
                "select".into(),
                "NL-Amsterdam-01".into(),
                false,
            ),
        ];

        // Global mode while disconnected sends RouteMode::Global, domain/app rules, valid SelectGroup
        // choices (pruning stale ones), and uses full_server as outbound.
        let (global_pre, global_out) =
            build_connect_controls(RouteMode::Global, false, false, &plan, &groups);
        assert_eq!(global_out.as_deref(), Some("DE-Frankfurt-02"));
        assert_eq!(global_pre.len(), 4);
        assert!(matches!(
            global_pre[0],
            Control::SetRouteMode {
                mode: RouteMode::Global
            }
        ));
        assert!(
            matches!(global_pre[1], Control::SetDomainRules { ref rules } if !rules.is_empty())
        );
        assert!(matches!(global_pre[2], Control::SetAppRules { ref rules } if rules.len() == 1));
        assert!(matches!(
            global_pre[3],
            Control::SelectGroup {
                ref group,
                ref member
            } if group == "YouTube" && member == "NL-Amsterdam-01"
        ));

        // When already online, switching mode skips redundant SelectGroup probes.
        let (online_pre, _) =
            build_connect_controls(RouteMode::Global, false, true, &plan, &groups);
        assert_eq!(online_pre.len(), 3);

        // Rule mode sends RouteMode::Rule, domain + app rules + choices, and outbound = None.
        let (rule_pre, rule_out) =
            build_connect_controls(RouteMode::Rule, false, false, &plan, &groups);
        assert_eq!(rule_out, None);
        assert!(matches!(
            rule_pre[0],
            Control::SetRouteMode {
                mode: RouteMode::Rule
            }
        ));

        // Direct mode preserves RouteMode::Direct without overriding outbound.
        let (direct_pre, direct_out) =
            build_connect_controls(RouteMode::Direct, false, false, &plan, &groups);
        assert_eq!(direct_out, None);
        assert!(matches!(
            direct_pre[0],
            Control::SetRouteMode {
                mode: RouteMode::Direct
            }
        ));

        // AmneziaWG profiles skip Mihomo rule/route controls.
        let (awg_pre, awg_out) =
            build_connect_controls(RouteMode::Global, true, false, &plan, &groups);
        assert!(awg_pre.is_empty());
        assert_eq!(awg_out.as_deref(), Some("DE-Frankfurt-02"));
    }

    #[test]
    fn prune_and_sync_live_select_choices_preserves_valid_and_absorbs_live_selections() {
        let groups = vec![
            ("YouTube".into(), "select".into(), "DE-01".into(), true),
            ("YouTube".into(), "select".into(), "NL-01".into(), false),
            ("AI".into(), "select".into(), "US-01".into(), true),
            ("AI".into(), "select".into(), "FI-01".into(), false),
            ("Auto".into(), "url-test".into(), "DE-01".into(), true),
        ];

        let mut choices = std::collections::BTreeMap::from([
            ("YouTube".into(), "NL-01".into()),
            ("AI".into(), "Removed-Node".into()),
            ("Auto".into(), "DE-01".into()),
        ]);
        assert!(prune_plan_choices(&mut choices, &groups));
        assert_eq!(
            choices,
            std::collections::BTreeMap::from([("YouTube".into(), "NL-01".into())])
        );
        assert!(!prune_plan_choices(&mut choices, &groups));

        let live_members = vec![
            vpn_ipc::GroupMember {
                group: "YouTube".into(),
                kind: "select".into(),
                member: "DE-01".into(),
                selected: true,
                resolved: None,
                delay_ms: None,
                hidden: false,
            },
            vpn_ipc::GroupMember {
                group: "AI".into(),
                kind: "select".into(),
                member: "FI-01".into(),
                selected: true,
                resolved: None,
                delay_ms: None,
                hidden: false,
            },
            vpn_ipc::GroupMember {
                group: "ForeignProfileGroup".into(),
                kind: "select".into(),
                member: "Other".into(),
                selected: true,
                resolved: None,
                delay_ms: None,
                hidden: false,
            },
        ];
        // Live switched YouTube back to default DE-01 and AI to non-default FI-01; unknown group ignored.
        assert!(sync_live_select_choices(
            &mut choices,
            &groups,
            &live_members
        ));
        assert_eq!(
            choices,
            std::collections::BTreeMap::from([
                ("AI".into(), "FI-01".into()),
                ("YouTube".into(), "DE-01".into()),
            ])
        );
        // Second identical poll is a no-op (no unnecessary disk writes).
        assert!(!sync_live_select_choices(
            &mut choices,
            &groups,
            &live_members
        ));
    }

    #[test]
    fn parses_admin_uac_handoff_cli_arguments_with_spaces() {
        let parsed = Args::try_parse_from([
            "yokaze",
            "--admin",
            "install",
            "--caller-sid",
            "S-1-5-21-11-22-33-1001",
            "--caller-home",
            r"C:\Users\Alice Smith\AppData\Local\yokaze",
            "--caller-handoff",
            r"C:\Users\Alice Smith\AppData\Local\yokaze\uac-handoff-1-2",
        ])
        .unwrap();
        assert_eq!(parsed.admin.as_deref(), Some("install"));
        assert_eq!(parsed.caller_sid.as_deref(), Some("S-1-5-21-11-22-33-1001"));
        assert_eq!(
            parsed.caller_home.as_deref(),
            Some(std::path::Path::new(
                r"C:\Users\Alice Smith\AppData\Local\yokaze"
            ))
        );
        assert_eq!(
            parsed.caller_handoff.as_deref(),
            Some(std::path::Path::new(
                r"C:\Users\Alice Smith\AppData\Local\yokaze\uac-handoff-1-2"
            ))
        );
    }
}
