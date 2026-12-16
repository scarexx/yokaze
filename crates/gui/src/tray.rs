use crate::{CORAL, GREEN, Ui, WARM};
use tray_icon::{
    Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
    menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu},
};
use vpn_ipc::{Control, RouteMode};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayBadge {
    Disconnected,
    Connecting,
    Connected,
    Alert,
}

#[derive(Clone, Default)]
pub struct TrayIcons {
    disconnected: Option<Icon>,
    connecting: Option<Icon>,
    connected: Option<Icon>,
    alert: Option<Icon>,
}

impl TrayIcons {
    pub fn build(svg_renderer: &gpui::SvgRenderer) -> Self {
        let make = |badge: Option<u32>| {
            let rgba = crate::site_icons::yokaze_tray_rgba(svg_renderer, badge)
                .unwrap_or_else(|| crate::mark::icon(64));
            Icon::from_rgba(rgba, 64, 64).ok()
        };
        Self {
            disconnected: make(None),
            connecting: make(Some(WARM)),
            connected: make(Some(GREEN)),
            alert: make(Some(CORAL)),
        }
    }

    pub fn for_badge(&self, badge: TrayBadge) -> Option<Icon> {
        match badge {
            TrayBadge::Disconnected => self.disconnected.clone(),
            TrayBadge::Connecting => self.connecting.clone(),
            TrayBadge::Connected => self.connected.clone(),
            TrayBadge::Alert => self.alert.clone(),
        }
        .or_else(|| self.disconnected.clone())
    }
}

pub fn attach(icons: &TrayIcons) -> Option<TrayIcon> {
    let icon = icons
        .for_badge(TrayBadge::Disconnected)
        .or_else(|| Icon::from_rgba(crate::mark::icon(64), 64, 64).ok())?;
    TrayIconBuilder::new()
        .with_tooltip("yokaze")
        .with_menu_on_left_click(false)
        .with_icon(icon)
        .build()
        .ok()
}

pub fn show_minimized_balloon(tray: &TrayIcon, connected: bool, en: bool) {
    use windows_sys::Win32::UI::Shell::{
        NIF_INFO, NIIF_NONE, NIIF_NOSOUND, NIM_MODIFY, NOTIFYICONDATAW, Shell_NotifyIconW,
    };

    fn copy_wide<const N: usize>(dst: &mut [u16; N], text: &str) {
        let mut idx = 0usize;
        for u in text.encode_utf16() {
            if idx + 1 >= N {
                break;
            }
            dst[idx] = u;
            idx += 1;
        }
        dst[idx] = 0;
    }

    let hwnd = tray.window_handle();
    if hwnd.is_null() {
        return;
    }
    let title = if en {
        "yokaze is running in the tray"
    } else {
        "yokaze работает в фоне"
    };
    let body = match (connected, en) {
        (true, true) => {
            "VPN stays connected. Click the tray icon to open or right-click for quick actions."
        }
        (true, false) => {
            "VPN остаётся подключён. ЛКМ по иконке в трее откроет окно, ПКМ — быстрые действия."
        }
        (false, true) => {
            "Window minimized to tray. Click the tray icon to open or right-click to quit."
        }
        (false, false) => {
            "Окно свёрнуто в трей. ЛКМ по иконке откроет окно, ПКМ — быстрые действия или выход."
        }
    };
    unsafe {
        let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = 1;
        nid.uFlags = NIF_INFO;
        nid.dwInfoFlags = NIIF_NONE | NIIF_NOSOUND;
        copy_wide(&mut nid.szInfoTitle, title);
        copy_wide(&mut nid.szInfo, body);
        let _ = Shell_NotifyIconW(NIM_MODIFY, &nid);
    }
}

fn escape_menu_text(text: &str) -> String {
    text.replace('&', "&&")
}

impl Ui {
    fn current_tray_badge(&self) -> TrayBadge {
        if self.status.as_ref().is_some_and(|s| s.rollback_pending) {
            TrayBadge::Alert
        } else if self.online() {
            TrayBadge::Connected
        } else if self.is_connecting() {
            TrayBadge::Connecting
        } else {
            TrayBadge::Disconnected
        }
    }

    fn current_tray_server_label(&self) -> Option<String> {
        let servers = self.available_servers();
        let chosen = self
            .plan
            .full_server
            .as_deref()
            .and_then(|m| servers.iter().find(|s| s.member == m))
            .or_else(|| servers.iter().find(|s| s.selected))
            .or_else(|| servers.first())?;
        Some(chosen.display_name.clone())
    }

    pub fn notify_minimized_to_tray_once(&mut self) {
        if self.tray_close_notified {
            return;
        }
        if let Some(icon) = &self.tray {
            self.tray_close_notified = true;
            show_minimized_balloon(icon, self.online(), self.en);
        }
    }

    pub fn sync_tray(&mut self) {
        let badge = self.current_tray_badge();
        let active_server = self.current_tray_server_label();
        let route_mode = self.active_route_mode();

        let tooltip = match badge {
            TrayBadge::Alert => format!(
                "yokaze — {}",
                self.t("Требуется восстановление сети", "Network recovery needed")
            ),
            TrayBadge::Connected => match active_server.as_deref() {
                Some(srv) => format!("yokaze — {} · {srv}", self.t("Подключено", "Connected")),
                None => format!("yokaze — {}", self.t("Подключено", "Connected")),
            },
            TrayBadge::Connecting => {
                format!("yokaze — {}", self.t("Подключение…", "Connecting…"))
            }
            TrayBadge::Disconnected => {
                format!("yokaze — {}", self.t("Отключено", "Disconnected"))
            }
        };

        let status_header = match badge {
            TrayBadge::Alert => format!(
                "● {}",
                self.t("Требуется откат сети", "Network recovery needed")
            ),
            TrayBadge::Connected => match active_server.as_deref() {
                Some(srv) => format!("● {} · {srv}", self.t("Подключено", "Connected")),
                None => format!("● {}", self.t("Подключено", "Connected")),
            },
            TrayBadge::Connecting => format!("● {}", self.t("Подключение…", "Connecting…")),
            TrayBadge::Disconnected => format!("○ {}", self.t("Отключено", "Disconnected")),
        };

        let servers: Vec<(String, String, String, bool)> = if !self.readonly && !self.awg_profile {
            self.available_servers()
                .into_iter()
                .take(10)
                .map(|s| {
                    let label = match s.delay_ms {
                        Some(ms) => format!("{}  ({ms} {})", s.display_name, self.t("мс", "ms")),
                        None => s.display_name,
                    };
                    (s.group, s.member, label, s.selected)
                })
                .collect()
        } else {
            Vec::new()
        };

        let can_toggle = self.can_toggle();
        let toggle_label = self.action_label().to_owned();
        let show_modes = !self.readonly && !self.awg_profile && self.status.is_some();

        let mut fingerprint = vec![
            ("hdr".to_owned(), status_header.clone()),
            (
                "open".to_owned(),
                self.t("Открыть yokaze", "Open yokaze").to_owned(),
            ),
        ];
        if can_toggle {
            fingerprint.push(("toggle".to_owned(), toggle_label.clone()));
        }
        if show_modes {
            fingerprint.push((
                "mode".to_owned(),
                format!("{route_mode:?}:{}", self.en as u8),
            ));
        }
        for (i, (_, _, label, selected)) in servers.iter().enumerate() {
            fingerprint.push((format!("srv{i}"), format!("{selected}:{label}")));
        }
        fingerprint.push((
            "quit".to_owned(),
            self.t("Выйти из yokaze", "Quit yokaze").to_owned(),
        ));

        let Some(icon) = &self.tray else {
            return;
        };

        if self.tray_badge != Some(badge) {
            if let Some(next_icon) = self.tray_icons.for_badge(badge) {
                let _ = icon.set_icon(Some(next_icon));
            }
            self.tray_badge = Some(badge);
        }
        if self.tray_tooltip != tooltip {
            let _ = icon.set_tooltip(Some(tooltip.as_str()));
            self.tray_tooltip = tooltip;
        }
        if fingerprint == self.menu {
            return;
        }

        let menu = Menu::new();
        let _ = menu.append(&MenuItem::with_id(
            "status_hdr",
            escape_menu_text(&status_header),
            false,
            None,
        ));
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&MenuItem::with_id(
            "open",
            self.t("Открыть yokaze", "Open yokaze"),
            true,
            None,
        ));
        if can_toggle {
            let _ = menu.append(&MenuItem::with_id("toggle", &toggle_label, true, None));
        }
        if show_modes {
            let _ = menu.append(&PredefinedMenuItem::separator());
            let _ = menu.append(&CheckMenuItem::with_id(
                "mode:rule",
                self.t("Режим: Правила", "Mode: Rules"),
                true,
                route_mode == RouteMode::Rule,
                None,
            ));
            let _ = menu.append(&CheckMenuItem::with_id(
                "mode:global",
                self.t("Режим: Глобально", "Mode: Global"),
                true,
                route_mode == RouteMode::Global,
                None,
            ));
            let _ = menu.append(&CheckMenuItem::with_id(
                "mode:direct",
                self.t("Режим: Напрямую", "Mode: Direct"),
                true,
                route_mode == RouteMode::Direct,
                None,
            ));
        }
        if !servers.is_empty() {
            let _ = menu.append(&PredefinedMenuItem::separator());
            let sub = Submenu::new(self.t("Сервер", "Server"), true);
            for (i, (_, _, label, selected)) in servers.iter().enumerate() {
                let _ = sub.append(&CheckMenuItem::with_id(
                    format!("srv{i}"),
                    escape_menu_text(label),
                    true,
                    *selected,
                    None,
                ));
            }
            let _ = menu.append(&sub);
        }
        let _ = menu.append(&PredefinedMenuItem::separator());
        let _ = menu.append(&MenuItem::with_id(
            "quit",
            self.t("Выйти из yokaze", "Quit yokaze"),
            true,
            None,
        ));

        self.menu = fingerprint;
        self.quick = servers.into_iter().map(|(g, m, _, _)| (g, m)).collect();
        icon.set_menu(Some(Box::new(menu)));
    }

    pub fn listen_tray(&self, cx: &mut gpui::Context<Self>) {
        if self.tray.is_none() {
            return;
        }
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let tx_menu = tx.clone();
        MenuEvent::set_event_handler(Some(move |e: MenuEvent| {
            let _ = tx_menu.send(e.id.0);
        }));
        TrayIconEvent::set_event_handler(Some(move |e: TrayIconEvent| match e {
            TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            }
            | TrayIconEvent::DoubleClick {
                button: MouseButton::Left,
                ..
            } => {
                let _ = tx.send("open".to_owned());
            }
            _ => {}
        }));
        cx.spawn(async move |ui, cx| {
            while let Some(action) = rx.recv().await {
                match action.as_str() {
                    "open" => {
                        let Some(entity) = ui.upgrade() else {
                            break;
                        };
                        cx.update(|cx| {
                            crate::open_or_activate_window(cx, &entity);
                        });
                    }
                    "quit" => {
                        let _ = ui.update(cx, |ui, cx| {
                            ui.tray = None;
                            cx.quit();
                        });
                        break;
                    }
                    "toggle" => {
                        if ui
                            .update(cx, |ui, cx| {
                                ui.toggle();
                                cx.notify();
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    "mode:rule" | "mode:global" | "mode:direct" => {
                        let mode = match action.as_str() {
                            "mode:global" => RouteMode::Global,
                            "mode:direct" => RouteMode::Direct,
                            _ => RouteMode::Rule,
                        };
                        if ui
                            .update(cx, |ui, cx| {
                                ui.plan.full_mode = mode == RouteMode::Global;
                                ui.save();
                                if ui.status.is_some() && !ui.readonly && !ui.awg_profile {
                                    ui.send(crate::Job::Control(Control::SetRouteMode { mode }));
                                }
                                cx.notify();
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    _ => {
                        if ui
                            .update(cx, |ui, cx| {
                                if let Some((g, m)) = action
                                    .strip_prefix("srv")
                                    .and_then(|v| v.parse::<usize>().ok())
                                    .and_then(|i| ui.quick.get(i))
                                    .cloned()
                                {
                                    ui.plan.full_server = Some(m.clone());
                                    if !g.is_empty() {
                                        ui.plan.choices.insert(g.clone(), m.clone());
                                    }
                                    ui.save();
                                    if ui.status.is_some() && !ui.readonly && !g.is_empty() {
                                        ui.send(crate::Job::Control(Control::SelectGroup {
                                            group: g,
                                            member: m,
                                        }));
                                    }
                                }
                                cx.notify();
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        })
        .detach();
    }
}
