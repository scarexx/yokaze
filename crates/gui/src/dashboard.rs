use super::*;
use vpn_ipc::ProtectionState;

impl Ui {
    pub(super) fn can_toggle(&self) -> bool {
        !self.readonly
            && self.status.as_ref().is_some_and(|s| {
                s.rollback_pending
                    || matches!(
                        s.network,
                        NetworkState::Connected | NetworkState::Disconnected
                    )
            })
    }

    pub(super) fn action_label(&self) -> &'static str {
        if self.startup_recovery_blocked() {
            self.t("Диагностика", "Diagnostics")
        } else if self.status.as_ref().is_some_and(|s| s.rollback_pending) {
            self.t("Повторить откат", "Retry rollback")
        } else if self.online() {
            self.t("Отключить", "Disconnect")
        } else {
            self.t("Подключить", "Connect")
        }
    }

    pub(super) fn protection(&self) -> &'static str {
        match self.status.as_ref().map(|s| &s.protection) {
            Some(ProtectionState::Inactive) => self.t("Неактивна", "Inactive"),
            Some(ProtectionState::Dynamic) => self.t("Динамическая", "Dynamic"),
            Some(ProtectionState::Persistent) => self.t("Постоянная", "Persistent"),
            _ => self.t("Нет данных", "Unknown"),
        }
    }

    pub(super) fn route_mode_bar(&self, cx: &Context<Self>) -> Div {
        let mut pill = row()
            .relative()
            .gap_0()
            .w(px(314.))
            .h(px(34.))
            .px(px(3.))
            .rounded(px(10.))
            .bg(rgb(PANEL))
            .border_1()
            .border_color(rgb(LINE))
            .flex_shrink_0()
            .child(
                div()
                    .absolute()
                    .left(px(3. + 102. * self.route_pos.value(self.now)))
                    .top(px(3.))
                    .h(px(26.))
                    .w(px(102.))
                    .rounded(px(7.))
                    .bg(rgb(PANEL_ACTIVE)),
            );
        for (i, (mode, label)) in [
            (RouteMode::Rule, self.t("По правилам", "Rules")),
            (RouteMode::Global, self.t("Глобально", "Global")),
            (RouteMode::Direct, self.t("Напрямую", "Direct")),
        ]
        .into_iter()
        .enumerate()
        {
            let active = (self.route_pos.value(self.now) - i as f32).abs() < 0.5;
            pill = pill.child(
                interactive(
                    row()
                        .relative()
                        .justify_center()
                        .w(px(102.))
                        .h(px(26.))
                        .rounded(px(7.)),
                    ("route-mode", i),
                    label,
                    Role::Tab,
                    false,
                )
                .aria_selected(active)
                .child(
                    text(label, 12., if active { FG } else { MUTED }).font_weight(if active {
                        FontWeight::SEMIBOLD
                    } else {
                        FontWeight::MEDIUM
                    }),
                )
                .on_click(cx.listener(move |ui, _, _, cx| {
                    ui.plan.full_mode = mode == RouteMode::Global;
                    ui.save();
                    ui.send(Job::Control(Control::SetRouteMode { mode }));
                    cx.notify()
                })),
            );
        }
        pill
    }

    #[allow(dead_code)]
    pub(super) fn mode_switch_control(&self, cx: &Context<Self>) -> Div {
        let mut options = row()
            .relative()
            .gap_0()
            .w(px(276.))
            .h(px(38.))
            .rounded(px(10.))
            .bg(rgb(PANEL))
            .border_1()
            .border_color(rgb(LINE))
            .px(px(3.))
            .flex_shrink_0()
            .child(
                div()
                    .absolute()
                    .left(px(3. + 134. * self.mode_pos.value(self.now)))
                    .top(px(3.))
                    .h(px(30.))
                    .w(px(134.))
                    .rounded(px(7.))
                    .bg(rgb(PANEL_ACTIVE)),
            );
        for tun in [false, true] {
            let label = if tun { "Full TUN" } else { "System Proxy" };
            let selected = (self.mode_pos.value(self.now) - tun as u8 as f32).abs() < 0.5;
            options = options.child(
                interactive(
                    row()
                        .relative()
                        .justify_center()
                        .w(px(134.))
                        .h(px(30.))
                        .rounded(px(7.)),
                    ("mode-option", tun as usize),
                    label,
                    Role::RadioButton,
                    false,
                )
                .aria_selected(selected)
                .child(
                    text(label, 13., if selected { FG } else { MUTED }).font_weight(if selected {
                        FontWeight::SEMIBOLD
                    } else {
                        FontWeight::MEDIUM
                    }),
                )
                .on_click(cx.listener(move |ui, _, _, cx| {
                    let can_hot_switch =
                        ui.details().is_some_and(|d| d.can_switch_mode) && !ui.awg_profile;
                    if can_hot_switch && !ui.online() && !ui.readonly {
                        let active_tun = ui.details().is_some_and(|d| d.backend == "wintun");
                        ui.plan.tun = tun;
                        ui.save();
                        if active_tun != tun {
                            ui.send(Job::Control(Control::SetMode {
                                mode: if tun {
                                    BackendMode::FullTun
                                } else {
                                    BackendMode::SystemProxy
                                },
                            }));
                        }
                    } else if can_hot_switch && ui.online() {
                        ui.failed = true;
                        ui.feedback = Instant::now();
                        ui.message = ui
                            .t(
                                "Отключите VPN для смены режима",
                                "Disconnect VPN to switch mode",
                            )
                            .into();
                    } else {
                        ui.plan.tun = tun;
                        ui.save();
                    }
                    cx.notify()
                })),
            );
        }
        options
    }

    pub(super) fn mode_tiles(&self, cx: &Context<Self>) -> Div {
        let active_tun = if self.details().is_some_and(|d| d.can_switch_mode) || self.online() {
            self.details()
                .is_some_and(|d| matches!(d.backend.as_str(), "wintun" | "awg"))
        } else {
            self.plan.tun
        };

        let card = |tun: bool,
                    icon_id: usize,
                    title: &'static str,
                    badge: &'static str,
                    desc: &'static str| {
            let selected = active_tun == tun;
            interactive(
                col()
                    .flex_1()
                    .min_w(px(250.))
                    .justify_between()
                    .gap_2()
                    .p_4()
                    .rounded(px(14.))
                    .border(px(1.25))
                    .bg(rgb(if selected { TONAL } else { PANEL }))
                    .border_color(rgb(if selected { LAVENDER } else { LINE })),
                ("mode-card-option", tun as usize),
                title,
                Role::RadioButton,
                false,
            )
            .aria_selected(selected)
            .hover(move |s| {
                if selected {
                    s
                } else {
                    s.border_color(rgb(BORDER_CTRL))
                }
            })
            .child(
                split()
                    .gap_2()
                    .child(
                        row()
                            .gap_2()
                            .min_w_0()
                            .flex_1()
                            .child(
                                row()
                                    .size(px(17.))
                                    .rounded_full()
                                    .border_2()
                                    .border_color(rgb(if selected { LAVENDER } else { MUTED }))
                                    .justify_center()
                                    .when(selected, |s| {
                                        s.child(div().size(px(9.)).rounded_full().bg(rgb(LAVENDER)))
                                    }),
                            )
                            .child(
                                row()
                                    .justify_center()
                                    .size(px(30.))
                                    .rounded(px(8.))
                                    .when(selected, |s| s.bg(rgb(PANEL_HI)))
                                    .when(!selected, |s| s.border(px(1.25)).border_color(rgb(LINE)))
                                    .flex_shrink_0()
                                    .child(art::icon(
                                        icon_id,
                                        14.,
                                        if selected { FG } else { MUTED },
                                    )),
                            )
                            .child(
                                text(title, 14.5, FG)
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .truncate(),
                            ),
                    )
                    .child(
                        row()
                            .gap(px(5.))
                            .h(px(22.))
                            .px(px(9.))
                            .rounded_full()
                            .when(selected, |s| s.bg(rgb(PANEL_HI)))
                            .when(!selected, |s| s.border(px(1.25)).border_color(rgb(LINE)))
                            .flex_shrink_0()
                            .child(
                                text(badge, 11., if selected { FG } else { MUTED })
                                    .font_weight(FontWeight::MEDIUM),
                            ),
                    ),
            )
            .child(text(desc, 12., MUTED))
            .on_click(cx.listener(move |ui, _, _, cx| {
                let can_hot_switch =
                    ui.details().is_some_and(|d| d.can_switch_mode) && !ui.awg_profile;
                if can_hot_switch && !ui.online() && !ui.readonly {
                    let live_tun = ui.details().is_some_and(|d| d.backend == "wintun");
                    ui.plan.tun = tun;
                    ui.save();
                    if live_tun != tun {
                        ui.send(Job::Control(Control::SetMode {
                            mode: if tun {
                                BackendMode::FullTun
                            } else {
                                BackendMode::SystemProxy
                            },
                        }));
                    }
                } else if can_hot_switch && ui.online() {
                    ui.failed = true;
                    ui.feedback = Instant::now();
                    ui.message = ui
                        .t(
                            "Отключите VPN перед переключением режима",
                            "Disconnect VPN before switching modes",
                        )
                        .into();
                } else {
                    ui.plan.tun = tun;
                    ui.save();
                }
                cx.notify()
            }))
        };

        row()
            .w_full()
            .flex_wrap()
            .items_stretch()
            .gap_3()
            .child(card(
                true,
                29,
                "Full TUN",
                self.t("Рекомендуется", "Recommended"),
                self.t(
                    "Игры, Discord и все программы на ПК",
                    "Games, Discord, and all desktop apps",
                ),
            ))
            .child(card(
                false,
                19,
                "System Proxy",
                self.t("Прокси", "Proxy"),
                self.t(
                    "Программы, использующие системный прокси Windows",
                    "Apps that use the Windows system proxy",
                ),
            ))
    }

    pub(super) fn showing_guide(&self) -> bool {
        self.show_guide
            || self.preview_scene.as_deref() == Some("welcome")
            || (self.plan.profile == 0
                && self.status.is_none()
                && !self.plan.welcome_done
                && self.preview_scene.is_none())
    }

    pub(super) fn home_stage(&self, _w: &Window, cx: &Context<Self>) -> Div {
        if self.showing_guide() {
            return self.welcome_screen(cx);
        }

        self.home_idle_screen(cx)
    }

    pub(super) fn setup_steps(&self, current: usize) -> Div {
        let mut steps = row().gap_3().justify_center();
        for (i, name) in [
            self.t("Профиль", "Profile"),
            self.t("Служба", "Service"),
            self.t("Подключение", "Connection"),
        ]
        .into_iter()
        .enumerate()
        {
            if i > 0 {
                steps = steps.child(div().w(px(25.)).h(px(1.)).bg(rgb(BORDER_CTRL)));
            }
            let active = i == current;
            steps = steps.child(
                row()
                    .gap_2()
                    .child(
                        row()
                            .size(px(24.))
                            .justify_center()
                            .rounded_full()
                            .bg(rgb(if active { SELECTED } else { PANEL_HI }))
                            .child(text(
                                (i + 1).to_string(),
                                12.,
                                if active { FG } else { MUTED },
                            )),
                    )
                    .child(text(name, 13., if active { FG } else { MUTED })),
            );
        }
        steps
    }
    fn welcome_screen(&self, cx: &Context<Self>) -> Div {
        let help = self.t("Где взять подписку?", "Where do I get a subscription?");
        let introduction = self.t(
            "Вставьте ссылку на подписку от вашего провайдера или откройте файл конфигурации.",
            "Paste a subscription link from your provider or open a configuration file.",
        );
        let instructions = self.t(
            "Скопируйте ссылку в личном кабинете VPN-провайдера. Сохраните её в тайне.",
            "Copy the link in your VPN provider’s account page. Keep it private.",
        );
        let help_link = interactive(
            row().px_3().h(px(32.)).rounded_full(),
            "guide-help",
            help,
            Role::Button,
            false,
        )
        .hover(|s| s.bg(rgb(PANEL_HI)))
        .child(text(help, 13., LAVENDER))
        .on_click(cx.listener(|ui, _, _, cx| {
            ui.guide_help = !ui.guide_help;
            cx.notify()
        }));
        col()
            .relative()
            .flex_1()
            .size_full()
            .bg(rgb(self.canvas_color()))
            .items_center()
            .justify_between()
            .px_6()
            .py(px(if self.compact { 10. } else { 28. }))
            .child(div().h(px(8.)))
            .child(
                col()
                    .items_center()
                    .gap(px(if self.compact { 10. } else { 16. }))
                    .max_w(px(520.))
                    .when(self.plan.profile == 0, |c| c.child(self.setup_steps(0)))
                    .child(site_icons::render_yokaze_logo(
                        if self.compact { 68. } else { 96. },
                        cx,
                    ))
                    .child(
                        text(
                            self.t("Добро пожаловать в yokaze", "Welcome to yokaze"),
                            28.,
                            FG,
                        )
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_center(),
                    )
                    .child(text(introduction, 14., MUTED).max_w(px(440.)).text_center())
                    .when(!self.busy, |c| {
                        c.child(
                            row()
                                .gap_3()
                                .pt_3()
                                .child(primary_cta(
                                    cx,
                                    "welcome-paste",
                                    self.t("Вставить ссылку", "Paste link"),
                                    Some(30),
                                    |ui, cx| ui.import_from_clipboard(cx),
                                ))
                                .child(secondary_pill_btn(
                                    cx,
                                    "welcome-file",
                                    self.t("Открыть файл", "Open file"),
                                    Some(3),
                                    |ui, cx| ui.pick(0, cx),
                                )),
                        )
                    })
                    .when(self.busy, |c| c.child(caption(self.pending_label)))
                    .child(caption("Mihomo YAML  ·  VLESS  ·  AmneziaWG"))
                    .child(help_link)
                    .when(self.guide_help, |c| {
                        c.child(caption(instructions).max_w(px(430.)).text_center())
                    })
                    .child(
                        interactive(
                            row().justify_center().h(px(30.)).px_4().rounded_full(),
                            "welcome-skip",
                            self.t("Пропустить", "Skip"),
                            Role::Button,
                            false,
                        )
                        .hover(|s| s.bg(rgb(PANEL_HI)).border_color(rgb(BORDER_CTRL)))
                        .child(text(self.t("Пропустить", "Skip"), 12.5, PEARL))
                        .on_click(cx.listener(|ui, _, _, cx| {
                            ui.show_guide = false;
                            ui.guide_help = false;
                            ui.plan.welcome_done = true;
                            ui.save();
                            cx.notify()
                        })),
                    ),
            )
            .child(div().h(px(8.)))
    }

    pub(super) fn active_route_mode(&self) -> RouteMode {
        if self.preview_scene.as_deref() == Some("direct") {
            return RouteMode::Direct;
        }
        if self.preview_scene.as_deref() == Some("full") {
            return RouteMode::Global;
        }
        if let Some(d) = self.details() {
            return d.route_mode;
        }
        if self.plan.full_mode {
            RouteMode::Global
        } else {
            RouteMode::Rule
        }
    }

    fn mode_segmented_control(&self, id_prefix: &'static str, cx: &Context<Self>) -> Div {
        let seg_w = (HOME_WIDTH - 8.) / 3.;
        let slide_pos = self.canvas_mode_pos.value(self.now);
        let stretch = motion::stretch(slide_pos, 12.);
        let mut pill = row()
            .relative()
            .gap_0()
            .w(px(seg_w * 3. + 8.))
            .h(px(42.))
            .p(px(3.))
            .rounded_full()
            .border(px(1.25))
            .border_color(rgb(LINE))
            .flex_shrink_0()
            .child(
                div()
                    .absolute()
                    .top(px(3.))
                    .left(px(3. + seg_w * slide_pos - stretch))
                    .w(px(seg_w + 2. * stretch))
                    .h(px(34.))
                    .rounded_full()
                    .bg(rgb(SELECTED)),
            );

        for (idx, (mode, label)) in [
            (RouteMode::Rule, self.t("По правилам", "Rules")),
            (RouteMode::Global, self.t("Весь трафик", "All traffic")),
            (RouteMode::Direct, self.t("Без VPN", "Bypass VPN")),
        ]
        .into_iter()
        .enumerate()
        {
            let active = self.active_route_mode() == mode;
            pill =
                pill.child(
                    interactive(
                        row()
                            .relative()
                            .justify_center()
                            .w(px(seg_w))
                            .h(px(34.))
                            .gap_2()
                            .when(active, |r| r.child(art::icon(12, 14., FG)))
                            .rounded_full(),
                        (id_prefix, idx),
                        label,
                        Role::Tab,
                        false,
                    )
                    .aria_selected(active)
                    .child(
                        text(label, 13., if active { FG } else { PEARL }).font_weight(if active {
                            FontWeight::SEMIBOLD
                        } else {
                            FontWeight::MEDIUM
                        }),
                    )
                    .on_click(cx.listener(move |ui, _, _, cx| {
                        if mode == RouteMode::Direct && (ui.status.is_none() || ui.awg_profile) {
                            ui.message = ui.t(
                                "Для прямого режима нужна служба и совместимый профиль.",
                                "Direct mode requires a running service and a compatible profile.",
                            ).into();
                            ui.feedback = Instant::now();
                            cx.notify();
                            return;
                        }
                        ui.plan.full_mode = mode == RouteMode::Global;
                        ui.save();
                        if ui.status.is_some() && !ui.readonly && !ui.awg_profile {
                            ui.send(Job::Control(Control::SetRouteMode { mode }));
                        }
                        cx.notify()
                    })),
                );
        }
        pill
    }

    fn speed_readout_and_curve(&self, is_online: bool) -> (String, String, Vec<f32>) {
        let preview_conn = matches!(
            self.preview_scene.as_deref(),
            Some("connected" | "direct" | "full")
        ) && self.status.is_none();
        let unit = self.t("Мбит/с", "Mbps");
        if is_online && let Some((rx, tx)) = self.speed {
            let rx_s = format!("↓ {} {unit}", mbps(rx, self.en));
            let tx_s = format!("↑ {} {unit}", mbps(tx, self.en));
            return (rx_s, tx_s, self.speed_history.clone());
        }
        if preview_conn {
            let rx_s = format!("↓ {} {unit}", if self.en { "84.6" } else { "84,6" });
            let tx_s = format!("↑ {} {unit}", if self.en { "12.3" } else { "12,3" });
            let sample = vec![
                34.0, 42.0, 48.0, 44.0, 58.0, 72.0, 66.0, 52.0, 68.0, 86.0, 79.0, 84.6,
            ];
            return (rx_s, tx_s, sample);
        }
        ("↓ —".into(), "↑ —".into(), Vec::new())
    }

    /// Option A: Clean centered typography & controls on pure #000000 (Disconnected & Compact).
    fn home_idle_screen(&self, cx: &Context<Self>) -> Div {
        let preview_conn = matches!(
            self.preview_scene.as_deref(),
            Some("connected" | "direct" | "full")
        );
        let is_online = self.online() || preview_conn;
        let is_connecting =
            self.is_connecting() || self.preview_scene.as_deref() == Some("connecting");
        let rollback = self.status.as_ref().is_some_and(|s| s.rollback_pending)
            || self.preview_scene.as_deref() == Some("alert");
        let route_mode = self.active_route_mode();

        let backend_name = if self.details().is_some() {
            self.service_mode()
        } else {
            self.mode()
        };

        let recovery_hint = self.t(
            "Часть сетевых настроек VPN осталась активной. Доступ в интернет может быть ограничен.",
            "Some VPN settings are still active. Internet access may be limited.",
        );
        let recovery_hint = if self.startup_recovery_blocked() {
            self.t(
                "Осталась запись о предыдущем VPN-подключении. Подключение приостановлено до проверки.",
                "A previous VPN connection left a recovery record. Connecting is paused until it is checked.",
            )
        } else {
            recovery_hint
        };
        let (dot_col, headline, subtitle_el): (u32, &'static str, AnyElement) = if rollback {
            (
                CORAL,
                self.t("Нужно восстановить сеть", "Network recovery required"),
                text(recovery_hint, 14., PEARL)
                    .max_w(px(400.))
                    .text_center()
                    .into_any_element(),
            )
        } else if is_online {
            let up = self
                .details()
                .and_then(|d| d.connected_seconds)
                .map(duration)
                .unwrap_or_else(|| {
                    if preview_conn {
                        "01:42:08".into()
                    } else {
                        "—".into()
                    }
                });
            (
                if route_mode == RouteMode::Direct {
                    WARM
                } else {
                    GREEN
                },
                if route_mode == RouteMode::Direct {
                    self.t("Напрямую без VPN", "Direct · VPN bypassed")
                } else {
                    self.t("Подключено", "Connected")
                },
                row()
                    .gap_2()
                    .items_center()
                    .child(text(up, 13., MUTED).font_family("Consolas"))
                    .child(text(format!("·  {backend_name}"), 13., MUTED))
                    .when(self.status.is_some(), |r| {
                        r.child(text(format!("·  WFP · {}", self.protection()), 13., MUTED))
                    })
                    .into_any_element(),
            )
        } else if is_connecting {
            (
                WARM,
                self.t("Подключение…", "Connecting…"),
                text(
                    format!(
                        "{}  ·  {backend_name}",
                        self.t("Поиск маршрута", "Finding route")
                    ),
                    13.,
                    MUTED,
                )
                .into_any_element(),
            )
        } else if self.status.is_none()
            && self.plan.profile != 0
            && !self.scm.is_some_and(|s| s.stopped)
        {
            if self.scm.is_some() || self.visible {
                (
                    WARM,
                    self.t("Нет связи со службой", "Service unavailable"),
                    text(
                        self.t(
                            "Откройте диагностику, чтобы проверить состояние службы.",
                            "Open diagnostics to check the service.",
                        ),
                        14.,
                        PEARL,
                    )
                    .text_center()
                    .into_any_element(),
                )
            } else {
                let hint = self.t(
"Выберите режим работы и установите службу Windows. Затем можно будет подключиться.",
"Choose a mode and install the Windows service to enable connection.",
);
                (
                    LAVENDER,
                    self.t("Профиль добавлен", "Profile added"),
                    text(hint, 14., PEARL)
                        .max_w(px(420.))
                        .text_center()
                        .into_any_element(),
                )
            }
        } else if self.plan.profile != 0
            && self.scm.is_some_and(|s| s.stopped)
            && self.status.is_none()
        {
            (
                WARM,
                self.t("Служба остановлена", "Service stopped"),
                text(
                    format!(
                        "{}  ·  {backend_name}",
                        self.t("Запустите фоновую службу", "Start background service")
                    ),
                    13.,
                    MUTED,
                )
                .into_any_element(),
            )
        } else if self.plan.profile == 0 && self.status.is_none() {
            (
                0x52525a,
                self.t("Нет профиля", "No profile"),
                text(
                    self.t(
                        "Добавьте ссылку на подписку или файл",
                        "Add a subscription link or file",
                    ),
                    13.,
                    MUTED,
                )
                .into_any_element(),
            )
        } else {
            (
                0x52525a,
                self.t("Отключено", "Disconnected"),
                text(
                    format!("{}  ·  {backend_name}", self.service_label()),
                    13.,
                    MUTED,
                )
                .into_any_element(),
            )
        };

        let primary_action: AnyElement = if rollback {
            primary_cta(
                cx,
                "idle-recover",
                self.t("Открыть восстановление", "Open recovery"),
                None,
                |ui, _| ui.go(7),
            )
            .into_any_element()
        } else if is_online {
            secondary_pill_btn(
                cx,
                "idle-disconnect",
                self.t("Отключить", "Disconnect"),
                Some(16),
                |ui, _| ui.toggle(),
            )
            .into_any_element()
        } else if is_connecting {
            secondary_pill_btn(
                cx,
                "idle-cancel",
                self.t("Отмена", "Cancel"),
                Some(26),
                |ui, _| {
                    if ui.status.is_some() {
                        ui.send(Job::Control(Control::Disconnect));
                    }
                },
            )
            .into_any_element()
        } else if self.status.is_none() {
            let (cta_lbl, kind) = if self.plan.profile == 0 {
                (self.t("Добавить профиль", "Add profile"), 1usize)
            } else if self.scm.is_some_and(|s| s.stopped) {
                (self.t("Запустить службу", "Start service"), 2usize)
            } else if self.scm.is_some() || self.visible {
                (self.t("Открыть диагностику", "Open diagnostics"), 4usize)
            } else {
                (self.t("Настроить службу", "Set up service"), 3usize)
            };
            primary_cta(
                cx,
                "idle-setup",
                cta_lbl,
                Some(30),
                move |ui, _| match kind {
                    1 => ui.go(3),
                    2 => {
                        if ui.plan.profile != 0 && setup::save(&ui.plan).is_err() {
                            ui.fail();
                        } else {
                            ui.send(Job::Admin("start"));
                        }
                    }
                    4 => ui.go(7),
                    _ => ui.go_settings(6, 1),
                },
            )
            .into_any_element()
        } else {
            primary_cta(
                cx,
                "idle-connect",
                self.t("Подключить", "Connect"),
                Some(16),
                |ui, _| ui.connect_with_route_mode(ui.active_route_mode()),
            )
            .into_any_element()
        };

        // Active server single-line pill
        let servers = self.available_servers();
        let chosen = self
            .plan
            .full_server
            .as_deref()
            .and_then(|m| servers.iter().find(|s| s.member == m))
            .or_else(|| servers.iter().find(|s| s.selected))
            .or_else(|| servers.first());
        let (srv_iso, srv_title, srv_sub, srv_delay) = if let Some(s) = chosen {
            let sub = distinct_node_label(&s.display_name, &s.member);
            (s.iso.clone(), s.display_name.clone(), sub, s.delay_ms)
        } else {
            let (iso, name) = self.default_server_label();
            (iso, name, None, None)
        };
        let proto_tag = if self.awg_profile {
            "AWG"
        } else if self
            .profile_meta
            .get(&self.plan.profile)
            .is_some_and(|p| p.proxies > 0 && p.vless == p.proxies)
        {
            "VLESS"
        } else {
            self.t("Сервер", "Server")
        };
        let srv_meta = match srv_delay {
            Some(ms) => format!("{ms} {}  ·  {proto_tag}", self.t("мс", "ms")),
            None => proto_tag.into(),
        };

        let server_pill = interactive(
            split()
                .w(px(HOME_WIDTH))
                .max_w_full()
                .min_h(px(56.))
                .px_4()
                .py(px(8.))
                .gap_3()
                .rounded(px(14.))
                .bg(rgb(PANEL))
                .border(px(1.25))
                .border_color(rgb(LINE)),
            "idle-server-pill",
            self.t("Выбрать сервер", "Select server"),
            Role::Button,
            false,
        )
        .hover(|s| s.border_color(rgb(BORDER_CTRL)).bg(rgb(PANEL_HI)))
        .child(
            row()
                .gap_3()
                .min_w_0()
                .flex_1()
                .child(if let Some(code) = srv_iso.as_deref() {
                    catalog_art::country_flag(code, 20., 14.).into_any_element()
                } else {
                    art::icon(19, 16., MUTED).into_any_element()
                })
                .child(
                    col()
                        .min_w_0()
                        .flex_1()
                        .child(text(srv_title, 14., FG).font_weight(FontWeight::MEDIUM))
                        .when_some(srv_sub, |c, sub| c.child(text(sub, 12.5, MUTED))),
                ),
        )
        .child(
            row()
                .gap_2()
                .flex_shrink_0()
                .child(text(srv_meta, 12., MUTED).font_family("Consolas"))
                .child(art::icon(9, 12., MUTED)),
        )
        .on_click(cx.listener(|ui, _, _, cx| {
            ui.open_server_modal(ServerModalTarget::FullMode);
            cx.notify()
        }));

        // Active services compact strip (shown in Rules mode)
        let selected_services: Vec<(String, String)> = self
            .plan
            .service_routes
            .keys()
            .filter_map(|id| services::find_service(&self.plan, id).map(|e| (e.id, e.name)))
            .collect();

        let services_strip: Div = if route_mode == RouteMode::Global {
            row().justify_center().child(text(
                self.t("Маршрут по умолчанию — через VPN", "Default route via VPN"),
                12.,
                MUTED,
            ))
        } else if route_mode == RouteMode::Direct {
            row().justify_center().child(text(
                self.t(
                    "Выбранный сервер не используется для прямых соединений",
                    "Direct connections bypass the selected server",
                ),
                12.,
                MUTED,
            ))
        } else {
            let max_show = 5usize;
            let extra = selected_services.len().saturating_sub(max_show);
            let pop_open = self.overflow_popover.as_deref() == Some("idle-svcs");
            let mut strip = row()
                .relative()
                .flex_wrap()
                .max_w(px(HOME_WIDTH))
                .gap(px(6.))
                .items_center()
                .justify_center();

            let visible_groups = if selected_services.is_empty() && self.is_smart_subscription() {
                self.visible_subscription_groups()
            } else {
                Vec::new()
            };

            if selected_services.is_empty() && !visible_groups.is_empty() {
                let extra_groups = visible_groups.len().saturating_sub(max_show);
                for (idx, (gname, active_m)) in visible_groups.iter().take(max_show).enumerate() {
                    let clean_g = clean_node_name(gname);
                    let clean_m = region_info(active_m, self.en)
                        .map_or_else(|| display_node_name(active_m), |(l, _, _)| l);
                    let tip = format!("{clean_g} → {clean_m}");
                    let g_open = gname.clone();
                    strip = strip.child(
                        interactive(
                            row().justify_center().size(px(32.)).rounded(px(9.)),
                            ("idle-grp", idx),
                            tip.clone(),
                            Role::Button,
                            false,
                        )
                        .tooltip(tooltip_text(tip))
                        .hover(|s| s.opacity(0.85))
                        .child(self.render_group_icon(gname, 32., cx))
                        .on_click(cx.listener(move |ui, _, _, cx| {
                            ui.open_proxy_group = Some(g_open.clone());
                            ui.go_routing(2);
                            cx.notify()
                        })),
                    );
                }
                if extra_groups > 0 {
                    strip = strip.child(
                        interactive(
                            row()
                                .justify_center()
                                .h(px(32.))
                                .min_w(px(32.))
                                .px(px(8.))
                                .rounded(px(9.))
                                .bg(rgb(PANEL))
                                .border(px(1.25))
                                .border_color(rgb(LINE)),
                            "idle-grp-extra",
                            format!("+{extra_groups}"),
                            Role::Button,
                            false,
                        )
                        .hover(|s| s.border_color(rgb(BORDER_CTRL)))
                        .child(
                            text(format!("+{extra_groups}"), 12.5, PEARL)
                                .font_family("Consolas")
                                .font_weight(FontWeight::MEDIUM),
                        )
                        .on_click(cx.listener(|ui, _, _, cx| {
                            ui.go_routing(2);
                            cx.notify()
                        })),
                    );
                }
            } else if selected_services.is_empty() {
                strip = strip.child(
                    row()
                        .gap_2()
                        .h(px(32.))
                        .px_3()
                        .rounded_full()
                        .bg(rgb(PANEL))
                        .border(px(1.25))
                        .border_color(rgb(LINE))
                        .child(div().size(px(6.)).rounded_full().bg(rgb(GREEN)))
                        .child(text(
                            self.t("По правилам подписки", "Following subscription rules"),
                            12.5,
                            PEARL,
                        )),
                );
            } else {
                for (idx, (sid, sname)) in selected_services.iter().take(max_show).enumerate() {
                    let row_sid = sid.clone();
                    strip = strip.child(
                        interactive(
                            row().justify_center().size(px(32.)).rounded(px(9.)),
                            ("idle-svc", idx),
                            sname.clone(),
                            Role::Button,
                            false,
                        )
                        .tooltip(tooltip_text(sname.clone()))
                        .hover(|s| s.opacity(0.85))
                        .child(site_icons::render_service_by_id(
                            &self.plan,
                            sid,
                            32.,
                            Some(self.favicon_request(true)),
                            cx,
                        ))
                        .on_click(cx.listener(move |ui, _, _, cx| {
                            ui.open_server_modal(ServerModalTarget::Service(row_sid.clone()));
                            cx.notify()
                        })),
                    );
                }
                if extra > 0 {
                    strip = strip.child(
                        interactive(
                            row()
                                .justify_center()
                                .h(px(32.))
                                .min_w(px(32.))
                                .px(px(8.))
                                .rounded(px(9.))
                                .bg(rgb(PANEL))
                                .border(px(1.25))
                                .border_color(rgb(LINE)),
                            "idle-svc-extra",
                            format!("+{extra}"),
                            Role::Button,
                            false,
                        )
                        .hover(|s| s.border_color(rgb(BORDER_CTRL)))
                        .child(
                            text(format!("+{extra}"), 12.5, PEARL)
                                .font_family("Consolas")
                                .font_weight(FontWeight::MEDIUM),
                        )
                        .on_click(cx.listener(|ui, _, _, cx| {
                            if ui.overflow_popover.as_deref() == Some("idle-svcs") {
                                ui.overflow_popover = None;
                            } else {
                                ui.overflow_popover = Some("idle-svcs".into());
                            }
                            cx.notify()
                        })),
                    );
                }
            }
            strip = strip.child(
                interactive(
                    row()
                        .justify_center()
                        .h(px(32.))
                        .px_3()
                        .rounded_full()
                        .bg(rgb(TONAL)),
                    "idle-svc-edit",
                    self.t("Настроить маршруты", "Configure routing"),
                    Role::Button,
                    false,
                )
                .hover(|s| s.bg(rgb(SELECTED)))
                .child(
                    text(self.t("Настроить", "Edit routes"), 12.5, FG)
                        .font_weight(FontWeight::MEDIUM),
                )
                .on_click(cx.listener(|ui, _, _, cx| {
                    let tab = if ui.plan.app_rules.is_empty()
                        && ui.plan.service_routes.is_empty()
                        && ui.is_smart_subscription()
                    {
                        2
                    } else if ui.plan.app_rules.is_empty() && !ui.plan.service_routes.is_empty() {
                        1
                    } else {
                        0
                    };
                    ui.go_routing(tab);
                    cx.notify()
                })),
            );

            if pop_open && extra > 0 {
                let mut rows = col().gap_2();
                for (sid, sname) in selected_services.iter().skip(max_show) {
                    rows = rows.child(
                        row()
                            .gap_2()
                            .child(site_icons::render_service_by_id(
                                &self.plan,
                                sid,
                                22.,
                                Some(self.favicon_request(true)),
                                cx,
                            ))
                            .child(text(sname.clone(), 12., FG)),
                    );
                }
                strip = strip.child(
                    div()
                        .absolute()
                        .bottom(px(40.))
                        .right(px(0.))
                        .min_w(px(176.))
                        .p_3()
                        .rounded(px(12.))
                        .bg(rgb(PANEL_HI))
                        .border_1()
                        .border_color(rgb(BORDER_CTRL))
                        .child(rows),
                );
            }
            strip
        };

        let (rx_str, tx_str, spark) = self.speed_readout_and_curve(is_online);
        let no_profile = self.plan.profile == 0
            && self.status.is_none()
            && !is_online
            && !is_connecting
            && !rollback;

        let mut status_dot_el = row()
            .relative()
            .justify_center()
            .size(px(14.))
            .flex_shrink_0();
        if is_connecting && self.compact && !self.reduced && !rollback {
            let s = (self.phase * 4.4).sin() * 0.5 + 0.5;
            let ring_sz = 12. + 10. * s;
            let alpha = 0.42 * (1. - s * 0.7);
            status_dot_el = status_dot_el.child(
                div()
                    .absolute()
                    .size(px(ring_sz))
                    .rounded_full()
                    .border(px(1.5))
                    .border_color(catalog_art::hsla_from_rgb(WARM, alpha)),
            );
        } else if is_online
            && !self.reduced
            && let Some(started) = self.connect_pulse
        {
            let t =
                (self.now.saturating_duration_since(started).as_secs_f32() / 0.28).clamp(0., 1.);
            let p = 1. - (1. - t).powi(4);
            let ring_sz = 10. + 20. * p;
            let alpha = 0.55 * (1. - p);
            status_dot_el = status_dot_el.child(
                div()
                    .absolute()
                    .size(px(ring_sz))
                    .rounded_full()
                    .border(px(1.5))
                    .border_color(catalog_art::hsla_from_rgb(GREEN, alpha)),
            );
        }
        status_dot_el = status_dot_el.child(div().size(px(10.)).rounded_full().bg(rgb(dot_col)));

        let active_announce: Option<(String, Option<String>)> =
            self.profile_meta.get(&self.plan.profile).and_then(|s| {
                let msg = s.announce.as_deref()?.trim();
                if msg.is_empty() || self.dismissed_announce.as_deref() == Some(msg) {
                    return None;
                }
                Some((msg.to_owned(), s.announce_url.clone()))
            });

        let top_slot: AnyElement = if let Some((msg, link_url)) = active_announce {
            let dismiss_msg = msg.clone();
            let content_el: AnyElement = if let Some(url) = link_url {
                let open_url = url.clone();
                let label_text = format!("{msg} ↗");
                interactive(
                    row().min_w_0().max_w(px(640.)).items_center(),
                    "home-announce-link",
                    msg.clone(),
                    Role::Button,
                    false,
                )
                .hover(|s| s.opacity(0.8))
                .tooltip(tooltip_text(msg))
                .child(
                    text(label_text, 12.5, PEARL)
                        .font_family("Consolas")
                        .min_w_0()
                        .truncate(),
                )
                .on_click(cx.listener(move |_, _, _, _| {
                    let _ = setup::open_https_url(&open_url);
                }))
                .into_any_element()
            } else {
                text(msg.clone(), 12.5, PEARL)
                    .id("home-announce-text")
                    .font_family("Consolas")
                    .min_w_0()
                    .max_w(px(640.))
                    .truncate()
                    .tooltip(tooltip_text(msg))
                    .into_any_element()
            };
            row()
                .max_w_full()
                .items_center()
                .justify_center()
                .gap(px(8.))
                .child(content_el)
                .child(
                    interactive(
                        row().justify_center().px(px(4.)).h(px(20.)),
                        "home-announce-dismiss",
                        self.t("Скрыть объявление", "Dismiss announcement"),
                        Role::Button,
                        false,
                    )
                    .hover(|s| s.opacity(0.7))
                    .child(text("×", 12.5, MUTED).font_family("Consolas"))
                    .on_click(cx.listener(move |ui, _, _, cx| {
                        ui.dismissed_announce = Some(dismiss_msg.clone());
                        cx.notify()
                    })),
                )
                .into_any_element()
        } else {
            div().h(px(4.)).into_any_element()
        };

        let arrival = self
            .connect_pulse
            .filter(|_| is_online && !rollback && !self.reduced)
            .map(|start| (self.now.saturating_duration_since(start).as_secs_f32() / 0.28).min(1.))
            .unwrap_or(1.);
        col()
            .relative()
            .flex_1()
            .size_full()
            .bg(rgb(self.canvas_color()))
            .items_center()
            .justify_between()
            .px_6()
            .py(px(if self.compact { 10. } else { 20. }))
            .child(top_slot)
            .child(
                col()
                    .items_center()
                    .gap(px(if self.compact { 10. } else { 20. }))
                    .when(
                        !is_online
                            && !is_connecting
                            && !rollback
                            && self.plan.profile != 0
                            && self.status.is_none(),
                        |c| c.child(self.setup_steps(1)),
                    )
                    .when(!self.compact && !self.setup_routes, |c| {
                        let pulse = self.connect_pulse.filter(|_| is_online).map(|start| {
                            (self.now.saturating_duration_since(start).as_secs_f32() / 0.28).min(1.)
                        });
                        let mascot_ring = if rollback {
                            Some(DANGER_BORDER)
                        } else if is_online && route_mode == RouteMode::Direct {
                            Some(WARN_BORDER)
                        } else if is_online {
                            Some(SUCCESS_BORDER)
                        } else {
                            None
                        };
                        c.child(
                            div()
                                .relative()
                                .size(px(102.))
                                .p(px(3.))
                                .rounded(px(27.))
                                .flex_shrink_0()
                                .when_some(mascot_ring, |frame, col| {
                                    frame.border(px(1.5)).border_color(rgb(col))
                                })
                                .child(site_icons::render_yokaze_logo(96., cx))
                                .when(
                                    !rollback
                                        && !self.reduced
                                        && (is_connecting || pulse.is_some()),
                                    |logo| logo.child(art::connection_trails(self.phase, pulse)),
                                ),
                        )
                    })
                    .child(
                        col()
                            .items_center()
                            .relative()
                            .top(px(5. * (1. - arrival).powi(2)))
                            .gap(px(8.))
                            .child(
                                row().gap(px(8.)).items_center().child(status_dot_el).child(
                                    text(headline, if self.compact { 30. } else { 36. }, FG)
                                        .font_weight(FontWeight::SEMIBOLD),
                                ),
                            )
                            .child(subtitle_el)
                            .child(div().pt_2().child(primary_action)),
                    )
                    .when(
                        !no_profile
                            && !rollback
                            && !is_online
                            && !is_connecting
                            && self.status.is_none(),
                        |c| {
                            let label = if self.setup_routes {
                                self.t("Скрыть маршруты", "Hide routes")
                            } else {
                                self.t("Сервер и маршруты", "Server and routes")
                            };
                            c.child(
                                interactive(
                                    row().h(px(36.)).px_3().gap_2().rounded_full(),
                                    "setup-routes",
                                    label,
                                    Role::Button,
                                    false,
                                )
                                .hover(|s| s.bg(rgb(PANEL_HI)))
                                .child(text(label, 13., LAVENDER))
                                .child(art::icon(18, 12., LAVENDER))
                                .on_click(cx.listener(
                                    |ui, _, _, cx| {
                                        ui.setup_routes = !ui.setup_routes;
                                        cx.notify()
                                    },
                                )),
                            )
                        },
                    )
                    .when(
                        !no_profile
                            && !rollback
                            && (is_online
                                || is_connecting
                                || self.status.is_some()
                                || self.setup_routes
                                || self.preview_scene.as_deref() == Some("modal")),
                        |c| {
                            c.child(
                                col()
                                    .items_center()
                                    .gap(px(10.))
                                    .pt_2()
                                    .child(self.mode_segmented_control("idle-mode", cx))
                                    .child(server_pill)
                                    .when(route_mode == RouteMode::Rule, |c| {
                                        c.child(caption(self.t(
                                            "Правила для приложений и сайтов",
                                            "App and website rules",
                                        )))
                                    })
                                    .child(services_strip),
                            )
                        },
                    )
                    .when(
                        is_online && !rollback && (self.speed.is_some() || preview_conn),
                        |body| {
                            let visibility = ((arrival - 0.18) / 0.82).clamp(0., 1.);
                            body.child(
                                row()
                                    .relative()
                                    .top(px(8. * (1. - visibility).powi(2)))
                                    .opacity(visibility)
                                    .w(px(HOME_WIDTH))
                                    .justify_between()
                                    .border_t_1()
                                    .border_color(rgb(LINE))
                                    .pt(px(if self.compact { 8. } else { 16. }))
                                    .child(
                                        col()
                                            .gap_1()
                                            .when(!self.compact, |s| {
                                                s.child(caption(self.t("Приём", "Download")))
                                            })
                                            .child(
                                                text(rx_str, 14., FG)
                                                    .font_weight(FontWeight::MEDIUM),
                                            ),
                                    )
                                    .child(catalog_art::speed_sparkline(
                                        spark, is_online, 146., 28.,
                                    ))
                                    .child(
                                        col()
                                            .gap_1()
                                            .items_end()
                                            .when(!self.compact, |s| {
                                                s.child(caption(self.t("Отдача", "Upload")))
                                            })
                                            .child(
                                                text(tx_str, 14., PEARL)
                                                    .font_weight(FontWeight::MEDIUM),
                                            ),
                                    ),
                            )
                        },
                    ),
            )
            .child(div().h(px(4.)))
    }

    pub(super) fn render_group_icon(
        &self,
        group_name: &str,
        size: f32,
        cx: &Context<Self>,
    ) -> AnyElement {
        let lower = group_name.to_ascii_lowercase();
        let lower_u = group_name.to_lowercase();
        let brand_id = if lower.contains("youtube") {
            Some("youtube")
        } else if lower.contains("discord") {
            Some("discord")
        } else if lower.contains("telegram") {
            Some("telegram")
        } else if lower.contains("chatgpt") || lower.contains("openai") {
            Some("chatgpt")
        } else if lower.contains("claude") {
            Some("claude")
        } else if lower.contains("gemini") {
            Some("gemini")
        } else if lower.contains("instagram") {
            Some("instagram")
        } else if lower.contains("twitch") {
            Some("twitch")
        } else if lower.contains("spotify") {
            Some("spotify")
        } else if lower.contains("netflix") {
            Some("netflix")
        } else if lower.contains("tiktok") {
            Some("tiktok")
        } else if lower.contains("steam") {
            Some("steam")
        } else {
            None
        };
        if let Some(id) = brand_id {
            return site_icons::render_service_by_id(&self.plan, id, size, None, cx);
        }
        let radius = (size * 0.27).clamp(6., 10.);
        let tile = || {
            row()
                .justify_center()
                .size(px(size))
                .rounded(px(radius))
                .bg(rgb(0x131318))
                .border_1()
                .border_color(rgb(0x222229))
                .flex_shrink_0()
        };
        if lower_u.contains("ru ")
            || lower_u.starts_with("ru")
            || lower_u.contains("россия")
            || lower_u.contains("россий")
            || group_name.contains("🇷🇺")
            || group_name.contains("⚪🔵🔴")
        {
            let fw = (size * 0.68).round();
            let fh = (fw * 0.68).round();
            return tile()
                .child(catalog_art::country_flag("RU", fw, fh))
                .into_any_element();
        }
        let (icon_id, color) = if lower_u.contains("игр")
            || lower.contains("game")
            || lower.contains("fortnite")
            || group_name.contains("🎮")
        {
            (48, 0xd4d4dc)
        } else if lower_u.contains("недоступн")
            || lower_u.contains("блок")
            || lower_u.contains("запрещ")
            || lower.contains("blocked")
            || group_name.contains("🚫")
        {
            (8, 0xe5a55d)
        } else {
            (19, 0x9ea0aa)
        };
        tile()
            .child(art::icon(icon_id, (size * 0.52).round(), color))
            .into_any_element()
    }
}

pub(super) fn duration(total: u64) -> String {
    format!(
        "{:02}:{:02}:{:02}",
        total / 3600,
        (total / 60) % 60,
        total % 60
    )
}

pub(super) fn mbps(bytes: u64, en: bool) -> String {
    let s = format!("{:.1}", bytes as f64 / 125_000.);
    if en { s } else { s.replace('.', ",") }
}

fn strip_leading_decor(mut s: &str) -> &str {
    loop {
        let trimmed = s.trim_start();
        let next = [
            "⚠️", "⚠", "⚡", "🔥", "🚀", "⭐", "✨", "🛡️", "🛡", "🔒", "💎", "🌐", "🛟", "🆘", "🔴",
            "🟢", "🟡", "🔵", "⚪", "⚫", "📶", "📡", "🎮", "🌍", "🌎", "🌏", "🚫", "🎥", "🤖",
            "💬", "📱", "🎲", "▶️", "▶", "➤", "➜", "➔", "▸", "►", "✈️", "✈", "🔄", "🔀", "📍",
            "🏠", "☁️", "☁", "🔑", "\u{fe0f}",
        ]
        .into_iter()
        .find_map(|p| trimmed.strip_prefix(p));
        match next {
            Some(rest) => s = rest,
            None => return trimmed,
        }
    }
}

pub(super) fn clean_node_name(name: &str) -> &str {
    let cleaned = strip_leading_decor(name);
    if cleaned.is_empty() {
        name.trim()
    } else {
        cleaned
    }
}

fn strip_leading_flag_tokens(mut s: &str) -> &str {
    loop {
        let trimmed = strip_leading_decor(s);
        let mut chars = trimmed.chars();
        if let (Some(a), Some(b)) = (chars.next(), chars.next())
            && ('\u{1F1E6}'..='\u{1F1FF}').contains(&a)
            && ('\u{1F1E6}'..='\u{1F1FF}').contains(&b)
        {
            s = chars.as_str();
            let after_arrow = s.trim_start();
            if let Some(rest) = after_arrow
                .strip_prefix("→")
                .or_else(|| after_arrow.strip_prefix("->"))
            {
                s = rest;
            }
            continue;
        }
        return trimmed;
    }
}

pub(super) fn display_node_name(name: &str) -> &str {
    let cleaned = strip_leading_flag_tokens(name);
    if cleaned.is_empty() {
        clean_node_name(name)
    } else {
        cleaned
    }
}

pub(super) fn distinct_node_label(primary: &str, raw_member: &str) -> Option<String> {
    let cleaned = display_node_name(raw_member);
    let primary_trimmed = primary.trim();
    if cleaned.is_empty() || cleaned.to_lowercase() == primary_trimmed.to_lowercase() {
        None
    } else {
        Some(cleaned.to_owned())
    }
}

const REGION_FLAGS: &[(&str, &str, &str, &str)] = &[
    ("🇳🇱", "Нидерланды", "Netherlands", "NL"),
    ("🇩🇪", "Германия", "Germany", "DE"),
    ("🇦🇹", "Австрия", "Austria", "AT"),
    ("🇪🇪", "Эстония", "Estonia", "EE"),
    ("🇷🇺", "Россия", "Russia", "RU"),
    ("🇺🇸", "США", "United States", "US"),
    ("🇬🇧", "Великобритания", "United Kingdom", "GB"),
    ("🇫🇷", "Франция", "France", "FR"),
    ("🇫🇮", "Финляндия", "Finland", "FI"),
    ("🇸🇪", "Швеция", "Sweden", "SE"),
    ("🇨🇭", "Швейцария", "Switzerland", "CH"),
    ("🇵🇱", "Польша", "Poland", "PL"),
    ("🇨🇿", "Чехия", "Czechia", "CZ"),
    ("🇯🇵", "Япония", "Japan", "JP"),
    ("🇸🇬", "Сингапур", "Singapore", "SG"),
    ("🇭🇰", "Гонконг", "Hong Kong", "HK"),
    ("🇨🇦", "Канада", "Canada", "CA"),
    ("🇹🇷", "Турция", "Turkey", "TR"),
    ("🇱🇻", "Латвия", "Latvia", "LV"),
    ("🇱🇹", "Литва", "Lithuania", "LT"),
    ("🇳🇴", "Норвегия", "Norway", "NO"),
    ("🇪🇸", "Испания", "Spain", "ES"),
    ("🇮🇹", "Италия", "Italy", "IT"),
    ("🇰🇿", "Казахстан", "Kazakhstan", "KZ"),
    ("🇺🇦", "Украина", "Ukraine", "UA"),
    ("🇮🇱", "Израиль", "Israel", "IL"),
    ("🇦🇪", "ОАЭ", "UAE", "AE"),
    ("🇰🇷", "Южная Корея", "South Korea", "KR"),
    ("🇦🇺", "Австралия", "Australia", "AU"),
    ("🇧🇷", "Бразилия", "Brazil", "BR"),
    ("🇮🇪", "Ирландия", "Ireland", "IE"),
    ("🇧🇪", "Бельгия", "Belgium", "BE"),
    ("🇩🇰", "Дания", "Denmark", "DK"),
    ("🇵🇹", "Португалия", "Portugal", "PT"),
    ("🇷🇴", "Румыния", "Romania", "RO"),
    ("🇧🇬", "Болгария", "Bulgaria", "BG"),
    ("🇭🇺", "Венгрия", "Hungary", "HU"),
    ("🇸🇰", "Словакия", "Slovakia", "SK"),
    ("🇮🇳", "Индия", "India", "IN"),
    ("🇹🇼", "Тайвань", "Taiwan", "TW"),
    ("🇲🇩", "Молдова", "Moldova", "MD"),
    ("🇬🇪", "Грузия", "Georgia", "GE"),
    ("🇦🇲", "Армения", "Armenia", "AM"),
    ("🇷🇸", "Сербия", "Serbia", "RS"),
    ("🇱🇺", "Люксембург", "Luxembourg", "LU"),
    ("🇮🇸", "Исландия", "Iceland", "IS"),
];

// Use only an explicit regional flag emoji in the profile. Never infer an exit
// country from arbitrary words, a UI language, or the presence of a tunnel.
pub(super) fn region_info(name: &str, en: bool) -> Option<(&str, &'static str, &'static str)> {
    let candidate = strip_leading_decor(name);
    let (prefix, ru, eng, iso) = REGION_FLAGS
        .iter()
        .copied()
        .find(|(p, _, _, _)| candidate.starts_with(p))?;
    let after_first = candidate.strip_prefix(prefix)?;
    // Support explicit relay flag pairs like `🇷🇺→🇳🇱 ...` or `🇷🇺 -> 🇳🇱 ...` using the exit flag.
    let arrow_rest = after_first
        .trim_start()
        .strip_prefix("→")
        .or_else(|| after_first.trim_start().strip_prefix("->"));
    if let Some(rest) = arrow_rest {
        let rest = rest.trim_start();
        if let Some((exit_prefix, exit_ru, exit_eng, exit_iso)) = REGION_FLAGS
            .iter()
            .copied()
            .find(|(p, _, _, _)| rest.starts_with(p))
            && let Some(after_exit) = rest.strip_prefix(exit_prefix)
        {
            let label = strip_leading_decor(after_exit);
            if !label.is_empty() {
                return Some((label, if en { exit_eng } else { exit_ru }, exit_iso));
            }
        }
    }
    let label = strip_leading_decor(after_first);
    (!label.is_empty()).then_some((label, if en { eng } else { ru }, iso))
}

#[cfg(test)]
mod tests {
    use super::{
        clean_node_name, display_node_name, distinct_node_label, duration, mbps, region_info,
    };

    #[test]
    fn units_long_sessions_and_region_info() {
        assert_eq!(duration(8323), "02:18:43");
        assert_eq!(duration(90000), "25:00:00");
        assert_eq!(mbps(10_325_000, false), "82,6");
        assert_eq!(mbps(1_787_500, true), "14.3");

        assert!(region_info("Amsterdam", true).is_none());
        assert_eq!(
            region_info("🇳🇱 Amsterdam", false),
            Some(("Amsterdam", "Нидерланды", "NL"))
        );
        assert_eq!(
            region_info("⚠️ 🇩🇪 Frankfurt 01", true),
            Some(("Frankfurt 01", "Germany", "DE"))
        );
        assert_eq!(
            region_info("🇫🇮 ⚠️ Helsinki", true),
            Some(("Helsinki", "Finland", "FI"))
        );
        assert_eq!(clean_node_name("⚡ Fast Auto"), "Fast Auto");
        assert_eq!(
            region_info("🇷🇺→🇳🇱 Через SPB в Нидерланды", false),
            Some(("Через SPB в Нидерланды", "Нидерланды", "NL"))
        );
        assert_eq!(
            region_info("🇷🇺 -> 🇩🇪 Relay Berlin", true),
            Some(("Relay Berlin", "Germany", "DE"))
        );
        assert_eq!(
            clean_node_name("📶 Белые списки · CDN"),
            "Белые списки · CDN"
        );
        assert_eq!(
            clean_node_name("🎮 SPB AWG · +1-2 мс пинг"),
            "SPB AWG · +1-2 мс пинг"
        );
        assert_eq!(clean_node_name("➤ Telegram"), "Telegram");
        assert_eq!(display_node_name("🇳🇱 Амстердам"), "Амстердам");
        assert_eq!(
            display_node_name("🇷🇺→🇳🇱 Через SPB в Нидерланды"),
            "Через SPB в Нидерланды"
        );
        assert_eq!(distinct_node_label("Амстердам", "🇳🇱 Амстердам"), None);
        assert_eq!(
            distinct_node_label("Швеция", "SE-Stockholm-01"),
            Some("SE-Stockholm-01".into())
        );
        assert_eq!(
            distinct_node_label("Нидерланды", "⚠️ 🇳🇱 NL-Amsterdam-01 [XHTTP]"),
            Some("NL-Amsterdam-01 [XHTTP]".into())
        );
        assert_eq!(
            distinct_node_label("Через SPB в Нидерланды", "🇷🇺→🇳🇱 Через SPB в Нидерланды"),
            None
        );
    }
}
