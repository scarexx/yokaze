use super::*;
use vpn_ipc::ProtectionState;

#[derive(Clone, Copy)]
struct CrumbNav {
    page: usize,
    sub: usize,
    routing_tab: Option<usize>,
}

impl Ui {
    fn titlebar_breadcrumbs(&self) -> Vec<(String, Option<CrumbNav>)> {
        let nav = |page, sub, routing_tab| {
            Some(CrumbNav {
                page,
                sub,
                routing_tab,
            })
        };
        match self.page {
            1 => vec![(self.t("Главная", "Home").into(), None)],
            2 => {
                let root = (
                    self.t("Маршруты", "Routing").into(),
                    nav(2, 0, Some(self.routing_tab)),
                );
                match self.routing_tab {
                    0 => vec![root, (self.t("Программы", "Apps").into(), None)],
                    1 => vec![root, (self.t("Сайты", "Sites").into(), None)],
                    _ => {
                        if let Some(open) = self.open_proxy_group.as_deref() {
                            vec![
                                root,
                                (
                                    self.t("Подписка", "Subscription").into(),
                                    nav(2, 0, Some(2)),
                                ),
                                (dashboard::clean_node_name(open).to_owned(), None),
                            ]
                        } else {
                            vec![root, (self.t("Подписка", "Subscription").into(), None)]
                        }
                    }
                }
            }
            5 => vec![
                (self.t("Активность", "Flows").into(), nav(5, 0, None)),
                (self.t("Соединения", "Connections").into(), None),
            ],
            4 => vec![
                (self.t("Активность", "Flows").into(), nav(5, 0, None)),
                (self.t("Проверка маршрута", "Route check").into(), None),
            ],
            6 if self.settings_sub >= 2 => vec![
                (self.t("Настройки", "Settings").into(), nav(6, 0, None)),
                (
                    if self.settings_sub == 4 {
                        self.t("Обновления", "Updates")
                    } else if self.settings_sub == 2 {
                        self.t("Внешний вид", "Appearance")
                    } else {
                        self.t("Защита", "Protection")
                    }
                    .into(),
                    None,
                ),
            ],
            6 if self.settings_sub == 1 => vec![
                (self.t("Настройки", "Settings").into(), nav(6, 0, None)),
                (self.t("Сеть", "Network").into(), None),
            ],
            6 => vec![
                (self.t("Настройки", "Settings").into(), nav(6, 0, None)),
                (self.t("Общие", "General").into(), None),
            ],
            3 => vec![
                (self.t("Настройки", "Settings").into(), nav(6, 0, None)),
                (self.t("Профили", "Profiles").into(), None),
            ],
            _ => vec![
                (self.t("Настройки", "Settings").into(), nav(6, 0, None)),
                (self.t("Диагностика", "Diagnostics").into(), None),
            ],
        }
    }

    fn titlebar(&self, w: &Window, cx: &Context<Self>) -> Div {
        let brand_btn = interactive(
            row()
                .gap(px(8.))
                .h(px(32.))
                .px(px(6.))
                .rounded(px(7.))
                .flex_shrink_0(),
            "titlebar-brand",
            "yokaze",
            Role::Button,
            false,
        )
        .hover(|s| s.bg(rgb(0x121216)))
        .child(site_icons::render_yokaze_logo(20., cx))
        .child(
            text("yokaze", 12.5, FG)
                .font_weight(FontWeight::SEMIBOLD)
                .flex_shrink_0(),
        )
        .on_click(cx.listener(|ui, _, _, cx| {
            ui.go(1);
            cx.notify()
        }));

        let crumbs = self.titlebar_breadcrumbs();
        let last_idx = crumbs.len().saturating_sub(1);
        let mut trail = row()
            .pl(px(10.))
            .gap(px(4.))
            .items_center()
            .h_full()
            .min_w_0();
        trail = trail.child(brand_btn);
        for (idx, (label, nav)) in crumbs.into_iter().enumerate() {
            let is_last = idx == last_idx;
            trail = trail.child(text("/", 12., 0x5c5c6a).flex_shrink_0());
            if let Some(target) = nav
                && !is_last
            {
                trail = trail.child(
                    interactive(
                        row().h(px(24.)).px(px(6.)).rounded(px(6.)).flex_shrink_0(),
                        ("titlebar-crumb", idx),
                        label.clone(),
                        Role::Button,
                        false,
                    )
                    .hover(|s| s.bg(rgb(0x121216)))
                    .child(text(label, 12., MUTED).whitespace_nowrap())
                    .on_click(cx.listener(move |ui, _, _, cx| {
                        if let Some(rtab) = target.routing_tab {
                            ui.open_proxy_group = None;
                            ui.go_routing(rtab);
                        } else if target.page == 6 {
                            ui.go_settings(6, target.sub);
                        } else {
                            ui.go(target.page);
                        }
                        cx.notify()
                    })),
                );
            } else {
                trail = trail.child(
                    row().h(px(24.)).px(px(5.)).min_w_0().child(
                        text(label, 12., if is_last { PEARL } else { MUTED })
                            .font_weight(if is_last {
                                FontWeight::MEDIUM
                            } else {
                                FontWeight::NORMAL
                            })
                            .truncate(),
                    ),
                );
            }
        }

        let drag_spacer = div()
            .id("titlebar-drag-spacer")
            .window_control_area(WindowControlArea::Drag)
            .flex_1()
            .min_w(px(32.))
            .h_full();

        let chrome_btn = |id: &'static str,
                          area: WindowControlArea,
                          icon_id: usize,
                          col: u32,
                          label: &'static str| {
            row()
                .id(id)
                .window_control_area(area)
                .role(Role::Button)
                .aria_label(label)
                .justify_center()
                .w(px(42.))
                .h_full()
                .cursor_pointer()
                .child(art::icon(icon_id, 11.5, col))
        };

        let controls = row()
            .justify_end()
            .gap_0()
            .h_full()
            .child(
                chrome_btn(
                    "win-min",
                    WindowControlArea::Min,
                    23,
                    MUTED,
                    self.t("Свернуть окно", "Minimize window"),
                )
                .hover(|s| s.bg(rgb(PANEL_HI)))
                .active(|s| s.bg(rgb(PANEL_ACTIVE)))
                .on_click(cx.listener(|_, _, w, _| w.minimize_window())),
            )
            .child(
                chrome_btn(
                    "win-max",
                    WindowControlArea::Max,
                    if w.is_maximized() { 25 } else { 24 },
                    MUTED,
                    if w.is_maximized() {
                        self.t("Восстановить окно", "Restore window")
                    } else {
                        self.t("Развернуть окно", "Maximize window")
                    },
                )
                .hover(|s| s.bg(rgb(PANEL_HI)))
                .active(|s| s.bg(rgb(PANEL_ACTIVE)))
                .on_click(cx.listener(|_, _, w, _| w.zoom_window())),
            )
            .child(
                chrome_btn(
                    "win-close",
                    WindowControlArea::Close,
                    26,
                    if self.close_hovered { 0xffffff } else { MUTED },
                    self.t("Свернуть в трей", "Close to tray"),
                )
                .on_hover(cx.listener(|ui, hovered: &bool, _, cx| {
                    if ui.close_hovered != *hovered {
                        ui.close_hovered = *hovered;
                        cx.notify();
                    }
                }))
                .hover(|s| s.bg(rgb(CORAL)))
                .active(|s| s.bg(rgb(0xc8322a)))
                .on_click(cx.listener(|_, _, w, _| w.remove_window())),
            );

        row()
            .w_full()
            .h(px(38.))
            .gap_0()
            .flex_shrink_0()
            .bg(rgb(RAIL_BG))
            .child(trail)
            .child(drag_spacer)
            .child(controls)
    }

    pub(super) fn rail_index(&self) -> f32 {
        match self.page {
            1 => 0.,
            2 => 1.,
            4 | 5 => 2.,
            _ => 3.,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn rail_tab(
        &self,
        id: &'static str,
        icon_id: usize,
        label: &'static str,
        active: bool,
        target_page: usize,
        target_sub: usize,
        cx: &Context<Self>,
    ) -> Stateful<Div> {
        let color = if active { 0xe2deff } else { MUTED };
        let progress =
            (1. - (self.rail_pos.value(self.now) - self.rail_index()).abs()).clamp(0., 1.);
        let size = if active {
            20. + motion::stretch(progress, 2.5)
        } else {
            20.
        };
        let d = if self.rail_wide {
            row()
                .relative()
                .h(px(44.))
                .w(px(192.))
                .px_3()
                .gap_3()
                .rounded(px(15.))
                .child(
                    row()
                        .size(px(24.))
                        .justify_center()
                        .flex_shrink_0()
                        .child(art::icon(icon_id, size, color)),
                )
                .child(text(label, 14., color).font_weight(if active {
                    FontWeight::SEMIBOLD
                } else {
                    FontWeight::MEDIUM
                }))
        } else {
            col()
                .relative()
                .w(px(72.))
                .h(px(52.))
                .items_center()
                .justify_center()
                .gap(px(2.))
                .rounded(px(13.))
                .child(
                    row()
                        .size(px(22.))
                        .justify_center()
                        .flex_shrink_0()
                        .child(art::icon(icon_id, size - 1., color)),
                )
                .child(
                    div()
                        .text_size(px(11.5))
                        .line_height(px(14.))
                        .text_color(rgb(if active { FG } else { PEARL }))
                        .font_weight(if active {
                            FontWeight::SEMIBOLD
                        } else {
                            FontWeight::MEDIUM
                        })
                        .whitespace_nowrap()
                        .child(label),
                )
        };
        interactive(d, id, label, Role::Tab, false)
            .aria_selected(active)
            .when(!self.rail_wide, |s| s.tooltip(tooltip_text(label)))
            .when(!active, |s| s.hover(|h| h.bg(rgb(PANEL_HI))))
            .active(|s| s.bg(rgb(PANEL_ACTIVE)))
            .on_click(cx.listener(move |ui, _, _, cx| {
                if target_page == 6 {
                    ui.go_settings(6, target_sub);
                } else {
                    ui.go(target_page);
                }
                cx.notify()
            }))
    }

    #[allow(clippy::too_many_arguments)]
    fn rail_icon_btn(
        &self,
        id: &'static str,
        icon_id: usize,
        icon_color: u32,
        label: &'static str,
        compact_label: &'static str,
        active: bool,
        badge: bool,
        cx: &Context<Self>,
        action: impl Fn(&mut Ui, &mut Context<Ui>) + 'static,
    ) -> Stateful<Div> {
        let fg = if active { LAVENDER } else { icon_color };
        let text_col = if active { FG } else { PEARL };
        let d = if self.rail_wide {
            row()
                .relative()
                .h(px(38.))
                .w(px(192.))
                .px_3()
                .gap_3()
                .rounded(px(13.))
                .when(active, |s| s.bg(rgb(PANEL_HI)))
                .child(
                    row()
                        .size(px(24.))
                        .justify_center()
                        .flex_shrink_0()
                        .child(art::icon(icon_id, 18., fg)),
                )
                .child(
                    text(label, 13., if active { FG } else { MUTED }).font_weight(if active {
                        FontWeight::SEMIBOLD
                    } else {
                        FontWeight::NORMAL
                    }),
                )
        } else {
            col()
                .relative()
                .w(px(72.))
                .min_h(px(44.))
                .py(px(4.))
                .items_center()
                .justify_center()
                .gap(px(2.))
                .rounded(px(12.))
                .when(active, |s| s.bg(rgb(PANEL_HI)))
                .child(
                    row()
                        .size(px(20.))
                        .justify_center()
                        .flex_shrink_0()
                        .child(art::icon(icon_id, 16.5, fg)),
                )
                .child(
                    div()
                        .text_size(px(11.))
                        .line_height(px(13.))
                        .text_color(rgb(text_col))
                        .font_weight(if active {
                            FontWeight::SEMIBOLD
                        } else {
                            FontWeight::MEDIUM
                        })
                        .whitespace_nowrap()
                        .child(compact_label),
                )
        }
        .when(badge, |r| {
            r.child(
                div()
                    .absolute()
                    .top(px(4.))
                    .right(px(6.))
                    .size(px(6.))
                    .rounded_full()
                    .bg(rgb(CORAL)),
            )
        });
        interactive(d, id, label, Role::Button, false)
            .tooltip(tooltip_text(if id == "rail-size" {
                format!("{label}  ·  Ctrl+B")
            } else {
                label.to_string()
            }))
            .hover(|s| s.bg(rgb(PANEL_HI)))
            .on_click(cx.listener(move |ui, _, _, cx| {
                action(ui, cx);
                cx.notify()
            }))
    }

    fn sidebar(&self, cx: &Context<Self>) -> Div {
        let preview_connected = matches!(
            self.preview_scene.as_deref(),
            Some("connected" | "direct" | "full")
        );
        let preview_connecting = self.preview_scene.as_deref() == Some("connecting");
        let preview_alert = self.preview_scene.as_deref() == Some("alert");
        let is_online = self.online() || preview_connected;
        let is_conn = self.is_connecting() || preview_connecting;
        let rollback = self.status.as_ref().is_some_and(|s| s.rollback_pending) || preview_alert;
        let has_alert = self.has_floating_alert() && !rollback;
        let wfp_active = self.status.as_ref().is_some_and(|s| {
            matches!(
                s.protection,
                ProtectionState::Dynamic | ProtectionState::Persistent
            )
        });

        let (dot_col, dot_label, dot_short) = if rollback {
            (
                CORAL,
                self.t("Восстановить сеть", "Recovery needed"),
                self.t("Откат", "Fix"),
            )
        } else if is_online && self.active_route_mode() == RouteMode::Direct {
            (
                WARM,
                self.t("Без VPN", "Bypass VPN"),
                self.t("Прямо", "Direct"),
            )
        } else if is_online {
            (
                GREEN,
                self.t("Туннель подключён", "Tunnel connected"),
                self.t("Вкл", "On"),
            )
        } else if is_conn {
            (
                WARM,
                self.t("Подключение…", "Connecting…"),
                self.t("Связь…", "Sync…"),
            )
        } else if self.scm.is_some_and(|s| s.stopped) {
            (
                WARM,
                self.t("Служба остановлена", "Service stopped"),
                self.t("Стоп", "Stop"),
            )
        } else if self.status.is_none() && self.plan.profile == 0 {
            (
                MUTED,
                self.t("Нет профиля", "No profile"),
                self.t("Профиль", "Setup"),
            )
        } else if self.status.is_none() {
            (
                MUTED,
                self.t("Нет связи со службой", "Service unavailable"),
                self.t("Офлайн", "Offline"),
            )
        } else if !self
            .status
            .as_ref()
            .is_some_and(|s| s.network == NetworkState::Disconnected)
        {
            (
                WARM,
                self.t("Проверьте сеть", "Check network"),
                self.t("Сеть", "Check"),
            )
        } else {
            (
                MUTED,
                self.t("Туннель отключён", "Disconnected"),
                self.t("Выкл", "Off"),
            )
        };

        let shield_col = if rollback {
            CORAL
        } else if wfp_active {
            GREEN
        } else {
            MUTED
        };

        let status_dot = interactive(
            if self.rail_wide {
                row()
                    .min_h(px(34.))
                    .w(px(192.))
                    .px(px(10.))
                    .py(px(6.))
                    .gap(px(8.))
                    .rounded_full()
                    .child(
                        div()
                            .size(px(8.))
                            .rounded_full()
                            .bg(rgb(dot_col))
                            .flex_shrink_0(),
                    )
                    .child(
                        div()
                            .min_w_0()
                            .flex_1()
                            .text_size(rems(13. / 16.))
                            .line_height(rems(17. / 16.))
                            .text_color(rgb(PEARL))
                            .child(dot_label),
                    )
            } else {
                row()
                    .justify_center()
                    .items_center()
                    .h(px(30.))
                    .w(px(72.))
                    .px(px(6.))
                    .gap(px(5.))
                    .rounded_full()
                    .child(
                        div()
                            .size(px(7.))
                            .rounded_full()
                            .bg(rgb(dot_col))
                            .flex_shrink_0(),
                    )
                    .child(
                        div()
                            .text_size(px(11.))
                            .line_height(px(13.))
                            .text_color(rgb(PEARL))
                            .font_weight(FontWeight::MEDIUM)
                            .whitespace_nowrap()
                            .child(dot_short),
                    )
            },
            "rail-status-dot",
            dot_label,
            Role::Button,
            false,
        )
        .tooltip(tooltip_text(format!(
            "{}  ·  {}",
            self.service_label(),
            dot_label
        )))
        .hover(|s| s.bg(rgb(0x121216)))
        .on_click(cx.listener(|ui, _, _, cx| {
            ui.go(1);
            cx.notify()
        }));

        let rail_step = if self.rail_wide { 52. } else { 58. };
        let on_diag = self.page == 7;
        let on_shield = self.page == 6 && self.settings_sub == 3;

        col()
            .w(px(if self.rail_wide { 216. } else { 84. }))
            .h_full()
            .flex_shrink_0()
            .items_center()
            .bg(rgb(RAIL_BG))
            .pt(px(12.))
            .pb_3()
            .child(
                col()
                    .items_center()
                    .gap(px(if self.rail_wide { 8. } else { 6. }))
                    .relative()
                    .child(
                        div()
                            .absolute()
                            .left_0()
                            .top(px(rail_step * self.rail_pos.value(self.now)))
                            .w(px(if self.rail_wide { 192. } else { 72. }))
                            .h(px(if self.rail_wide { 44. } else { 52. }))
                            .rounded(px(if self.rail_wide { 15. } else { 13. }))
                            .bg(rgb(SELECTED)),
                    )
                    .child(self.rail_tab(
                        "nav-home",
                        33,
                        self.t("Главная", "Home"),
                        self.page == 1,
                        1,
                        0,
                        cx,
                    ))
                    .child(self.rail_tab(
                        "nav-services",
                        34,
                        self.t("Маршруты", "Routes"),
                        self.page == 2,
                        2,
                        0,
                        cx,
                    ))
                    .child(self.rail_tab(
                        "nav-flows",
                        5,
                        self.t("Активность", "Activity"),
                        matches!(self.page, 4 | 5),
                        5,
                        0,
                        cx,
                    ))
                    .child(self.rail_tab(
                        "nav-settings",
                        6,
                        self.t("Настройки", "Settings"),
                        matches!(self.page, 3 | 6 | 7),
                        6,
                        0,
                        cx,
                    )),
            )
            .child(div().flex_1())
            .child(
                col()
                    .items_center()
                    .gap(px(if self.rail_wide { 6. } else { 4. }))
                    .when(self.rail_toggle, |s| {
                        s.child(self.rail_icon_btn(
                            "rail-size",
                            49,
                            MUTED,
                            if self.rail_wide {
                                self.t("Свернуть", "Collapse")
                            } else {
                                self.t("Развернуть", "Expand")
                            },
                            self.t("Шире", "Expand"),
                            false,
                            false,
                            cx,
                            |ui, _| ui.rail_open = Some(!ui.rail_wide),
                        ))
                    })
                    .child(self.rail_icon_btn(
                        "rail-help",
                        40,
                        MUTED,
                        self.t("Диагностика", "Diagnostics"),
                        self.t("Диагн.", "Diag."),
                        on_diag,
                        has_alert,
                        cx,
                        |ui, _| {
                            ui.alert_dismissed = false;
                            ui.go(7);
                        },
                    ))
                    .child(self.rail_icon_btn(
                        "rail-shield",
                        8,
                        shield_col,
                        self.t("Защита", "Protection"),
                        self.t("Защита", "Shield"),
                        on_shield,
                        rollback,
                        cx,
                        move |ui, _| {
                            if rollback {
                                ui.go(7)
                            } else {
                                ui.go_settings(6, 3)
                            }
                        },
                    ))
                    .child(
                        div()
                            .w(px(if self.rail_wide { 168. } else { 52. }))
                            .h(px(1.))
                            .bg(rgb(LINE)),
                    )
                    .child(status_dot),
            )
    }

    pub(crate) fn has_service_update(&self) -> bool {
        !self.readonly
            && self
                .scm
                .as_ref()
                .is_some_and(|s| s.installed && s.binary_outdated)
    }

    fn service_update_banner(&self, cx: &Context<Self>) -> Option<Div> {
        if !self.has_service_update() {
            return None;
        }
        let banner_text = self.t(
            "Доступно обновление службы · Обновить",
            "Service update available · Update",
        );
        Some(
            row()
                .w_full()
                .h(px(38.))
                .px_4()
                .justify_center()
                .flex_shrink_0()
                .bg(rgb(PANEL))
                .border_b_1()
                .border_color(rgb(LINE))
                .child(
                    interactive(
                        row()
                            .gap_2()
                            .h(px(28.))
                            .px_3()
                            .rounded_full()
                            .bg(rgb(PANEL_HI))
                            .border_1()
                            .border_color(rgb(BORDER_CTRL)),
                        "service-update-banner-btn",
                        banner_text,
                        Role::Button,
                        false,
                    )
                    .hover(|s| s.bg(rgb(PANEL_ACTIVE)).border_color(rgb(CYAN)))
                    .active(|s| s.bg(rgb(0x282830)))
                    .child(art::icon(30, 12.5, CYAN))
                    .child(
                        text(banner_text, 12., FG)
                            .font_weight(FontWeight::MEDIUM)
                            .whitespace_nowrap(),
                    )
                    .on_click(cx.listener(|ui, _, _, cx| {
                        if ui.plan.profile == 0
                            && let Some(&first_id) = ui.ids.first()
                        {
                            ui.plan.profile = first_id;
                            ui.load();
                        }
                        if ui.plan.profile == 0 {
                            ui.go(3);
                            cx.notify();
                            return;
                        }
                        if setup::save(&ui.plan).is_err() {
                            ui.fail();
                            cx.notify();
                            return;
                        }
                        ui.send(Job::Admin("install"));
                        cx.notify();
                    })),
                ),
        )
    }

    fn subscription_refresh_banner(&self, cx: &Context<Self>) -> Option<Div> {
        if self.readonly
            || !self.online()
            || self.pending_reconnect.is_some()
            || self.has_service_update()
            || !self.details().is_some_and(|d| d.refresh_pending_reconnect)
        {
            return None;
        }
        let banner_text = self.t(
            "Подписка обновлена · Применить",
            "Subscription updated · Apply now",
        );
        Some(
            row()
                .w_full()
                .h(px(38.))
                .px_4()
                .justify_center()
                .flex_shrink_0()
                .bg(rgb(PANEL))
                .border_b_1()
                .border_color(rgb(LINE))
                .child(
                    interactive(
                        row()
                            .gap_2()
                            .h(px(28.))
                            .px_3()
                            .rounded_full()
                            .border_1()
                            .border_color(rgb(BORDER_CTRL)),
                        "sub-refresh-apply-banner-btn",
                        banner_text,
                        Role::Button,
                        false,
                    )
                    .hover(|s| s.bg(rgb(PANEL_HI)).border_color(rgb(GREEN)))
                    .active(|s| s.bg(rgb(PANEL_ACTIVE)))
                    .child(div().size(px(6.)).rounded_full().bg(rgb(GREEN)))
                    .child(
                        text(banner_text, 12., FG)
                            .font_weight(FontWeight::MEDIUM)
                            .whitespace_nowrap(),
                    )
                    .on_click(cx.listener(|ui, _, _, cx| {
                        ui.apply_pending_subscription_refresh();
                        cx.notify();
                    })),
                ),
        )
    }

    pub(crate) fn has_floating_alert(&self) -> bool {
        if self.alert_dismissed {
            return false;
        }
        if self.preview_scene.as_deref() == Some("alert") {
            return true;
        }
        if self.status.as_ref().is_some_and(|s| s.rollback_pending) {
            return true;
        }
        let wininet_missing = self.online()
            && self.details().is_some_and(|d| d.backend == "system_proxy")
            && !self.proxy;
        let dns_unimported = self.online() && self.details().is_some_and(|d| !d.import_dns);
        wininet_missing || dns_unimported
    }

    /// Clean dismissible Apple Pro alert card pinned top-right only when a real issue exists.
    fn floating_alert_toast(&self, cx: &Context<Self>) -> Option<Div> {
        if !self.has_floating_alert() {
            return None;
        }
        let rollback = self.status.as_ref().is_some_and(|s| s.rollback_pending)
            || self.preview_scene.as_deref() == Some("alert");
        // Home already renders a dedicated recovery hero when rollback is pending;
        // avoid a second competing CTA on the exact same screen.
        if rollback && self.page == 1 && self.preview_scene.as_deref() != Some("alert") {
            return None;
        }
        let wininet_missing = self.online()
            && self.details().is_some_and(|d| d.backend == "system_proxy")
            && !self.proxy;

        let (title, cta_label, fix_action): (&str, &str, usize) = if rollback {
            (
                self.t("Откат сети не завершён", "Network rollback pending"),
                self.t("Восстановить", "Recover"),
                1,
            )
        } else if wininet_missing {
            (
                self.t("Прокси Windows не подтверждён", "Windows proxy unconfirmed"),
                self.t("Включить", "Enable"),
                2,
            )
        } else {
            (
                self.t(
                    "Проверьте «Безопасный DNS» браузера",
                    "Check browser Secure DNS",
                ),
                self.t("Настроить", "Configure"),
                3,
            )
        };

        let top_offset = if self.has_service_update() { 50. } else { 14. };
        let is_critical = rollback || wininet_missing;
        let (toast_bg, toast_border, icon_col) = if is_critical {
            (DANGER_BG, DANGER_BORDER, CORAL)
        } else {
            (WARN_BG, WARN_BORDER, WARM)
        };

        Some(
            row()
                .absolute()
                .top(px(top_offset))
                .right(px(18.))
                .h(px(38.))
                .pl(px(12.))
                .pr(px(8.))
                .gap(px(10.))
                .rounded_full()
                .bg(rgb(toast_bg))
                .border(px(1.25))
                .border_color(rgb(toast_border))
                .child(art::icon(if is_critical { 31 } else { 19 }, 14., icon_col))
                .child(
                    text(title, 12., FG)
                        .font_weight(FontWeight::MEDIUM)
                        .whitespace_nowrap(),
                )
                .child(
                    interactive(
                        row()
                            .h(px(24.))
                            .px(px(10.))
                            .rounded_full()
                            .bg(rgb(PANEL_ACTIVE))
                            .border_1()
                            .border_color(rgb(toast_border)),
                        "white-toast-action",
                        cta_label,
                        Role::Button,
                        false,
                    )
                    .hover(|s| s.bg(rgb(0x2c2c35)))
                    .child(
                        text(cta_label, 11.5, FG)
                            .font_weight(FontWeight::MEDIUM)
                            .whitespace_nowrap(),
                    )
                    .on_click(cx.listener(move |ui, _, _, cx| {
                        match fix_action {
                            1 => ui.go(7),
                            2 => ui.send(Job::Lease),
                            _ => ui.go_settings(6, 1),
                        }
                        cx.notify()
                    })),
                )
                .child(
                    interactive(
                        row()
                            .justify_center()
                            .size(px(22.))
                            .rounded_full()
                            .flex_shrink_0(),
                        "white-toast-close",
                        self.t("Скрыть уведомление", "Dismiss alert"),
                        Role::Button,
                        true,
                    )
                    .hover(|s| s.bg(rgb(0xe5e5ea)))
                    .child(art::icon(26, 9.5, 0x3a3a42))
                    .on_click(cx.listener(|ui, _, _, cx| {
                        ui.alert_dismissed = true;
                        cx.notify()
                    })),
                ),
        )
    }

    /// Shared search predicate for pointer and keyboard selection.
    fn server_matches(s: &ServerOption, q: &str) -> bool {
        q.is_empty()
            || [
                s.display_name.as_str(),
                s.member.as_str(),
                s.country.as_deref().unwrap_or_default(),
            ]
            .iter()
            .any(|name| name.to_lowercase().contains(q))
    }
    pub(super) fn navigate_servers(&mut self, key: &str) {
        let Some(target) = self.server_modal.clone() else {
            return;
        };
        let q = self.server_modal_search.text.trim().to_lowercase();
        let list: Vec<_> = self
            .picker_servers()
            .into_iter()
            .filter(|s| Self::server_matches(s, &q))
            .collect();
        if list.is_empty() {
            return;
        }
        let current = list
            .iter()
            .position(|s| Some(&s.member) == self.server_cursor.as_ref());
        if key == "enter" {
            if let Some(i) = current.or_else(|| (!q.is_empty() && list.len() == 1).then_some(0)) {
                self.apply_server_modal_choice(&target, Some(list[i].member.clone()));
            }
            return;
        }
        let last = list.len() - 1;
        let i = if key == "up" {
            current.map_or(last, |i| i.saturating_sub(1))
        } else {
            current.map_or(0, |i| (i + 1).min(last))
        };
        self.server_cursor = Some(list[i].member.clone());
        let offset = if matches!(target, ServerModalTarget::FullMode) {
            0
        } else {
            4
        };
        self.server_scroll.set_offset(point(
            px(0.),
            px(-64. * (i + offset).saturating_sub(2) as f32),
        ));
    }
    fn server_picker_modal(&self, w: &Window, cx: &Context<Self>) -> Option<Stateful<Div>> {
        let target = self.server_modal.clone()?;
        let servers = self.picker_servers();
        let query = self.server_modal_search.text.trim().to_lowercase();

        let (modal_title, current_choice, allow_direct) = match &target {
            ServerModalTarget::FullMode => (
                self.t("Выбор сервера", "Select server").to_owned(),
                self.plan.full_server.clone(),
                false,
            ),
            ServerModalTarget::Service(svc_id) => {
                let svc_name = services::find_service(&self.plan, svc_id)
                    .map(|s| s.name)
                    .unwrap_or_else(|| svc_id.clone());
                let cur = self.plan.service_routes.get(svc_id).cloned();
                let title = if self.en {
                    format!("Route for {svc_name}")
                } else {
                    format!("Маршрут для {svc_name}")
                };
                (title, cur, true)
            }
            ServerModalTarget::App(app_id) => {
                let friendly = app_icons::friendly_app_title(app_id, self.en);
                let cur = self
                    .plan
                    .app_rules
                    .iter()
                    .find(|r| r.app.eq_ignore_ascii_case(app_id))
                    .map(|r| r.target.clone());
                let title = if self.en {
                    format!("Route for {friendly}")
                } else {
                    format!("Маршрут для {friendly}")
                };
                (title, cur, true)
            }
        };

        Some(self.build_server_modal_shell(
            modal_title,
            target,
            current_choice,
            allow_direct,
            servers,
            &query,
            w,
            cx,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn build_server_modal_shell(
        &self,
        title: String,
        target: ServerModalTarget,
        current_choice: Option<String>,
        allow_direct: bool,
        servers: Vec<ServerOption>,
        query: &str,
        w: &Window,
        cx: &Context<Self>,
    ) -> Stateful<Div> {
        let mut rows = col().gap_2().w_full();

        if allow_direct {
            let is_subscription =
                matches!(target, ServerModalTarget::Service(_)) && current_choice.is_none();
            let is_auto = current_choice
                .as_deref()
                .is_some_and(|v| v.eq_ignore_ascii_case("AUTO") || v.eq_ignore_ascii_case("PROXY"));
            let is_direct = current_choice
                .as_deref()
                .is_some_and(|v| v.eq_ignore_ascii_case("DIRECT"));
            let is_reject = current_choice
                .as_deref()
                .is_some_and(|v| v.eq_ignore_ascii_case("REJECT"));

            {
                let target_sub = target.clone();
                let reset_label = match &target {
                    ServerModalTarget::Service(id) if id.starts_with("custom_") => {
                        self.t("Удалить сайт", "Remove site")
                    }
                    ServerModalTarget::Service(_) => {
                        self.t("По подписке (сбросить)", "Follow subscription")
                    }
                    ServerModalTarget::App(_) => self.t("Удалить правило", "Remove rule"),
                    ServerModalTarget::FullMode => "",
                };
                if !reset_label.is_empty() {
                    rows = rows.child(self.server_modal_row(
                        "modal-srv-subscription",
                        None,
                        reset_label.to_owned(),
                        None,
                        None,
                        is_subscription,
                        false,
                        false,
                        None,
                        cx,
                        move |ui| ui.apply_server_modal_choice(&target_sub, None),
                    ));
                }
            }

            let target_auto = target.clone();
            let target_dir = target.clone();
            let target_rej = target.clone();

            rows = rows
                .child(self.server_modal_row(
                    "modal-srv-auto",
                    None,
                    self.t("Через VPN", "Via VPN").to_owned(),
                    None,
                    None,
                    is_auto,
                    false,
                    false,
                    None,
                    cx,
                    move |ui| ui.apply_server_modal_choice(&target_auto, Some("AUTO".into())),
                ))
                .child(self.server_modal_row(
                    "modal-srv-direct",
                    None,
                    self.t("Напрямую", "Direct").to_owned(),
                    None,
                    None,
                    is_direct,
                    false,
                    false,
                    None,
                    cx,
                    move |ui| ui.apply_server_modal_choice(&target_dir, Some("DIRECT".into())),
                ))
                .child(self.server_modal_row(
                    "modal-srv-reject",
                    None,
                    self.t("Блокировать", "Block").to_owned(),
                    None,
                    None,
                    is_reject,
                    false,
                    false,
                    None,
                    cx,
                    move |ui| ui.apply_server_modal_choice(&target_rej, Some("REJECT".into())),
                ));
        }

        let any_selected = servers.iter().any(|s| s.selected);
        let mut shown = 0usize;
        for (idx, srv) in servers.iter().enumerate() {
            if !Self::server_matches(srv, query) {
                continue;
            }
            let active = current_choice.as_deref() == Some(srv.member.as_str())
                || (current_choice.is_none()
                    && !allow_direct
                    && (srv.selected || (!any_selected && srv.recommended)));
            let target_cl = target.clone();
            let member_cl = srv.member.clone();
            let favorite = self.favorites.contains(&srv.member);
            let pin = srv.member.clone();
            let subtitle = crate::dashboard::distinct_node_label(&srv.display_name, &srv.member)
                .or_else(|| {
                    srv.country
                        .as_ref()
                        .filter(|c| c.to_lowercase() != srv.display_name.to_lowercase())
                        .cloned()
                });
            let cursor_active = self.server_cursor.as_deref() == Some(&srv.member);
            rows = rows.child(
                self.server_modal_row(
                    ("modal-srv", idx),
                    srv.iso.as_deref(),
                    srv.display_name.clone(),
                    subtitle,
                    srv.delay_ms,
                    active,
                    srv.recommended,
                    true,
                    Some((idx, favorite, pin)),
                    cx,
                    move |ui| ui.apply_server_modal_choice(&target_cl, Some(member_cl.clone())),
                )
                .when(cursor_active, |r| r.border_color(rgb(LAVENDER))),
            );
            shown += 1;
        }

        if shown == 0 && (!allow_direct || !query.is_empty()) {
            rows = rows.child(
                col()
                    .items_center()
                    .py_6()
                    .gap_2()
                    .child(text(
                        self.t("Серверы не найдены", "No servers found"),
                        14.,
                        FG,
                    ))
                    .child(caption(if query.is_empty() {
                        self.t(
                            "Добавьте профиль в настройках.",
                            "Add a profile in Settings.",
                        )
                    } else {
                        self.t(
                            "Попробуйте другое название или страну.",
                            "Try a different name or country.",
                        )
                    })),
            );
        }

        let reset_target = target.clone();
        let modal_card = col()
            .id("server-picker-modal")
            .track_focus(&self.modal_focus)
            .tab_stop(false)
            .w(px(520.))
            .max_h(px(540.))
            .rounded(px(20.))
            .bg(rgb(PANEL))
            .border(px(1.25))
            .border_color(rgb(BORDER_CTRL))
            .p_5()
            .gap_4()
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .child(
                split()
                    .child(text(title, 17., FG).font_weight(FontWeight::SEMIBOLD))
                    .child(
                        interactive(
                            row()
                                .justify_center()
                                .size(px(34.))
                                .rounded_full()
                                .bg(rgb(PANEL_HI)),
                            "modal-close",
                            self.t("Закрыть окно", "Close modal"),
                            Role::Button,
                            false,
                        )
                        .hover(|s| s.bg(rgb(PANEL_ACTIVE)))
                        .child(art::icon(26, 11., PEARL))
                        .on_click(cx.listener(|ui, _, _, cx| {
                            ui.server_modal = None;
                            ui.server_modal_search.clear();
                            cx.notify()
                        })),
                    ),
            )
            .child(div().w_full().child(input::render_input(
                &self.server_modal_search,
                "modal-server-search",
                self.t("Поиск по стране или городу…", "Search country or city…"),
                self.t("Поиск серверов", "Search servers"),
                self.t("Очистить", "Clear"),
                |ui, _| ui.server_modal_search.clear(),
                w,
                cx,
            )))
            .child(
                div()
                    .id("modal-server-list")
                    .flex_1()
                    .min_h(px(140.))
                    .max_h(px(292.))
                    .track_scroll(&self.server_scroll)
                    .overflow_y_scroll()
                    .child(rows),
            )
            .child(
                split()
                    .pt_3()
                    .border_t_1()
                    .border_color(rgb(LINE))
                    .when(allow_direct, |r| {
                        r.child(caption(
                            self.t("Выберите правило или сервер", "Choose a rule or server"),
                        ))
                    })
                    .when(!allow_direct, |r| {
                        r.child(
                            interactive(
                                row()
                                    .gap_2()
                                    .h(px(32.))
                                    .px_3()
                                    .rounded_full()
                                    .bg(rgb(PANEL_HI)),
                                "modal-reset",
                                self.t("По умолчанию", "Reset selection"),
                                Role::Button,
                                false,
                            )
                            .hover(|s| s.bg(rgb(PANEL_ACTIVE)))
                            .child(text(
                                self.t("Выбор по умолчанию", "Default selection"),
                                12.,
                                PEARL,
                            ))
                            .child(art::icon(43, 12.5, MUTED))
                            .on_click(cx.listener(
                                move |ui, _, _, cx| {
                                    ui.apply_server_modal_choice(&reset_target, None);
                                    cx.notify()
                                },
                            )),
                        )
                    })
                    .child(
                        interactive(
                            row()
                                .gap_1()
                                .h(px(32.))
                                .px_3()
                                .rounded_full()
                                .border_1()
                                .border_color(rgb(BORDER_CTRL)),
                            "modal-open-network",
                            self.t("Все группы подписки", "All subscription groups"),
                            Role::Button,
                            false,
                        )
                        .hover(|s| s.bg(rgb(PANEL_HI)).border_color(rgb(BORDER_CTRL_HOVER)))
                        .child(text(self.t("Все группы", "All groups"), 12., PEARL))
                        .child(art::icon(9, 11., MUTED))
                        .on_click(cx.listener(|ui, _, _, cx| {
                            ui.server_modal = None;
                            ui.server_modal_search.clear();
                            ui.go_routing(2);
                            cx.notify()
                        })),
                    ),
            );

        let enter_p = self.modal_enter.value(self.now).clamp(0., 1.);
        let scrim_alpha = 0.78 * enter_p;
        let offset_y = (1. - enter_p) * 32.;

        div()
            .id("server-modal-scrim")
            .absolute()
            .inset_0()
            .bg(catalog_art::hsla_from_rgb(0x000000, scrim_alpha))
            .flex()
            .items_center()
            .justify_center()
            .pt(px(offset_y))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|ui, _, _, cx| {
                    ui.server_modal = None;
                    ui.server_modal_search.clear();
                    cx.notify()
                }),
            )
            .child(modal_card.opacity(enter_p))
    }

    #[allow(clippy::too_many_arguments)]
    fn server_modal_row(
        &self,
        id: impl Into<ElementId>,
        iso: Option<&str>,
        title: String,
        subtitle: Option<String>,
        delay_ms: Option<u64>,
        active: bool,
        recommended: bool,
        allow_latency: bool,
        favorite_ctrl: Option<(usize, bool, String)>,
        cx: &Context<Self>,
        on_pick: impl Fn(&mut Ui) + 'static,
    ) -> Div {
        let ping_text = delay_ms.map(|ms| format!("{ms} {}", self.t("мс", "ms")));
        let ping_col = match delay_ms {
            Some(ms) if ms < 80 => GREEN,
            Some(ms) if ms < 180 => WARM,
            Some(_) => CORAL,
            None => MUTED,
        };
        let sub_line = match (subtitle, recommended && delay_ms.is_some()) {
            (Some(s), true) => Some(format!(
                "{s}  ·  {}",
                self.t("Минимальная задержка", "Lowest latency")
            )),
            (Some(s), false) => Some(s),
            (None, true) => Some(self.t("Минимальная задержка", "Lowest latency").to_owned()),
            (None, false) => None,
        };

        let pick_inner = split()
            .flex_1()
            .min_w_0()
            .min_h(px(54.))
            .pl_3()
            .pr(px(if favorite_ctrl.is_some() { 6. } else { 12. }))
            .py(px(8.))
            .gap_3()
            .rounded(px(11.))
            .child(
                row()
                    .gap_3()
                    .min_w_0()
                    .flex_1()
                    .child(if active {
                        art::icon(12, 15., FG).into_any_element()
                    } else {
                        div().size(px(15.)).flex_shrink_0().into_any_element()
                    })
                    .child(if let Some(code) = iso {
                        catalog_art::country_flag(code, 22., 15.).into_any_element()
                    } else {
                        art::icon(19, 16., MUTED).into_any_element()
                    })
                    .child(
                        col()
                            .min_w_0()
                            .flex_1()
                            .gap(px(2.))
                            .child(text(title.clone(), 14., FG).font_weight(FontWeight::MEDIUM))
                            .when_some(sub_line, |c, sub| c.child(text(sub, 12.5, MUTED))),
                    ),
            )
            .when(allow_latency, |r| {
                if let Some(pt) = ping_text {
                    r.child(
                        text(pt, 12.5, ping_col)
                            .font_family("Consolas")
                            .flex_shrink_0(),
                    )
                } else {
                    r.child(text("—", 12.5, MUTED).flex_shrink_0())
                }
            });

        let pick_btn = interactive(pick_inner, id, title, Role::Button, false)
            .hover(move |s| if active { s } else { s.bg(rgb(PANEL_ACTIVE)) })
            .on_click(cx.listener(move |ui, _, _, cx| {
                on_pick(ui);
                cx.notify()
            }));

        let mut card = row()
            .w_full()
            .flex_shrink_0()
            .gap_1()
            .pr(px(if favorite_ctrl.is_some() { 6. } else { 0. }))
            .rounded(px(12.))
            .bg(rgb(if active { SELECTED } else { PANEL_HI }))
            .border_1()
            .border_color(rgb(if active { LAVENDER } else { PANEL_HI }))
            .hover(move |s| s.border_color(rgb(if active { LAVENDER } else { BORDER_CTRL })))
            .child(pick_btn);

        if let Some((idx, favorite, pin)) = favorite_ctrl {
            card = card.child(
                interactive(
                    row()
                        .size(px(34.))
                        .justify_center()
                        .rounded_full()
                        .flex_shrink_0(),
                    ("favorite", idx),
                    if favorite {
                        self.t("Убрать из избранного", "Remove favorite")
                    } else {
                        self.t("В избранное", "Add favorite")
                    },
                    Role::Button,
                    false,
                )
                .hover(|s| s.bg(rgb(PANEL_ACTIVE)))
                .tooltip(tooltip_text(self.t(
                    "Избранные серверы в начале списка",
                    "Favorites appear first",
                )))
                .child(
                    text(
                        if favorite { "★" } else { "☆" },
                        18.,
                        if favorite { LAVENDER } else { MUTED },
                    )
                    .font_family("Segoe UI Symbol"),
                )
                .on_click(cx.listener(move |ui, _, _, cx| {
                    ui.toggle_favorite(&pin);
                    cx.notify()
                })),
            );
        }

        card
    }

    fn apply_server_modal_choice(&mut self, target: &ServerModalTarget, choice: Option<String>) {
        match target {
            ServerModalTarget::FullMode => {
                self.plan.full_server = choice.clone();
                if let Some(member) = choice
                    && let Some(srv) = self
                        .available_servers()
                        .into_iter()
                        .find(|s| s.member == member)
                {
                    self.plan
                        .choices
                        .insert(srv.group.clone(), srv.member.clone());
                    if self.status.is_some()
                        && !self.draft_groups
                        && !self.readonly
                        && !self.awg_profile
                    {
                        self.send(Job::Control(Control::SelectGroup {
                            group: srv.group,
                            member: srv.member,
                        }));
                    }
                }
                self.save();
            }
            ServerModalTarget::Service(svc_id) => {
                if let Some(target_val) = choice {
                    self.plan.service_routes.insert(svc_id.clone(), target_val);
                } else {
                    self.plan.service_routes.remove(svc_id);
                    if svc_id.starts_with("custom_") {
                        self.plan.custom_services.retain(|c| &c.id != svc_id);
                    }
                }
                self.sync_domain_rules();
            }
            ServerModalTarget::App(app_id) => {
                if let Some(target_val) = choice {
                    self.set_app_rule(app_id.clone(), target_val);
                } else {
                    self.remove_app_rule(app_id);
                }
            }
        }
        self.server_modal = None;
        self.server_modal_search.clear();
    }

    pub(super) fn service_label(&self) -> &'static str {
        if self.readonly && self.visible {
            self.t("Наблюдение", "Observer mode")
        } else if self.status.is_some() {
            self.t("Служба активна", "Service online")
        } else if self.visible {
            self.t("Только чтение", "Read only")
        } else if self.scm.is_some_and(|s| s.stopped) {
            self.t("Служба остановлена", "Service stopped")
        } else if self.scm.is_some() {
            self.t("Нет ответа службы", "No service response")
        } else {
            self.t("Нет службы", "No service")
        }
    }

    fn sync_toast_lifecycle(&mut self, cx: &mut Context<Self>) {
        if self.busy || self.message.is_empty() {
            if !self.busy {
                self.toast_timer_stamp = None;
            }
            return;
        }
        let stamp = self.feedback;
        if self.toast_timer_stamp == Some(stamp) {
            return;
        }
        self.toast_timer_stamp = Some(stamp);
        if !self.reduced {
            self.toast_enter = Slide::new(0.);
            self.toast_enter.target(1., 0.20, self.now);
        } else {
            self.toast_enter = Slide::new(1.);
        }
        // Keep synthetic preview scenes pinned so visual regression frames stay deterministic.
        if self.preview_scene.is_some() {
            return;
        }
        let ttl = if self.failed {
            std::time::Duration::from_secs(7)
        } else {
            std::time::Duration::from_millis(3500)
        };
        cx.spawn(async move |ui, cx| {
            cx.background_executor().timer(ttl).await;
            let _ = ui.update(cx, |ui, cx| {
                if !ui.busy && ui.toast_timer_stamp == Some(stamp) {
                    ui.message.clear();
                    ui.toast_timer_stamp = None;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn feedback(&self, cx: &Context<Self>) -> Div {
        let c = if self.failed { CORAL } else { GREEN };
        let bg = if self.failed { DANGER_BG } else { PANEL_HI };
        let border = if self.busy {
            BORDER_CTRL
        } else if self.failed {
            DANGER_BORDER
        } else {
            SUCCESS_BORDER
        };
        let enter = self.toast_enter.value(self.now);
        row()
            .relative()
            .overflow_hidden()
            .top(px(8. * (1. - enter)))
            .opacity(if self.busy { 1. } else { 0.35 + 0.65 * enter })
            .gap(px(9.))
            .max_w(px(360.))
            .min_w_0()
            .bg(rgb(bg))
            .border(px(1.25))
            .border_color(rgb(border))
            .rounded(px(13.))
            .pl(px(12.))
            .pr(px(if self.busy { 12. } else { 7. }))
            .min_h(px(40.))
            .py(px(7.))
            .when(self.busy && !self.reduced, |s| {
                s.child(art::signal(self.phase))
            })
            .when(!self.busy, |s| {
                s.child(art::icon(if self.failed { 31 } else { 12 }, 13.5, c))
            })
            .child(
                text(
                    if self.busy {
                        self.pending_label
                    } else {
                        &self.message
                    },
                    12.5,
                    FG,
                )
                .min_w_0()
                .flex_shrink_1(),
            )
            .when(!self.busy, |s| {
                s.child(
                    interactive(
                        row()
                            .justify_center()
                            .size(px(26.))
                            .flex_shrink_0()
                            .rounded_full()
                            .text_color(rgb(MUTED))
                            .text_size(px(13.)),
                        "toast-dismiss",
                        self.t("Закрыть уведомление", "Dismiss notification"),
                        Role::Button,
                        false,
                    )
                    .hover(|h| h.bg(rgb(PANEL_ACTIVE)).text_color(rgb(FG)))
                    .child("×")
                    .on_click(cx.listener(|ui, _, _, cx| {
                        ui.message.clear();
                        ui.toast_timer_stamp = None;
                        cx.notify()
                    })),
                )
            })
    }

    pub(super) fn scrollbar_overlay(&self) -> impl IntoElement {
        let scroll = self.scroll.clone();
        canvas(
            |_, _, _| (),
            move |b, _, w, _| {
                let max_y = f32::from(scroll.max_offset().y);
                if max_y <= 1.0 {
                    return;
                }
                let view_h = f32::from(b.size.height).max(1.0);
                let total_h = view_h + max_y;
                let thumb_h = ((view_h / total_h) * view_h).clamp(32.0, view_h);
                let progress = (-f32::from(scroll.offset().y) / max_y).clamp(0.0, 1.0);
                let pad = 4.0_f32;
                let usable_h = (view_h - pad * 2.0).max(thumb_h);
                let clamped_thumb = thumb_h.min(usable_h);
                let thumb_y = pad + progress * (usable_h - clamped_thumb);
                let quad = fill(
                    Bounds::new(
                        b.origin + point(px(1.0), px(thumb_y)),
                        size(px(4.0), px(clamped_thumb)),
                    ),
                    rgb(BORDER_CTRL),
                )
                .corner_radii(Corners::all(px(2.0)));
                w.paint_quad(quad);
            },
        )
        .absolute()
        .top_0()
        .bottom_0()
        .right(px(2.))
        .w(px(6.))
    }

    /// Clean Apple Pro sub-tabs for Flows (Активность | Трассировка) and Settings (Общие | Профили | Сеть и узлы | Диагностика).
    fn section_subtabs(&self, cx: &Context<Self>) -> Option<Div> {
        if matches!(self.page, 4 | 5) {
            let tabs = [
                (5usize, 0usize, self.t("Соединения", "Connections")),
                (4usize, 0usize, self.t("Проверка маршрута", "Route check")),
            ];
            let mut pill = row()
                .gap(px(2.))
                .h(px(40.))
                .p(px(3.))
                .rounded_full()
                .border(px(1.25))
                .border_color(rgb(LINE));
            for (idx, (p, sub, label)) in tabs.into_iter().enumerate() {
                let active = self.page == p;
                pill = pill.child(
                    interactive(
                        row()
                            .justify_center()
                            .h(px(32.))
                            .px_4()
                            .rounded_full()
                            .when(active, |s| s.bg(rgb(SELECTED))),
                        ("insp-tab", idx),
                        label,
                        Role::Tab,
                        false,
                    )
                    .aria_selected(active)
                    .hover(move |s| if active { s } else { s.bg(rgb(PANEL_HI)) })
                    .child(
                        text(label, 12., if active { FG } else { MUTED }).font_weight(if active {
                            FontWeight::SEMIBOLD
                        } else {
                            FontWeight::MEDIUM
                        }),
                    )
                    .on_click(cx.listener(move |ui, _, _, cx| {
                        ui.go_settings(p, sub);
                        cx.notify()
                    })),
                );
            }
            return Some(row().w_full().pb_5().child(pill));
        }

        if matches!(self.page, 3 | 6 | 7) {
            let tabs: [(usize, usize, &str); 6] = [
                (6, 0, self.t("Общие", "General")),
                (6, 2, self.t("Внешний вид", "Appearance")),
                (3, 0, self.t("Профили", "Profiles")),
                (6, 1, self.t("Сеть", "Network")),
                (6, 3, self.t("Защита", "Protection")),
                (7, 0, self.t("Диагностика", "Diagnostics")),
            ];
            let mut pill = row()
                .gap(px(2.))
                .h(px(40.))
                .p(px(3.))
                .rounded_full()
                .border(px(1.25))
                .border_color(rgb(LINE));
            for (idx, (p, sub, label)) in tabs.into_iter().enumerate() {
                let active = self.page == p
                    && (p != 6 || self.settings_sub == sub || (self.settings_sub == 4 && sub == 0));
                pill = pill.child(
                    interactive(
                        row()
                            .justify_center()
                            .h(px(32.))
                            .px(px(11.))
                            .rounded_full()
                            .when(active, |s| s.bg(rgb(SELECTED))),
                        ("settings-subtab", idx),
                        label,
                        Role::Tab,
                        false,
                    )
                    .aria_selected(active)
                    .hover(move |s| if active { s } else { s.bg(rgb(PANEL_HI)) })
                    .child(
                        text(label, 12., if active { FG } else { MUTED }).font_weight(if active {
                            FontWeight::SEMIBOLD
                        } else {
                            FontWeight::MEDIUM
                        }),
                    )
                    .on_click(cx.listener(move |ui, _, _, cx| {
                        ui.go_settings(p, sub);
                        cx.notify()
                    })),
                );
            }
            return Some(row().w_full().pb_5().child(pill));
        }

        None
    }
}

impl Render for Ui {
    fn render(&mut self, w: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        w.set_rem_size(px(if self.larger_text { 17.5 } else { 16. }));
        site_icons::set_window_scale_factor(w.scale_factor());
        self.now = Instant::now();
        let moving = w.is_visible() && w.is_window_active() && !self.reduced;

        let mode_target = if self.details().is_some_and(|d| d.can_switch_mode) || self.online() {
            self.details()
                .is_some_and(|d| matches!(d.backend.as_str(), "wintun" | "awg"))
        } else {
            self.plan.tun
        };
        self.mode_pos
            .target(mode_target as u8 as f32, 0.19, self.now);
        let route_target = self.details().map_or(0, |d| d.route_mode as u8) as f32;
        self.route_pos.target(route_target, 0.19, self.now);
        let canvas_mode_target = self.active_route_mode() as u8 as f32;
        self.canvas_mode_pos
            .target(canvas_mode_target, 0.26, self.now);
        self.filter_pos.target(self.filter as f32, 0.19, self.now);

        self.rail_pos.target(self.rail_index(), 0.24, self.now);
        self.sync_toast_lifecycle(cx);
        let mut animate = false;
        for slide in [
            &mut self.rail_pos,
            &mut self.mode_pos,
            &mut self.route_pos,
            &mut self.canvas_mode_pos,
            &mut self.filter_pos,
            &mut self.modal_enter,
            &mut self.page_enter,
            &mut self.toast_enter,
            &mut self.update_view.enter,
        ] {
            animate |= slide.step(self.now, moving);
        }
        for slide in self.toggle_slides.values_mut() {
            animate |= slide.step(self.now, moving);
        }
        let pulse_active = if let Some(started) = self.connect_pulse {
            if moving && self.now.saturating_duration_since(started).as_secs_f32() < 0.28 {
                true
            } else {
                self.connect_pulse = None;
                false
            }
        } else {
            false
        };
        let connecting_halo = moving
            && self.page == 1
            && (self.is_connecting() || self.preview_scene.as_deref() == Some("connecting"));
        self.phase = if moving {
            self.started_at.elapsed().as_secs_f32()
        } else {
            0.35
        };
        if moving && (animate || self.busy || pulse_active || connecting_halo) {
            w.request_animation_frame();
        }
        let picking = self.server_modal.is_some();
        if picking && !self.was_picking {
            self.modal_return = w.focused(cx);
            self.server_modal_search.focus.focus(w, cx);
        } else if !picking && self.was_picking {
            self.modal_return
                .take()
                .unwrap_or_else(|| self.focus.clone())
                .focus(w, cx);
        }
        self.was_picking = picking;
        if w.focused(cx).is_none() {
            self.focus.focus(w, cx);
        }

        let width = f32::from(w.viewport_size().width);
        self.compact = f32::from(w.viewport_size().height) < 700.;
        self.rail_toggle = width >= 880.;
        self.rail_wide = self.rail_toggle && self.rail_open.unwrap_or(width >= 980.);
        let narrow = width < if self.rail_wide { 1096. } else { 960. };

        let is_home = self.page == 1;
        let is_services = self.page == 2;

        let stage_body: AnyElement = if is_home {
            self.home_stage(w, cx).into_any_element()
        } else if is_services {
            self.services_page(w, narrow, cx).into_any_element()
        } else {
            let inner = match self.page {
                3 => self.profiles(cx),
                4 => self.routing(w, narrow, cx),
                5 => self.connections(w, cx),
                6 => self.settings(w, cx),
                _ => self.diagnostics(cx),
            };
            div()
                .relative()
                .flex_1()
                .min_h_0()
                .w_full()
                .child(
                    div()
                        .id(("page", self.page * 10 + self.settings_sub))
                        .size_full()
                        .overflow_y_scroll()
                        .track_scroll(&self.scroll)
                        .child(
                            col()
                                .max_w(px(if matches!(self.page, 4 | 5) {
                                    1000.
                                } else {
                                    PAGE_WIDTH
                                }))
                                .w_full()
                                .mx_auto()
                                .px(px(if narrow { 20. } else { 32. }))
                                .py(px(22.))
                                .child(
                                    page_title(if matches!(self.page, 4 | 5) {
                                        self.t("Активность", "Activity")
                                    } else {
                                        self.t("Настройки", "Settings")
                                    })
                                    .mb_4(),
                                )
                                .when_some(self.section_subtabs(cx), |c, tabs| c.child(tabs))
                                .child(inner),
                        ),
                )
                .child(self.scrollbar_overlay())
                .into_any_element()
        };

        let show_feedback = (self.busy || !self.message.is_empty())
            && !(self.busy && self.page == 1 && self.showing_guide());
        let update_toast = self.floating_update_toast(cx);
        let has_bottom_toasts = show_feedback || update_toast.is_some();

        let stage = col()
            .relative()
            .flex_1()
            .min_w_0()
            .h_full()
            .bg(rgb(self.canvas_color()))
            .rounded_tl(px(20.))
            .border_t(px(1.25))
            .border_l(px(1.25))
            .border_color(rgb(LINE))
            .overflow_hidden()
            .when_some(self.service_update_banner(cx), |s, banner| s.child(banner))
            .when_some(self.subscription_refresh_banner(cx), |s, banner| {
                s.child(banner)
            })
            .child(
                col()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .relative()
                    .top(px(9. * (1. - self.page_enter.value(self.now))))
                    .opacity(0.62 + 0.38 * self.page_enter.value(self.now))
                    .child(stage_body),
            )
            .when(has_bottom_toasts, |s| {
                s.child(
                    col()
                        .absolute()
                        .bottom(px(16.))
                        .right(px(18.))
                        .gap_2()
                        .items_end()
                        .max_w(px(360.))
                        .when_some(update_toast, |c, toast| c.child(toast))
                        .when(show_feedback, |c| c.child(self.feedback(cx))),
                )
            })
            .when_some(
                if is_home
                    && !self.status.as_ref().is_some_and(|s| s.rollback_pending)
                    && self.preview_scene.as_deref() != Some("alert")
                {
                    self.floating_alert_toast(cx)
                } else {
                    None
                },
                |s, toast| s.child(toast),
            );

        col()
            .relative()
            .size_full()
            .font_family(self.font)
            .font_weight(FontWeight::NORMAL)
            .track_focus(&self.focus)
            .tab_stop(false)
            .on_key_down(cx.listener(Self::keys))
            .bg(rgb(if self.oled { 0 } else { RAIL_BG }))
            .text_color(rgb(FG))
            .child(self.titlebar(w, cx))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_stretch()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .child(self.sidebar(cx))
                    .child(stage),
            )
            .when_some(self.server_picker_modal(w, cx), |root, modal| {
                root.child(modal)
            })
    }
}

#[cfg(test)]
mod tests {
    use super::{ServerOption, Ui};
    #[test]
    fn server_search_includes_country_city_and_original_label() {
        let s = ServerOption {
            group: "VPN".into(),
            member: "Node 17".into(),
            display_name: "Амстердам".into(),
            country: Some("Нидерланды".into()),
            iso: Some("NL".into()),
            delay_ms: None,
            selected: false,
            recommended: false,
        };
        for term in ["", "амстер", "нидер", "node 17"] {
            assert!(Ui::server_matches(&s, term));
        }
        assert!(!Ui::server_matches(&s, "германия"));
    }
}
