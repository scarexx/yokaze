use super::*;
use crate::app_icons;
use crate::routing_map::RouteOutcome;
use crate::services::{ServiceEntry, all_services};
use crate::site_icons;

fn list_group() -> Div {
    col()
        .w_full()
        .min_w_0()
        .bg(rgb(PANEL))
        .border(px(1.25))
        .border_color(rgb(LINE))
        .rounded(px(14.))
        .overflow_hidden()
}

fn should_prefetch_domain_favicon(domain: &str) -> bool {
    domain
        .rsplit_once('.')
        .is_some_and(|(stem, tld)| !stem.is_empty() && tld.len() >= 2)
}

impl Ui {
    /// Clean, human-crafted Routing screen (macOS System Settings / Linear craft):
    /// One flush 32px top bar, real Win32 `.exe` & brand SVG / live-fetched website icons,
    /// grouped list rows with a single right-aligned quiet route trigger, and zero AI card clutter.
    pub(super) fn services_page(&self, w: &Window, narrow: bool, cx: &Context<Self>) -> Div {
        let top_bar = self.routing_header_bar(w, narrow, cx);
        let pause_banner = self.route_mode_pause_banner(cx);

        let body = match self.routing_tab {
            0 => self.apps_routing_tab(cx),
            1 => self.sites_routing_tab(cx),
            _ => self.proxies(cx),
        };

        let content = col()
            .max_w(px(PAGE_WIDTH))
            .w_full()
            .mx_auto()
            .px(px(if narrow { 20. } else { 32. }))
            .pt(px(22.))
            .pb(px(28.))
            .gap(px(14.))
            .child(page_title(self.t("Маршруты", "Routing")))
            .child(top_bar)
            .when_some(pause_banner, |c, b| c.child(b))
            .child(body);

        div()
            .relative()
            .flex_1()
            .size_full()
            .min_h_0()
            .bg(rgb(self.canvas_color()))
            .child(
                div()
                    .id(("routing-clean-scroll", self.routing_tab))
                    .size_full()
                    .overflow_y_scroll()
                    .track_scroll(&self.scroll)
                    .child(content),
            )
            .child(self.scrollbar_overlay())
    }

    fn routing_header_bar(&self, w: &Window, narrow: bool, cx: &Context<Self>) -> Div {
        let mut switcher = row()
            .gap(px(2.))
            .h(px(40.))
            .p(px(3.))
            .rounded_full()
            .border(px(1.25))
            .border_color(rgb(LINE))
            .flex_shrink_0();

        let mut tabs: Vec<(usize, &'static str)> = vec![
            (0, self.t("Программы", "Apps")),
            (1, self.t("Сайты", "Sites")),
        ];
        let has_groups =
            !self.groups.is_empty() || self.details().is_some_and(|d| !d.members.is_empty());
        if has_groups || self.routing_tab == 2 {
            tabs.push((2, self.t("Подписка", "Subscription")));
        }

        for (tab, label) in tabs {
            let active = self.routing_tab == tab;
            switcher = switcher.child(
                interactive(
                    row()
                        .justify_center()
                        .h(px(32.))
                        .px(px(14.))
                        .rounded_full()
                        .bg(if active {
                            rgb(SELECTED).into()
                        } else {
                            gpui::transparent_black()
                        }),
                    ("routing-main-tab", tab),
                    label,
                    Role::Tab,
                    false,
                )
                .aria_selected(active)
                .hover(move |s| if active { s } else { s.bg(rgb(0x141419)) })
                .child(
                    text(label, 12.5, if active { FG } else { MUTED }).font_weight(if active {
                        FontWeight::SEMIBOLD
                    } else {
                        FontWeight::MEDIUM
                    }),
                )
                .on_click(cx.listener(move |ui, _, _, cx| {
                    ui.routing_tab = tab;
                    ui.page_enter = Slide::from_to(0., 1., 0.18, Instant::now());
                    ui.scroll.set_offset(point(px(0.), px(0.)));
                    cx.notify()
                })),
            );
        }

        let right_tools: Option<Div> = if self.routing_tab == 0 {
            Some(
                row()
                    .gap(px(6.))
                    .child(
                        interactive(
                            row()
                                .gap(px(6.))
                                .h(px(38.))
                                .px(px(14.))
                                .rounded_full()
                                .bg(rgb(TONAL)),
                            "apps-pick-exe",
                            self.t("Добавить программу (.exe)", "Add app (.exe)"),
                            Role::Button,
                            false,
                        )
                        .hover(|s| s.bg(rgb(SELECTED)))
                        .child(art::icon(11, 10., FG))
                        .child(
                            text(self.t("Программа", "App"), 13., FG)
                                .font_weight(FontWeight::MEDIUM),
                        )
                        .on_click(cx.listener(|ui, _, _, cx| {
                            ui.pick(3, cx);
                            cx.notify()
                        })),
                    )
                    .child(
                        interactive(
                            row()
                                .gap(px(6.))
                                .h(px(38.))
                                .px(px(13.))
                                .rounded_full()
                                .border(px(1.25))
                                .border_color(rgb(LINE)),
                            "apps-pick-folder",
                            self.t("Добавить папку с играми", "Add game folder"),
                            Role::Button,
                            false,
                        )
                        .hover(|s| s.border_color(rgb(BORDER_CTRL)).bg(rgb(PANEL_HI)))
                        .child(art::icon(47, 11.5, MUTED))
                        .child(
                            text(self.t("Папка", "Folder"), 13., PEARL)
                                .font_weight(FontWeight::MEDIUM),
                        )
                        .on_click(cx.listener(|ui, _, _, cx| {
                            ui.pick(4, cx);
                            cx.notify()
                        })),
                    ),
            )
        } else if self.routing_tab == 1 {
            Some(
                row()
                    .gap_2()
                    .child(
                        interactive(
                            row()
                                .gap(px(6.))
                                .h(px(38.))
                                .px(px(14.))
                                .rounded_full()
                                .bg(rgb(TONAL)),
                            "add-domain",
                            self.t("Добавить домен", "Add domain"),
                            Role::Button,
                            false,
                        )
                        .hover(|s| s.bg(rgb(SELECTED)))
                        .child(art::icon(11, 10., FG))
                        .child(
                            text(self.t("Домен", "Domain"), 13., FG)
                                .font_weight(FontWeight::MEDIUM),
                        )
                        .on_click(cx.listener(|ui, _, w, cx| {
                            ui.services_search.clear();
                            ui.adding_custom = true;
                            ui.services_search.focus.focus(w, cx);
                            cx.notify()
                        })),
                    )
                    .child(input::render_header_input(
                        &self.services_search,
                        "services-search",
                        self.t("Поиск или домен…", "Search or domain…"),
                        self.t("Поиск или свой домен", "Search or custom domain"),
                        self.t("Очистить", "Clear"),
                        if narrow { 202. } else { 286. },
                        |ui, _| ui.services_search.clear(),
                        w,
                        cx,
                    )),
            )
        } else if self.routing_tab == 2 {
            Some(row().child(input::render_header_input(
                &self.proxies_input,
                "proxies-search-input",
                self.t("Поиск узла или группы…", "Search node or group…"),
                self.t("Поиск серверов и групп", "Search servers and groups"),
                self.t("Очистить", "Clear"),
                if narrow { 202. } else { 286. },
                |ui, _| ui.proxies_input.clear(),
                w,
                cx,
            )))
        } else {
            None
        };

        split()
            .w_full()
            .flex_wrap()
            .gap_2()
            .child(switcher)
            .when_some(right_tools, |s, r| s.child(r))
    }

    fn route_mode_pause_banner(&self, cx: &Context<Self>) -> Option<Div> {
        let mode = self.active_route_mode();
        if mode == RouteMode::Rule {
            return None;
        }
        let msg = if mode == RouteMode::Global {
            self.t(
                "Активен режим «Глобально», правила не применяются",
                "Global mode is active, rules are bypassed",
            )
        } else {
            self.t(
                "Активен режим «Напрямую», правила не применяются",
                "Direct mode is active, rules are bypassed",
            )
        };
        Some(
            split()
                .w_full()
                .px_3()
                .py(px(8.))
                .rounded(px(12.))
                .border_1()
                .border_color(rgb(0x362a16))
                .gap_3()
                .child(
                    row()
                        .gap_2()
                        .flex_1()
                        .min_w_0()
                        .child(div().size(px(6.)).rounded_full().bg(rgb(WARM)))
                        .child(text(msg, 12., PEARL).truncate()),
                )
                .child(
                    interactive(
                        row()
                            .h(px(32.))
                            .px(px(10.))
                            .rounded(px(6.))
                            .bg(rgb(PANEL_ACTIVE))
                            .flex_shrink_0(),
                        "routing-resume-rules",
                        self.t("Включить правила", "Use rules"),
                        Role::Button,
                        false,
                    )
                    .hover(|s| s.bg(rgb(FG)).text_color(rgb(BG)))
                    .child(
                        text(self.t("Включить правила", "Use rules"), 11.5, FG)
                            .font_weight(FontWeight::MEDIUM)
                            .whitespace_nowrap(),
                    )
                    .on_click(cx.listener(|ui, _, _, cx| {
                        ui.plan.full_mode = false;
                        ui.save();
                        if ui.status.is_some() && !ui.readonly && !ui.awg_profile {
                            ui.send(Job::Control(Control::SetRouteMode {
                                mode: RouteMode::Rule,
                            }));
                        }
                        cx.notify()
                    })),
                ),
        )
    }

    /// Quiet, flush-right route menu trigger (neutral typography, 5px semantic dot or vector flag,
    /// zero neon text, zero trailing delete column so every row shares one razor-straight right edge).
    fn route_menu_trigger(
        &self,
        id: impl Into<ElementId>,
        aria_subject: &str,
        target: &str,
        modal_target: ServerModalTarget,
        cx: &Context<Self>,
    ) -> Stateful<Div> {
        let is_direct = target.eq_ignore_ascii_case("DIRECT");
        let is_reject = target.eq_ignore_ascii_case("REJECT");
        let is_generic_auto = target.eq_ignore_ascii_case("AUTO")
            || target.eq_ignore_ascii_case("PROXY")
            || target.is_empty();

        let (iso, resolved_label) = self.resolve_target_badge(target);
        let (dot_col, label_str) = if is_direct {
            (WARM, self.t("Напрямую", "Direct").to_owned())
        } else if is_reject {
            (CORAL, self.t("Блок", "Block").to_owned())
        } else if is_generic_auto && iso.is_none() {
            (GREEN, self.t("Через VPN", "Via VPN").to_owned())
        } else {
            (GREEN, resolved_label)
        };
        let flag_iso = if is_direct || is_reject { None } else { iso };

        interactive(
            row()
                .gap(px(7.))
                .min_h(px(36.))
                .px(px(12.))
                .py(px(5.))
                .max_w(px(380.))
                .rounded_full()
                .bg(rgb(PANEL_HI))
                .flex_shrink_0(),
            id,
            format!("{aria_subject}: {label_str}"),
            Role::Button,
            false,
        )
        .tooltip(tooltip_text(label_str.clone()))
        .hover(|s| s.bg(rgb(PANEL_ACTIVE)))
        .child(if let Some(code) = flag_iso {
            catalog_art::country_flag(&code, 14., 10.).into_any_element()
        } else {
            div()
                .size(px(6.))
                .rounded_full()
                .bg(rgb(dot_col))
                .flex_shrink_0()
                .into_any_element()
        })
        .child(
            text(label_str, 13., 0xe8e8ee)
                .font_weight(FontWeight::MEDIUM)
                .min_w_0(),
        )
        .child(art::icon(18, 9.5, MUTED))
        .on_click(cx.listener(move |ui, _, _, cx| {
            ui.open_server_modal(modal_target.clone());
            cx.notify()
        }))
    }

    /// Tab 1: Applications & Game Folders.
    fn apps_routing_tab(&self, cx: &Context<Self>) -> Div {
        let is_tun = self.details().map_or(self.plan.tun, |d| {
            matches!(d.backend.as_str(), "wintun" | "awg")
        });

        let proxy_note = if !is_tun && !self.awg_profile {
            Some(
                split()
                    .w_full()
                    .px_4()
                    .py_2()
                    .rounded(px(12.))
                    .border(px(1.25))
                    .border_color(rgb(LINE))
                    .gap_3()
                    .child(text(
                        self.t(
                            "Для маршрутизации игр и программ нужен режим Full TUN",
                            "App and game routing requires Full TUN mode",
                        ),
                        12.,
                        MUTED,
                    ))
                    .child(button(
                        cx,
                        "apps-open-network",
                        "Full TUN",
                        false,
                        |ui, _| ui.go_settings(6, 1),
                    )),
            )
        } else {
            None
        };

        let mut group = list_group();
        let total = self.plan.app_rules.len();
        if total == 0 {
            group = group.child(
                col()
                    .w_full()
                    .items_center()
                    .py_7()
                    .px_4()
                    .gap_1()
                    .child(
                        text(
                            self.t("Нет добавленных программ", "No application rules"),
                            13.5,
                            FG,
                        )
                        .font_weight(FontWeight::MEDIUM),
                    )
                    .child(text(
                        self.t(
                            "Выберите открытое приложение ниже или добавьте .exe / папку с играми",
                            "Select an open app below or add an .exe / game library folder",
                        ),
                        12.,
                        MUTED,
                    )),
            );
        } else {
            for (idx, rule) in self.plan.app_rules.iter().enumerate() {
                let is_folder = app_icons::is_folder_rule(&rule.app);
                let title = app_icons::friendly_app_title(&rule.app, self.en);
                let app_modal = ServerModalTarget::App(rule.app.clone());
                let app_modal_left = app_modal.clone();

                let row_el = split()
                    .id(("app-rule-row", idx))
                    .w_full()
                    .min_h(px(56.))
                    .px(px(15.))
                    .py(px(6.))
                    .when(idx + 1 < total, |r| r.border_b_1().border_color(rgb(LINE)))
                    .gap_3()
                    .child(
                        interactive(
                            row()
                                .gap(px(11.))
                                .flex_1()
                                .min_w_0()
                                .child(app_icons::render_app_icon(&rule.app, 26., cx))
                                .child(
                                    col()
                                        .min_w_0()
                                        .flex_1()
                                        .child(
                                            text(title.clone(), 14., FG)
                                                .font_weight(FontWeight::MEDIUM),
                                        )
                                        .when(is_folder, |c| {
                                            c.child(text(
                                                rule.app.trim_end_matches(['\\', '/']).to_owned(),
                                                12.5,
                                                MUTED,
                                            ))
                                        }),
                                ),
                            ("app-row-open", idx),
                            title.clone(),
                            Role::Button,
                            false,
                        )
                        .on_click(cx.listener(move |ui, _, _, cx| {
                            ui.open_server_modal(app_modal_left.clone());
                            cx.notify()
                        })),
                    )
                    .child(self.route_menu_trigger(
                        ("app-route-pill", idx),
                        &title,
                        &rule.target,
                        app_modal,
                        cx,
                    ));

                group = group.child(row_el);
            }
        }

        // Open taskbar applications dock (real Win32 icons, filtered strictly to visible windows)
        let available_running: Vec<&app_icons::RunningApp> = self
            .running_apps
            .iter()
            .filter(|a| {
                !self.plan.app_rules.iter().any(|r| {
                    !app_icons::is_folder_rule(&r.app)
                        && (r
                            .app
                            .rsplit(['\\', '/'])
                            .next()
                            .unwrap_or(&r.app)
                            .eq_ignore_ascii_case(&a.exe_name)
                            || app_icons::friendly_app_title(&r.app, false)
                                .eq_ignore_ascii_case(&a.display_name))
                })
            })
            .take(10)
            .collect();

        let running_dock = if available_running.is_empty() {
            None
        } else {
            let mut chips = row().flex_wrap().gap(px(6.));
            for (idx, app) in available_running.into_iter().enumerate() {
                let path_cl = app.full_path.clone();
                let target_cl = app.default_target;
                let title_cl = app.display_name.clone();
                chips = chips.child(
                    interactive(
                        row()
                            .gap(px(7.))
                            .h(px(32.))
                            .pl(px(8.))
                            .pr(px(12.))
                            .rounded_full()
                            .border(px(1.25))
                            .border_color(rgb(LINE)),
                        ("open-app-dock-chip", idx),
                        format!("+ {title_cl}"),
                        Role::Button,
                        false,
                    )
                    .hover(|s| s.border_color(rgb(BORDER_CTRL)))
                    .child(app_icons::render_app_icon(&app.full_path, 20., cx))
                    .child(text(title_cl, 12.5, PEARL).font_weight(FontWeight::MEDIUM))
                    .on_click(cx.listener(move |ui, _, _, cx| {
                        ui.set_app_rule(path_cl.clone(), target_cl.into());
                        cx.notify()
                    })),
                );
            }

            Some(
                col()
                    .gap(px(8.))
                    .pt(px(2.))
                    .child(
                        split()
                            .px(px(2.))
                            .child(text(self.t("Открыты сейчас", "Open now"), 12., MUTED))
                            .child(
                                interactive(
                                    row()
                                        .gap(px(5.))
                                        .h(px(24.))
                                        .px(px(9.))
                                        .rounded_full()
                                        .border(px(1.))
                                        .border_color(rgb(LINE)),
                                    "apps-refresh-running",
                                    self.t("Обновить", "Refresh"),
                                    Role::Button,
                                    false,
                                )
                                .hover(|s| s.border_color(rgb(BORDER_CTRL)))
                                .child(art::icon(43, 10.5, MUTED))
                                .child(text(self.t("Обновить", "Refresh"), 11.5, MUTED))
                                .on_click(cx.listener(
                                    |ui, _, _, cx| {
                                        ui.refresh_running_apps();
                                        cx.notify()
                                    },
                                )),
                            ),
                    )
                    .child(chips),
            )
        };

        col()
            .w_full()
            .gap(px(14.))
            .when_some(proxy_note, |c, n| c.child(n))
            .child(group)
            .when_some(running_dock, |c, d| c.child(d))
    }

    /// Tab 2: Sites & Custom Domains (clean grouped macOS lists with real brand SVGs + live favicons).
    fn sites_routing_tab(&self, cx: &Context<Self>) -> Div {
        let all = all_services(&self.plan);
        let raw_query = self.services_search.text.trim();
        let query = raw_query.to_ascii_lowercase();

        let sanitized_domain = services::sanitize_domain_suffix(raw_query);
        let exact_known = sanitized_domain.as_ref().is_some_and(|dom| {
            all.iter().any(|s| {
                s.name.eq_ignore_ascii_case(dom)
                    || s.domains.iter().any(|d| d.eq_ignore_ascii_case(dom))
            })
        });

        let inline_domain_add = if let Some(dom) = sanitized_domain.filter(|_| !exact_known) {
            let preview_icon = site_icons::render_custom_domain_icon(
                Some(&dom),
                &dom,
                26.,
                Some(self.favicon_request(should_prefetch_domain_favicon(&dom))),
                cx,
            );
            let d_vpn = dom.clone();
            let d_dir = dom.clone();
            Some(
                list_group().child(
                    split()
                        .w_full()
                        .min_h(px(46.))
                        .px(px(13.))
                        .py(px(6.))
                        .gap_2()
                        .child(
                            row()
                                .gap(px(11.))
                                .min_w_0()
                                .flex_1()
                                .child(preview_icon)
                                .child(
                                    text(dom, 13.5, FG)
                                        .font_weight(FontWeight::MEDIUM)
                                        .truncate(),
                                ),
                        )
                        .child(
                            row()
                                .gap(px(6.))
                                .flex_shrink_0()
                                .child(
                                    interactive(
                                        row()
                                            .gap(px(6.))
                                            .h(px(28.))
                                            .px(px(11.))
                                            .rounded_full()
                                            .bg(rgb(PANEL_HI)),
                                        "inline-dom-add-vpn",
                                        self.t("Через VPN", "Via VPN"),
                                        Role::Button,
                                        false,
                                    )
                                    .hover(|s| s.bg(rgb(PANEL_ACTIVE)))
                                    .child(div().size(px(5.)).rounded_full().bg(rgb(GREEN)))
                                    .child(
                                        text(self.t("Через VPN", "Via VPN"), 12., FG)
                                            .font_weight(FontWeight::MEDIUM),
                                    )
                                    .on_click(cx.listener(
                                        move |ui, _, _, cx| {
                                            ui.quick_override_domain(&d_vpn, "AUTO");
                                            ui.services_search.clear();
                                            ui.adding_custom = false;
                                            cx.notify()
                                        },
                                    )),
                                )
                                .child(
                                    interactive(
                                        row()
                                            .gap(px(6.))
                                            .h(px(28.))
                                            .px(px(11.))
                                            .rounded_full()
                                            .bg(rgb(PANEL_HI)),
                                        "inline-dom-add-direct",
                                        self.t("Напрямую", "Direct"),
                                        Role::Button,
                                        false,
                                    )
                                    .hover(|s| s.bg(rgb(PANEL_ACTIVE)))
                                    .child(div().size(px(5.)).rounded_full().bg(rgb(WARM)))
                                    .child(
                                        text(self.t("Напрямую", "Direct"), 12., PEARL)
                                            .font_weight(FontWeight::MEDIUM),
                                    )
                                    .on_click(cx.listener(
                                        move |ui, _, _, cx| {
                                            ui.quick_override_domain(&d_dir, "DIRECT");
                                            ui.services_search.clear();
                                            cx.notify()
                                        },
                                    )),
                                ),
                        ),
                ),
            )
        } else {
            None
        };

        let matching: Vec<&ServiceEntry> = all
            .iter()
            .filter(|s| {
                query.is_empty()
                    || s.name.to_ascii_lowercase().contains(&query)
                    || s.domains.iter().any(|d| d.contains(&query))
            })
            .collect();

        let has_inline_domain = inline_domain_add.is_some();
        let mut out = col()
            .w_full()
            .gap(px(12.))
            .when(self.adding_custom && query.is_empty(), |c| {
                c.child(caption(self.t(
                    "Введите домен в поле поиска, затем выберите маршрут.",
                    "Enter a domain in the search field, then choose a route.",
                )))
            })
            .when_some(inline_domain_add, |c, card| c.child(card));

        if query.is_empty() {
            // Section 1: User's active site rules (custom domains first, then overridden catalog sites)
            let mut active_sites: Vec<&ServiceEntry> = matching
                .iter()
                .copied()
                .filter(|s| self.plan.service_routes.contains_key(&s.id))
                .collect();
            active_sites.sort_by_key(|s| !s.custom);

            let catalog_sites: Vec<&ServiceEntry> = matching
                .iter()
                .copied()
                .filter(|s| !self.plan.service_routes.contains_key(&s.id))
                .collect();

            if !active_sites.is_empty() {
                if self.is_smart_subscription() {
                    let count = active_sites.len();
                    let label = if self.en {
                        format!("My rules  ·  {count}")
                    } else {
                        format!("Мои правила  ·  {count}")
                    };
                    let reset_confirm = self.ask == "reset-site-overrides";
                    out = out.child(
                        split()
                            .w_full()
                            .px(px(3.))
                            .child(section_title(&label))
                            .child(
                                interactive(
                                    row().h(px(32.)).px(px(12.)).rounded_full().when(
                                        reset_confirm,
                                        |s| {
                                            s.border_1()
                                                .border_color(rgb(DANGER_BORDER))
                                                .bg(rgb(DANGER_BG))
                                        },
                                    ),
                                    "sites-reset-overrides",
                                    self.t("Сбросить к подписке", "Reset to subscription"),
                                    Role::Button,
                                    false,
                                )
                                .hover(move |s| {
                                    if reset_confirm {
                                        s.bg(rgb(0x36181e))
                                    } else {
                                        s.bg(rgb(PANEL_HI))
                                    }
                                })
                                .child(text(
                                    if reset_confirm {
                                        self.t("Подтвердить сброс", "Confirm reset")
                                    } else {
                                        self.t("Сбросить к подписке", "Reset to subscription")
                                    },
                                    12.5,
                                    if reset_confirm { CORAL } else { MUTED },
                                ))
                                .on_click(cx.listener(
                                    |ui, _, _, cx| {
                                        if ui.ask == "reset-site-overrides" {
                                            ui.ask.clear();
                                            ui.plan.service_routes.clear();
                                            ui.sync_domain_rules();
                                        } else {
                                            ui.ask = "reset-site-overrides".into();
                                        }
                                        cx.notify()
                                    },
                                )),
                            ),
                    );
                }
                let mut active_group = list_group();
                let len = active_sites.len();
                for (i, entry) in active_sites.into_iter().enumerate() {
                    active_group = active_group.child(self.site_list_row(entry, i + 1 < len, cx));
                }
                out = out.child(active_group);
            }

            if !catalog_sites.is_empty() {
                use services::ServiceCategory::*;
                let mut filters = row().gap_2().flex_wrap();
                for (index, (category, label)) in [
                    (None, self.t("Все", "All")),
                    (Some(Ai), self.t("ИИ", "AI")),
                    (Some(Social), self.t("Общение", "Social")),
                    (Some(Entertainment), self.t("Медиа", "Media")),
                    (Some(Gaming), self.t("Игры", "Games")),
                    (Some(Custom), self.t("Свои", "Custom")),
                ]
                .into_iter()
                .enumerate()
                {
                    let active = self.catalog_filter == category;
                    if !active
                        && category.is_some_and(|k| !catalog_sites.iter().any(|e| e.category == k))
                    {
                        continue;
                    }
                    filters = filters.child(
                        interactive(
                            row()
                                .h(px(34.))
                                .px_3()
                                .gap_1()
                                .rounded_full()
                                .border_1()
                                .border_color(rgb(if active { SELECTED } else { LINE }))
                                .when(active, |r| {
                                    r.bg(rgb(SELECTED)).child(art::icon(12, 13., FG))
                                }),
                            ("catalog-category", index),
                            label,
                            Role::Tab,
                            false,
                        )
                        .aria_selected(active)
                        .hover(move |s| if active { s } else { s.bg(rgb(PANEL_HI)) })
                        .child(text(label, 13., if active { FG } else { PEARL }))
                        .on_click(cx.listener(move |ui, _, _, cx| {
                            ui.catalog_filter = category;
                            cx.notify()
                        })),
                    );
                }
                out = out
                    .child(section_title(self.t("Каталог сервисов", "Service catalog")).mt_2())
                    .child(filters);
                let catalog_sites: Vec<_> = catalog_sites
                    .into_iter()
                    .filter(|e| self.catalog_filter.is_none_or(|k| k == e.category))
                    .collect();
                let mut cat_group = list_group();
                let len = catalog_sites.len();
                for (i, entry) in catalog_sites.into_iter().enumerate() {
                    cat_group = cat_group.child(self.site_list_row(entry, i + 1 < len, cx));
                }
                out = out.child(if len == 0 {
                    surface().p_4().child(caption(self.t(
                        "Все сервисы категории уже в ваших правилах",
                        "All services in this category have custom rules",
                    )))
                } else {
                    cat_group
                });
            }
        } else if !matching.is_empty() {
            let mut results = list_group();
            let len = matching.len();
            for (i, entry) in matching.into_iter().enumerate() {
                results = results.child(self.site_list_row(entry, i + 1 < len, cx));
            }
            out = out.child(results);
        } else if !has_inline_domain {
            out = out.child(list_group().py_6().items_center().child(text(
                self.t(
                    "Введите адрес сайта (например kinopoisk.ru), чтобы добавить маршрут",
                    "Enter a domain (e.g. example.com) to add a custom site route",
                ),
                12.5,
                MUTED,
            )));
        }

        out
    }

    fn site_list_row(&self, entry: &ServiceEntry, has_divider: bool, cx: &Context<Self>) -> Div {
        let selected_target = self.plan.service_routes.get(&entry.id).map(String::as_str);
        let selected = selected_target.is_some();

        let icon = site_icons::render_service_by_id(
            &self.plan,
            &entry.id,
            30.,
            Some(self.favicon_request(true)),
            cx,
        );

        let right_ctrl: AnyElement = if let Some(target) = selected_target {
            self.route_menu_trigger(
                SharedString::from(format!("site-pill-{}", entry.id)),
                &entry.name,
                target,
                ServerModalTarget::Service(entry.id.clone()),
                cx,
            )
            .into_any_element()
        } else {
            let panel_outcome = self.panel_rule_outcome_for_domains(&entry.domains);
            let default_lbl = match panel_outcome {
                Some(RouteOutcome::Proxy) => "VPN",
                Some(RouteOutcome::Direct) => self.t("Напрямую", "Direct"),
                Some(RouteOutcome::Reject) => self.t("Блок", "Block"),
                _ => self.t("По подписке", "Subscription"),
            };
            let modal_id = entry.id.clone();
            interactive(
                row()
                    .gap(px(5.))
                    .h(px(28.))
                    .px(px(11.))
                    .rounded_full()
                    .hover(|s| s.bg(rgb(0x141418))),
                SharedString::from(format!("site-default-{}", entry.id)),
                format!("{}: {default_lbl}", entry.name),
                Role::Button,
                false,
            )
            .child(text(default_lbl, 12.5, MUTED))
            .child(art::icon(18, 9., MUTED))
            .on_click(cx.listener(move |ui, _, _, cx| {
                ui.open_server_modal(ServerModalTarget::Service(modal_id.clone()));
                cx.notify()
            }))
            .into_any_element()
        };

        let row_id = entry.id.clone();
        let left_area = interactive(
            row().gap(px(11.)).flex_1().min_w_0().child(icon).child(
                text(
                    entry.name.clone(),
                    14.,
                    if selected { FG } else { 0xe0e0e6 },
                )
                .font_weight(FontWeight::MEDIUM),
            ),
            SharedString::from(format!("site-row-{}", entry.id)),
            entry.name.clone(),
            Role::Button,
            false,
        )
        .on_click(cx.listener(move |ui, _, _, cx| {
            if ui.plan.service_routes.contains_key(&row_id) {
                ui.open_server_modal(ServerModalTarget::Service(row_id.clone()));
            } else {
                ui.plan.service_routes.insert(row_id.clone(), "AUTO".into());
                ui.sync_domain_rules();
            }
            cx.notify()
        }));

        split()
            .w_full()
            .min_h(px(60.))
            .hover(|s| s.bg(rgb(PANEL_HI)))
            .px(px(15.))
            .py(px(6.))
            .when(has_divider, |r| r.border_b_1().border_color(rgb(LINE)))
            .gap_3()
            .child(left_area)
            .child(right_ctrl)
    }
}
