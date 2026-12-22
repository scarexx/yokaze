use super::*;
use crate::routing_map::{RouteOutcome, parse_rule_line};
use vpn_ipc::Operation;

fn resolve_exit<'a>(start: &'a str, choices: &std::collections::HashMap<&str, &'a str>) -> &'a str {
    let mut current = start;
    for _ in 0..=choices.len() {
        let Some(next) = choices.get(current) else {
            return current;
        };
        current = next;
    }
    start
}
#[cfg(test)]
mod selection_tests {
    use super::resolve_exit;
    #[test]
    fn nested_exit_stops_at_leaf_or_cycle() {
        let mut choices = std::collections::HashMap::from([("social", "vpn"), ("vpn", "NL")]);
        assert_eq!(resolve_exit("social", &choices), "NL");
        choices.insert("NL", "vpn");
        assert_eq!(resolve_exit("social", &choices), "social");
    }
}

pub(super) fn bytes(n: u64) -> String {
    let mut v = n as f64;
    for unit in ["B", "KB", "MB", "GB", "TB"] {
        if v < 1024. || unit == "TB" {
            return format!("{v:.1} {unit}");
        }
        v /= 1024.
    }
    unreachable!()
}

fn label(id: impl Into<ElementId>, a: impl Into<String>, b: impl Into<String>) -> Div {
    col()
        .min_w_0()
        .flex_1()
        .gap_1()
        .child(tip_text(id, a, 14.5, FG).font_weight(FontWeight::MEDIUM))
        .child(text(b, 13.5, MUTED))
}

fn name(p: &Option<std::path::PathBuf>) -> String {
    p.as_ref()
        .and_then(|v| v.file_name())
        .map(|v| v.to_string_lossy().to_string())
        .unwrap_or("—".into())
}

fn matches_query(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.to_lowercase().contains(&needle.to_lowercase())
}

impl Ui {
    pub(super) fn mode(&self) -> &'static str {
        if self.awg_profile {
            "AmneziaWG"
        } else if self.plan.tun {
            "Full TUN"
        } else {
            "System Proxy"
        }
    }

    pub(super) fn service_mode(&self) -> &'static str {
        match self.details().map(|d| d.backend.as_str()) {
            Some("awg") => "AmneziaWG",
            Some("wintun") if self.details().is_some_and(|d| d.full_tun) => "Full TUN",
            Some("wintun") => "Wintun",
            Some("system_proxy") if self.proxy => "System Proxy",
            Some("system_proxy") if self.online() => "HTTP · localhost",
            Some("system_proxy") => "System Proxy",
            _ => "—",
        }
    }

    fn op_label(&self, op: Operation) -> &'static str {
        match op {
            Operation::Connect => self.t("Подключение", "Connect"),
            Operation::Disconnect => self.t("Отключение", "Disconnect"),
            Operation::Switch => self.t("Смена узла", "Switch node"),
            Operation::Preferences => self.t("Параметры", "Preferences"),
            Operation::UseProfile => self.t("Смена профиля", "Use profile"),
            Operation::Refresh => self.t("Обновление подписки", "Refresh subscription"),
            Operation::CloseConnection => self.t("Закрытие соединения", "Close connection"),
            Operation::AutoConnect => self.t("Автоподключение", "Auto-connect"),
            Operation::SetMode => self.t("Смена режима", "Set mode"),
            Operation::SetRouteMode => self.t("Режим маршрутов", "Set route mode"),
            Operation::SetDomainRules => self.t("Правила сервисов", "Service rules"),
            Operation::SetAppRules => self.t("Правила приложений", "App rules"),
            Operation::Probe => self.t("Запрос HTTP-проверки узлов", "Node HTTP check request"),
        }
    }

    fn net_label(&self, net: NetworkState) -> &'static str {
        match net {
            NetworkState::Unavailable => self.t("Недоступна", "Unavailable"),
            NetworkState::Disconnected => self.t("Отключено", "Disconnected"),
            NetworkState::Connecting => self.t("Подключение", "Connecting"),
            NetworkState::Connected => self.t("Подключено", "Connected"),
            NetworkState::Stopping => self.t("Отключение", "Stopping"),
        }
    }

    fn empty(&self, cx: &Context<Self>, a: &str, b: &str) -> Div {
        surface()
            .items_center()
            .py_8()
            .gap_3()
            .child(art::icon(self.page, 28., MUTED))
            .child(text(a, 18., FG).font_weight(FontWeight::SEMIBOLD))
            .child(text(b, 13., MUTED).max_w(px(490.)).text_center())
            .child(
                row()
                    .mt_2()
                    .child(if self.plan.profile == 0 && self.status.is_none() {
                        button(
                            cx,
                            ("empty-add-profile", self.page),
                            self.t("Добавить профиль", "Add profile"),
                            true,
                            |ui, _| ui.go(3),
                        )
                    } else {
                        button(
                            cx,
                            ("empty-overview", self.page),
                            self.t("На главную", "Home"),
                            false,
                            |ui, _| ui.go(1),
                        )
                    }),
            )
    }

    pub(super) fn proxies(&self, cx: &Context<Self>) -> Div {
        let live = self.online() && !self.draft_groups;
        let mut out = col().w_full().gap(px(12.));

        type ProxyRow<'a> = (
            &'a String,
            &'a String,
            &'a String,
            bool,
            Option<&'a str>,
            Option<u64>,
            bool,
        );
        let mut rows: Vec<ProxyRow<'_>> = if live {
            self.details()
                .into_iter()
                .flat_map(|d| d.members.iter())
                .map(|m| {
                    (
                        &m.group,
                        &m.kind,
                        &m.member,
                        m.selected,
                        m.resolved.as_deref(),
                        m.delay_ms,
                        m.hidden,
                    )
                })
                .collect()
        } else {
            self.groups
                .iter()
                .map(|(g, k, m, v)| {
                    (
                        g,
                        k,
                        m,
                        self.plan.choices.get(g).map_or(*v, |x| x == m),
                        None,
                        None,
                        self.hidden_groups.contains(g.as_str()),
                    )
                })
                .collect()
        };

        if rows.is_empty() {
            return out.child(self.empty(
                cx,
                self.t("Нет групп серверов", "No proxy groups"),
                self.t(
                    "Группы появятся после импорта профиля. Задержка доступна после проверки службой.",
                    "Import a profile to see groups. Latency appears after a service probe.",
                ),
            ));
        }

        if self.sort_latency {
            for group in rows.chunk_by_mut(|a, b| a.0 == b.0) {
                group.sort_by_key(|r| (r.5.is_none(), r.5.unwrap_or(u64::MAX)));
            }
        }

        // Preserve subscription YAML group order while collecting each group's members.
        struct ProxyGroupBucket<'a> {
            name: &'a String,
            kind: &'a String,
            hidden: bool,
            members: Vec<ProxyRow<'a>>,
        }
        // Use unfiltered choices so a search result never becomes the selected route.
        let mut selected = std::collections::HashMap::new();
        for &(group, kind, member, chosen, resolved, _, _) in &rows {
            if chosen {
                selected.insert(group.as_str(), resolved.unwrap_or(member.as_str()));
            } else if !live && kind == "select" && !self.plan.choices.contains_key(group) {
                selected.entry(group.as_str()).or_insert(member.as_str());
            }
        }
        let mut buckets: Vec<ProxyGroupBucket<'_>> = Vec::new();
        for row_item in rows {
            if let Some(existing) = buckets.iter_mut().find(|b| b.name == row_item.0) {
                existing.members.push(row_item);
            } else {
                buckets.push(ProxyGroupBucket {
                    name: row_item.0,
                    kind: row_item.1,
                    hidden: row_item.6,
                    members: vec![row_item],
                });
            }
        }

        let query = self.proxies_input.text.trim();
        let hidden_count = buckets.iter().filter(|b| b.hidden).count();
        let visible_total = buckets.len().saturating_sub(hidden_count);
        let display_count = if self.show_hidden_groups || visible_total == 0 {
            buckets.len()
        } else {
            visible_total
        };
        let groups_heading = if live {
            if self.en {
                format!("{display_count} groups")
            } else {
                format!("Группы подписки  ·  {display_count}")
            }
        } else if self.en {
            format!("Draft groups  ·  {display_count}")
        } else {
            format!("Правила подписки · черновик  ·  {display_count}")
        };

        let has_delays = buckets
            .iter()
            .any(|b| b.members.iter().any(|r| r.5.is_some()));
        let compact_pill_btn =
            |id: &'static str, label_txt: &'static str, active: bool, action: fn(&mut Ui)| {
                interactive(
                    row()
                        .h(px(32.))
                        .px(px(12.))
                        .rounded_full()
                        .border(px(1.25))
                        .border_color(rgb(if active { SELECTED } else { LINE }))
                        .when(active, |s| s.bg(rgb(SELECTED))),
                    id,
                    label_txt,
                    Role::Button,
                    false,
                )
                .hover(move |s| {
                    if active {
                        s
                    } else {
                        s.border_color(rgb(BORDER_CTRL)).bg(rgb(PANEL_HI))
                    }
                })
                .child(
                    text(label_txt, 12.5, if active { FG } else { PEARL }).font_weight(if active {
                        FontWeight::SEMIBOLD
                    } else {
                        FontWeight::MEDIUM
                    }),
                )
                .on_click(cx.listener(move |ui, _, _, cx| {
                    action(ui);
                    cx.notify()
                }))
            };

        out = out.child(
            split()
                .w_full()
                .flex_wrap()
                .gap_2()
                .child(text(groups_heading, 13., MUTED).font_weight(FontWeight::MEDIUM))
                .child(
                    row()
                        .gap(px(6.))
                        .when(self.online() && !self.readonly, |r| {
                            r.child(compact_pill_btn(
                                "proxies-ping",
                                self.t("Проверить узлы", "Check nodes"),
                                false,
                                |ui| ui.send(Job::Control(Control::ProbeGroups)),
                            ))
                        })
                        .when(has_delays || self.sort_latency, |r| {
                            r.child(compact_pill_btn(
                                "proxies-sort",
                                self.t("Сортировать по задержке", "Sort ping"),
                                self.sort_latency,
                                |ui| ui.sort_latency = !ui.sort_latency,
                            ))
                        })
                        .when(self.online() && self.plan.profile != 0, |s| {
                            s.child(compact_pill_btn(
                                "proxies-toggle-draft",
                                if live {
                                    self.t("Черновик", "Draft")
                                } else {
                                    self.t("Активные", "Live")
                                },
                                !live,
                                |ui| ui.draft_groups = !ui.draft_groups,
                            ))
                        }),
                ),
        );

        if self.status.is_some()
            && !self.draft_groups
            && self.details().is_some_and(|d| d.has_selector)
            && !self.readonly
        {
            out = out.child(
                col()
                    .w_full()
                    .border(px(1.25))
                    .border_color(rgb(LINE))
                    .rounded(px(14.))
                    .overflow_hidden()
                    .child(
                        item()
                            .border_b_0()
                            .px(px(15.))
                            .child(label(
                                "proxies-named-outbound",
                                self.t("Именованный выход", "Named outbound"),
                                if self.outbound.is_empty() {
                                    self.t(
                                        "Для конфигураций с селектором. Скопируйте имя выхода.",
                                        "For selector configurations. Copy an outbound name.",
                                    )
                                } else {
                                    &self.outbound
                                },
                            ))
                            .child(button(
                                cx,
                                "proxies-paste-outbound",
                                self.t("Вставить", "Paste"),
                                false,
                                |ui, cx| {
                                    let valid = cx
                                        .read_from_clipboard()
                                        .and_then(|i| i.text())
                                        .map(|s| s.trim().to_owned())
                                        .filter(|s| {
                                            !s.is_empty()
                                                && s.len() <= 256
                                                && !s.chars().any(char::is_control)
                                                && !s.contains("://")
                                        });
                                    if let Some(v) = valid {
                                        ui.outbound = v;
                                    } else {
                                        ui.failed = true;
                                        ui.feedback = Instant::now();
                                        ui.message = ui
                                            .t(
                                                "В буфере обмена нет корректного имени выхода",
                                                "Clipboard does not contain a valid outbound name",
                                            )
                                            .into();
                                    }
                                },
                            ))
                            .when(!self.outbound.is_empty(), |r| {
                                r.child(button(
                                    cx,
                                    "proxies-apply-outbound",
                                    if live {
                                        self.t("Переключить", "Switch")
                                    } else {
                                        self.t("Подключить", "Connect")
                                    },
                                    true,
                                    |ui, _| {
                                        let outbound = ui.outbound.clone();
                                        ui.send(Job::Control(if ui.online() {
                                            Control::Select { outbound }
                                        } else {
                                            Control::Connect {
                                                outbound: Some(outbound),
                                            }
                                        }))
                                    },
                                ))
                            }),
                    ),
            );
        }

        let filtered_buckets: Vec<(ProxyGroupBucket<'_>, Vec<ProxyRow<'_>>)> = buckets
            .into_iter()
            .filter(|b| {
                !query.is_empty() || !b.hidden || self.show_hidden_groups || visible_total == 0
            })
            .filter_map(|bucket| {
                let group_hit = matches_query(bucket.name, query);
                let visible_members: Vec<ProxyRow<'_>> = if query.is_empty() || group_hit {
                    bucket.members.clone()
                } else {
                    bucket
                        .members
                        .iter()
                        .copied()
                        .filter(|(_, _, m, _, resolved, _, _)| {
                            matches_query(m, query)
                                || resolved.is_some_and(|r| matches_query(r, query))
                                || matches_query(resolve_exit(m, &selected), query)
                        })
                        .collect()
                };
                (!visible_members.is_empty()).then_some((bucket, visible_members))
            })
            .collect();

        if filtered_buckets.is_empty() {
            return out.child(
                col()
                    .w_full()
                    .border(px(1.25))
                    .border_color(rgb(LINE))
                    .rounded(px(14.))
                    .py_6()
                    .items_center()
                    .child(caption(self.t("Совпадений нет", "No matches"))),
            );
        }

        // Single unified hairline container (macOS / Linear aesthetic, zero separate card clutter).
        let mut unified = col()
            .w_full()
            .min_w_0()
            .bg(rgb(PANEL))
            .border(px(1.25))
            .border_color(rgb(LINE))
            .rounded(px(14.))
            .overflow_hidden();

        let total_buckets = filtered_buckets.len();
        let mut member_id = 0usize;

        for (g_idx, (bucket, visible_members)) in filtered_buckets.into_iter().enumerate() {
            let has_group_divider = g_idx + 1 < total_buckets;
            let expanded =
                !query.is_empty() || self.open_proxy_group.as_deref() == Some(bucket.name.as_str());

            let active_row = bucket.members.iter().find(|r| r.3).or_else(|| {
                if !live && bucket.kind == "select" && !self.plan.choices.contains_key(bucket.name)
                {
                    bucket.members.first()
                } else {
                    None
                }
            });

            let active_summary = active_row.map(|(_, _, m, _, resolved, delay, _)| {
                let effective = resolve_exit(resolved.unwrap_or(m.as_str()), &selected);
                let is_direct = effective.eq_ignore_ascii_case("DIRECT")
                    || crate::dashboard::clean_node_name(effective)
                        .to_lowercase()
                        .contains("без vpn");
                let region = crate::dashboard::region_info(effective, self.en);
                let title = if effective.eq_ignore_ascii_case("DIRECT") {
                    self.t("Напрямую", "Direct").to_owned()
                } else {
                    match region {
                        Some((city, _, _)) => {
                            match crate::dashboard::distinct_node_label(city, effective) {
                                Some(extra) => format!("{city} · {extra}"),
                                None => city.to_owned(),
                            }
                        }
                        None => crate::dashboard::display_node_name(effective).to_owned(),
                    }
                };
                let iso = region.map(|(_, _, c)| c);
                let label = if effective != m.as_str() && selected.contains_key(m.as_str()) {
                    format!("{}  →  {title}", crate::dashboard::display_node_name(m))
                } else {
                    title
                };
                (iso, label, *delay, is_direct)
            });

            let g_toggle = bucket.name.clone();
            let g_label = crate::dashboard::clean_node_name(bucket.name).to_owned();
            let is_auto_group = bucket.kind != "select";

            let header = interactive(
                split()
                    .w_full()
                    .min_h(px(58.))
                    .px(px(15.))
                    .py(px(8.))
                    .gap_3()
                    .when(expanded || has_group_divider, |h| {
                        h.border_b_1().border_color(rgb(LINE))
                    }),
                ("proxy-group-toggle", g_idx),
                g_label.clone(),
                Role::Button,
                false,
            )
            .hover(|s| s.bg(rgb(0x16171d)))
            .child(
                row()
                    .gap(px(11.))
                    .flex_1()
                    .min_w_0()
                    .child(self.render_group_icon(bucket.name, 26., cx))
                    .child(
                        text(g_label, 14., if bucket.hidden { PEARL } else { FG })
                            .font_weight(FontWeight::MEDIUM)
                            .min_w_0(),
                    )
                    .when(is_auto_group, |r| {
                        r.child(
                            text(self.t("авто", "auto"), 12., MUTED)
                                .font_family("Consolas")
                                .flex_shrink_0(),
                        )
                    }),
            )
            .when_some(active_summary, |h, (iso, title, delay, is_direct)| {
                let delay_color = match delay {
                    Some(ms) if ms < 80 => GREEN,
                    Some(ms) if ms < 220 => WARM,
                    Some(_) => CORAL,
                    None => MUTED,
                };
                h.child(
                    row()
                        .gap(px(7.))
                        .min_h(px(36.))
                        .px(px(12.))
                        .py(px(5.))
                        .rounded_full()
                        .bg(rgb(PANEL_HI))
                        .flex_shrink_0()
                        .max_w(px(400.))
                        .when_some(iso, |r, code| {
                            r.child(catalog_art::country_flag(code, 16., 11.))
                        })
                        .when(iso.is_none() && is_direct, |r| {
                            r.child(div().size(px(6.)).rounded_full().bg(rgb(WARM)))
                        })
                        .child(
                            text(title, 13., if is_direct { PEARL } else { 0xe8e8ee })
                                .font_weight(FontWeight::MEDIUM)
                                .min_w_0(),
                        )
                        .when_some(delay, |r, ms| {
                            r.child(
                                text(format!("{ms} {}", self.t("мс", "ms")), 12., delay_color)
                                    .font_family("Consolas")
                                    .flex_shrink_0(),
                            )
                        })
                        .child(art::icon(if expanded { 18 } else { 9 }, 10.5, MUTED)),
                )
            })
            .on_click(cx.listener(move |ui, _, _, cx| {
                if ui.open_proxy_group.as_deref() == Some(g_toggle.as_str()) {
                    ui.open_proxy_group = None;
                } else {
                    ui.open_proxy_group = Some(g_toggle.clone());
                }
                cx.notify()
            }));

            unified = unified.child(header);

            if expanded {
                let mut tray = col()
                    .w_full()
                    .bg(rgb(0x08080b))
                    .when(has_group_divider, |t| {
                        t.border_b_1().border_color(rgb(LINE))
                    });
                let total_in_group = visible_members.len();
                for (m_pos, (g, k, m, selected, resolved, delay, _)) in
                    visible_members.into_iter().enumerate()
                {
                    let has_member_divider = m_pos + 1 < total_in_group;
                    let delay_color = match delay {
                        Some(ms) if ms < 80 => GREEN,
                        Some(ms) if ms < 220 => WARM,
                        Some(_) => CORAL,
                        None => MUTED,
                    };
                    let delay_text = delay.map(|v| format!("{v} {}", self.t("мс", "ms")));
                    let region = crate::dashboard::region_info(m, self.en);
                    let is_direct_member = m.eq_ignore_ascii_case("DIRECT");
                    let clean_m = crate::dashboard::display_node_name(m);
                    let node_title = if is_direct_member {
                        self.t("Напрямую", "Direct")
                    } else if !clean_m.is_empty() {
                        clean_m
                    } else {
                        region.as_ref().map_or(m.as_str(), |(l, _, _)| *l)
                    };
                    let resolved_sub = resolved
                        .filter(|r| *r != m.as_str() && k != "select")
                        .map(|r| format!("→ {}", crate::dashboard::display_node_name(r)));
                    let location_sub = region.as_ref().and_then(|(city, country, _)| {
                        let title_lc = node_title.to_lowercase();
                        let city_lc = city.to_lowercase();
                        let country_lc = country.to_lowercase();
                        if title_lc == country_lc {
                            None
                        } else if title_lc == city_lc || city_lc == country_lc {
                            Some((*country).to_owned())
                        } else {
                            Some(format!("{city}, {country}"))
                        }
                    });
                    let node_sub = match (resolved_sub, location_sub) {
                        (Some(res), Some(c)) => Some(format!("{c}  ·  {res}")),
                        (Some(res), None) => Some(res),
                        (None, Some(c)) => Some(c),
                        (None, None) => None,
                    };

                    let node_leading = if let Some((_, _, iso)) = region {
                        catalog_art::country_flag(iso, 20., 14.).into_any_element()
                    } else if is_direct_member {
                        row()
                            .w(px(20.))
                            .h(px(14.))
                            .justify_center()
                            .flex_shrink_0()
                            .child(div().size(px(6.)).rounded_full().bg(rgb(WARM)))
                            .into_any_element()
                    } else {
                        row()
                            .w(px(20.))
                            .h(px(14.))
                            .justify_center()
                            .flex_shrink_0()
                            .child(art::icon(19, 12., if selected { GREEN } else { MUTED }))
                            .into_any_element()
                    };

                    let full_tip = match &node_sub {
                        Some(sub) => format!("{m} ({sub})"),
                        None => m.clone(),
                    };

                    let node_info = row()
                        .gap(px(10.))
                        .flex_1()
                        .min_w_0()
                        .child(node_leading)
                        .child(
                            col()
                                .min_w_0()
                                .flex_1()
                                .child(
                                    text(node_title, 13.5, if selected { FG } else { 0xe0e0e6 })
                                        .font_weight(if selected {
                                            FontWeight::SEMIBOLD
                                        } else {
                                            FontWeight::NORMAL
                                        }),
                                )
                                .when_some(node_sub, |c, sub| c.child(text(sub, 12.5, MUTED))),
                        );

                    let right_meta = row()
                        .gap(px(10.))
                        .flex_shrink_0()
                        .when_some(delay_text, |r, dt| {
                            r.child(
                                text(dt, 11.5, delay_color)
                                    .font_family("Consolas")
                                    .flex_shrink_0(),
                            )
                        })
                        .child(
                            row()
                                .justify_center()
                                .w(px(16.))
                                .when(selected, |r| r.child(art::icon(12, 13., GREEN))),
                        );

                    let selectable = k == "select" && !selected && (!live || !self.readonly);
                    if selectable {
                        let (g_cl, m_cl) = (g.clone(), m.clone());
                        let row_view = interactive(
                            split()
                                .w_full()
                                .min_h(px(42.))
                                .pl(px(52.))
                                .pr(px(15.))
                                .py(px(6.))
                                .gap_3()
                                .when(has_member_divider, |r| {
                                    r.border_b_1().border_color(rgb(0x18181f))
                                })
                                .child(node_info)
                                .child(right_meta),
                            ("member", member_id),
                            full_tip.clone(),
                            Role::Button,
                            false,
                        )
                        .tooltip(tooltip_text(full_tip))
                        .hover(|s| s.bg(rgb(0x131319)))
                        .on_click(cx.listener(move |ui, _, _, cx| {
                            ui.select(g_cl.clone(), m_cl.clone());
                            ui.open_proxy_group = None;
                            cx.notify()
                        }));
                        tray = tray.child(row_view);
                    } else {
                        let r = split()
                            .id(("member", member_id))
                            .w_full()
                            .min_h(px(42.))
                            .pl(px(52.))
                            .pr(px(15.))
                            .py(px(6.))
                            .gap_3()
                            .when(has_member_divider, |r| {
                                r.border_b_1().border_color(rgb(0x18181f))
                            })
                            .when(selected, |s| s.bg(rgb(0x0d110f)))
                            .tooltip(tooltip_text(full_tip))
                            .child(node_info)
                            .child(right_meta);
                        tray = tray.child(r);
                    }
                    member_id += 1;
                }
                unified = unified.child(tray);
            }
        }

        out = out.child(unified);

        if hidden_count > 0 && visible_total > 0 && query.is_empty() {
            let toggle_label = if self.show_hidden_groups {
                self.t("Скрыть служебные группы", "Hide technical groups")
                    .to_owned()
            } else if self.en {
                format!("Show technical groups ({hidden_count})")
            } else {
                format!("Показать служебные группы ({hidden_count})")
            };
            out = out.child(
                row().w_full().justify_center().pt(px(4.)).child(
                    interactive(
                        row()
                            .gap(px(6.))
                            .h(px(30.))
                            .px(px(14.))
                            .rounded_full()
                            .border_1()
                            .border_color(rgb(BORDER_CTRL)),
                        "proxies-toggle-hidden",
                        toggle_label.clone(),
                        Role::Button,
                        false,
                    )
                    .hover(|s| s.bg(rgb(PANEL_HI)).border_color(rgb(BORDER_CTRL_HOVER)))
                    .child(text(toggle_label, 12., MUTED))
                    .child(art::icon(
                        if self.show_hidden_groups { 38 } else { 37 },
                        11.,
                        MUTED,
                    ))
                    .on_click(cx.listener(|ui, _, _, cx| {
                        ui.show_hidden_groups = !ui.show_hidden_groups;
                        cx.notify()
                    })),
                ),
            );
        }

        out
    }

    pub(super) fn profiles(&self, cx: &Context<Self>) -> Div {
        let import_standalone = |ui: &mut Ui, cx: &mut Context<Ui>| {
            if let Some(link) = cx
                .read_from_clipboard()
                .and_then(|i| i.text())
                .filter(|s| s.trim().starts_with("https://"))
            {
                ui.send(Job::Import(Input::Standalone(link)))
            } else {
                ui.failed = true;
                ui.feedback = Instant::now();
                ui.message = ui
                    .t(
                        "Скопируйте HTTPS-ссылку подписки",
                        "Copy an HTTPS subscription URL",
                    )
                    .into()
            }
        };

        let mut out = col().gap_4();

        if self.ids.is_empty() {
            out = out
                .child(
                    row()
                        .items_stretch()
                        .gap_3()
                        .child(
                            surface()
                                .flex_1()
                                .p_4()
                                .gap_3()
                                .child(
                                    row()
                                        .gap_2()
                                        .child(art::icon(28, 20., PEARL))
                                        .child(
                                            text(
                                                self.t("Из буфера обмена", "From clipboard"),
                                                16.,
                                                FG,
                                            )
                                            .font_weight(FontWeight::SEMIBOLD),
                                        ),
                                )
                                .child(text(
                                    self.t(
                                        "Подписка HTTPS (Mihomo, Base64, Happ) или URI (VLESS, Trojan, VMess, SS, Hysteria2). Нажмите Ctrl+V здесь.",
                                        "HTTPS subscription (Mihomo, Base64, Happ) or URI (VLESS, Trojan, VMess, SS, Hysteria2). Press Ctrl+V here.",
                                    ),
                                    13.,
                                    MUTED,
                                ))
                                .child(
                                    row()
                                        .flex_wrap()
                                        .gap_2()
                                        .child(button(
                                            cx,
                                            "profiles-paste",
                                            self.t("Вставить и импортировать", "Paste and import"),
                                            true,
                                            |ui, cx| ui.import_from_clipboard(cx),
                                        ))
                                        .child(button(
                                            cx,
                                            "profiles-paste-vless",
                                            self.t("Только узлы", "Nodes snapshot"),
                                            false,
                                            import_standalone,
                                        )),
                                )
                                .child(caption(self.t(
                                    "«Только узлы» создаёт локальный снимок серверов без правил, DNS и автообновления.",
                                    "“Nodes snapshot” imports servers without rules, DNS, or auto-refresh.",
                                ))),
                        )
                        .child(
                            surface()
                                .flex_1()
                                .p_4()
                                .gap_3()
                                .child(
                                    row()
                                        .gap_2()
                                        .child(art::icon(3, 20., PEARL))
                                        .child(
                                            text(
                                                self.t("С компьютера", "From this device"),
                                                16.,
                                                FG,
                                            )
                                            .font_weight(FontWeight::SEMIBOLD),
                                        ),
                                )
                                .child(
                                    text(
                                        self.t(
                                            "Файлы Mihomo / Remnawave YAML, Happ JSON, Base64/URI и AmneziaWG (.conf).",
                                            "Mihomo / Remnawave YAML, Happ JSON, Base64/URI, and AmneziaWG (.conf) files.",
                                        ),
                                        13.,
                                        MUTED,
                                    )
                                    .flex_1(),
                                )
                                .child(row().child(button(
                                    cx,
                                    "profiles-open-file",
                                    self.t("Открыть файл…", "Open file…"),
                                    false,
                                    |ui, cx| ui.pick(0, cx),
                                ))),
                        ),
                )
                .child(surface().p_4().child(text(
                    self.t(
                        "Профилей пока нет. Импорт не включает VPN автоматически.",
                        "No profiles yet. Importing leaves the VPN disconnected.",
                    ),
                    13.,
                    MUTED,
                )));
        } else {
            out = out.child(
                split()
                    .flex_wrap()
                    .gap_3()
                    .child(
                        row()
                            .gap_2()
                            .child(
                                text(self.t("Профили", "Profiles"), 16., FG)
                                    .font_weight(FontWeight::SEMIBOLD),
                            )
                            .child(
                                text(self.ids.len().to_string(), 12., MUTED)
                                    .font_family("Consolas"),
                            ),
                    )
                    .child(
                        row()
                            .flex_wrap()
                            .gap_2()
                            .child(button(
                                cx,
                                "profiles-paste",
                                self.t("+ Вставить ссылку", "+ Paste subscription"),
                                true,
                                |ui, cx| ui.import_from_clipboard(cx),
                            ))
                            .child(button(
                                cx,
                                "profiles-open-file",
                                self.t("Файл…", "File…"),
                                false,
                                |ui, cx| ui.pick(0, cx),
                            ))
                            .child(button(
                                cx,
                                "profiles-paste-vless",
                                self.t("Только узлы", "Nodes only"),
                                false,
                                import_standalone,
                            )),
                    ),
            );

            let mut ordered_ids = self.ids.clone();
            ordered_ids.sort_by_key(|&id| id != self.plan.profile);
            let mut local_list = surface();
            let last_idx = ordered_ids.len().saturating_sub(1);
            for (idx, &id) in ordered_ids.iter().enumerate() {
                let summary = self.profile_meta.get(&id);
                let url = summary.map_or_else(
                    || setup::path(id).join("source.json").exists(),
                    |s| s.is_https,
                );
                let active = self.plan.profile == id;
                let title = summary.and_then(|s| s.title.clone()).unwrap_or_else(|| {
                    summary.map_or_else(
                        || {
                            let dir = setup::path(id);
                            if url {
                                self.t("Подписка HTTPS", "HTTPS subscription").to_owned()
                            } else if dir.join("awg.conf").exists() {
                                "AmneziaWG".to_owned()
                            } else {
                                "Mihomo YAML".to_owned()
                            }
                        },
                        |s| {
                            if s.is_https {
                                if s.groups > 1 || s.rule_providers > 0 {
                                    self.t("Подписка Remnawave", "Remnawave subscription")
                                        .to_owned()
                                } else {
                                    self.t("Подписка HTTPS", "HTTPS subscription").to_owned()
                                }
                            } else if s.is_awg_file {
                                "AmneziaWG".to_owned()
                            } else {
                                "Mihomo YAML".to_owned()
                            }
                        },
                    )
                });
                let status_text = if active {
                    self.t("Активный профиль", "Active profile")
                } else {
                    self.t("На устройстве", "On this device")
                };
                let id_tag = format!("#{:06}", id % 1_000_000);
                let meta = summary
                    .map(|s| s.format_meta(self.en))
                    .filter(|m| !m.is_empty());
                let subtitle = match meta {
                    Some(m) => format!("{id_tag}  ·  {m}"),
                    None => id_tag,
                };
                let quota_expiry = summary.and_then(|s| s.format_quota_expiry(self.en));
                let quota_ratio = summary.and_then(|s| {
                    let total = s.total?;
                    if total == 0 {
                        return None;
                    }
                    let used = s.used_bytes().unwrap_or(0);
                    Some((used as f32 / total as f32).clamp(0., 1.))
                });
                let quota_color = summary.map_or(CYAN, |s| {
                    let now_secs = setup::now() / 1000;
                    let expired = s.expire.is_some_and(|ts| {
                        let exp_secs = if ts > 100_000_000_000 { ts / 1000 } else { ts };
                        exp_secs > 0 && exp_secs < now_secs
                    });
                    let used = s.used_bytes().unwrap_or(0);
                    let total = s.total.unwrap_or(0);
                    if expired || (total > 0 && used >= total) {
                        CORAL
                    } else if total > 0 && used.saturating_mul(10) >= total.saturating_mul(9) {
                        WARM
                    } else {
                        CYAN
                    }
                });
                let quota_tip = {
                    let mut tip_parts: Vec<String> = Vec::new();
                    if let Some(ts) = summary.and_then(|s| s.updated_at).filter(|&ts| ts > 0) {
                        let d = setup::format_utc_date(ts);
                        tip_parts.push(format!("{}: {d}", self.t("Обновлено", "Updated")));
                    }
                    if let Some(hours) = summary.and_then(|s| s.update_interval_hours) {
                        if self.en {
                            tip_parts.push(format!("auto-refresh every {hours}h"));
                        } else {
                            tip_parts.push(format!("автообновление каждые {hours} ч"));
                        }
                    }
                    (!tip_parts.is_empty()).then(|| SharedString::from(tip_parts.join("  ·  ")))
                };
                let web_page_url = summary.and_then(|s| s.web_page_url.clone());
                let support_url = summary.and_then(|s| s.support_url.clone());
                let has_links = web_page_url.is_some() || support_url.is_some();
                let ask_key = format!("del-{id}");
                let confirming = self.ask == ask_key;

                let info_col = col()
                    .min_w_0()
                    .flex_1()
                    .gap_2()
                    .child(
                        row()
                            .gap_3()
                            .child(
                                tip_text(("profile-name", id), title, 18., FG)
                                    .font_weight(FontWeight::SEMIBOLD),
                            )
                            .child(text(
                                status_text,
                                13.,
                                if active { LAVENDER } else { MUTED },
                            )),
                    )
                    .when_some(quota_expiry, |c, qe| {
                        c.child(
                            col()
                                .gap(px(5.))
                                .pt(px(3.))
                                .child(
                                    text(qe, 15., quota_color)
                                        .id(("profile-quota", id))
                                        .font_family("Consolas")
                                        .font_weight(FontWeight::MEDIUM)
                                        .when_some(quota_tip, |el, tip| {
                                            el.tooltip(tooltip_text(tip))
                                        }),
                                )
                                .when_some(quota_ratio, |qc, ratio| {
                                    let bar_w = 292.0_f32;
                                    let fill_w =
                                        (bar_w * ratio).max(if ratio > 0. { 4. } else { 0. });
                                    qc.child(
                                        div()
                                            .w(px(bar_w))
                                            .h(px(6.))
                                            .rounded_full()
                                            .bg(rgb(0x1e1e26))
                                            .overflow_hidden()
                                            .child(
                                                div()
                                                    .w(px(fill_w))
                                                    .h_full()
                                                    .rounded_full()
                                                    .bg(rgb(quota_color)),
                                            ),
                                    )
                                }),
                        )
                    })
                    .child(caption(subtitle))
                    .when_some(
                        summary.and_then(|s| s.updated_at).filter(|&ts| ts > 0),
                        |c, ts| {
                            c.child(caption(format!(
                                "{}  {}",
                                self.t("Обновлено", "Updated"),
                                setup::format_utc_date(ts)
                            )))
                        },
                    )
                    .when(has_links, |c| {
                        c.child(
                            row()
                                .gap_4()
                                .pt(px(4.))
                                .when_some(web_page_url, |r, link| {
                                    let lbl = self.t("Кабинет ↗", "Account ↗");
                                    r.child(
                                        interactive(
                                            row().gap_1().items_center(),
                                            ("profile-web-url", id),
                                            lbl,
                                            Role::Button,
                                            false,
                                        )
                                        .hover(|s| s.opacity(0.75))
                                        .child(
                                            text(lbl, 12., PEARL).font_weight(FontWeight::MEDIUM),
                                        )
                                        .on_click(
                                            cx.listener(move |_, _, _, _| {
                                                let _ = setup::open_https_url(&link);
                                            }),
                                        ),
                                    )
                                })
                                .when_some(support_url, |r, link| {
                                    let lbl = self.t("Поддержка ↗", "Support ↗");
                                    r.child(
                                        interactive(
                                            row().gap_1().items_center(),
                                            ("profile-support-url", id),
                                            lbl,
                                            Role::Button,
                                            false,
                                        )
                                        .hover(|s| s.opacity(0.75))
                                        .child(
                                            text(lbl, 12., PEARL).font_weight(FontWeight::MEDIUM),
                                        )
                                        .on_click(
                                            cx.listener(move |_, _, _, _| {
                                                let _ = setup::open_https_url(&link);
                                            }),
                                        ),
                                    )
                                }),
                        )
                    });

                let mut r = col()
                    .gap_3()
                    .py_4()
                    .border_b_1()
                    .border_color(rgb(LINE))
                    .id(("profile-row", id))
                    .when(idx == last_idx, |s| s.border_b_0())
                    .child(info_col);
                let mut actions = row().gap_2().flex_wrap();
                if url {
                    actions = actions.child(button(
                        cx,
                        ("profile-refresh", id),
                        self.t("Обновить", "Refresh"),
                        false,
                        move |ui, _| ui.send(Job::Import(Input::Refresh(id))),
                    ));
                }
                actions = actions
                    .child(button(
                        cx,
                        ("profile-configure", id),
                        self.t("Настроить", "Configure"),
                        false,
                        move |ui, _| {
                            if ui.plan.profile != id {
                                let mut next = Plan {
                                    profile: id,
                                    dns: setup::source(id)
                                        .is_ok_and(|mut s| s.import_dns().is_ok()),
                                    tun: setup::path(id).join("awg.conf").exists(),
                                    ..Default::default()
                                };
                                next.carry_settings_from(&ui.plan);
                                ui.plan = next;
                                ui.load();
                                ui.prune_choices();
                                ui.save()
                            }
                            ui.go_settings(6, 1);
                            ui.draft_groups = true;
                        },
                    ))
                    .child(button(
                        cx,
                        ("profile-more", id),
                        self.t("Ещё…", "More…"),
                        false,
                        move |ui, _| {
                            let key = format!("profile-{id}");
                            ui.overflow_popover = if ui.overflow_popover.as_deref() == Some(&key) {
                                None
                            } else {
                                Some(key)
                            };
                            ui.ask.clear();
                        },
                    ));
                r = r.child(actions);
                if self.overflow_popover.as_deref() == Some(format!("profile-{id}").as_str()) {
                    r = r.child(
                        split()
                            .child(caption(self.t(
                                "Удалить профиль и его локальные настройки",
                                "Remove this profile and its local settings",
                            )))
                            .child(danger_button(
                                cx,
                                ("profile-delete", id),
                                if confirming {
                                    self.t("Подтвердить удаление", "Confirm delete")
                                } else {
                                    self.t("Удалить", "Delete")
                                },
                                move |ui, _| {
                                    if ui.ask == ask_key {
                                        ui.ask.clear();
                                        if fs::remove_dir_all(setup::path(id)).is_ok() {
                                            if ui.plan.profile == id {
                                                ui.plan = Plan::default();
                                                ui.save()
                                            }
                                            ui.load()
                                        } else {
                                            ui.fail()
                                        }
                                    } else {
                                        ui.ask = ask_key.clone()
                                    }
                                },
                            )),
                    );
                }
                local_list = local_list.child(r);
            }
            out = out.child(local_list);
        }

        if let Some(s) = &self.status {
            out = out.child(
                text(self.t("В службе", "Installed profiles"), 16., FG)
                    .font_weight(FontWeight::SEMIBOLD)
                    .mt_2(),
            );
            let mut installed_box = surface();
            let sub_visible = self.details().is_some_and(|d| d.subscription != "disabled");
            for (idx, p) in s.profiles.iter().enumerate() {
                let key = p.clone();
                let is_last = idx + 1 == s.profiles.len() && !sub_visible;
                installed_box = installed_box.child(
                    item()
                        .id(("installed-profile", idx))
                        .when(is_last, |r| r.border_b_0())
                        .child(label(
                            ("installed-name", idx),
                            p,
                            if s.profile == *p {
                                self.t("Выбран", "Selected")
                            } else if self.online() {
                                self.t("Для смены отключите VPN", "Disconnect to switch")
                            } else {
                                self.t("Доступен", "Available")
                            },
                        ))
                        .when(&s.profile != p && !self.online() && !self.readonly, |r| {
                            r.child(button(
                                cx,
                                ("installed-apply", idx),
                                self.t("Применить", "Apply"),
                                false,
                                move |ui, _| {
                                    ui.send(Job::Control(Control::UseProfile {
                                        profile: key.clone(),
                                    }))
                                },
                            ))
                        }),
                )
            }
            if let Some(d) = self.details().filter(|d| d.subscription != "disabled") {
                let hint = match d.subscription.as_str() {
                    "running" => self.t("Обновляется…", "Refreshing…"),
                    "failed" => self.t("Ошибка обновления", "Refresh failed"),
                    _ if d.refresh_pending_reconnect => {
                        self.t("Есть изменения — можно применить", "Changes ready to apply")
                    }
                    "up_to_date" => self.t("Актуальна", "Up to date"),
                    "published" => self.t("Обновлена", "Updated"),
                    _ => self.t("Готова к обновлению", "Ready to refresh"),
                };
                installed_box = installed_box.child(
                    item()
                        .border_b_0()
                        .child(label(
                            "profiles-sub-label",
                            self.t("Подписка службы", "Installed subscription"),
                            hint,
                        ))
                        .when(d.subscription != "running" && !self.readonly, |s| {
                            s.child(button(
                                cx,
                                "profiles-refresh-sub",
                                self.t("Запросить обновление", "Request refresh"),
                                false,
                                |ui, _| ui.send(Job::Control(Control::RefreshSubscription)),
                            ))
                        }),
                );
            }
            out = out.child(installed_box);
        }
        out
    }

    pub(super) fn routing(&self, w: &Window, narrow: bool, cx: &Context<Self>) -> Div {
        let mut out = col().gap_4().child(self.trace_workbench(w, narrow, cx));

        if self.rules.is_empty() {
            return out.child(self.empty(
                cx,
                self.t("Нет правил профиля", "No profile rules"),
                self.t(
                    "Здесь появятся правила доменов, IP и приложений из импортированного профиля.",
                    "Domain, IP, and application rules from your imported profile will appear here.",
                ),
            ));
        }

        out = out.child(
            split()
                .child(
                    text(self.t("Таблица правил", "Rule table"), 15., FG)
                        .font_weight(FontWeight::SEMIBOLD),
                )
                .child(
                    text(
                        format!("{} {}", self.rules.len(), self.t("строк", "rules")),
                        12.,
                        MUTED,
                    )
                    .font_family("Consolas"),
                ),
        );

        out = out.child(input::render_input(
            &self.rules_input,
            "routing-rules-input",
            self.t(
                "Фильтр таблицы правил (тип, шаблон или цель · Ctrl+F)",
                "Filter rule table (type, pattern, or target · Ctrl+F)",
            ),
            self.t("Фильтр таблицы правил", "Filter rule table"),
            self.t("Очистить фильтр", "Clear filter"),
            |ui, _| ui.rules_input.clear(),
            w,
            cx,
        ));

        let filter_q = self.rules_input.text.trim();
        let selected_rule = if self.trace_input.text.trim().is_empty() {
            None
        } else {
            self.effective_trace().0.rule_line
        };
        let header = surface().p_0().overflow_hidden().child(
            row()
                .w_full()
                .px_4()
                .py_2()
                .bg(rgb(PANEL_HI))
                .border_b_1()
                .border_color(rgb(LINE))
                .child(
                    text("#", 12., MUTED)
                        .font_family("Consolas")
                        .w(px(46.))
                        .flex_shrink_0(),
                )
                .child(
                    text(self.t("Тип", "Type"), 12., MUTED)
                        .w(px(136.))
                        .flex_shrink_0(),
                )
                .child(
                    text(self.t("Шаблон", "Pattern"), 12., MUTED)
                        .flex_1()
                        .min_w_0(),
                )
                .child(
                    text(self.t("Цель", "Target"), 12., MUTED)
                        .pl_1()
                        .w(px(if narrow { 176. } else { 260. }))
                        .flex_shrink_0(),
                ),
        );
        let mut table = col()
            .id("trace-rule-rows")
            .w_full()
            .max_h(px(378.))
            .overflow_y_scroll();
        let mut matched = 0usize;
        let mut truncated_list = false;
        for (i, raw) in self.rules.iter().enumerate() {
            if !matches_query(raw, filter_q) {
                continue;
            }
            matched += 1;
            if matched > 250 {
                truncated_list = true;
                break;
            }
            let (kind, pattern, target) = if let Some(parsed) = parse_rule_line(raw) {
                (parsed.kind, parsed.pattern, parsed.target)
            } else {
                ("RAW".into(), raw.clone(), "—".into())
            };
            let target_color = if target.eq_ignore_ascii_case("DIRECT") {
                WARM
            } else if target.eq_ignore_ascii_case("REJECT")
                || target.eq_ignore_ascii_case("REJECT-DROP")
            {
                CORAL
            } else if target.eq_ignore_ascii_case("DNS-OUT") {
                CYAN
            } else if target == "—" || target.eq_ignore_ascii_case("PASS") {
                MUTED
            } else {
                LAVENDER
            };
            let pattern_display = if pattern.is_empty() {
                "*".to_owned()
            } else {
                pattern
            };
            table = table.child(
                row()
                    .w_full()
                    .min_h(px(46.))
                    .when(selected_rule != Some(i + 1), |r| {
                        r.hover(|s| s.bg(rgb(PANEL_HI)))
                    })
                    .when(selected_rule == Some(i + 1), |s| s.bg(rgb(SELECTED)))
                    .px_4()
                    .py_2()
                    .border_b_1()
                    .border_color(rgb(LINE))
                    .child(
                        text(format!("{:03}", i + 1), 12.5, MUTED)
                            .font_family("Consolas")
                            .w(px(46.))
                            .flex_shrink_0(),
                    )
                    .child(
                        text(kind, 12.5, PEARL)
                            .id(("rule-kind", i))
                            .font_family("Consolas")
                            .w(px(136.))
                            .flex_shrink_0(),
                    )
                    .child(
                        text(pattern_display, 13.5, FG)
                            .id(("rule-pat", i))
                            .min_w_0()
                            .flex_1()
                            .font_family("Consolas"),
                    )
                    .child(
                        text(target, 13., target_color)
                            .id(("rule-tgt", i))
                            .pl_1()
                            .font_weight(FontWeight::SEMIBOLD)
                            .w(px(if narrow { 176. } else { 260. }))
                            .flex_shrink_0(),
                    ),
            );
        }

        if matched == 0 {
            out = out.child(surface().p_4().child(caption(self.t(
                "По фильтру таблицы правил совпадений нет.",
                "No rules match the current table filter.",
            ))));
        } else {
            out = out.child(header.child(table));
            if truncated_list {
                out = out.child(caption(self.t(
                    "Показаны первые 250 правил. Уточните фильтр.",
                    "Showing first 250 rules. Refine the filter.",
                )));
            }
        }
        out
    }

    pub(super) fn connections(&self, w: &Window, cx: &Context<Self>) -> Div {
        let mut line = row()
            .relative()
            .gap_0()
            .p(px(3.))
            .rounded(px(8.))
            .bg(rgb(BG))
            .border_1()
            .border_color(rgb(BORDER_CTRL))
            .w(px(416.))
            .flex_shrink_0()
            .child(
                div()
                    .absolute()
                    .left(px(3. + 102. * self.filter_pos.value(self.now)))
                    .top(px(3.))
                    .h(px(30.))
                    .w(px(102.))
                    .bg(rgb(FG))
                    .rounded(px(6.)),
            );
        for (i, v) in [
            self.t("Все", "All"),
            "TCP",
            "UDP",
            self.t("Активные", "Active"),
        ]
        .iter()
        .enumerate()
        {
            let active = (self.filter_pos.value(self.now) - i as f32).abs() < 0.5;
            line = line.child(
                interactive(
                    row()
                        .relative()
                        .justify_center()
                        .w(px(102.))
                        .h(px(30.))
                        .rounded(px(6.)),
                    ("filter", i),
                    *v,
                    Role::Tab,
                    active,
                )
                .aria_selected(active)
                .child(
                    text(*v, 13., if active { BG } else { PEARL }).font_weight(if active {
                        FontWeight::SEMIBOLD
                    } else {
                        FontWeight::MEDIUM
                    }),
                )
                .on_click(cx.listener(move |ui, _, _, cx| {
                    ui.filter = i;
                    cx.notify()
                })),
            );
        }

        let Some(d) = self.details().filter(|d| !d.connections.is_empty()) else {
            return col().gap_3().child(self.empty(
                cx,
                self.t("Нет соединений", "No connections"),
                self.t(
                    "Список обновится автоматически при передаче данных. Для AWG доступны только общие счётчики.",
                    "Traffic appears here automatically while connected. AWG only reports aggregate totals.",
                ),
            ));
        };

        let mut out = col().gap_3().child(line).child(input::render_input(
            &self.connections_input,
            "connections-search-input",
            self.t(
                "Фильтр по адресу, процессу, правилу или выходу (Ctrl+F)",
                "Filter by destination, process, rule, or outbound (Ctrl+F)",
            ),
            self.t("Фильтр соединений", "Filter connections"),
            self.t("Очистить фильтр", "Clear filter"),
            |ui, _| ui.connections_input.clear(),
            w,
            cx,
        ));

        let q = self.connections_input.text.trim();
        let session = d.session;
        let mut n = 0usize;
        let mut list = col().w_full().gap_1();

        for c in d.connections.iter().rev() {
            let addr = format!("{}:{}", c.destination, c.port);
            let route = c.outbound.as_deref().unwrap_or("—");
            let proc_name = c.process.as_deref().unwrap_or("");
            let rule_text = c.rule.as_deref().unwrap_or("");
            let target_text = c.target.as_deref().unwrap_or("");
            let text_match = matches_query(&addr, q)
                || matches_query(route, q)
                || matches_query(proc_name, q)
                || matches_query(rule_text, q)
                || matches_query(target_text, q);
            if !text_match
                || match self.filter {
                    1 => !c.tcp,
                    2 => c.tcp,
                    3 => !c.active,
                    _ => false,
                }
            {
                continue;
            }
            let id = c.id;
            let open = self.inspect == Some((session, id));
            let rule_summary = match (c.rule_line, c.rule.as_deref(), c.target.as_deref()) {
                (Some(line), Some(rule), _) => format!("#{line} {rule}"),
                (None, Some(rule), _) => rule.to_owned(),
                (Some(line), None, Some(t)) => format!("#{line} → {t}"),
                (None, None, Some(t)) => t.to_owned(),
                _ => route.to_owned(),
            };
            let outcome = if route.eq_ignore_ascii_case("DIRECT") {
                RouteOutcome::Direct
            } else if route.eq_ignore_ascii_case("REJECT")
                || route.eq_ignore_ascii_case("REJECT-DROP")
            {
                RouteOutcome::Reject
            } else if route.eq_ignore_ascii_case("DNS-OUT") {
                RouteOutcome::Dns
            } else {
                RouteOutcome::Proxy
            };
            let (out_bg, out_border, out_color, out_icon) = match outcome {
                RouteOutcome::Proxy => (SUCCESS_BG, SUCCESS_BORDER, GREEN, 8usize),
                RouteOutcome::Direct => (WARN_BG, WARN_BORDER, WARM, 4),
                RouteOutcome::Reject => (DANGER_BG, DANGER_BORDER, CORAL, 32),
                RouteOutcome::Dns => (PANEL_HI, CYAN, CYAN, 29),
                RouteOutcome::None => (PANEL_HI, LINE, MUTED, 19),
            };

            let mut r = item()
                .id(("flow-row", id))
                .gap_2()
                .when_some(c.process.as_deref(), |row_el, proc| {
                    row_el.child(
                        div()
                            .px_2()
                            .py(px(3.))
                            .rounded(px(6.))
                            .bg(rgb(PANEL_HI))
                            .border_1()
                            .border_color(rgb(LINE))
                            .max_w(px(200.))
                            .flex_shrink_0()
                            .child(
                                tip_text(("flow-proc", id), proc, 12.5, PEARL)
                                    .font_family("Consolas"),
                            ),
                    )
                })
                .child(
                    col()
                        .flex_1()
                        .min_w_0()
                        .gap_1()
                        .child(text(addr.clone(), 14., FG).id(("flow-addr", id)).min_w_0())
                        .child(
                            text(rule_summary.clone(), 12.5, MUTED)
                                .id(("flow-rule", id))
                                .min_w_0()
                                .font_family("Consolas"),
                        ),
                )
                .child(
                    row()
                        .gap(px(6.))
                        .px(px(10.))
                        .py(px(4.))
                        .rounded_full()
                        .bg(rgb(out_bg))
                        .border_1()
                        .border_color(rgb(out_border))
                        .max_w(px(320.))
                        .flex_shrink_0()
                        .child(art::icon(out_icon, 12.5, out_color))
                        .child(
                            text(
                                crate::dashboard::display_node_name(route).to_owned(),
                                12.5,
                                out_color,
                            )
                            .id(("flow-out", id))
                            .min_w_0(),
                        ),
                )
                .child(
                    div()
                        .px_2()
                        .py(px(2.))
                        .rounded(px(6.))
                        .bg(rgb(PANEL_HI))
                        .border_1()
                        .border_color(rgb(LINE))
                        .flex_shrink_0()
                        .child(
                            text(if c.tcp { "TCP" } else { "UDP" }, 12., MUTED)
                                .font_family("Consolas"),
                        ),
                )
                .child(
                    row()
                        .gap_1()
                        .flex_shrink_0()
                        .child(art::icon(
                            if c.active { 12 } else { 15 },
                            12.,
                            if c.active { GREEN } else { MUTED },
                        ))
                        .child(text(
                            if c.active {
                                self.t("Активно", "Active")
                            } else {
                                self.t("Закрыто", "Closed")
                            },
                            12.,
                            if c.active { PEARL } else { MUTED },
                        )),
                )
                .child(
                    interactive(
                        row()
                            .justify_center()
                            .min_h(px(30.))
                            .w(px(30.))
                            .rounded(px(6.))
                            .bg(rgb(PANEL_HI))
                            .border_1()
                            .border_color(rgb(BORDER_CTRL))
                            .text_color(rgb(PEARL))
                            .text_size(px(14.)),
                        ("flow-toggle", id),
                        if open {
                            self.t("Скрыть подробности", "Hide details")
                        } else {
                            self.t("Показать подробности", "Show details")
                        },
                        Role::Button,
                        false,
                    )
                    .aria_expanded(open)
                    .hover(|s| s.bg(rgb(PANEL_ACTIVE)).border_color(rgb(PEARL)))
                    .child(if open { "−" } else { "+" })
                    .on_click(cx.listener(move |ui, _, _, cx| {
                        ui.inspect = (!open).then_some((session, id));
                        cx.notify()
                    })),
                );
            if open && c.active && !self.readonly {
                r = r.child(danger_button(
                    cx,
                    ("flow-close", id),
                    self.t("Закрыть", "Close"),
                    move |ui, _| ui.send(Job::Control(Control::CloseConnection { session, id })),
                ));
            }
            list = list.child(r);
            n += 1;

            if open {
                let elapsed = setup::now().saturating_sub(c.started_unix_ms) / 1000;
                let rule_full = match (c.rule_line, c.rule.as_deref()) {
                    (Some(line), Some(rule)) => format!("#{line} {rule}"),
                    (None, Some(rule)) => rule.to_owned(),
                    (Some(line), None) => format!("#{line}"),
                    (None, None) => "—".to_owned(),
                };
                let target_full = match (c.target.as_deref(), c.outbound.as_deref()) {
                    (Some(t), Some(o)) if t != o => format!("{t} → {o}"),
                    (Some(t), _) => t.to_owned(),
                    (None, Some(o)) => o.to_owned(),
                    (None, None) => "—".to_owned(),
                };
                let kv = |k: &'static str, v: String| {
                    row()
                        .items_start()
                        .gap_3()
                        .child(text(k, 12., MUTED).w(px(110.)).flex_shrink_0())
                        .child(
                            text(v, 12., PEARL)
                                .font_family("Consolas")
                                .flex_1()
                                .min_w_0(),
                        )
                };
                let is_domain_dest = c.destination.parse::<std::net::IpAddr>().is_err()
                    && c.destination.contains('.');
                let quick_actions = if !self.readonly && !self.awg_profile {
                    let mut bar = row().flex_wrap().gap_2().pt_2();
                    if let Some(proc_name) = c.process.clone().filter(|p| !p.is_empty()) {
                        let p1 = proc_name.clone();
                        let p2 = proc_name.clone();
                        bar = bar
                            .child(button(
                                cx,
                                ("flow-app-direct", id),
                                format!("{proc_name} → {}", self.t("Напрямую", "Direct")),
                                false,
                                move |ui, _| {
                                    ui.set_app_rule(p1.clone(), "DIRECT".into());
                                    ui.failed = false;
                                    ui.feedback = Instant::now();
                                    ui.message = ui
                                        .t(
                                            "Добавлено в 01 Приложения (Напрямую)",
                                            "Added to 01 Apps (Direct)",
                                        )
                                        .into();
                                },
                            ))
                            .child(button(
                                cx,
                                ("flow-app-vpn", id),
                                format!("{proc_name} → VPN"),
                                false,
                                move |ui, _| {
                                    ui.set_app_rule(p2.clone(), "AUTO".into());
                                    ui.failed = false;
                                    ui.feedback = Instant::now();
                                    ui.message = ui
                                        .t(
                                            "Добавлено в 01 Приложения (VPN)",
                                            "Added to 01 Apps (VPN)",
                                        )
                                        .into();
                                },
                            ));
                    }
                    if is_domain_dest {
                        let d1 = c.destination.clone();
                        let d2 = c.destination.clone();
                        bar = bar
                            .child(button(
                                cx,
                                ("flow-dom-direct", id),
                                format!(
                                    "{} → {}",
                                    self.t("Домен", "Domain"),
                                    self.t("Напрямую", "Direct")
                                ),
                                false,
                                move |ui, _| {
                                    ui.quick_override_domain(&d1, "DIRECT");
                                    ui.failed = false;
                                    ui.feedback = Instant::now();
                                    ui.message = ui
                                        .t(
                                            "Добавлено в 02 Сервисы (Напрямую)",
                                            "Added to 02 Services (Direct)",
                                        )
                                        .into();
                                },
                            ))
                            .child(button(
                                cx,
                                ("flow-dom-vpn", id),
                                format!("{} → VPN", self.t("Домен", "Domain")),
                                false,
                                move |ui, _| {
                                    ui.quick_override_domain(&d2, "AUTO");
                                    ui.failed = false;
                                    ui.feedback = Instant::now();
                                    ui.message = ui
                                        .t(
                                            "Добавлено в 02 Сервисы (VPN)",
                                            "Added to 02 Services (VPN)",
                                        )
                                        .into();
                                },
                            ));
                    }
                    Some(bar)
                } else {
                    None
                };

                list = list.child(
                    col()
                        .gap_1()
                        .px_4()
                        .py_3()
                        .mb_2()
                        .rounded(px(8.))
                        .bg(rgb(PANEL))
                        .border_1()
                        .border_color(rgb(LINE))
                        .child(kv(self.t("Адрес", "Destination"), addr))
                        .child(kv(
                            self.t("Процесс", "Process"),
                            c.process.clone().unwrap_or_else(|| "—".into()),
                        ))
                        .child(kv(self.t("Правило", "Rule"), rule_full))
                        .child(kv(self.t("Цель / Выход", "Target / Exit"), target_full))
                        .child(kv(
                            self.t("Трафик", "Traffic"),
                            format!(
                                "#{id}  ·  ↓ {}  ·  ↑ {}  ·  {} {}",
                                bytes(c.received),
                                bytes(c.sent),
                                elapsed,
                                self.t("с", "s")
                            ),
                        ))
                        .when_some(quick_actions, |c, bar| c.child(bar)),
                );
            }
        }

        if n == 0 {
            out = out.child(text(self.t("Нет совпадений", "No matches"), 14., MUTED));
        } else {
            out = out.child(list);
        }
        out
    }

    fn admin_btn(
        &self,
        cx: &Context<Self>,
        id: &'static str,
        verb: &'static str,
        title: &'static str,
        destructive: bool,
    ) -> Stateful<Div> {
        let needs_confirm = matches!(verb, "uninstall" | "guard" | "recover" | "stop");
        let label = if needs_confirm && self.ask == verb {
            self.t("Подтвердить UAC", "Confirm UAC")
        } else {
            title
        };
        let action = move |ui: &mut Ui, _: &mut Context<Ui>| {
            if !needs_confirm || ui.ask == verb {
                ui.ask.clear();
                if matches!(verb, "install" | "start")
                    && ui.plan.profile != 0
                    && setup::save(&ui.plan).is_err()
                {
                    ui.fail();
                    return;
                }
                ui.send(Job::Admin(verb))
            } else {
                ui.ask = verb.into()
            }
        };
        if destructive {
            danger_button(cx, id, label, action)
        } else {
            button(cx, id, label, verb == "install", action)
        }
    }

    pub(super) fn settings(&self, _w: &Window, cx: &Context<Self>) -> Div {
        if self.settings_sub == 4 {
            return self.updates_panel(cx);
        }
        if self.settings_sub != 1 {
            let live_mode = if self.status.is_some() {
                self.service_mode()
            } else {
                self.mode()
            };
            let (svc_dot, svc_status) = if self.online() {
                (
                    GREEN,
                    format!("{} · {live_mode}", self.t("Подключено", "Connected")),
                )
            } else if self.status.is_some() {
                (
                    CYAN,
                    format!("{} · {live_mode}", self.t("Служба готова", "Service ready")),
                )
            } else if self.scm.is_some_and(|s| s.stopped) {
                (
                    WARM,
                    self.t("Служба остановлена", "Service stopped").to_owned(),
                )
            } else {
                (
                    MUTED,
                    format!(
                        "{} · {}",
                        self.t("Служба не установлена", "Service not installed"),
                        self.mode()
                    ),
                )
            };

            let lang_switch = {
                let mut seg = row()
                    .gap(px(2.))
                    .h(px(34.))
                    .p(px(3.))
                    .rounded_full()
                    .border(px(1.25))
                    .border_color(rgb(BORDER_CTRL))
                    .flex_shrink_0();
                for (is_en, title) in [(false, "Русский"), (true, "English")] {
                    let active = self.en == is_en;
                    seg = seg.child(
                        interactive(
                            row()
                                .justify_center()
                                .h(px(26.))
                                .px_3()
                                .rounded_full()
                                .when(active, |s| s.bg(rgb(PANEL_ACTIVE))),
                            ("settings-language-opt", is_en as usize),
                            title,
                            Role::RadioButton,
                            false,
                        )
                        .aria_selected(active)
                        .hover(move |s| if active { s } else { s.bg(rgb(PANEL_HI)) })
                        .child(
                            text(title, 12., if active { FG } else { MUTED }).font_weight(
                                if active {
                                    FontWeight::SEMIBOLD
                                } else {
                                    FontWeight::MEDIUM
                                },
                            ),
                        )
                        .on_click(cx.listener(move |ui, _, _, cx| {
                            if ui.en != is_en {
                                ui.en = is_en;
                                ui.prefs();
                                cx.notify();
                            }
                        })),
                    );
                }
                seg
            };

            let live_details = self.details();
            let mut app_card = surface().child(
                item()
                    .min_h(px(54.))
                    .child(label(
                        "settings-gui-autostart-label",
                        self.t("Запускать в трее с Windows", "Launch in tray with Windows"),
                        self.t(
                            "Открывать иконку yokaze в трее при входе в систему",
                            "Start yokaze minimized to the system tray on sign-in",
                        ),
                    ))
                    .child(toggle(
                        cx,
                        "settings-gui-autostart-toggle",
                        self.t("Запускать в трее с Windows", "Launch in tray with Windows"),
                        self.gui_autostart,
                        self.toggle_pos("settings-gui-autostart-toggle", self.gui_autostart),
                        |ui, _| {
                            ui.toggle_gui_autostart();
                            ui.plan.auto = ui.gui_autostart;
                            ui.save();
                        },
                    )),
            );

            if let Some(d) = live_details {
                let (gaming, auto_connect) = (d.gaming, d.auto_connect);
                app_card = app_card.child(
                    item()
                        .min_h(px(54.))
                        .child(if d.persistent_settings {
                            text(self.t("Автоподключение", "Auto-connect"), 13.5, FG)
                                .font_weight(FontWeight::MEDIUM)
                                .into_any_element()
                        } else {
                            label(
                                "settings-autoconnect-label",
                                self.t("Автоподключение", "Auto-connect"),
                                self.t("Только в текущей сессии", "Current session only"),
                            )
                            .into_any_element()
                        })
                        .when(!self.readonly, |s| {
                            s.child(toggle(
                                cx,
                                "settings-autoconnect-toggle",
                                self.t("Автоподключение", "Auto-connect"),
                                auto_connect,
                                self.toggle_pos("settings-autoconnect-toggle", auto_connect),
                                move |ui, _| {
                                    ui.send(Job::Control(Control::Preferences {
                                        gaming,
                                        auto_connect: !auto_connect,
                                    }))
                                },
                            ))
                        }),
                );
                if d.supports_gaming && gaming {
                    app_card = app_card.child(
                        item()
                            .min_h(px(54.))
                            .child(text("Gaming Mode", 13.5, FG).font_weight(FontWeight::MEDIUM))
                            .when(!self.readonly, |s| {
                                s.child(toggle(
                                    cx,
                                    "settings-gaming-toggle",
                                    "Gaming Mode",
                                    gaming,
                                    self.toggle_pos("settings-gaming-toggle", gaming),
                                    move |ui, _| {
                                        ui.send(Job::Control(Control::Preferences {
                                            gaming: !gaming,
                                            auto_connect,
                                        }))
                                    },
                                ))
                            }),
                    );
                }
            }

            let appearance = surface()
                .child(
                    item()
                        .min_h(px(54.))
                        .child(
                            text(self.t("Язык", "Language"), 13.5, FG)
                                .font_weight(FontWeight::MEDIUM),
                        )
                        .child(lang_switch),
                )
                .child(
                    item()
                        .min_h(px(54.))
                        .child(
                            text(self.t("Уменьшить анимацию", "Reduced motion"), 13.5, FG)
                                .font_weight(FontWeight::MEDIUM),
                        )
                        .child(toggle(
                            cx,
                            "settings-reduced-toggle",
                            self.t("Уменьшить анимацию", "Reduced motion"),
                            self.reduced,
                            self.toggle_pos("settings-reduced-toggle", self.reduced),
                            |ui, _| {
                                ui.reduced = !ui.reduced;
                                ui.prefs()
                            },
                        )),
                )
                .child(
                    item()
                        .child(label(
                            "oled-label",
                            self.t("Чёрный фон", "Black background"),
                            self.t("Чистый чёрный для OLED", "Pure black for OLED displays"),
                        ))
                        .child(toggle(
                            cx,
                            "oled",
                            self.t("Чёрный фон", "Black background"),
                            self.oled,
                            self.toggle_pos("oled", self.oled),
                            |ui, _| {
                                ui.oled = !ui.oled;
                                ui.prefs()
                            },
                        )),
                )
                .child(
                    item()
                        .border_b_0()
                        .child(label(
                            "large-label",
                            self.t("Увеличенный текст", "Larger text"),
                            self.t(
                                "Увеличить подписи и интервалы",
                                "Increase labels and spacing",
                            ),
                        ))
                        .child(toggle(
                            cx,
                            "large",
                            self.t("Увеличенный текст", "Larger text"),
                            self.larger_text,
                            self.toggle_pos("large", self.larger_text),
                            |ui, _| {
                                ui.larger_text = !ui.larger_text;
                                ui.prefs()
                            },
                        )),
                );
            app_card = app_card.child(
                item()
                    .border_b_0()
                    .min_h(px(54.))
                    .child(
                        text(self.t("Экран приветствия", "Welcome guide"), 13.5, FG)
                            .font_weight(FontWeight::MEDIUM),
                    )
                    .child(button(
                        cx,
                        "settings-show-welcome",
                        self.t("Открыть", "Show"),
                        false,
                        |ui, _| {
                            ui.go(1);
                            ui.show_guide = true;
                        },
                    )),
            );

            let guard_status = if self.plan.guard.is_some() {
                name(&self.plan.guard)
            } else {
                self.t("Выключен", "Off").to_owned()
            };
            let reset_confirm = self.ask == "reset-custom-rules";

            let system_card = surface()
                .child(
                    item()
                        .min_h(px(54.))
                        .gap_3()
                        .child(
                            row()
                                .gap_2()
                                .flex_1()
                                .min_w_0()
                                .child(
                                    div()
                                        .size(px(7.))
                                        .rounded_full()
                                        .bg(rgb(svc_dot))
                                        .flex_shrink_0(),
                                )
                                .child(
                                    text(svc_status, 13.5, FG)
                                        .font_weight(FontWeight::MEDIUM)
                                        .truncate(),
                                ),
                        )
                        .child(button(
                            cx,
                            "settings-summary-open-net",
                            self.t("Сеть и узлы", "Network"),
                            false,
                            |ui, _| ui.go_settings(6, 1),
                        )),
                )
                .child(
                    item()
                        .min_h(px(54.))
                        .child(
                            text(
                                format!(
                                    "{}  ·  {}",
                                    self.t("Маршруты программ", "App rules"),
                                    self.plan.app_rules.len()
                                ),
                                13.5,
                                FG,
                            )
                            .font_weight(FontWeight::MEDIUM),
                        )
                        .child(button(
                            cx,
                            "settings-open-apps-routing",
                            self.t("Открыть", "Open"),
                            false,
                            |ui, _| ui.go_routing(0),
                        )),
                );
            let protection = surface()
                .child(item().child(label(
                    "protection-state",
                    self.t("Защита WFP", "WFP protection"),
                    self.protection(),
                )))
                .child(
                    item()
                        .child(label(
                            "settings-guard-label",
                            format!("Kill Switch  ·  {guard_status}"),
                            self.t(
                                "Блокирует выбранный .exe при обрыве туннеля",
                                "Blocks the selected .exe if the tunnel drops",
                            ),
                        ))
                        .child(button(
                            cx,
                            "settings-guard-btn",
                            if self.plan.guard.is_some() {
                                self.t("Отключить", "Disable")
                            } else {
                                self.t("Выбрать .exe…", "Choose .exe…")
                            },
                            false,
                            |ui, cx| {
                                if ui.plan.guard.take().is_some() {
                                    ui.save()
                                } else {
                                    ui.pick(2, cx)
                                }
                            },
                        )),
                );
            let system_card = system_card.child(
                item()
                    .child(label(
                        "settings-diag-copy-lbl",
                        self.t("Диагностический отчёт", "Diagnostics report"),
                        self.t("Без ключей и паролей", "Excludes keys and secrets"),
                    ))
                    .child(button(
                        cx,
                        "settings-copy-diagnostics",
                        self.t("Скопировать", "Copy"),
                        false,
                        |ui, cx| ui.copy_diagnostics(cx),
                    )),
            );
            let danger = surface().child(
                item()
                    .border_b_0()
                    .child(label(
                        "settings-reset-rules-lbl",
                        self.t("Сбросить личные правила", "Reset custom rules"),
                        self.t(
                            "Очистит правила программ, сайтов и выбранный сервер",
                            "Clears app rules, site overrides, and pinned server",
                        ),
                    ))
                    .child(danger_button(
                        cx,
                        "settings-reset-btn",
                        if reset_confirm {
                            self.t("Подтвердить сброс", "Confirm reset")
                        } else {
                            self.t("Сбросить", "Reset")
                        },
                        |ui, _| {
                            if ui.ask == "reset-custom-rules" {
                                ui.ask.clear();
                                ui.plan.service_routes.clear();
                                ui.plan.app_rules.clear();
                                ui.plan.full_server = None;
                                ui.plan.full_mode = false;
                                ui.sync_domain_rules();
                                ui.sync_app_rules();
                                ui.failed = false;
                                ui.feedback = Instant::now();
                                ui.message = ui
                                    .t(
                                        "Личные правила сброшены — работают правила подписки",
                                        "Custom rules cleared — subscription rules are active",
                                    )
                                    .into();
                            } else {
                                ui.ask = "reset-custom-rules".into();
                            }
                        },
                    )),
            );

            return match self.settings_sub {
                2 => col()
                    .gap_3()
                    .child(section_title(self.t("Интерфейс", "Interface")))
                    .child(appearance),
                3 => col()
                    .gap_3()
                    .child(section_title(
                        self.t("Защита соединения", "Connection protection"),
                    ))
                    .child(protection)
                    .child(button(
                        cx,
                        "protection-diag",
                        self.t("Диагностика и восстановление", "Diagnostics and recovery"),
                        false,
                        |ui, _| ui.go(7),
                    )),
                _ => {
                    col()
                        .gap_3()
                        .child(
                            row()
                                .gap_2()
                                .child(art::icon(16, 18., LAVENDER))
                                .child(section_title(self.t("Запуск приложения", "Startup"))),
                        )
                        .child(app_card)
                        .child(self.updates_entry(cx))
                        .child(row().gap_2().child(art::icon(34, 18., LAVENDER)).child(
                            section_title(self.t("Система и маршруты", "System and routing")),
                        ))
                        .child(system_card)
                        .child(
                            row()
                                .gap_2()
                                .child(art::icon(43, 18., MUTED))
                                .child(section_title(self.t("Сброс настроек", "Reset settings"))),
                        )
                        .child(danger)
                }
            };
        }

        let out = col()
            .gap_4()
 .when(self.status.is_none() && self.scm.is_none() && self.plan.profile!=0 && !self.compact,|c|c.child(self.setup_steps(1)))
.child(
                split()
                    .child(
                        text(
                            self.t("Режим работы и сеть", "Operating mode & network"),
                            16.,
                            FG,
                        )
                        .font_weight(FontWeight::SEMIBOLD),
                    )
                    .child(caption(
                        if self.details().is_some_and(|d| d.can_switch_mode) && !self.awg_profile {
                            if self.online() {
                                self.t(
                                    "Отключите VPN для смены режима",
                                    "Disconnect VPN to switch mode",
                                )
                                .into()
                            } else {
                                self.t(
                                    "Переключается мгновенно без UAC",
                                    "Switches instantly without UAC",
                                )
                                .into()
                            }
                        } else if let Some(active) = self
                            .details()
                            .map(|_| self.service_mode())
                            .filter(|&m| m != self.mode())
                        {
                            format!("{}: {active}", self.t("Сейчас в службе", "Running service"))
                        } else {
                            self.t(
                                "Применяется при установке службы",
                                "Applied on installation",
                            )
                            .into()
                        },
                    )),
            )
            .when(!self.awg_profile, |s| s.child(self.mode_tiles(cx)))
            .when(self.awg_profile, |s| {
                s.child(
                    surface().child(
                        item()
                            .border_b_0()
                            .child(label(
                                "settings-awg-mode-lbl",
                                "AmneziaWG (BoringTun)",
                                self.t(
                                    "Нативный игровой UDP-туннель · маршрутизация следует AllowedIPs из профиля.",
                                    "Native gaming UDP tunnel · routing follows AllowedIPs from your profile.",
                                ),
                            ))
                            .child(
                                text("Full TUN", 12., GREEN)
                                    .font_family("Consolas")
                                    .font_weight(FontWeight::SEMIBOLD),
                            ),
                    ),
                )
            });

        let mut settings = surface();
        if self.awg_profile {
            settings = settings.child(
                row()
                    .gap_2()
                    .py_2()
                    .border_b_1()
                    .border_color(rgb(LINE))
                    .child(art::icon(31, 14., WARM))
                    .child(text(
                        self.t(
                            "AWG · Без IPv6-адреса в профиле трафик IPv6 идёт вне туннеля.",
                            "AWG · Without an IPv6 address in the profile, IPv6 traffic bypasses the tunnel.",
                        ),
                        12.5,
                        WARM,
                    )),
            );
        }

        if let Some(listen_addr) = self
            .status
            .as_ref()
            .filter(|s| {
                !self.plan.tun
                    || s.details
                        .as_deref()
                        .is_some_and(|d| d.backend == "system_proxy")
            })
            .and_then(|s| s.proxy_address)
        {
            let addr_owned = listen_addr.to_string();
            let addr_copy = addr_owned.clone();
            settings = settings.child(
                item()
                    .child(label(
                        "settings-local-proxy-lbl",
                        format!(
                            "{}  ·  {addr_owned}",
                            self.t("Локальный HTTP-прокси", "Local HTTP proxy")
                        ),
                        self.t(
                            "Адрес для ручной настройки Telegram, Firefox или терминала.",
                            "Local proxy endpoint for Telegram, Firefox, or CLI tools.",
                        ),
                    ))
                    .child(button(
                        cx,
                        "settings-copy-proxy-addr",
                        self.t("Скопировать", "Copy"),
                        false,
                        move |ui, cx| {
                            cx.write_to_clipboard(ClipboardItem::new_string(addr_copy.clone()));
                            ui.failed = false;
                            ui.feedback = Instant::now();
                            ui.message = ui
                                .t("Адрес прокси скопирован", "Proxy address copied")
                                .into();
                        },
                    )),
            );
        }

        if self.plan.tun || self.awg_profile {
            let mut pills = row().flex_wrap().gap_2().pt_1();
            let auto_sel = self.plan.uplink == 0;
            pills = pills.child(
                interactive(
                    row()
                        .gap(px(6.))
                        .h(px(30.))
                        .px_3()
                        .rounded_full()
                        .when(auto_sel, |s| s.bg(rgb(PANEL_HI)))
                        .when(!auto_sel, |s| s.border(px(1.25)).border_color(rgb(LINE))),
                    "uplink-pill-auto",
                    self.t("Авто (Wi-Fi ↔ Кабель)", "Auto (Wi-Fi ↔ Ethernet)"),
                    Role::RadioButton,
                    false,
                )
                .aria_selected(auto_sel)
                .hover(move |s| {
                    if auto_sel {
                        s
                    } else {
                        s.border_color(rgb(BORDER_CTRL))
                    }
                })
                .when(auto_sel, |r| {
                    r.child(div().size(px(5.)).rounded_full().bg(rgb(GREEN)))
                })
                .child(
                    text(
                        self.t("Авто (Wi-Fi ↔ Кабель)", "Auto (Wi-Fi ↔ Ethernet)"),
                        12.,
                        if auto_sel { FG } else { MUTED },
                    )
                    .font_weight(if auto_sel {
                        FontWeight::SEMIBOLD
                    } else {
                        FontWeight::MEDIUM
                    }),
                )
                .on_click(cx.listener(|ui, _, _, cx| {
                    ui.plan.uplink = 0;
                    ui.save();
                    cx.notify()
                })),
            );

            for (idx, (id, adapter_name)) in self.uplink_adapters.iter().enumerate() {
                let adapter_id = *id;
                let sel = self.plan.uplink == adapter_id;
                pills = pills.child(
                    interactive(
                        row()
                            .gap(px(6.))
                            .h(px(30.))
                            .px_3()
                            .rounded_full()
                            .when(sel, |s| s.bg(rgb(PANEL_HI)))
                            .when(!sel, |s| s.border(px(1.25)).border_color(rgb(LINE))),
                        ("uplink-pill-item", idx),
                        adapter_name.clone(),
                        Role::RadioButton,
                        false,
                    )
                    .aria_selected(sel)
                    .hover(move |s| {
                        if sel {
                            s
                        } else {
                            s.border_color(rgb(BORDER_CTRL))
                        }
                    })
                    .when(sel, |r| {
                        r.child(div().size(px(5.)).rounded_full().bg(rgb(GREEN)))
                    })
                    .child(
                        text(adapter_name.clone(), 12., if sel { FG } else { MUTED }).font_weight(
                            if sel {
                                FontWeight::SEMIBOLD
                            } else {
                                FontWeight::MEDIUM
                            },
                        ),
                    )
                    .on_click(cx.listener(move |ui, _, _, cx| {
                        ui.plan.uplink = adapter_id;
                        ui.save();
                        cx.notify()
                    })),
                );
            }

            settings = settings.child(
                col()
                    .w_full()
                    .py_3()
                    .gap_2()
                    .border_b_1()
                    .border_color(rgb(LINE))
                    .child(
                        split()
                            .child(
                                text(self.t("Сетевой адаптер", "Network adapter"), 13.5, FG)
                                    .font_weight(FontWeight::MEDIUM),
                            )
                            .child(
                                interactive(
                                    row()
                                        .gap(px(6.))
                                        .h(px(30.))
                                        .px(px(11.))
                                        .rounded_full()
                                        .border(px(1.25))
                                        .border_color(rgb(LINE)),
                                    "settings-refresh-uplinks",
                                    self.t("Обновить адаптеры", "Refresh adapters"),
                                    Role::Button,
                                    false,
                                )
                                .hover(|s| s.border_color(rgb(BORDER_CTRL)).bg(rgb(PANEL_HI)))
                                .child(art::icon(43, 11.5, MUTED))
                                .child(text(self.t("Обновить", "Refresh"), 12.5, PEARL))
                                .on_click(cx.listener(
                                    |ui, _, _, cx| {
                                        ui.uplink_adapters = setup::uplinks();
                                        cx.notify()
                                    },
                                )),
                            ),
                    )
                    .child(pills),
            );
        }

        if !self.awg_profile {
            settings = settings.child(
                item()
                    .child(label(
                        "settings-dns-label",
                        self.t("DNS профиля", "Profile DNS"),
                        self.t(
                            "Нужен для правил сайтов в Full TUN",
                            "Required for site rules in Full TUN",
                        ),
                    ))
                    .child(toggle(
                        cx,
                        "settings-dns-toggle",
                        self.t("DNS профиля", "Profile DNS"),
                        self.plan.dns,
                        self.toggle_pos("settings-dns-toggle", self.plan.dns),
                        |ui, _| {
                            ui.plan.dns = !ui.plan.dns;
                            ui.save()
                        },
                    )),
            );
        }

        if self.plan.profile == 0 {
            settings = settings.child(
                item()
                    .border_b_0()
                    .child(text(
                        self.t(
                            "Добавьте подписку или профиль перед установкой службы",
                            "Import a subscription or profile before installing the service",
                        ),
                        13.,
                        MUTED,
                    ))
                    .child(button(
                        cx,
                        "settings-add-profile",
                        self.t("Добавить профиль", "Add profile"),
                        true,
                        |ui, _| ui.go(3),
                    )),
            );
        } else if self.online() || self.status.as_ref().is_some_and(|s| s.rollback_pending) {
            settings = settings.child(
                item()
                    .border_b_0()
                    .child(text(
                        self.t(
                            "Служба работает. Для переустановки параметров адаптера или DNS сначала отключите VPN.",
                            "Service active. Disconnect VPN first to apply adapter or DNS service changes.",
                        ),
                        13.,
                        MUTED,
                    ))
                    .child(button(
                        cx,
                        "settings-go-overview",
                        self.title(1),
                        false,
                        |ui, _| ui.go(1),
                    )),
            );
        } else {
            let running = self.visible || self.scm.is_some_and(|s| !s.stopped);
            let live_synced = running
                && !self.has_service_update()
                && self.details().is_some_and(|d| {
                    d.import_dns == self.plan.dns
                        && matches!(d.backend.as_str(), "wintun" | "awg")
                            == (self.plan.tun || self.awg_profile)
                });
            settings = settings.child(
                item()
                    .border_b_0()
                    .gap_3()
                    .child(
                        row()
                            .gap_2()
                            .flex_1()
                            .min_w_0()
                            .child(art::icon(
                                if live_synced { 12 } else { 8 },
                                13.5,
                                if live_synced { GREEN } else { MUTED },
                            ))
                            .child(
                                text(
                                    if live_synced {
                                        self.t(
                                            "Служба готова. После смены адаптера примените настройки.",
                                            "Service ready. Apply changes after switching adapters.",
                                    )
                                    } else {
                                        self.t(
                                            "Подтвердите изменения в окне Windows.",
                                            "Windows will ask you to confirm changes.",
                                        )
                                    },
                                    12.5,
                                    if live_synced { PEARL } else { MUTED },
                                )
                                .flex_1()
                                .min_w_0(),
                            ),
                    )
                    .child(if live_synced {
                        button(
                            cx,
                            "settings-install",
                            self.t("Применить к службе", "Apply to service"),
                            false,
                            |ui, _| {
                                if ui.plan.profile != 0 && setup::save(&ui.plan).is_err() {
                                    ui.fail();
                                    return;
                                }
                                ui.send(Job::Admin("install"));
                            },
                        )
                    } else {
                        self.admin_btn(
                            cx,
                            "settings-install",
                            "install",
                            if running {
                                self.t("Применить и перезапустить", "Apply and restart")
                            } else {
                                self.t("Установить и запустить", "Install and start")
                            },
                            false,
                        )
                    }),
            );
        }

        out.child(settings)
            .when(!self.awg_profile, |c| {
                c.child(
                    surface().py_3().gap_2().child(
                        row()
                            .items_start()
                            .gap_3()
                            .child(div().pt(px(2.)).child(art::icon(40, 16., LAVENDER)))
                            .child(
                                col()
                                    .min_w_0()
                                    .flex_1()
                                    .gap_1()
                                    .child(text(
                                        self.t(
                                            "В режиме «По правилам» загрузки игр (Steam, Epic, Battle.net, Riot) идут в обход TUN напрямую через сетевой адаптер, а торрент-клиенты по умолчанию работают через DIRECT.",
                                            "In Rules mode, game download CDNs (Steam, Epic, Battle.net, Riot) bypass TUN directly via the network adapter, and torrent clients default to DIRECT.",
                                        ),
                                        13.,
                                        PEARL,
                                    ))
                                    .child(caption(self.t(
                                        "Совет: привязка qBittorrent к физическому адаптеру Ethernet/Wi-Fi снижает нагрузку VPN на процессор до 0%.",
                                        "Tip: binding qBittorrent to your physical Ethernet/Wi-Fi adapter keeps VPN CPU usage at 0%.",
                                    ))),
                            ),
                    ),
                )
            })
            .child(self.experiments_panel(cx))
            .when(
            self.status.is_some()
                && !self.online()
                && !self.is_connecting()
                && !self.has_service_update()
                && !self.status.as_ref().is_some_and(|s| s.rollback_pending),
            |c| {
                c.child(split().child(self.setup_steps(2)).child(button(
                    cx,
                    "setup-home",
                    self.t("Перейти к подключению", "Go to connection"),
                    true,
                    |ui, _| ui.go(1),
                )))
            },
        )
    }

    pub(super) fn diagnostics(&self, cx: &Context<Self>) -> Div {
        let service = item()
            .child(label(
                "diag-service-label",
                self.t("Служба Windows", "Windows service"),
                self.service_label(),
            ))
            .when(!self.readonly, |s| {
                s.child(if self.visible || self.scm.is_some_and(|s| !s.stopped) {
                    self.admin_btn(cx, "diag-stop", "stop", self.t("Остановить", "Stop"), true)
                } else if self.scm.is_some() {
                    self.admin_btn(
                        cx,
                        "diag-start",
                        "start",
                        self.t("Запустить", "Start"),
                        false,
                    )
                } else {
                    button(
                        cx,
                        "diag-go-settings",
                        self.t("Настроить службу", "Set up service"),
                        false,
                        |ui, _| ui.go_settings(6, 1),
                    )
                })
            });

        let mut panel = surface().child(service);
        if let Some(info) = self.scm {
            let start = item()
                .child(label(
                    "diag-startup-label",
                    self.t("Автозапуск службы", "Service startup"),
                    if info.auto {
                        self.t("С Windows", "With Windows")
                    } else {
                        self.t("Вручную", "Manual")
                    },
                ))
                .when(!self.readonly, |r| {
                    r.child(if info.auto {
                        self.admin_btn(
                            cx,
                            "diag-manual",
                            "manual",
                            self.t("Отключить", "Disable"),
                            false,
                        )
                    } else {
                        self.admin_btn(cx, "diag-auto", "auto", self.t("Включить", "Enable"), false)
                    })
                });
            panel = panel.child(start);
        }

        let endpoint = self.status.as_ref().and_then(|s| s.proxy_address);
        let is_sys_proxy = self.details().is_some_and(|d| d.backend == "system_proxy");
        let wininet_sub = if self.proxy {
            self.t("Прокси подтверждён", "Proxy confirmed")
        } else if is_sys_proxy && self.online() {
            self.t("Прокси yokaze не подтверждён", "yokaze proxy not confirmed")
        } else if self.details().is_some_and(|d| d.backend != "system_proxy") || self.plan.tun {
            self.t("Не используется (Full TUN)", "Not used (Full TUN)")
        } else {
            self.t("Отключён", "Inactive")
        };
        let wininet = item()
            .child(label("diag-wininet-label", "WinINet", wininet_sub))
            .when_some(endpoint, |s, addr| {
                s.child(text(addr.to_string(), 12., MUTED).font_family("Consolas"))
            })
            .when(!self.readonly && !self.proxy && endpoint.is_some(), |s| {
                s.child(button(
                    cx,
                    "diag-enable-proxy",
                    self.t("Включить", "Enable"),
                    false,
                    |ui, _| ui.send(Job::Lease),
                ))
            })
            .when(!self.readonly && worker::journal().exists(), |s| {
                s.child(button(
                    cx,
                    "diag-restore-proxy",
                    self.t("Вернуть прокси", "Restore proxy"),
                    false,
                    |ui, _| ui.send(Job::Recover),
                ))
            });

        let protection = item()
            .child(label(
                "diag-wfp-label",
                self.t("Защита WFP", "WFP protection"),
                self.protection(),
            ))
            .when_some(self.status.as_ref().and_then(|s| s.uplink_index), |s, i| {
                s.child(text(format!("Uplink #{i}"), 12., MUTED).font_family("Consolas"))
            })
            .when(self.status.is_some() && !self.readonly, |s| {
                s.child(button(
                    cx,
                    "diag-export-report",
                    self.t("Экспорт отчёта", "Export report"),
                    false,
                    |ui, cx| ui.export(cx),
                ))
            });

        let diag_copy = item()
            .border_b_0()
            .child(label(
                "diag-copy-report-label",
                self.t("Диагностический отчёт", "Diagnostics report"),
                self.t(
                    "Без секретов, ключей и ссылок",
                    "Secrets, keys and URLs removed",
                ),
            ))
            .gap_2()
            .child(button(
                cx,
                "diag-copy-diagnostics",
                self.t("Скопировать", "Copy"),
                false,
                |ui, cx| ui.copy_diagnostics(cx),
            ))
            .child(button(
                cx,
                "diag-save",
                self.t("Сохранить в файл", "Save to file"),
                false,
                |ui, _| {
                    let report =
                        setup::build_diagnostics_report(ui.status.as_ref(), ui.scm.as_ref());
                    let dir = setup::home();
                    ui.failed = fs::create_dir_all(&dir)
                        .and_then(|_| fs::write(dir.join("diagnostics-report.txt"), report))
                        .is_err();
                    ui.feedback = Instant::now();
                    ui.message = if ui.failed {
                        ui.t("Не удалось сохранить отчёт", "Could not save report")
                            .into()
                    } else {
                        format!(
                            "{}  {}",
                            ui.t("Сохранено", "Saved"),
                            dir.join("diagnostics-report.txt").display()
                        )
                    };
                },
            ));

        let pending = self.status.as_ref().is_some_and(|s| s.rollback_pending);
        let mut out = col().gap_4();
        if pending || self.status.is_none() {
            let title = if pending {
                self.t("Требуется восстановление сети", "Recovery required")
            } else {
                self.t("Нет связи со службой", "Service unavailable")
            };
            let hint = if pending {
                self.t(
                    "Проверьте состояние службы и доступные действия восстановления.",
                    "Check the service and review available recovery actions.",
                )
            } else {
                self.t(
"Проверьте установку и запуск службы. Состояние туннеля и защиты пока неизвестно.",
"Check service installation and startup. Tunnel and protection status are unknown.",
)
            };
            out = out.child(
                surface()
                    .border_color(rgb(if pending { 0x67363f } else { 0x524631 }))
                    .bg(rgb(if pending { 0x211518 } else { 0x1b1916 }))
                    .py_4()
                    .gap_2()
                    .child(
                        row()
                            .gap_2()
                            .child(art::icon(8, 21., if pending { CORAL } else { WARM }))
                            .child(section_title(title)),
                    )
                    .child(caption(hint))
                    .when(!pending, |s| {
                        s.child(row().child(button(
                            cx,
                            "diag-network",
                            self.t("Перейти к настройкам сети", "Network settings"),
                            false,
                            |ui, _| ui.go_settings(6, 1),
                        )))
                    }),
            );
        }
        let result = self
            .details()
            .and_then(|d| d.metrics.primary_check.as_ref());
        let running = matches!(result, Some(vpn_ipc::PrimaryCheck::Running));
        let summary = match result {
            Some(vpn_ipc::PrimaryCheck::Running) => self
                .t("Проверяем основной узел…", "Checking primary node…")
                .to_string(),
            Some(vpn_ipc::PrimaryCheck::Complete {
                elapsed_ms,
                unix_seconds,
            }) => {
                let samples = elapsed_ms.iter().flatten().copied().collect::<Vec<_>>();
                let age = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs()
                    .saturating_sub(*unix_seconds);
                if let (Some(lo), Some(hi)) = (samples.iter().min(), samples.iter().max()) {
                    format!(
                        "{}/3 HTTP · {}–{} {} · {} {}",
                        samples.len(),
                        lo,
                        hi,
                        self.t("мс", "ms"),
                        age,
                        self.t("с назад", "s ago")
                    )
                } else {
                    self.t(
                        "0/3 HTTP · Проверьте узел и адрес проверки",
                        "0/3 HTTP · Check node and test URL",
                    )
                    .to_string()
                }
            }
            Some(vpn_ipc::PrimaryCheck::Interrupted) => {
                self.t("Проверка прервана", "Check interrupted").to_string()
            }
            None if !self.online() => self
                .t("Подключитесь для проверки", "Connect to run a check")
                .to_string(),
            None => self
                .t(
                    "3 HTTP-запроса по адресу проверки профиля",
                    "3 HTTP requests to the profile check URL",
                )
                .to_string(),
        };
        let check = item()
            .child(label(
                "diag-http-label",
                self.t("Основной узел", "Primary node"),
                summary,
            ))
            .when(self.online() && !self.readonly, |s| {
                s.child(button(
                    cx,
                    "diag-http",
                    if running {
                        self.t("Отменить", "Cancel")
                    } else {
                        self.t("Проверить соединение", "Check connection")
                    },
                    false,
                    move |ui, _| {
                        ui.send(Job::Control(if running {
                            Control::CancelCheck
                        } else {
                            Control::CheckPrimary
                        }))
                    },
                ))
            });
        let updates = item()
            .border_b_0()
            .child(label(
                "diag-version",
                format!("yokaze {}", env!("CARGO_PKG_VERSION")),
                self.t(
                    "Для скачивания войдите в GitHub",
                    "Sign in to GitHub to download",
                ),
            ))
            .child(button(
                cx,
                "diag-releases",
                self.t("Обновления", "Updates"),
                false,
                |ui, _| {
                    if !ui.readonly {
                        let _ = setup::open_https_url("https://github.com/scarexx/yokaze/releases");
                    }
                },
            ));
        let core_telemetry = if self.online() {
            self.details().and_then(|d| {
                let mut parts = Vec::with_capacity(3);
                if let Some(pmtu) = d.effective_pmtu {
                    parts.push(format!("PMTU {pmtu}"));
                }
                if let Some(routes) = d.offload_routes {
                    parts.push(format!(
                        "{} {routes}",
                        self.t("Обход TUN", "Direct offload")
                    ));
                }
                if let Some(switches) = d.failover_switches {
                    parts.push(format!(
                        "{} {switches}",
                        self.t("Автопереключения", "Auto-failover")
                    ));
                }
                (!parts.is_empty()).then(|| {
                    item().child(label(
                        "diag-core-telemetry",
                        self.t("Телеметрия ядра", "Core telemetry"),
                        parts.join("   ·   "),
                    ))
                })
            })
        } else {
            None
        };

        out = out.child(
            panel
                .child(wininet)
                .child(protection)
                .when_some(core_telemetry, |p, row| p.child(row))
                .child(check)
                .child(diag_copy)
                .child(updates),
        );
        out = out.child(caption(self.t(
            "Проверка HTTP не измеряет потери UDP, DNS или IPv6.",
            "HTTP checks do not test UDP loss, DNS or IPv6.",
        )));

        // Dedicated read-only preview. Never inject sample values into IPC or reports.
        let sample =
            (self.readonly && self.preview_scene.as_deref() == Some("udp_stats")).then(|| {
                vpn_ipc::Metrics {
                    wg_udp: Some(vpn_ipc::WireguardDrops {
                        rx_full: 14,
                        tx_full: 0,
                    }),
                    tun_drops: Some(vpn_ipc::TunDrops {
                        inbound: Some(0),
                        udp_budget: Some(0),
                        udp_channel_dropped_packets: 3,
                        udp_oversize_datagrams: 1,
                        outbound_dropped_packets: 0,
                    }),
                    ..Default::default()
                }
            });
        if let Some(metrics) = sample
            .as_ref()
            .or_else(|| self.details().map(|d| &d.metrics))
        {
            let heading = if sample.is_some() {
                self.t("Локальные потери · пример", "Local drops · preview")
            } else {
                self.t("Локальные потери пакетов", "Local packet drops")
            };
            let mut rows = surface();
            if let Some(tun) = &metrics.tun_drops {
                rows = rows.child(item().child(label(
                    "diag-tun-loss",
                    self.t("Текущий туннель", "Current tunnel"),
                    format!(
                        "{} {}   ·   {} {}   ·   {} {}",
                        self.t("Очередь UDP", "UDP queue"),
                        tun.udp_channel_dropped_packets,
                        self.t("Слишком крупные пакеты UDP", "Oversized UDP"),
                        tun.udp_oversize_datagrams,
                        self.t("На выходе TUN", "TUN output"),
                        tun.outbound_dropped_packets,
                    ),
                )));
            }
            if let Some(tun) = &metrics.tun_drops
                && let (Some(input), Some(budget)) = (tun.inbound, tun.udp_budget)
            {
                rows = rows.child(item().child(label(
                    "diag-tun-extra",
                    self.t("Вход TUN и лимит UDP", "TUN input and UDP budget"),
                    format!(
                        "{} {}   ·   {} {}",
                        self.t("На входе", "Input"),
                        input,
                        self.t("Превышен лимит UDP", "UDP over budget"),
                        budget
                    ),
                )));
            }
            if let Some(wg) = &metrics.wg_udp {
                rows = rows.child(item().border_b_0().child(label(
                    "diag-wg-loss",
                    self.t(
                        "Очереди WireGuard и AWG с запуска службы",
                        "WireGuard and AWG queues since service start",
                    ),
                    format!(
                        "{} {}   ·   {} {}",
                        self.t("Приём", "Receive"),
                        wg.rx_full,
                        self.t("Отправка", "Send"),
                        wg.tx_full
                    ),
                )));
            }
            out = out.child(
                col()
                    .gap_2()
                    .child(text(heading, 16., FG).font_weight(FontWeight::SEMIBOLD))
                    .when(
                        metrics.wg_udp.is_some() || metrics.tun_drops.is_some(),
                        |s| s.child(rows),
                    )
                    .child(caption(
                        if metrics.wg_udp.is_none() && metrics.tun_drops.is_none() {
                            self.t(
                                "Служба не передала счётчики",
                                "The service did not report counters",
                            )
                        } else {
                            self.t(
                                "Потери за пределами клиента здесь не учитываются.",
                                "Drops outside the client are not measured here.",
                            )
                        },
                    )),
            );
        }

        if let Some(info) = self.scm
            && !self.readonly
        {
            let mut recovery = surface()
                .bg(rgb(WARN_BG))
                .border_color(rgb(WARN_BORDER))
                .p_4()
                .gap_3()
                .child(
                    row()
                        .gap_2()
                        .child(art::icon(31, 16., WARM))
                        .child(
                            text(
                                self.t("Аварийное восстановление", "Emergency recovery"),
                                15.,
                                WARM,
                            )
                            .font_weight(FontWeight::SEMIBOLD),
                        ),
                )
                .child(text(
                    self.t(
                        "Откат затрагивает только записи yokaze. Снятие WFP отключит блокировки приложений.",
                        "Recovery targets yokaze entries only. Removing WFP unblocks protected apps.",
                    ),
                    13.,
                    PEARL,
                ));

            if info.stopped {
                recovery = recovery
                    .child(
                        row()
                            .flex_wrap()
                            .gap_2()
                            .child(self.admin_btn(
                                cx,
                                "diag-recover",
                                "recover",
                                self.t("Маршруты и DNS", "Routes and DNS"),
                                true,
                            ))
                            .child(self.admin_btn(
                                cx,
                                "diag-guard",
                                "guard",
                                self.t("Снять WFP", "Remove WFP"),
                                true,
                            )),
                    )
                    .child(
                        item()
                            .border_b_0()
                            .child(label(
                                "diag-uninstall-label",
                                self.t("Удалить службу", "Unregister service"),
                                self.t(
                                    "Файлы профилей на диске сохранятся",
                                    "Profile files on disk will be retained",
                                ),
                            ))
                            .child(self.admin_btn(
                                cx,
                                "diag-uninstall",
                                "uninstall",
                                self.t("Удалить службу", "Unregister service"),
                                true,
                            )),
                    );
            } else {
                recovery = recovery.child(caption(self.t(
                    "Остановите службу выше, чтобы разблокировать откат маршрутов/DNS, снятие WFP и удаление службы.",
                    "Stop the service above to unlock route/DNS rollback, WFP removal, and service unregistration.",
                )));
            }
            out = out.child(recovery);
        }

        out = out.child(
            split()
                .mt_2()
                .child(
                    text(self.t("Журнал службы", "Service log"), 16., FG)
                        .font_weight(FontWeight::SEMIBOLD),
                )
                .when(self.status.is_some() && !self.readonly, |s| {
                    s.child(caption(self.t(
                        "Экспорт доступен в верхней панели",
                        "Export is available in the top bar",
                    )))
                }),
        );

        if let Some(d) = self.details()
            && !d.events.is_empty()
        {
            let mut log_box = surface();
            let total = d.events.len();
            for (idx, e) in d.events.iter().rev().enumerate() {
                let ago = (setup::now() / 1000).saturating_sub(e.unix_seconds);
                let title = format!(
                    "{}  ·  {}",
                    self.op_label(e.operation),
                    self.net_label(e.network)
                );
                log_box = log_box.child(
                    item()
                        .when(idx + 1 == total, |s| s.border_b_0())
                        .child(
                            text(format!("−{ago} {}", self.t("с", "s")), 12., MUTED)
                                .font_family("Consolas")
                                .w(px(72.))
                                .flex_shrink_0(),
                        )
                        .child(
                            col()
                                .flex_1()
                                .min_w_0()
                                .gap_1()
                                .child(text(title, 13., FG))
                                .when_some(e.reason.as_deref(), |c, code| {
                                    let (ru, en) = worker::explain_reason(code);
                                    c.child(text(self.t(ru, en), 12., WARM))
                                }),
                        )
                        .child(
                            row()
                                .gap_1()
                                .px_2()
                                .py(px(2.))
                                .rounded(px(6.))
                                .bg(rgb(if e.success { SUCCESS_BG } else { DANGER_BG }))
                                .border_1()
                                .border_color(rgb(if e.success {
                                    SUCCESS_BORDER
                                } else {
                                    DANGER_BORDER
                                }))
                                .child(art::icon(
                                    if e.success { 12 } else { 15 },
                                    12.,
                                    if e.success { GREEN } else { CORAL },
                                ))
                                .child(
                                    text(
                                        if e.success { "OK" } else { "ERROR" },
                                        12.,
                                        if e.success { GREEN } else { CORAL },
                                    )
                                    .font_family("Consolas")
                                    .font_weight(FontWeight::SEMIBOLD),
                                ),
                        ),
                );
            }
            out = out.child(log_box);
        } else {
            out = out.child(surface().p_4().child(text(
                self.t("Нет доступных событий", "No events available"),
                13.,
                MUTED,
            )));
        }

        if let Some(d) = self.details()
            && !d.flow_failures.is_empty()
        {
            out = out.child(
                split()
                    .mt_2()
                    .child(
                        text(
                            self.t("Недавние сбои потоков", "Recent flow failures"),
                            16.,
                            FG,
                        )
                        .font_weight(FontWeight::SEMIBOLD),
                    )
                    .child(caption(
                        self.t("Без доменов и адресов", "Domains and IPs redacted"),
                    )),
            );
            let mut fail_box = surface();
            let shown = d.flow_failures.len().min(10);
            for (idx, ff) in d.flow_failures.iter().rev().take(10).enumerate() {
                let ago = (setup::now() / 1000).saturating_sub(ff.unix_seconds);
                let proto = if ff.tcp { "TCP" } else { "UDP" };
                let stage = setup::redact_diagnostic_line(&ff.stage);
                let reason = setup::redact_diagnostic_line(&ff.reason);
                let detail = match (
                    ff.outbound
                        .as_deref()
                        .map(setup::redact_diagnostic_line)
                        .filter(|s| !s.is_empty()),
                    ff.port,
                ) {
                    (Some(outb), Some(p)) => format!("{outb}  :{p}"),
                    (Some(outb), None) => outb,
                    (None, Some(p)) => format!(":{p}"),
                    (None, None) => String::new(),
                };
                fail_box = fail_box.child(
                    item()
                        .when(idx + 1 == shown, |s| s.border_b_0())
                        .child(
                            text(format!("−{ago} {}", self.t("с", "s")), 12., MUTED)
                                .font_family("Consolas")
                                .w(px(72.))
                                .flex_shrink_0(),
                        )
                        .child(
                            col()
                                .flex_1()
                                .min_w_0()
                                .gap_1()
                                .child(text(format!("{stage}  ·  {reason}"), 13., FG))
                                .when(!detail.is_empty(), |c| {
                                    c.child(text(detail, 12., MUTED).font_family("Consolas"))
                                }),
                        )
                        .child(
                            text(proto, 12., WARM)
                                .font_family("Consolas")
                                .font_weight(FontWeight::SEMIBOLD),
                        ),
                );
            }
            out = out.child(fail_box);
        }

        out
    }

    pub(crate) fn copy_diagnostics(&mut self, cx: &mut Context<Self>) {
        let report = setup::build_diagnostics_report(self.status.as_ref(), self.scm.as_ref());
        cx.write_to_clipboard(ClipboardItem::new_string(report));
        self.failed = false;
        self.feedback = Instant::now();
        self.message = self
            .t(
                "Диагностика скопирована в буфер обмена",
                "Diagnostics copied to clipboard",
            )
            .into();
    }
}
