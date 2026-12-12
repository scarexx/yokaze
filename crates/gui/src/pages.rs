use super::*;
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
fn label(a: impl Into<String>, b: impl Into<String>) -> Div {
    col()
        .min_w_0()
        .flex_1()
        .gap_1()
        .child(text(a, 15., FG).truncate())
        .child(text(b, 13., MUTED))
}
fn name(p: &Option<std::path::PathBuf>) -> String {
    p.as_ref()
        .and_then(|v| v.file_name())
        .map(|v| v.to_string_lossy().to_string())
        .unwrap_or("—".into())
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
    fn search(&self, placeholder: &str) -> Div {
        row()
            .py_3()
            .px_4()
            .my_3()
            .rounded(px(12.))
            .bg(rgb(PANEL))
            .child(art::icon(10, 18., MUTED))
            .child(
                text(
                    if self.query.is_empty() {
                        placeholder
                    } else {
                        &self.query
                    },
                    15.,
                    if self.query.is_empty() { MUTED } else { FG },
                )
                .truncate(),
            )
    }
    fn matches(&self, s: &str) -> bool {
        s.to_lowercase().contains(&self.query.to_lowercase())
    }
    fn empty(&self, cx: &Context<Self>, a: &str, b: &str) -> Div {
        surface()
            .items_center()
            .py_8()
            .gap_3()
            .child(art::icon(self.page, 31., MUTED))
            .child(text(a, 21., FG))
            .child(text(b, 14., MUTED).max_w(px(490.)).text_center())
            .child(
                row()
                    .mt_2()
                    .child(if self.plan.profile == 0 && self.status.is_none() {
                        button(
                            cx,
                            self.t("Добавить профиль", "Add profile"),
                            true,
                            |ui, _| ui.go(3),
                        )
                    } else {
                        button(cx, self.t("К обзору", "Overview"), false, |ui, _| {
                            ui.go(1)
                        })
                    }),
            )
    }
    pub(super) fn proxies(&self, cx: &Context<Self>) -> Div {
        let live = self.online() && !self.draft_groups;
        let mut out = col()
            .child(
                split()
                    .when(self.online() && self.plan.profile != 0, |s| {
                        s.child(button(
                            cx,
                            if live {
                                self.t("К черновику", "Show draft")
                            } else {
                                self.t("К службе", "Live groups")
                            },
                            false,
                            |ui, _| ui.draft_groups = !ui.draft_groups,
                        ))
                    })
                    .child(text(
                        if live {
                            self.t("Активные группы", "Live groups")
                        } else {
                            self.t("Выбор для установки", "Installation draft")
                        },
                        15.,
                        PEARL,
                    ))
                    .child(button(
                        cx,
                        self.t("Выбрать режим  →", "Choose mode  →"),
                        false,
                        |ui, _| ui.go(6),
                    )),
            )
            .child(self.search(self.t(
                "Печатайте для поиска по узлам и группам",
                "Type to search nodes and groups",
            )));
        if self.status.is_some()
            && !self.draft_groups
            && self.details().is_some_and(|d| d.has_selector)
            && !self.readonly
        {
            out = out.child(
                item()
                    .child(label(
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
                        self.t("Вставить", "Paste"),
                        false,
                        |ui, cx| {
                            ui.outbound = cx
                                .read_from_clipboard()
                                .and_then(|i| i.text())
                                .map(|s| s.trim().to_owned())
                                .filter(|s| {
                                    !s.is_empty()
                                        && s.len() <= 256
                                        && !s.chars().any(char::is_control)
                                        && !s.contains("://")
                                })
                                .unwrap_or_default()
                        },
                    ))
                    .when(!self.outbound.is_empty(), |r| {
                        r.child(button(
                            cx,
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
            );
        }
        let rows = if live {
            self.details()
                .into_iter()
                .flat_map(|d| d.members.iter())
                .map(|m| (&m.group, &m.kind, &m.member, m.selected, m.delay_ms))
                .collect::<Vec<_>>()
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
                    )
                })
                .collect()
        };
        if rows.is_empty() {
            return out.child(self.empty(
                cx,
                self.t("Нет групп серверов", "No proxy groups"),
                self.t(
                    "Группы появятся после импорта. Задержка доступна после проверки службой.",
                    "Import a profile to see groups. Latency appears after a service probe.",
                ),
            ));
        }
        let mut count = 0usize;
        let mut prev = "";
        for (g, k, m, selected, delay) in rows {
            if !self.matches(g) && !self.matches(m) {
                continue;
            }
            if count == 200 {
                out = out.child(text(self.t("Уточните поиск", "Refine search"), 14., MUTED));
                break;
            }
            if g != prev {
                out = out.child(split().mt_5().child(text(g, 16., PEARL)).child(caption(k)));
                prev = g
            }
            let mut r = item()
                .id(("member", count))
                .child(text(m, 15., FG).flex_1().truncate())
                .child(caption(delay.map_or("—".into(), |v| format!("{v} ms"))));
            if selected {
                r = r.child(art::icon(12, 18., GREEN))
            } else if k == "select" && (!live || !self.readonly) {
                let (g, m) = (g.clone(), m.clone());
                r = r.child(button(
                    cx,
                    self.t("Выбрать", "Select"),
                    false,
                    move |ui, _| ui.select(g.clone(), m.clone()),
                ))
            }
            out = out.child(r);
            count += 1;
        }
        if count == 0 {
            out = out.child(text(self.t("Нет совпадений", "No matches"), 15., MUTED))
        }
        out
    }
    pub(super) fn profiles(&self, cx: &Context<Self>) -> Div {
        let mut out = col()
            .gap_4()
            .child(
                text(self.t("Добавить профиль", "Add a profile"), 26., FG)
                    .font_weight(FontWeight::SEMIBOLD),
            )
            .child(
                row()
                    .items_stretch()
                    .gap_3()
                    .child(
                        surface()
                            .flex_1()
                            .py_5()
                            .gap_3()
                            .child(art::icon(4, 23., PEARL))
                            .child(
                                text(self.t("Из буфера обмена", "From clipboard"), 18., FG)
                                    .font_weight(FontWeight::SEMIBOLD),
                            )
                            .child(
                                text(
                                    self.t(
                                        "Подписка HTTPS или адрес VLESS.",
                                        "HTTPS subscription or VLESS URI.",
                                    ),
                                    14.,
                                    MUTED,
                                )
                                .flex_1(),
                            )
                            .child(row().mt_2().child(button(
                                cx,
                                self.t("Вставить и импортировать", "Paste and import"),
                                true,
                                |ui, cx| {
                                    if let Some(s) = cx
                                        .read_from_clipboard()
                                        .and_then(|i| i.text())
                                        .filter(|s| !s.trim().is_empty())
                                    {
                                        ui.send(Job::Import(Input::Url(s)))
                                    } else {
                                        ui.failed = true;
                                        ui.message =
                                            ui.t("Буфер обмена пуст", "Clipboard is empty").into()
                                    }
                                },
                            )))
                            .child(caption(self.t(
                                "Из HTTPS-ссылки без правил, DNS и автообновления",
                                "HTTPS snapshot without rules, DNS or updates",
                            )))
                            .child(row().child(button(
                                cx,
                                self.t("Вставить только VLESS", "Paste VLESS nodes only"),
                                false,
                                |ui, cx| {
                                    if let Some(link) = cx
                                        .read_from_clipboard()
                                        .and_then(|i| i.text())
                                        .filter(|s| s.trim().starts_with("https://"))
                                    {
                                        ui.send(Job::Import(Input::Standalone(link)))
                                    } else {
                                        ui.failed = true;
                                        ui.message = ui
                                            .t(
                                                "Скопируйте HTTPS-ссылку подписки",
                                                "Copy an HTTPS subscription URL",
                                            )
                                            .into()
                                    }
                                },
                            ))),
                    )
                    .child(
                        surface()
                            .flex_1()
                            .py_5()
                            .gap_3()
                            .child(art::icon(3, 23., 0xc3a3fe))
                            .child(
                                text(self.t("С компьютера", "From this device"), 18., FG)
                                    .font_weight(FontWeight::SEMIBOLD),
                            )
                            .child(
                                text(
                                    self.t(
                                        "Mihomo YAML, VLESS, Base64, AmneziaWG.",
                                        "Mihomo YAML, VLESS, Base64, AmneziaWG.",
                                    ),
                                    14.,
                                    MUTED,
                                )
                                .flex_1(),
                            )
                            .child(row().mt_2().child(button(
                                cx,
                                self.t("Открыть файл…", "Open file…"),
                                false,
                                |ui, cx| ui.pick(0, cx),
                            ))),
                    ),
            )
            .child(
                split()
                    .mt_4()
                    .child(
                        text(self.t("На устройстве", "Local profiles"), 18., FG)
                            .font_weight(FontWeight::SEMIBOLD),
                    )
                    .child(caption(self.ids.len().to_string())),
            );
        if self.ids.is_empty() {
            out = out.child(text(
                self.t(
                    "Профилей пока нет. Импорт не включает VPN.",
                    "No profiles yet. Importing leaves the VPN off.",
                ),
                15.,
                MUTED,
            ))
        }
        for &id in &self.ids {
            let dir = setup::path(id);
            let url = dir.join("source.json").exists();
            let active = self.plan.profile == id;
            let kind = if url {
                "HTTPS"
            } else if dir.join("awg.conf").exists() {
                "AmneziaWG"
            } else {
                "Mihomo"
            };
            let mut r = item().id(SharedString::from(id.to_string())).child(label(
                format!("{kind}  ·  #{:06}", id % 1000000),
                if active {
                    self.t("Черновик установки", "Installation draft")
                } else {
                    self.t("На устройстве", "On this device")
                },
            ));
            if url {
                r = r.child(button(
                    cx,
                    self.t("Обновить", "Refresh"),
                    false,
                    move |ui, _| ui.send(Job::Import(Input::Refresh(id))),
                ))
            }
            r = r
                .child(button(
                    cx,
                    self.t("Настроить", "Configure"),
                    false,
                    move |ui, _| {
                        if ui.plan.profile != id {
                            ui.plan = Plan {
                                profile: id,
                                dns: setup::source(id).is_ok_and(|mut s| s.import_dns().is_ok()),
                                tun: setup::path(id).join("awg.conf").exists(),
                                ..Default::default()
                            };
                            ui.load();
                            ui.save()
                        }
                        ui.go(if ui.groups.is_empty() { 6 } else { 2 });
                        ui.draft_groups = true
                    },
                ))
                .child(button(
                    cx,
                    if self.ask == id.to_string() {
                        self.t("Удалить копию", "Confirm delete")
                    } else {
                        "×"
                    },
                    false,
                    move |ui, _| {
                        if ui.ask == id.to_string() {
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
                            ui.ask = id.to_string()
                        }
                    },
                ));
            out = out.child(r)
        }
        if let Some(s) = &self.status {
            out = out.child(
                text(self.t("В службе", "Installed profiles"), 18., FG)
                    .font_weight(FontWeight::SEMIBOLD)
                    .mt_4(),
            );
            for p in &s.profiles {
                let key = p.clone();
                out = out.child(
                    item()
                        .id(SharedString::from(format!("installed-{p}")))
                        .child(label(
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
                        self.t("Переподключитесь для применения", "Reconnect to apply")
                    }
                    "published" => self.t("Обновлена", "Updated"),
                    _ => self.t("Готова к обновлению", "Ready to refresh"),
                };
                out = out.child(
                    item()
                        .child(label(
                            self.t("Подписка службы", "Installed subscription"),
                            hint,
                        ))
                        .when(d.subscription != "running" && !self.readonly, |s| {
                            s.child(button(
                                cx,
                                self.t("Запросить обновление", "Request refresh"),
                                false,
                                |ui, _| ui.send(Job::Control(Control::RefreshSubscription)),
                            ))
                        }),
                )
            }
        }
        out
    }

    pub(super) fn routing(&self, cx: &Context<Self>) -> Div {
        let out = surface()
            .py_4()
            .child(text(
                self.t(
                    "Правила черновика применяются по порядку. Исключения действуют в режиме TUN.",
                    "Draft rules run in order. Overrides apply in TUN mode.",
                ),
                14.,
                MUTED,
            ))
            .child(
                item()
                    .child(label(
                        self.t("Игра для Gaming Mode", "Gaming Mode executable"),
                        name(&self.plan.game),
                    ))
                    .child(button(
                        cx,
                        if self.plan.game.is_some() {
                            self.t("Убрать", "Clear")
                        } else {
                            self.t("Выбрать EXE", "Choose EXE")
                        },
                        false,
                        |ui, cx| {
                            if ui.plan.game.take().is_some() {
                                ui.save()
                            } else {
                                ui.pick(1, cx)
                            }
                        },
                    )),
            )
            .child(
                item()
                    .child(label(
                        self.t(
                            "Служба Windows   →   DIRECT",
                            "Windows service   →   DIRECT",
                        ),
                        self.plan.service.as_deref().unwrap_or(self.t(
                            "Скопируйте короткое имя службы",
                            "Copy the short service name",
                        )),
                    ))
                    .child(button(
                        cx,
                        if self.plan.service.is_some() {
                            self.t("Удалить", "Remove")
                        } else {
                            self.t("Вставить имя", "Paste name")
                        },
                        false,
                        |ui, cx| {
                            if ui.plan.service.take().is_none() {
                                ui.plan.service = cx
                                    .read_from_clipboard()
                                    .and_then(|i| i.text())
                                    .map(|s| s.trim().to_owned())
                                    .filter(|s| {
                                        s.len() <= 100
                                            && !s.is_empty()
                                            && s.bytes().all(|c| {
                                                c.is_ascii_alphanumeric() || b"._-".contains(&c)
                                            })
                                    })
                            }
                            ui.save()
                        },
                    )),
            );
        let mut out = col().child(out).child(
            self.search(self.t("Поиск по правилам · введите текст", "Type to search rules")),
        );
        if self.rules.is_empty() {
            return out.child(self.empty(
                cx,
                self.t("Нет правил профиля", "No profile rules"),
                self.t(
                    "Здесь появятся приложения, домены, сервисы и выбранные маршруты.",
                    "Application, domain and service routes will appear here.",
                ),
            ));
        }
        let mut matched = 0;
        for (i, s) in self
            .rules
            .iter()
            .enumerate()
            .filter(|(_, r)| self.matches(r))
            .take(251)
        {
            matched += 1;
            if matched > 250 {
                return out.child(caption(self.t(
                    "Показано 250 правил. Уточните поиск.",
                    "Showing 250 rules. Refine your search.",
                )));
            }
            out = out.child(
                item()
                    .child(caption(format!("{:03}", i + 1)))
                    .child(text(s, 14., FG).flex_1()),
            )
        }
        if matched == 0 {
            out = out.child(caption(self.t("Нет совпадений", "No matches")))
        }
        out
    }
    pub(super) fn connections(&self, cx: &Context<Self>) -> Div {
        let mut line = row()
            .relative()
            .gap_0()
            .p_1()
            .rounded(px(14.))
            .bg(rgb(PANEL))
            .w(px(416.))
            .child(
                div()
                    .absolute()
                    .left(px(4. + 102. * self.filter_pos.value(self.now)))
                    .top(px(4.))
                    .h(px(35.))
                    .w(px(102.))
                    .bg(rgb(FG))
                    .rounded(px(10.)),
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
            line = line.child(
                interactive(
                    row()
                        .relative()
                        .justify_center()
                        .w(px(102.))
                        .h(px(35.))
                        .rounded(px(10.)),
                    ("filter", i),
                )
                .hover(|s| s.bg(rgba(0xffffff15)))
                .child(text(
                    *v,
                    14.,
                    if (self.filter_pos.value(self.now) - i as f32).abs() < 0.5 {
                        BG
                    } else {
                        FG
                    },
                ))
                .on_click(cx.listener(move |ui, _, _, cx| {
                    ui.filter = i;
                    cx.notify()
                })),
            )
        }
        let mut out = col().child(line).child(self.search(self.t(
            "Поиск по адресу или маршруту · введите текст",
            "Type to search destination or route",
        )));
        let Some(d) = self.details().filter(|d| !d.connections.is_empty()) else {
            return out.child(self.empty(
                cx,
                self.t("Нет соединений", "No connections"),
                self.t(
                    "Список обновится при передаче данных. Для AWG доступны только общие счётчики.",
                    "Traffic appears here automatically. AWG only reports aggregate totals.",
                ),
            ));
        };
        let session = d.session;
        let mut n = 0;
        for c in &d.connections {
            let addr = format!("{}:{}", c.destination, c.port);
            let route = c.outbound.as_deref().unwrap_or("—");
            if (!self.matches(&addr) && !self.matches(route))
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
            let mut r = item()
                .id(SharedString::from(format!("flow{id}")))
                .child(label(addr, route))
                .child(caption(if c.tcp { "TCP" } else { "UDP" }))
                .child(text(if c.active { "●" } else { "○" }, 14., PEARL))
                .child(button(
                    cx,
                    if open { "−" } else { "+" },
                    false,
                    move |ui, _| ui.inspect = (!open).then_some((session, id)),
                ));
            if open && c.active && !self.readonly {
                r = r.child(button(
                    cx,
                    self.t("Закрыть", "Close"),
                    false,
                    move |ui, _| ui.send(Job::Control(Control::CloseConnection { session, id })),
                ))
            }
            out = out.child(r);
            n += 1;
            if open {
                out = out.child(
                    caption(format!(
                        "#{id}     ↓ {}     ↑ {}     {} s",
                        bytes(c.received),
                        bytes(c.sent),
                        setup::now().saturating_sub(c.started_unix_ms) / 1000
                    ))
                    .py_3(),
                )
            }
        }
        if n == 0 {
            out = out.child(text(self.t("Нет совпадений", "No matches"), 15., MUTED))
        }
        out
    }
    #[track_caller]
    fn admin(&self, cx: &Context<Self>, verb: &'static str, title: &'static str) -> Stateful<Div> {
        button(
            cx,
            if self.ask == verb {
                self.t("Подтвердить UAC", "Confirm UAC")
            } else {
                title
            },
            verb == "install",
            move |ui, _| {
                if ui.ask == verb {
                    ui.ask.clear();
                    if verb == "install" && setup::save(&ui.plan).is_err() {
                        ui.fail();
                        return;
                    }
                    ui.send(Job::Admin(verb))
                } else {
                    ui.ask = verb.into()
                }
            },
        )
    }
    pub(super) fn settings(&self, cx: &Context<Self>) -> Div {
        let on = |v: bool| {
            if v {
                self.t("Вкл", "On")
            } else {
                self.t("Выкл", "Off")
            }
        };
        let mut out = col()
            .gap_3()
            .child(
                split()
                    .child(
                        text(
                            self.t("Параметры установки", "Installation settings"),
                            20.,
                            FG,
                        )
                        .font_weight(FontWeight::SEMIBOLD),
                    )
                    .child(caption(
                        self.t("После установки службы", "Applied on installation"),
                    )),
            )
            .when(!self.awg_profile, |s| s.child(self.mode_tiles(cx)))
            .when(self.awg_profile, |s| s.child(text(self.mode(), 17., PEARL)));
        let mut settings = surface();
        if self.awg_profile {
            settings=settings.child(text(self.t("AWG · Маршруты из AllowedIPs. Без IPv6-адреса трафик IPv6 идёт вне туннеля.","AWG · Routes follow AllowedIPs. Without an IPv6 address, IPv6 bypasses the tunnel."),14.,WARM))
        }
        if self.plan.tun {
            let adapters = setup::uplinks();
            let current = adapters.iter().position(|(id, _)| *id == self.plan.uplink);
            let name = current.map_or(self.t("Не найден", "Unavailable"), |i| {
                adapters[i].1.as_str()
            });
            let next = if adapters.is_empty() {
                None
            } else {
                Some(adapters[current.map_or(0, |i| (i + 1) % adapters.len())].0)
            };
            settings = settings.child(
                item()
                    .child(label(
                        self.t("Физический интерфейс", "Physical interface"),
                        name,
                    ))
                    .child(button(
                        cx,
                        if adapters.len() > 1 {
                            self.t("Следующий", "Next adapter")
                        } else {
                            self.t("Обновить", "Refresh")
                        },
                        false,
                        move |ui, _| {
                            ui.plan.uplink = next.unwrap_or(0);
                            ui.save()
                        },
                    )),
            );
        }
        if !self.awg_profile {
            settings = settings.child(
                item()
                    .child(label(
                        "DNS",
                        self.t(
                            "Политики профиля и Fake-IP",
                            "Import profile policy and Fake-IP",
                        ),
                    ))
                    .child(button(cx, on(self.plan.dns), false, |ui, _| {
                        ui.plan.dns = !ui.plan.dns;
                        ui.save()
                    })),
            )
        }
        if self.plan.tun {
            settings = settings.child(
                item()
                    .child(label(
                        format!("Kill Switch  ·  {}", name(&self.plan.guard)),
                        self.t(
                            "Только выбранный EXE. Блокировки могут остаться после сбоя.",
                            "Selected EXE only. Blocks can persist after a crash.",
                        ),
                    ))
                    .child(button(
                        cx,
                        if self.plan.guard.is_some() {
                            self.t("Убрать EXE", "Clear EXE")
                        } else {
                            self.t("Выбрать EXE", "Choose EXE")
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
            )
        }
        settings = settings.child(
            item()
                .child(text(
                    self.t("Запуск службы с Windows", "Start service with Windows"),
                    15.,
                    FG,
                ))
                .child(button(cx, on(self.plan.auto), false, |ui, _| {
                    ui.plan.auto = !ui.plan.auto;
                    ui.save()
                })),
        );
        if self.plan.profile == 0 {
            settings = settings.child(
                item()
                    .child(text(
                        self.t("Для установки нужен профиль", "A profile is required"),
                        15.,
                        MUTED,
                    ))
                    .child(button(
                        cx,
                        self.t("Добавить профиль", "Add profile"),
                        true,
                        |ui, _| ui.go(3),
                    )),
            )
        } else if self.visible || self.scm.is_some_and(|s| !s.stopped) {
            settings = settings.child(
                item()
                    .child(text(
                        self.t(
                            "Перед установкой остановите службу",
                            "Stop service before applying",
                        ),
                        14.,
                        MUTED,
                    ))
                    .child(button(cx, self.title(7), false, |ui, _| ui.go(7))),
            )
        } else {
            settings = settings.child(
                item()
                    .child(text(
                        self.t(
                            "Служба Windows · права администратора",
                            "Windows service · administrator rights",
                        ),
                        14.,
                        MUTED,
                    ))
                    .child(self.admin(
                        cx,
                        "install",
                        self.t("Установить и запустить", "Install and start"),
                    )),
            )
        }

        out = out.child(settings);
        if let Some(d) = self.details() {
            let (gaming, auto_connect) = (d.gaming, d.auto_connect);
            let note = if !d.supports_gaming {
                self.t(
                    "Нужен профиль TUN с выбранной игрой.",
                    "Requires a TUN profile with a game configured.",
                )
            } else if d.backend == "system_proxy" {
                self.t(
                    "Работает для игр, которые не используют системный прокси.",
                    "For games that ignore the system proxy.",
                )
            } else {
                self.t(
                    "DIRECT внутри туннеля для выбранной игры.",
                    "DIRECT inside the tunnel for the selected game.",
                )
            };
            let live = surface()
                .child(
                    item()
                        .child(label("Gaming Mode", note))
                        .when(d.supports_gaming && !self.readonly, |s| {
                            s.child(button(cx, on(gaming), false, move |ui, _| {
                                ui.send(Job::Control(Control::Preferences {
                                    gaming: !gaming,
                                    auto_connect,
                                }))
                            }))
                        })
                        .when(self.readonly, |s| s.child(caption(on(gaming)))),
                )
                .child(
                    item()
                        .child(label(
                            self.t("Автоподключение", "Auto-connect"),
                            if d.persistent_settings {
                                self.t("При запуске службы", "When the service starts")
                            } else {
                                self.t("Только в текущей сессии", "Current session only")
                            },
                        ))
                        .when(!self.readonly, |s| {
                            s.child(button(cx, on(auto_connect), false, move |ui, _| {
                                ui.send(Job::Control(Control::Preferences {
                                    gaming,
                                    auto_connect: !auto_connect,
                                }))
                            }))
                        })
                        .when(self.readonly, |s| s.child(caption(on(auto_connect)))),
                );
            out = out
                .child(
                    text(self.t("Активная служба", "Running service"), 18., FG)
                        .mt_3()
                        .font_weight(FontWeight::SEMIBOLD),
                )
                .child(live);
        }
        out.child(
            text(self.t("Интерфейс", "Interface"), 18., FG)
                .mt_3()
                .font_weight(FontWeight::SEMIBOLD),
        )
        .child(
            surface()
                .child(
                    item()
                        .child(text(self.t("Язык интерфейса", "Language"), 15., FG))
                        .child(button(
                            cx,
                            self.t("Русский  /  EN", "English  /  RU"),
                            false,
                            |ui, _| {
                                ui.en = !ui.en;
                                ui.prefs()
                            },
                        )),
                )
                .child(
                    item()
                        .child(text(
                            self.t("Уменьшить движение", "Reduced motion"),
                            15.,
                            FG,
                        ))
                        .child(button(cx, on(self.reduced), false, |ui, _| {
                            ui.reduced = !ui.reduced;
                            ui.prefs()
                        })),
                ),
        )
    }
    pub(super) fn diagnostics(&self, cx: &Context<Self>) -> Div {
        let service = item()
            .child(label(
                self.t("Служба Windows", "Windows service"),
                self.service_label(),
            ))
            .when(!self.readonly, |s| {
                s.child(if self.visible || self.scm.is_some_and(|s| !s.stopped) {
                    self.admin(cx, "stop", self.t("Остановить", "Stop"))
                } else if self.scm.is_some() {
                    self.admin(cx, "start", self.t("Запустить", "Start"))
                } else {
                    button(cx, self.title(6), false, |ui, _| ui.go(6))
                })
            });
        let mut panel = surface().child(service);
        if let Some(info) = self.scm {
            let start = item()
                .child(label(
                    self.t("Автозапуск службы", "Service startup"),
                    if info.auto {
                        self.t("С Windows", "With Windows")
                    } else {
                        self.t("Вручную", "Manual")
                    },
                ))
                .child(if info.auto {
                    self.admin(cx, "manual", self.t("Отключить", "Disable"))
                } else {
                    self.admin(cx, "auto", self.t("Включить", "Enable"))
                });
            panel = panel.child(start);
        }
        let endpoint = self.status.as_ref().and_then(|s| s.proxy_address);
        let wininet = item()
            .child(label(
                "WinINet",
                if self.proxy {
                    self.t("Прокси подтверждён", "Proxy confirmed")
                } else {
                    self.t("Прокси yokaze не подтверждён", "Yokaze proxy not confirmed")
                },
            ))
            .when_some(endpoint, |s, addr| s.child(caption(addr.to_string())))
            .when(!self.readonly && !self.proxy && endpoint.is_some(), |s| {
                s.child(button(
                    cx,
                    self.t("Включить", "Enable"),
                    false,
                    |ui, _| ui.send(Job::Lease),
                ))
            })
            .when(!self.readonly && worker::journal().exists(), |s| {
                s.child(button(
                    cx,
                    self.t("Вернуть прокси", "Restore proxy"),
                    false,
                    |ui, _| ui.send(Job::Recover),
                ))
            });
        let protection = item()
            .child(label(
                self.t("Защита WFP", "WFP protection"),
                self.protection(),
            ))
            .when_some(self.status.as_ref().and_then(|s| s.uplink_index), |s, i| {
                s.child(caption(format!("Uplink  #{i}")))
            });
        let mut out = col().gap_3().child(panel.child(wininet).child(protection));
        if self.scm.is_some_and(|s| s.stopped) && !self.readonly {
            out=out.child(text(self.t("Аварийное восстановление","Emergency recovery"),20.,FG).mt_4())
 .child(text(self.t("Откат затрагивает записи yokaze. Снятие WFP отключит блокировки приложений.","Recovery targets yokaze entries. Removing WFP unblocks protected apps."),14.,MUTED))
 .child(row().child(self.admin(cx,"recover",self.t("Маршруты и DNS","Routes and DNS"))).child(self.admin(cx,"guard",self.t("Снять WFP","Remove WFP"))))
 .child(item().child(label(self.t("Удалить службу","Unregister service"),self.t("Файлы профилей сохранятся","Profile files will be retained"))).child(self.admin(cx,"uninstall",self.t("Удалить","Unregister"))));
        }
        let log = split()
            .mt_4()
            .child(text(self.t("Журнал службы", "Service log"), 20., FG))
            .when(self.status.is_some() && !self.readonly, |s| {
                s.child(button(
                    cx,
                    self.t("Экспорт без секретов", "Export redacted log"),
                    false,
                    |ui, cx| ui.export(cx),
                ))
            });
        out = out.child(log);
        if let Some(d) = self.details() {
            for e in d.events.iter().rev() {
                out = out.child(
                    item()
                        .child(caption(format!(
                            "−{} s",
                            (setup::now() / 1000).saturating_sub(e.unix_seconds)
                        )))
                        .child(text(
                            format!("{:?}   /   {:?}", e.operation, e.network),
                            14.,
                            FG,
                        ))
                        .child(text(
                            if e.success { "OK" } else { "ERROR" },
                            14.,
                            if e.success { PEARL } else { WARM },
                        )),
                )
            }
        }
        if self.details().is_none_or(|d| d.events.is_empty()) {
            out = out.child(
                text(
                    self.t("Нет доступных событий", "No events available"),
                    14.,
                    MUTED,
                )
                .mt_3(),
            )
        }
        out
    }
}
