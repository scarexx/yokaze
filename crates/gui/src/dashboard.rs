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
        if self.status.as_ref().is_some_and(|s| s.rollback_pending) {
            self.t("Повторить откат", "Retry rollback")
        } else if self.online() {
            self.t("Отключить", "Disconnect")
        } else {
            self.t("Подключить", "Connect")
        }
    }
    fn hero_copy(&self) -> (&'static str, &'static str, &'static str) {
        let diagnostics = self.t("Диагностика", "Diagnostics");
        if let Some(s) = &self.status {
            let action = if self.can_toggle() {
                self.action_label()
            } else {
                diagnostics
            };
            if s.rollback_pending {
                return (
                    self.t("Откат не завершён", "Rollback pending"),
                    self.t(
                        "Службе не удалось восстановить параметры сети.",
                        "The service could not restore network settings.",
                    ),
                    action,
                );
            }
            let (title, note) = match s.network {
                NetworkState::Connected => {
                    let title = self.t("Подключено", "Connected");
                    match self.details().map(|d| d.backend.as_str()) {
                        Some("system_proxy") if !self.proxy => (
                            self.t("Прокси запущен", "Proxy listening"),
                            self.t(
                                "Прокси Windows не подтверждён. Проверьте WinINet в диагностике.",
                                "Windows proxy unconfirmed. Check WinINet in Diagnostics.",
                            ),
                        ),
                        Some("system_proxy") => (
                            title,
                            self.t(
                                "Прокси Windows активен для совместимых приложений.",
                                "Windows proxy is active for supported apps.",
                            ),
                        ),
                        Some("awg") => (
                            title,
                            self.t(
                                "AmneziaWG направляет трафик по правилам AllowedIPs.",
                                "AmneziaWG routes traffic according to AllowedIPs.",
                            ),
                        ),
                        _ => (
                            title,
                            self.t(
                                "Туннель активен. Маршруты зависят от правил профиля.",
                                "Tunnel active. Routing follows profile rules.",
                            ),
                        ),
                    }
                }
                NetworkState::Disconnected => (
                    self.t("Отключено", "Disconnected"),
                    self.t(
                        "Служба готова к подключению.",
                        "The service is ready to connect.",
                    ),
                ),
                NetworkState::Connecting => (
                    self.t("Подключение", "Connecting"),
                    self.t("Ожидаем подтверждения службы.", "Waiting for the service."),
                ),
                NetworkState::Stopping => (
                    self.t("Отключение", "Disconnecting"),
                    self.t(
                        "Восстанавливаем параметры сети.",
                        "Restoring network settings.",
                    ),
                ),
                NetworkState::Unavailable => (
                    self.t("Сеть недоступна", "Network unavailable"),
                    self.t(
                        "Проверьте конфигурацию службы.",
                        "Check the service configuration.",
                    ),
                ),
            };
            return (title, note, action);
        }
        if self.visible || self.scm.is_some() {
            return (
                self.t("Нет управления", "Controls unavailable"),
                if self.scm.is_some_and(|s| s.stopped) {
                    self.t(
                        "Запустите службу в диагностике.",
                        "Start the service in Diagnostics.",
                    )
                } else {
                    self.t(
                        "Проверьте доступ к службе в диагностике.",
                        "Check service access in Diagnostics.",
                    )
                },
                diagnostics,
            );
        }
        if self.plan.profile == 0 {
            (
                self.t("Нет подключения", "Not connected"),
                self.t(
                    "Добавьте подписку или файл конфигурации",
                    "Add a subscription link or configuration file",
                ),
                self.t("Добавить профиль", "Add profile"),
            )
        } else {
            (
                self.t("Профиль готов", "Profile ready"),
                self.t(
                    "Проверьте режим и установите службу Windows.",
                    "Review the mode and install the Windows service.",
                ),
                self.t("Настроить службу", "Set up service"),
            )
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
    // The primary action follows the last verified snapshot. Only the server
    // selector can fall back to a local draft, and only without a service.
    fn endpoint(&self) -> (String, String, Option<u64>) {
        if let Some(s) = &self.status {
            let selected = self.details().and_then(|d| {
                d.members.iter().find(|m| {
                    m.selected
                        && s.outbound
                            .as_deref()
                            .is_none_or(|o| o == m.member || m.resolved.as_deref() == Some(o))
                })
            });
            if let Some(m) = selected {
                return (
                    m.resolved.clone().unwrap_or_else(|| m.member.clone()),
                    m.group.clone(),
                    m.delay_ms,
                );
            }
            if let Some(outbound) = &s.outbound {
                return (outbound.clone(), s.profile.clone(), None);
            }
            return (
                if self.online() {
                    self.t("По правилам", "Rule-based")
                } else {
                    self.t("Серверы", "Servers")
                }
                .into(),
                s.profile.clone(),
                None,
            );
        }
        let draft = self
            .groups
            .iter()
            .find(|(g, _, m, v)| self.plan.choices.get(g).map_or(*v, |x| x == m));
        if let Some((g, _, m, _)) = draft {
            return (m.clone(), g.clone(), None);
        }
        let caption = if self.plan.profile == 0 {
            self.t("Нет профиля", "No profile")
        } else {
            self.t("Не выбран", "Not selected")
        };
        (self.title(2).into(), caption.into(), None)
    }

    fn server_bar(&self, action: &'static str, cx: &Context<Self>) -> Div {
        let (name, group, delay) = self.endpoint();
        let badge = flag(&name, self.en);
        let (name, subtitle) = if let Some((label, country, _)) = &badge {
            (*label, *country)
        } else {
            (name.as_str(), group.as_str())
        };
        let selector = interactive(
            row()
                .gap_3()
                .flex_1()
                .min_w_0()
                .h(px(56.))
                .rounded_full()
                .px_2(),
            "endpoint",
        )
        .hover(|s| s.bg(rgb(0x202021)))
        .child(if let Some((_, _, colors)) = badge {
            row().size(px(38.)).flex_shrink_0().child(art::flag(colors))
        } else {
            row()
                .size(px(38.))
                .rounded_full()
                .bg(rgb(0x272729))
                .justify_center()
                .flex_shrink_0()
                .child(art::icon(19, 22., FG))
        })
        .child(
            col()
                .min_w_0()
                .flex_shrink(1.)
                .child(
                    text(name, 19., FG)
                        .font_weight(FontWeight::SEMIBOLD)
                        .truncate(),
                )
                .child(text(subtitle, 13., MUTED).truncate()),
        )
        .child(art::icon(18, 16., MUTED))
        .on_click(cx.listener(|ui, _, _, cx| {
            ui.go(2);
            cx.notify()
        }));
        let delay = delay.map_or_else(|| "—".into(), |ms| format!("{ms} {}", self.t("мс", "ms")));
        let latency = row()
            .gap_2()
            .flex_shrink_0()
            .mr_4()
            .child(art::icon(17, 17., 0xcfcfd2))
            .child(text(delay, 15., 0xcfcfd2));
        let glyph = if self.can_toggle() {
            16
        } else if self.status.is_none()
            && !self.visible
            && self.scm.is_none()
            && self.plan.profile == 0
        {
            11
        } else {
            9
        };
        let primary = interactive(
            row()
                .gap_2()
                .justify_center()
                .min_w(px(171.))
                .h(px(52.))
                .px_5()
                .flex_shrink_0()
                .rounded_full()
                .bg(rgb(FG)),
            "primary",
        )
        .hover(|s| s.bg(rgb(0xe4e4e6)))
        .active(|s| s.bg(rgb(0xc9c9cc)))
        .child(art::icon(glyph, 19., BG))
        .child(text(action, 16., BG).font_weight(FontWeight::SEMIBOLD))
        .on_click(cx.listener(|ui, _, _, cx| {
            ui.toggle();
            cx.notify()
        }));
        row()
            .w(px(592.))
            .h(px(78.))
            .pl_4()
            .pr_3()
            .bg(rgb(0x121213))
            .border_1()
            .border_color(rgb(0x252526))
            .rounded_full()
            .flex_shrink_0()
            .child(selector)
            .child(latency)
            .child(primary)
    }

    fn metric(&self, tx: bool, narrow: bool) -> Div {
        let title = if tx {
            self.t("Отдача", "Upload")
        } else {
            self.t("Загрузка", "Download")
        };
        let rate = self
            .speed
            .map(|(rx, up)| mbps(if tx { up } else { rx }, self.en));
        let mut value = row().gap_1().items_baseline().child(
            text(
                rate.as_deref().unwrap_or("—"),
                if narrow || rate.as_ref().is_some_and(|s| s.len() > 5) {
                    25.
                } else {
                    30.
                },
                FG,
            )
            .font_weight(FontWeight::SEMIBOLD),
        );
        if rate.is_some() {
            value = value.child(text(self.t("Мбит/с", "Mbps"), 15., MUTED))
        }
        col()
            .h(px(68.))
            .justify_between()
            .flex_1()
            .min_w_0()
            .child(
                row()
                    .gap_2()
                    .child(art::icon(if tx { 14 } else { 13 }, 16., MUTED))
                    .child(text(title, 15., MUTED)),
            )
            .child(split().child(value).when(self.history.len() > 1, |s| {
                s.child(art::chart(self.history.clone(), tx))
            }))
    }

    fn facts(&self, narrow: bool, cx: &Context<Self>) -> Div {
        let mode = if self.details().is_some() {
            self.service_mode()
        } else {
            self.mode()
        };
        let title = if self.details().is_some() {
            self.t("Режим", "Mode")
        } else {
            self.t("Режим установки", "Setup mode")
        };
        let setting = interactive(
            col()
                .h(px(70.))
                .flex_1()
                .min_w_0()
                .justify_between()
                .rounded(px(7.)),
            "mode",
        )
        .hover(|s| s.bg(rgb(0x0d0d0d)))
        .child(
            row()
                .gap_2()
                .child(art::icon(4, 17., MUTED))
                .child(text(title, 15., MUTED)),
        )
        .child(
            split()
                .child(
                    text(
                        mode,
                        if mode.chars().count() > 10 || narrow {
                            24.
                        } else {
                            30.
                        },
                        FG,
                    )
                    .font_weight(FontWeight::SEMIBOLD)
                    .truncate(),
                )
                .child(art::icon(9, 19., MUTED)),
        )
        .on_click(cx.listener(|ui, _, _, cx| {
            ui.go(6);
            cx.notify()
        }));
        let divider = || div().w(px(1.)).h(px(68.)).bg(rgb(LINE));
        row()
            .w_full()
            .border_t_1()
            .border_color(rgb(0x232323))
            .pt(px(if self.compact { 17. } else { 30. }))
            .gap(px(if narrow { 18. } else { 29. }))
            .child(self.metric(false, narrow))
            .child(divider())
            .child(self.metric(true, narrow))
            .child(divider())
            .child(setting)
    }

    pub(super) fn overview(&mut self, w: &mut Window, narrow: bool, cx: &Context<Self>) -> Div {
        let (title, note, action) = self.hero_copy();
        let compact = self.compact;
        let h = if compact { 152. } else { 238. };
        let image = self
            .ribbon
            .frame(self.ribbon_time, self.charge.value(self.now), w);
        let timer = self
            .details()
            .filter(|_| self.online())
            .and_then(|d| d.connected_seconds)
            .map(duration);
        let warning = self.online()
            && self.details().is_some_and(|d| d.backend == "system_proxy")
            && !self.proxy;
        let info = if let Some(s) = timer {
            row()
                .justify_center()
                .gap_2()
                .child(div().rounded_full().size(px(7.)).bg(rgb(if warning {
                    WARM
                } else {
                    GREEN
                })))
                .child(text(s, 17., 0xacacb0).font_family("Consolas"))
        } else {
            row()
                .justify_center()
                .child(text(note, 16., 0xacacb0).text_center())
        };
        let center = col()
            .items_center()
            .w_full()
            .pt(px(if compact { 2. } else { 8. }))
            .child(img(image).w(px(h * 438. / 238.)).h(px(h)).flex_shrink_0())
            .child(
                text(title, if compact { 36. } else { 48. }, FG)
                    .line_height(px(if compact { 46. } else { 56. }))
                    .font_weight(FontWeight::SEMIBOLD),
            )
            .child(info.mt_2());
        col()
            .items_center()
            .w_full()
            .child(center)
            .child(
                self.server_bar(action, cx)
                    .mt(px(if compact { 18. } else { 35. }))
                    .relative()
                    .top(px(self.offset * 24.)),
            )
            .child(
                self.facts(narrow, cx)
                    .mt(px(if compact { 23. } else { 43. }))
                    .relative()
                    .top(px(self.offset * 43.)),
            )
    }

    pub(super) fn mode_tiles(&self, cx: &Context<Self>) -> Div {
        let mut options = row()
            .relative()
            .gap_0()
            .w(px(292.))
            .h(px(44.))
            .rounded_full()
            .bg(rgb(PANEL))
            .child(
                div()
                    .absolute()
                    .left(px(4. + 142. * self.mode_pos.value(self.now)))
                    .top(px(4.))
                    .h(px(36.))
                    .w(px(142.))
                    .rounded_full()
                    .bg(rgb(FG)),
            )
            .px_1();
        for tun in [false, true] {
            let selected = (self.mode_pos.value(self.now) - tun as u8 as f32).abs() < 0.5;
            options = options.child(
                interactive(
                    row()
                        .relative()
                        .justify_center()
                        .w(px(142.))
                        .h(px(36.))
                        .rounded_full(),
                    ("mode-option", tun as usize),
                )
                .child(text(
                    if tun { "Full TUN" } else { "System Proxy" },
                    15.,
                    if selected { BG } else { FG },
                ))
                .on_click(cx.listener(move |ui, _, _, cx| {
                    ui.plan.tun = tun;
                    ui.save();
                    cx.notify()
                })),
            );
        }
        split()
            .child(text(
                self.t("Режим подключения", "Connection mode"),
                15.,
                FG,
            ))
            .child(options)
    }
}
fn duration(total: u64) -> String {
    format!(
        "{:02}:{:02}:{:02}",
        total / 3600,
        (total / 60) % 60,
        total % 60
    )
}

fn mbps(bytes: u64, en: bool) -> String {
    let s = format!("{:.1}", bytes as f64 / 125_000.);
    if en { s } else { s.replace('.', ",") }
}

// Use only an explicit regional flag in the profile. Never infer the exit
// country from a name, a language or the presence of a working tunnel.
fn flag(name: &str, en: bool) -> Option<(&str, &'static str, [u32; 3])> {
    let (prefix, ru, eng, colors) = [
        (
            "🇳🇱",
            "Нидерланды",
            "Netherlands",
            [0xda4046, 0xffffff, 0x285acc],
        ),
        ("🇩🇪", "Германия", "Germany", [0x141414, 0xdd2424, 0xffcf00]),
        ("🇦🇹", "Австрия", "Austria", [0xde3036, 0xffffff, 0xde3036]),
        ("🇪🇪", "Эстония", "Estonia", [0x4384cb, 0x141414, 0xffffff]),
        ("🇷🇺", "Россия", "Russia", [0xffffff, 0x244fc8, 0xda4046]),
    ]
    .into_iter()
    .find(|(p, _, _, _)| name.starts_with(p))?;
    let label = name.strip_prefix(prefix)?.trim();
    (!label.is_empty()).then_some((label, if en { eng } else { ru }, colors))
}

#[cfg(test)]
mod tests {
    use super::{duration, flag, mbps};
    #[test]
    fn units_and_long_sessions() {
        assert_eq!(duration(8323), "02:18:43");
        assert_eq!(duration(90000), "25:00:00");
        assert_eq!(mbps(10_325_000, false), "82,6");
        assert_eq!(mbps(1_787_500, true), "14.3");
        assert!(flag("Amsterdam", true).is_none());
        assert_eq!(flag("🇳🇱 Amsterdam", false).unwrap().0, "Amsterdam");
    }
}
