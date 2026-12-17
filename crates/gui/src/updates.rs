//! Read-only update presentation. Never infer GitHub auth, trusted installation
//! or download progress from local preferences. The offline provider deliberately
//! exposes no actions; preview fixtures are restricted to observer pipes.
use super::*;
use vpn_updater::{Channel, UpdateSnapshot, UpdateState};

pub(super) struct UpdateView {
    snapshot: UpdateSnapshot,
    preview: bool,
    notes_open: bool,
    pub(super) enter: Slide,
}

fn version_label(version: &str) -> String {
    if let Some((base, rc)) = version.split_once("-rc.")
        && !rc.is_empty()
        && rc.bytes().all(|n| n.is_ascii_digit())
    {
        return format!("{base} RC{rc}");
    }
    version.to_owned()
}

fn progress(snapshot: &UpdateSnapshot) -> Option<u8> {
    let n = snapshot.total?;
    if snapshot.state != UpdateState::Downloading || n == 0 || snapshot.downloaded > n {
        return None;
    }
    Some(((u128::from(snapshot.downloaded) * 100) / u128::from(n)) as u8)
}

fn copy(state: UpdateState, en: bool) -> (&'static str, u32) {
    use UpdateState::*;
    let (ru, eng, color) = match state {
        Unavailable => (
            "В этой сборке проверка обновлений недоступна",
            "Update checks are unavailable in this build",
            MUTED,
        ),
        NeverChecked => ("Проверок ещё не было", "Not checked yet", MUTED),
        Checking => ("Проверяем обновления…", "Checking for updates…", LAVENDER),
        UpToDate => ("Установлена последняя версия", "You're up to date", GREEN),
        Available => ("Доступна новая версия", "An update is available", LAVENDER),
        Downloading => ("Скачиваем обновление…", "Downloading update…", LAVENDER),
        Verifying => ("Проверяем подлинность…", "Verifying signature…", LAVENDER),
        Ready => ("Готово к установке", "Ready to install", GREEN),
        DeferredVpn => (
            "Установка отложена до отключения VPN",
            "Installation postponed until VPN disconnects",
            WARM,
        ),
        AuthRequired => (
            "Для проверки нужен доступ к GitHub",
            "GitHub authorization required",
            WARM,
        ),
        NetworkError => (
            "Нет связи с GitHub. Повторите попытку позже.",
            "GitHub is unreachable. Try again later.",
            WARM,
        ),
        SignatureError => (
            "Подпись не подтверждена. Установка заблокирована.",
            "Signature verification failed. Installation blocked.",
            CORAL,
        ),
        NoSpace => (
            "Недостаточно места. Освободите место на диске.",
            "Not enough storage. Free up disk space.",
            WARM,
        ),
        RolledBack => (
            "Восстановлена предыдущая версия",
            "Previous version restored",
            WARM,
        ),
        Installed => ("Обновление установлено", "Update installed", GREEN),
        Cancelled => ("Обновление отменено", "Update cancelled", MUTED),
    };
    (if en { eng } else { ru }, color)
}

fn preview_state(scene: &str) -> Option<UpdateState> {
    use UpdateState::*;
    Some(match scene.strip_prefix("update_")? {
        "never" => NeverChecked,
        "checking" => Checking,
        "latest" => UpToDate,
        "available" => Available,
        "download" => Downloading,
        "verify" => Verifying,
        "ready" => Ready,
        "deferred" => DeferredVpn,
        "auth" => AuthRequired,
        "network" => NetworkError,
        "signature" => SignatureError,
        "space" => NoSpace,
        "rollback" => RolledBack,
        "installed" => Installed,
        "cancelled" => Cancelled,
        _ => return None,
    })
}

impl UpdateView {
    pub(super) fn new(scene: Option<&str>) -> Self {
        let mut snapshot = UpdateSnapshot::default();
        let state = scene.and_then(preview_state);
        if let Some(state) = state {
            snapshot.state = state;
            if state == UpdateState::Downloading {
                snapshot.downloaded = 9_000_000;
                snapshot.total = Some(15_000_000);
            }
            if matches!(
                state,
                UpdateState::Available | UpdateState::Downloading | UpdateState::Ready
            ) {
                snapshot.target_version = Some("0.2.0-rc.3".into());
                snapshot.notes = Some("yokaze · RC3 · Preview / Пример".into());
            }
        }
        Self {
            snapshot,
            preview: state.is_some(),
            notes_open: false,
            enter: Slide::new(1.),
        }
    }
}

impl Ui {
    pub(super) fn updates_entry(&self, cx: &Context<Self>) -> Div {
        surface().child(
            item()
                .border_b_0()
                .gap_3()
                .child(
                    col()
                        .flex_1()
                        .min_w_0()
                        .gap_1()
                        .child(
                            text(self.t("Обновления", "Updates"), 14., FG)
                                .font_weight(FontWeight::MEDIUM),
                        )
                        .child(caption(format!(
                            "yokaze · {}",
                            version_label(env!("CARGO_PKG_VERSION"))
                        ))),
                )
                .child(button(
                    cx,
                    "open-updates",
                    self.t("Открыть", "Open"),
                    false,
                    |ui, _| ui.go_settings(6, 4),
                )),
        )
    }

    pub(super) fn updates_panel(&self, cx: &Context<Self>) -> Div {
        use UpdateState::*;
        let view = &self.update_view;
        let s = &view.snapshot;
        let (message, tone) = copy(s.state, self.en);
        let mut title = col()
            .min_w_0()
            .flex_1()
            .gap_1()
            .child(
                text(
                    format!("yokaze   {}", version_label(env!("CARGO_PKG_VERSION"))),
                    15.,
                    FG,
                )
                .font_weight(FontWeight::SEMIBOLD),
            )
            .child(text(message, 13., tone));
        if let Some(target) = &s.target_version {
            title = title.child(caption(version_label(target)));
        }
        let mut header = item().gap_3().min_h(px(76.)).child(title);
        // Keep a stable trailing slot. In this build no command dispatcher is
        // installed: these are status labels, not clickable placeholders.
        if s.state == Downloading {
            let percent = progress(s);
            let detail = percent.map_or_else(|| format!("{} B", s.downloaded), |p| format!("{p}%"));
            header = header.child(
                col()
                    .w(px(144.))
                    .gap_1()
                    .flex_shrink_0()
                    .child(text(detail, 13., LAVENDER))
                    .when_some(percent, |c, p| {
                        c.child(
                            div().h(px(4.)).rounded_full().bg(rgb(LINE)).child(
                                div()
                                    .h(px(4.))
                                    .w(px(144. * f32::from(p) / 100.))
                                    .rounded_full()
                                    .bg(rgb(LAVENDER)),
                            ),
                        )
                    }),
            );
        }
        let last = s
            .last_checked_unix
            .filter(|v| *v <= 253_402_300_799)
            .map(|t| {
                format!(
                    "{} · {:02}:{:02} UTC",
                    setup::format_utc_date(t),
                    t / 3600 % 24,
                    t / 60 % 60
                )
            })
            .unwrap_or_else(|| self.t("Нет данных", "No data").to_owned());
        let mut card = surface()
            .when(view.preview, |c| {
                c.child(
                    text(
                        self.t("Демонстрация · Тестовые данные", "Preview · Test data"),
                        12.,
                        WARM,
                    )
                    .py_2(),
                )
            })
            .child(header)
            .child(
                item()
                    .gap_2()
                    .border_b_0()
                    .child(caption(self.t("Последняя проверка", "Last checked")))
                    .child(text(last, 13., PEARL)),
            );
        if let Some(notes) = s.notes.as_ref().filter(|n| !n.trim().is_empty()) {
            card = card.child(row().pb_2().child(button(
                cx,
                "show-update-notes",
                if view.notes_open {
                    self.t("Скрыть изменения", "Hide changes")
                } else {
                    self.t("Показать изменения", "Show changes")
                },
                false,
                |ui, _| {
                    let view = &mut ui.update_view;
                    view.notes_open = !view.notes_open;
                    let now = Instant::now();
                    view.enter
                        .target(if view.notes_open { 0. } else { 1. }, 0.16, now);
                },
            )));
            let visible = 1. - view.enter.value(self.now);
            if visible > 0. {
                card = card.child(
                    caption(notes.chars().take(4096).collect::<String>())
                        .pb_2()
                        .opacity(visible),
                );
            }
        }
        let mut prefs = surface();
        for (name, on) in [
            (
                self.t("Автоматически проверять обновления", "Check automatically"),
                s.settings.auto_check,
            ),
            (
                self.t("Скачивать в фоне", "Download in background"),
                s.settings.background_download,
            ),
            (
                self.t(
                    "Устанавливать при следующем запуске",
                    "Install on next launch",
                ),
                s.settings.install_on_startup,
            ),
        ] {
            let value = if s.state == Unavailable {
                self.t("Недоступно", "Unavailable")
            } else if on {
                self.t("Вкл.", "On")
            } else {
                self.t("Выкл.", "Off")
            };
            prefs = prefs.child(
                item()
                    .gap_3()
                    .child(text(name, 13., PEARL).flex_1().min_w_0())
                    .child(caption(value)),
            );
        }
        let channel = match s.settings.channel {
            Channel::Stable => self.t("Стабильный", "Stable"),
            Channel::Prerelease => self.t("Предварительный", "Prerelease"),
        };
        prefs = prefs
            .child(
                item()
                    .gap_2()
                    .child(text(self.t("Канал обновлений", "Channel"), 13., PEARL))
                    .child(caption(if s.state == Unavailable {
                        self.t("Не настроен", "Not configured")
                    } else {
                        channel
                    })),
            )
            .child(
                item()
                    .gap_2()
                    .border_b_0()
                    .child(text("GitHub", 13., PEARL))
                    .child(tip_text(
                        "update-account",
                        s.username
                            .as_deref()
                            .unwrap_or_else(|| self.t("Нет авторизации", "Not signed in")),
                        13.,
                        MUTED,
                    )),
            );
        col()
            .gap_3()
            .child(
                split()
                    .child(section_title(self.t("Обновления", "Updates")))
                    .child(button(
                        cx,
                        "updates-general",
                        self.t("К общим настройкам", "Back to General"),
                        false,
                        |ui, _| ui.go_settings(6, 0),
                    )),
            )
            .child(card)
            .child(prefs)
    }
}

#[cfg(test)]
mod tests {
    use super::{UpdateView, copy, progress, version_label};
    use vpn_updater::{UpdateSnapshot, UpdateState};
    #[test]
    fn version_label_uses_the_compiled_version() {
        assert_eq!(version_label("0.2.0-rc.2"), "0.2.0 RC2");
        assert_eq!(version_label("0.2.0"), "0.2.0");
        assert_eq!(version_label("1.0.0-rc.x"), "1.0.0-rc.x");
    }
    #[test]
    fn offline_is_not_up_to_date() {
        let v = UpdateView::new(None);
        assert!(!v.preview);
        assert_eq!(v.snapshot.state, UpdateState::Unavailable);
        assert!(!v.snapshot.actions.install && !v.snapshot.actions.check);
        assert_eq!(
            UpdateView::new(Some("other")).snapshot.state,
            UpdateState::Unavailable
        );
    }
    #[test]
    fn no_invented_progress() {
        let mut s = UpdateSnapshot::default();
        s.state = UpdateState::Downloading;
        assert_eq!(progress(&s), None);
        s.total = Some(0);
        assert_eq!(progress(&s), None);
        s.total = Some(4);
        s.downloaded = 5;
        assert_eq!(progress(&s), None);
        s.total = Some(u64::MAX);
        s.downloaded = u64::MAX;
        assert_eq!(progress(&s), Some(100));
        s.state = UpdateState::Verifying;
        assert_eq!(progress(&s), None);
    }
    #[test]
    fn observer_states_are_distinct_in_both_languages() {
        let mut ru = std::collections::BTreeSet::new();
        let mut en = std::collections::BTreeSet::new();
        for suffix in [
            "never",
            "checking",
            "latest",
            "available",
            "download",
            "verify",
            "ready",
            "deferred",
            "auth",
            "network",
            "signature",
            "space",
            "rollback",
            "installed",
            "cancelled",
        ] {
            let scene = format!("update_{suffix}");
            let v = UpdateView::new(Some(&scene));
            assert!(v.preview);
            let state = v.snapshot.state;
            assert!(ru.insert(copy(state, false).0));
            assert!(en.insert(copy(state, true).0));
        }
    }
}
