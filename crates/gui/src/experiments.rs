//! The switches reflect a persisted preference, not the current UDP data path.
//! Only a service sample can confirm either value. Settings never reconnect.
use super::*;
use vpn_ipc::{AwgExperimentStatus, AwgExperiments};

const TX: &str = "awg-tx-pref";
const FAIR: &str = "awg-fair-pref";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Change {
    Udp,
    Fair,
    Defaults,
}
fn changed(mut settings: AwgExperiments, action: Change) -> AwgExperiments {
    match action {
        Change::Udp => settings.tx = !settings.tx,
        Change::Fair => settings.fair = !settings.fair,
        Change::Defaults => settings = AwgExperiments::default(),
    }
    settings
}

fn confirmed(status: Option<AwgExperimentStatus>, online: bool) -> Option<AwgExperiments> {
    status
        .filter(|s| online && s.applicable)
        .and_then(|s| s.applied)
}

// This ticket is created only by the explicit reconnect action. Do not retain it
// across a failed disconnect, IPC loss, an unrelated session or a changed profile.
pub(super) struct Reconnect {
    session: u64,
    profile: String,
    desired: AwgExperiments,
    mode: RouteMode,
    started: Instant,
}
impl Reconnect {
    fn valid(&self, status: &ControlStatus, now: Instant) -> bool {
        !status.rollback_pending
            && self.profile == status.profile
            && now.saturating_duration_since(self.started).as_secs() < 15
            && status.details.as_deref().is_some_and(|d| {
                d.session == self.session
                    && d.route_mode == self.mode
                    && d.awg_experiments.is_some_and(|s| s.desired == self.desired)
            })
    }
}

impl Ui {
    pub(super) fn continue_awg_reconnect(&mut self) {
        let Some(ticket) = self.pending_reconnect.take() else {
            return;
        };
        let Some(status) = self.status.as_ref() else {
            return;
        };
        if self.readonly
            || self.startup_recovery_blocked()
            || self.reconnect_after_service_update
            || !ticket.valid(status, Instant::now())
        {
            return;
        }
        match status.network {
            NetworkState::Disconnected if !self.busy => self.connect_with_route_mode(ticket.mode),
            NetworkState::Stopping => self.pending_reconnect = Some(ticket),
            _ => {}
        }
    }

    pub(super) fn track_awg_change(&mut self, next: Option<&ControlStatus>) {
        let previous = self.details().and_then(|d| d.awg_experiments);
        let incoming = next
            .and_then(|s| s.details.as_deref())
            .and_then(|d| d.awg_experiments);
        for (id, field) in [(TX, Change::Udp), (FAIR, Change::Fair)] {
            let value = |s: AwgExperimentStatus| {
                if field == Change::Udp {
                    s.desired.tx
                } else {
                    s.desired.fair
                }
            };
            match (previous.map(value), incoming.map(value)) {
                (Some(a), Some(b)) if a != b => self.animate_toggle(id, b),
                (Some(_), Some(_)) => {}
                _ => {
                    self.toggle_slides.remove(id);
                }
            }
        }
    }

    fn awg_editable(&self) -> bool {
        !self.busy
            && !self.readonly
            && !self.startup_recovery_blocked()
            && !self.reconnect_after_service_update
            && self.pending_reconnect.is_none()
            && self.status.as_ref().is_some_and(|s| {
                !s.rollback_pending
                    && matches!(
                        s.network,
                        NetworkState::Connected | NetworkState::Disconnected
                    )
            })
            && self.details().is_some_and(|d| d.awg_experiments.is_some())
    }

    fn save_experiment(&mut self, session: u64, expected: AwgExperiments, change: Change) {
        if !self.awg_editable()
            || !self.details().is_some_and(|d| {
                d.session == session && d.awg_experiments.is_some_and(|s| s.desired == expected)
            })
        {
            return;
        }
        let desired = changed(expected, change);
        if desired != expected {
            self.send(Job::Control(Control::SetAwgExperiments {
                session,
                expected,
                desired,
            }));
        }
    }

    fn request_awg_reconnect(&mut self, session: u64, expected: AwgExperiments) {
        if !self.awg_editable() || !self.online() || !self.can_toggle() {
            return;
        }
        let Some(status) = self.status.as_ref() else {
            return;
        };
        let Some(d) = status.details.as_deref() else {
            return;
        };
        if d.session != session
            || !d
                .awg_experiments
                .is_some_and(|s| s.pending_reconnect && s.applicable && s.desired == expected)
        {
            return;
        }
        let ticket = Reconnect {
            session,
            profile: status.profile.clone(),
            desired: expected,
            mode: d.route_mode,
            started: Instant::now(),
        };
        self.send(Job::Control(Control::Disconnect));
        if self.busy {
            self.pending_reconnect = Some(ticket);
        }
    }

    pub(super) fn experiments_panel(&self, cx: &Context<Self>) -> Div {
        let status = self.details().and_then(|d| d.awg_experiments);
        let session = self.details().map_or(0, |d| d.session);
        let applied = confirmed(status, self.online());
        let editable = self.awg_editable();
        let explanation = match status {
            None if self.status.is_none() => self.t("Нет связи со службой. Настройки не проверены.", "Service offline. Preferences not confirmed."),
            None => self.t("Служба не поддерживает эти настройки или не может их сохранить.", "The service cannot manage or save these preferences."),
            Some(_) if self.readonly => self.t("Режим просмотра. Изменения отключены.", "Read-only preview. Changes disabled."),
            Some(_) if self.startup_recovery_blocked() || self.status.as_ref().is_some_and(|s| s.rollback_pending) => self.t("Сначала завершите восстановление сети.", "Finish network recovery first."),
            Some(_) if !self.online() => self.t("Обе оптимизации включены по умолчанию для следующего подключения AmneziaWG. Отключайте их только для диагностики или совместимости.", "Both optimizations are enabled by default for the next AmneziaWG connection. Disable them only for diagnostics or compatibility."),
            Some(s) if !s.applicable => self.t("Основной маршрут не использует AmneziaWG. Обе оптимизации включены по умолчанию для AWG и при необходимости отключаются здесь.", "The main route is not AmneziaWG. Both optimizations are enabled by default for AWG and can be disabled here if needed."),
            Some(_) => self.t("Обе оптимизации включены по умолчанию для следующего подключения AmneziaWG. Отключайте их только для диагностики. Ниже показан текущий режим.", "Both optimizations are enabled by default for the next AmneziaWG connection. Disable them only for diagnostics. The current mode is shown below."),
        };
        let mut card = surface().child(caption(explanation).py_2());
        for (id, change, name, hint) in [
            (
                TX,
                Change::Udp,
                self.t("Ускорение UDP", "UDP acceleration"),
                self.t(
                    "Упрощает отправку пакетов AmneziaWG и снижает нагрузку на процессор. Включено по умолчанию.",
                    "Streamlines outgoing AmneziaWG packets and reduces CPU usage. Enabled by default.",
                ),
            ),
            (
                FAIR,
                Change::Fair,
                self.t("Балансировка трафика", "Traffic balancing"),
                self.t(
                    "Чередует принятые пакеты разных потоков AmneziaWG для стабильной задержки. Включено по умолчанию.",
                    "Schedules queued AmneziaWG packets across flows for steadier latency. Enabled by default.",
                ),
            ),
        ] {
            let field = |s: AwgExperiments| if change == Change::Udp { s.tx } else { s.fair };
            let live = applied.map(field);
            let mut labels = col()
                .min_w_0()
                .flex_1()
                .gap_1()
                .child(text(name, 14., FG).font_weight(FontWeight::MEDIUM))
                .child(caption(hint));
            if self.online() && status.is_some_and(|s| s.applicable) {
                let (message, color) = match live {
                    Some(true) => (self.t("Сейчас включено", "Currently on"), GREEN),
                    Some(false) => (self.t("Сейчас выключено", "Currently off"), MUTED),
                    None => (
                        self.t("Состояние не подтверждено", "Current state unconfirmed"),
                        WARM,
                    ),
                };
                labels = labels.child(text(message, 12., color));
            }
            let mut line = item().gap_3().child(labels);
            if let Some(s) = status {
                let saved = field(s.desired);
                if editable {
                    // Unlike toggle(), don't animate to an unacknowledged value on click.
                    let pos = self.toggle_pos(id, saved);
                    let aria = format!(
                        "{} · {}",
                        name,
                        self.t("При следующем подключении", "Next connection")
                    );
                    line = line.child(
                        interactive(
                            row()
                                .h(px(32.))
                                .w(px(46.))
                                .rounded_full()
                                .justify_center()
                                .flex_shrink_0(),
                            id,
                            aria,
                            Role::Switch,
                            false,
                        )
                        .aria_toggled(Toggled::from(saved))
                        .child(
                            div()
                                .relative()
                                .w(px(40.))
                                .h(px(22.))
                                .rounded_full()
                                .bg(rgb(motion::lerp_rgb(0x383842, LAVENDER, pos)))
                                .child(
                                    div()
                                        .absolute()
                                        .top(px(3.))
                                        .left(px(3. + 18. * pos))
                                        .size(px(16.))
                                        .rounded_full()
                                        .bg(rgb(motion::lerp_rgb(FG, BG, pos))),
                                ),
                        )
                        .on_click(cx.listener(move |ui, _, _, cx| {
                            ui.save_experiment(session, s.desired, change);
                            cx.notify();
                        })),
                    );
                } else {
                    line = line.child(caption(if saved {
                        self.t("Выбрано", "Selected")
                    } else {
                        self.t("Выкл.", "Off")
                    }));
                }
            } else {
                line = line.child(caption(self.t("Недоступно", "Unavailable")));
            }
            card = card.child(line);
        }
        if let Some(s) = status {
            if s.pending_reconnect && s.applicable && self.online() {
                card = card.child(item().gap_3().child(
                    caption(self.t("Изменения вступят в силу при следующем подключении. Если применить сейчас, VPN ненадолго отключится.",
                        "Changes apply next time you connect. Reconnecting now briefly interrupts the VPN.")).flex_1().min_w_0()
                ).when(editable, |line| line.child(button(cx, "awg-reconnect",
                    self.t("Переподключить сейчас","Reconnect now"),false,
                    move |ui,_| ui.request_awg_reconnect(session,s.desired)))));
            }
            if editable && s.desired != AwgExperiments::default() {
                card = card.child(row().pt_2().child(button(
                    cx,
                    "awg-defaults",
                    self.t("Сбросить по умолчанию", "Reset to defaults"),
                    false,
                    move |ui, _| ui.save_experiment(session, s.desired, Change::Defaults),
                )));
            }
        }
        col()
            .gap_3()
            .child(section_title(self.t(
                "Оптимизация AWG (по умолчанию включено)",
                "AWG optimization (enabled by default)",
            )))
            .child(card)
    }
}

#[cfg(test)]
mod tests {
    use super::{Change, changed, confirmed};
    use vpn_ipc::{AwgExperimentStatus, AwgExperiments};
    #[test]
    fn four_choices_are_independent_and_reset_restores_default_on_optimizations() {
        let defaults = AwgExperiments::default();
        assert_eq!(
            defaults,
            AwgExperiments {
                tx: true,
                fair: true
            }
        );
        for tx in [false, true] {
            for fair in [false, true] {
                let flags = AwgExperiments { tx, fair };
                assert_eq!(
                    changed(flags, Change::Udp),
                    AwgExperiments { tx: !tx, fair }
                );
                assert_eq!(
                    changed(flags, Change::Fair),
                    AwgExperiments { tx, fair: !fair }
                );
                assert_eq!(changed(flags, Change::Defaults), defaults);
            }
        }
        // Toggling both options off and resetting restores `{ tx: true, fair: true }`.
        let tx_off = changed(defaults, Change::Udp);
        assert_eq!(
            tx_off,
            AwgExperiments {
                tx: false,
                fair: true
            }
        );
        let both_off = changed(tx_off, Change::Fair);
        assert_eq!(
            both_off,
            AwgExperiments {
                tx: false,
                fair: false
            }
        );
        assert_eq!(changed(both_off, Change::Defaults), defaults);
    }
    #[test]
    fn preference_never_counts_as_applied() {
        let desired = AwgExperiments::default();
        let applied_off = AwgExperiments {
            tx: false,
            fair: false,
        };
        let mut sample = AwgExperimentStatus {
            desired,
            applied: None,
            applicable: true,
            pending_reconnect: true,
        };
        assert_eq!(confirmed(None, true), None);
        assert_eq!(confirmed(Some(sample), true), None);
        sample.applied = Some(applied_off);
        assert_eq!(confirmed(Some(sample), true), Some(applied_off));
        assert_eq!(confirmed(Some(sample), false), None);
        sample.applicable = false;
        assert_eq!(confirmed(Some(sample), true), None);
    }
}
