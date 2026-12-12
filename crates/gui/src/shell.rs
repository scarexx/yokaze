use super::*;

impl Ui {
    pub(super) fn tab_index(page: usize) -> f32 {
        match page {
            1 => 0.,
            2 | 3 => 1.,
            4 => 2.,
            5 | 7 => 3.,
            _ => 4.,
        }
    }
    fn header(&self, narrow: bool, cx: &Context<Self>) -> Div {
        let height = if self.compact { 68. } else { 88. };
        let gap = if narrow { 14. } else { 29. };
        let mut tabs = row().relative().gap(px(gap)).h_full().flex_shrink_0();
        let pos = self.nav_pos.value(self.now).min(3.);
        let mut left = 0.;
        let mut line_x = 0.;
        let mut line_w = 0.;
        for (i, (page, title, width)) in [
            (1, self.title(1), if self.en { 69. } else { 49. }),
            (2, self.title(2), if self.en { 56. } else { 67. }),
            (4, self.title(4), if self.en { 59. } else { 85. }),
            (
                5,
                self.t("Журнал", "Activity"),
                if self.en { 62. } else { 63. },
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let weight = (1. - (i as f32 - pos).abs()).max(0.);
            line_x += weight * left;
            line_w += weight * width;
            left += width + gap;
            let active = Self::tab_index(self.page) == i as f32;
            tabs = tabs.child(
                interactive(
                    row()
                        .w(px(width))
                        .h(px(42.))
                        .justify_center()
                        .rounded(px(7.))
                        .text_size(px(15.))
                        .font_weight(if active {
                            FontWeight::SEMIBOLD
                        } else {
                            FontWeight::MEDIUM
                        })
                        .text_color(rgb(if active { FG } else { MUTED })),
                    ("tab", i),
                )
                .child(title)
                .hover(|s| s.text_color(rgb(FG)))
                .on_click(cx.listener(move |ui, _, _, cx| {
                    ui.go(page);
                    cx.notify()
                })),
            );
        }
        let line_w = line_w * (4. - self.nav_pos.value(self.now)).min(1.);
        tabs = tabs.child(
            div()
                .absolute()
                .left(px(line_x))
                .bottom_0()
                .h(px(2.))
                .w(px(line_w))
                .bg(rgb(FG)),
        );
        let brand = row()
            .gap_2()
            .child(img(self.logo.clone()).size(px(34.)))
            .child(text("yokaze", 28., FG).font_weight(FontWeight::BOLD));
        let color = if self.status.is_some() {
            GREEN
        } else if self.visible || self.scm.is_some() {
            WARM
        } else {
            MUTED
        };
        let indicator = interactive(row().h(px(40.)).gap_2().px_1().rounded(px(8.)), "health")
            .child(div().size(px(7.)).rounded_full().bg(rgb(color)))
            .child(text(self.service_label(), 14., 0xbebec2))
            .hover(|s| s.bg(rgb(PANEL)))
            .on_click(cx.listener(|ui, _, _, cx| {
                ui.go(7);
                cx.notify()
            }));
        let settings = interactive(
            row().justify_center().size(px(40.)).rounded_full(),
            "settings",
        )
        .when(self.page == 6, |s| s.bg(rgb(0x222222)))
        .hover(|s| s.bg(rgb(PANEL)))
        .child(art::icon(6, 21., FG))
        .on_click(cx.listener(|ui, _, _, cx| {
            ui.go(6);
            cx.notify()
        }));
        split()
            .h(px(height))
            .flex_shrink_0()
            .border_b_1()
            .border_color(rgb(0x222222))
            .child(brand)
            .child(tabs)
            .child(
                row()
                    .gap(px(if narrow { 6. } else { 16. }))
                    .child(indicator)
                    .child(settings),
            )
    }

    fn section_header(&self, cx: &Context<Self>) -> Div {
        let ids: &[usize] = match self.page {
            2 | 3 => &[2, 3],
            5 | 7 => &[5, 7],
            _ => &[],
        };
        let mut head = row().mt_5().mb_5().gap_5();
        if ids.is_empty() {
            return head
                .child(text(self.title(self.page), 26., FG).font_weight(FontWeight::SEMIBOLD));
        }
        for &page in ids {
            head = head.child(
                interactive(
                    row()
                        .h(px(40.))
                        .rounded(px(6.))
                        .text_size(px(21.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(rgb(if self.page == page { FG } else { MUTED })),
                    ("sub", page),
                )
                .child(self.title(page))
                .hover(|s| s.text_color(rgb(FG)))
                .on_click(cx.listener(move |ui, _, _, cx| {
                    ui.go(page);
                    cx.notify()
                })),
            );
        }
        head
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
            self.t("Служба недоступна", "Service offline")
        }
    }
    fn feedback(&self, cx: &Context<Self>) -> Div {
        let c = if self.failed { WARM } else { GREEN };
        let t = if self.reduced {
            1.
        } else {
            (self.feedback.elapsed().as_secs_f32() / 0.54).min(1.)
        };
        let sweep = if self.busy {
            (self.phase * 0.9) % 1.
        } else {
            t
        };
        row()
            .relative()
            .w_full()
            .bg(rgb(0x191919))
            .rounded(px(12.))
            .px_4()
            .min_h(px(48.))
            .py_1()
            .when(self.busy, |s| s.child(art::signal(self.phase)))
            .when(!self.busy, |s| {
                s.child(art::icon(if self.failed { 15 } else { 12 }, 19., c))
            })
            .child(
                text(
                    if self.busy {
                        self.t("Выполняется…", "Working…")
                    } else {
                        &self.message
                    },
                    14.,
                    FG,
                )
                .flex_1(),
            )
            .when(!self.busy, |s| {
                s.child(button(cx, "×", false, |ui, _| ui.message.clear()))
            })
            .when(!self.reduced && sweep < 1., |s| {
                s.child(
                    div()
                        .absolute()
                        .bottom_0()
                        .left(relative(0.02 + 0.78 * sweep))
                        .h(px(2.))
                        .w(relative(0.18))
                        .bg(linear_gradient(
                            90.,
                            linear_color_stop(rgb(0x191919), 0.),
                            linear_color_stop(rgb(if self.busy { PEARL } else { c }), 1.),
                        )),
                )
            })
    }
}
impl Render for Ui {
    fn render(&mut self, w: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let previous = self.now;
        self.now = Instant::now();
        let moving = w.is_visible() && w.is_window_active() && !self.reduced;
        if moving && self.page == 1 {
            let dt = self.now.duration_since(previous).as_secs_f32().min(0.06);
            self.ribbon_time += dt
                * if self.busy {
                    2.8
                } else if self.online() {
                    1.
                } else {
                    0.65
                };
        }
        self.charge
            .target(if self.online() { 1. } else { 0. }, 0.5, self.now);
        self.mode_pos
            .target(self.plan.tun as u8 as f32, 0.44, self.now);
        self.filter_pos.target(self.filter as f32, 0.26, self.now);
        let mut animate = false;
        for slide in [
            &mut self.nav_pos,
            &mut self.charge,
            &mut self.mode_pos,
            &mut self.filter_pos,
        ] {
            animate |= slide.step(self.now, moving)
        }
        let elapsed = self.start.elapsed().as_secs_f32();
        self.offset = if moving {
            (1. - elapsed / 0.34).max(0.).powi(4)
        } else {
            0.
        };
        self.phase = if moving {
            self.feedback.elapsed().as_secs_f32()
        } else {
            0.
        };
        if moving
            && (self.page == 1
                || animate
                || self.busy
                || self.offset > 0.
                || (!self.message.is_empty() && self.phase < 0.56))
        {
            w.request_animation_frame()
        }
        if w.focused(cx).is_none() {
            self.focus.focus(w, cx)
        }
        self.compact = f32::from(w.viewport_size().height) < 700.;
        let narrow = f32::from(w.viewport_size().width) < 976.;
        let page = match self.page {
            1 => self.overview(w, narrow, cx),
            2 => self.proxies(cx),
            3 => self.profiles(cx),
            4 => self.routing(cx),
            5 => self.connections(cx),
            6 => self.settings(cx),
            _ => self.diagnostics(cx),
        };
        let content = col()
            .size_full()
            .max_w(px(1160.))
            .px(px(if narrow { 28. } else { 56. }))
            .child(self.header(narrow, cx))
            .when(self.page != 1, |s| s.child(self.section_header(cx)))
            .child(
                div()
                    .id(("page", self.page))
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .child(
                        col()
                            .relative()
                            .top(px(self.offset * 22.))
                            .pb_4()
                            .child(page),
                    ),
            )
            .when(self.busy || !self.message.is_empty(), |s| {
                s.child(self.feedback(cx).mb_2())
            });
        row()
            .size_full()
            .justify_center()
            .font_family(self.font)
            .font_weight(FontWeight::MEDIUM)
            .track_focus(&self.focus)
            .tab_stop(false)
            .on_key_down(cx.listener(Self::keys))
            .bg(rgb(BG))
            .text_color(rgb(FG))
            .child(content)
    }
}
