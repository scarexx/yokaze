#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::time::Duration;

use clap::{Parser, ValueEnum};
use gpui::{
    App, Bounds, Context, FontWeight, KeyBinding, SharedString, Window, WindowBounds,
    WindowOptions, actions, div, prelude::*, px, rgb, size,
};
use tokio::sync::watch;
use vpn_ipc::{
    Command, NetworkState, ServiceMode, Snapshot,
    pipe::{Client, DEFAULT_PIPE},
};

const INK: u32 = 0x222522;
const SECONDARY: u32 = 0x555A54;
const CANVAS: u32 = 0xF2F1ED;
const SURFACE: u32 = 0xFAF9F5;
const RULE: u32 = 0xD5D5CB;
const WARNING: u32 = 0x705326;

actions!(
    nexus,
    [ShowOverview, ShowDiagnostics, FocusNext, FocusPrevious]
);

#[derive(Clone, Copy, ValueEnum)]
enum Language {
    Ru,
    En,
}

impl Language {
    fn text(self, ru: &'static str, en: &'static str) -> &'static str {
        match self {
            Self::Ru => ru,
            Self::En => en,
        }
    }
}

#[derive(Parser)]
struct Args {
    #[arg(long, default_value_t = Language::Ru, value_enum)]
    lang: Language,
    #[arg(long, default_value = DEFAULT_PIPE)]
    pipe: String,
    #[arg(long)]
    diagnostics: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Overview,
    Diagnostics,
}

#[derive(Clone, PartialEq, Eq)]
enum Connection {
    Checking,
    Offline,
    Incompatible,
    Snapshot(Snapshot),
}

struct Nexus {
    lang: Language,
    page: Page,
    connection: Connection,
    focus: gpui::FocusHandle,
    overview_focus: gpui::FocusHandle,
    diagnostics_focus: gpui::FocusHandle,
    _watch: gpui::Task<()>,
}

fn watch_service(name: String) -> watch::Receiver<Connection> {
    let (sender, receiver) = watch::channel(Connection::Checking);
    std::thread::spawn(move || {
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            sender.send_replace(Connection::Offline);
            return;
        };
        runtime.block_on(async {
            loop {
                let result = tokio::select! {
                    _ = sender.closed() => return,
                    result = observe_service(&name, &sender) => result,
                };
                let state = match result {
                    Err(error) if error.kind() == std::io::ErrorKind::Unsupported => {
                        Connection::Incompatible
                    }
                    _ => Connection::Offline,
                };
                sender.send_replace(state);
                tokio::select! {
                    _ = sender.closed() => return,
                    _ = tokio::time::sleep(Duration::from_secs(2)) => {},
                }
            }
        });
    });
    receiver
}

async fn observe_service(name: &str, sender: &watch::Sender<Connection>) -> std::io::Result<()> {
    let mut client = Client::connect(name).await?;
    let initial = client.request(Command::Subscribe).await?;
    let instance = initial.instance.clone();
    let mut last_sequence = initial.sequence;
    sender.send_replace(Connection::Snapshot(initial));
    loop {
        let snapshot = client.next_event().await?;
        if snapshot.instance != instance || snapshot.sequence <= last_sequence {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid event sequence",
            ));
        }
        last_sequence = snapshot.sequence;
        sender.send_replace(Connection::Snapshot(snapshot));
    }
}

impl Nexus {
    fn new(args: Args, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let mut receiver = watch_service(args.pipe);
        let connection = receiver.borrow_and_update().clone();
        let focus = cx.focus_handle();
        focus.focus(window, cx);
        let task = cx.spawn(async move |entity, cx| {
            while receiver.changed().await.is_ok() {
                let next = receiver.borrow_and_update().clone();
                if entity
                    .update(cx, |this, cx| {
                        if this.connection != next {
                            this.connection = next;
                            cx.notify();
                        }
                    })
                    .is_err()
                {
                    break;
                }
            }
        });
        Self {
            lang: args.lang,
            page: if args.diagnostics {
                Page::Diagnostics
            } else {
                Page::Overview
            },
            connection,
            focus,
            overview_focus: cx.focus_handle().tab_index(1).tab_stop(true),
            diagnostics_focus: cx.focus_handle().tab_index(2).tab_stop(true),
            _watch: task,
        }
    }

    fn navigate(&mut self, page: Page, cx: &mut Context<Self>) {
        if self.page != page {
            self.page = page;
            cx.notify();
        }
    }

    fn service_status(&self) -> &'static str {
        let t = self.lang;
        match &self.connection {
            Connection::Checking => t.text("Проверяем службу", "Checking service"),
            Connection::Offline => t.text("Служба недоступна", "Service unavailable"),
            Connection::Incompatible => t.text(
                "Несовместимая версия службы",
                "Incompatible service version",
            ),
            Connection::Snapshot(Snapshot {
                network: NetworkState::Stopping,
                ..
            }) => t.text("Служба останавливается", "Service stopping"),
            Connection::Snapshot(_) => t.text("Служба запущена", "Service running"),
        }
    }

    fn tunnel_status(&self) -> &'static str {
        let t = self.lang;
        match &self.connection {
            Connection::Snapshot(snapshot) => match snapshot.network {
                NetworkState::Unavailable => {
                    t.text("Маршрутизация недоступна", "Routing unavailable")
                }
                NetworkState::Disconnected => t.text("Отключено", "Disconnected"),
                NetworkState::Connecting => t.text("Подключение", "Connecting"),
                NetworkState::Connected => t.text("Подключено", "Connected"),
                NetworkState::Stopping => t.text("Отключение", "Disconnecting"),
            },
            _ => t.text("Нет данных о маршрутизации", "Routing status unknown"),
        }
    }

    fn explanation(&self) -> &'static str {
        let t = self.lang;
        match &self.connection {
            Connection::Checking => t.text(
                "Ожидаем первый ответ службы.",
                "Waiting for the service to respond.",
            ),
            Connection::Offline => t.text(
                "Запустите службу Nexus. Окно подключится к ней автоматически.",
                "Start the Nexus service. This window will reconnect automatically.",
            ),
            Connection::Incompatible => t.text(
                "Установите службу и приложение из одной версии пакета.",
                "Install the service and app from the same package version.",
            ),
            Connection::Snapshot(Snapshot {
                network: NetworkState::Unavailable,
                ..
            }) => t.text(
                "Служба отвечает. Сетевой драйвер и транспорт ещё не подключены.",
                "The service is responding. The network driver and transport are unavailable.",
            ),
            _ => t.text(
                "Путь отдельного соединения появится после его обработки службой.",
                "A connection path will appear once the service processes it.",
            ),
        }
    }

    fn nav(
        &self,
        cx: &mut Context<Self>,
        page: Page,
        caption: &'static str,
        id: &'static str,
    ) -> impl IntoElement {
        let selected = self.page == page;
        let focus = match page {
            Page::Overview => &self.overview_focus,
            Page::Diagnostics => &self.diagnostics_focus,
        };
        div()
            .id(id)
            .role(gpui::Role::Button)
            .track_focus(focus)
            .border_1()
            .border_color(rgb(if selected { INK } else { CANVAS }))
            .px_4()
            .py_2()
            .rounded_sm()
            .text_sm()
            .cursor_pointer()
            .bg(rgb(if selected { INK } else { CANVAS }))
            .text_color(rgb(if selected { SURFACE } else { SECONDARY }))
            .hover(|style| style.bg(rgb(if selected { INK } else { RULE })))
            .focus_visible(|style| {
                style
                    .bg(rgb(SURFACE))
                    .text_color(rgb(INK))
                    .border_color(rgb(WARNING))
            })
            .on_key_down(cx.listener(move |this, event: &gpui::KeyDownEvent, _, cx| {
                if matches!(event.keystroke.key.as_str(), "enter" | "space") {
                    cx.stop_propagation();
                    this.navigate(page, cx);
                }
            }))
            .on_click(cx.listener(move |this, _, _, cx| this.navigate(page, cx)))
            .child(caption)
    }

    fn overview(&self) -> impl IntoElement {
        let t = self.lang;
        div()
            .flex()
            .flex_col()
            .gap_8()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .child(
                        div()
                            .text_size(px(37.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(self.tunnel_status()),
                    )
                    .child(
                        div()
                            .text_base()
                            .text_color(rgb(SECONDARY))
                            .child(self.explanation()),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .border_y_1()
                    .border_color(rgb(RULE))
                    .bg(rgb(SURFACE))
                    .child(
                        div()
                            .px_6()
                            .py_4()
                            .text_lg()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(t.text("Путь соединения", "Connection path")),
                    )
                    .child(
                        div()
                            .relative()
                            .flex()
                            .mx_6()
                            .child(
                                div()
                                    .absolute()
                                    .left_1()
                                    .right_1()
                                    .top(px(4.))
                                    .h(px(1.))
                                    .bg(rgb(RULE)),
                            )
                            .child(
                                gpui::canvas(
                                    |_, _, _| (),
                                    |bounds, _, window, _| {
                                        let mut arrow = gpui::PathBuilder::stroke(px(1.));
                                        let origin = bounds.origin;
                                        arrow.move_to(gpui::point(origin.x + px(1.), origin.y));
                                        arrow.line_to(gpui::point(
                                            origin.x + px(5.),
                                            origin.y + px(4.),
                                        ));
                                        arrow.line_to(gpui::point(
                                            origin.x + px(1.),
                                            origin.y + px(8.),
                                        ));
                                        if let Ok(path) = arrow.build() {
                                            window.paint_path(path, rgb(SECONDARY));
                                        }
                                    },
                                )
                                .absolute()
                                .top_0()
                                .right_0()
                                .size(px(8.)),
                            )
                            .children(
                                [
                                    t.text("Приложение", "Application"),
                                    t.text("Назначение", "Destination"),
                                    t.text("Правило", "Rule"),
                                    t.text("Узел", "Node"),
                                ]
                                .into_iter()
                                .map(|label| {
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .flex()
                                        .flex_col()
                                        .gap_3()
                                        .text_sm()
                                        .text_color(rgb(SECONDARY))
                                        .child(
                                            div()
                                                .size(px(9.))
                                                .rounded_full()
                                                .border_1()
                                                .border_color(rgb(SECONDARY))
                                                .bg(rgb(SURFACE)),
                                        )
                                        .child(label)
                                }),
                            ),
                    )
                    .child(
                        div()
                            .px_6()
                            .py_5()
                            .text_sm()
                            .text_color(rgb(SECONDARY))
                            .child(t.text("Нет данных о соединениях", "No connection data")),
                    ),
            )
    }

    fn row(&self, key: &'static str, value: impl Into<SharedString>) -> impl IntoElement {
        div()
            .flex()
            .items_start()
            .justify_between()
            .gap_4()
            .border_b_1()
            .border_color(rgb(RULE))
            .py_4()
            .child(div().text_sm().text_color(rgb(SECONDARY)).child(key))
            .child(
                div()
                    .text_sm()
                    .font_weight(FontWeight::MEDIUM)
                    .child(value.into()),
            )
    }

    fn diagnostics(&self) -> impl IntoElement {
        let t = self.lang;
        let mut page = div()
            .flex()
            .flex_col()
            .child(
                div()
                    .pb_5()
                    .text_size(px(34.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(t.text("Диагностика", "Diagnostics")),
            )
            .child(self.row(
                t.text("Служба Nexus", "Nexus service"),
                self.service_status(),
            ))
            .child(self.row(
                t.text("Сетевой статус", "Network status"),
                self.tunnel_status(),
            ));
        if let Connection::Snapshot(snapshot) = &self.connection {
            let mode = match snapshot.service_mode {
                ServiceMode::WindowsService => t.text("Служба Windows", "Windows service"),
                ServiceMode::Foreground => t.text("Консольный запуск", "Foreground process"),
            };
            page = page
                .child(self.row(t.text("Режим службы", "Service mode"), mode))
                .child(self.row(
                    t.text("Версия IPC", "IPC version"),
                    vpn_ipc::VERSION.to_string(),
                ))
                .child(self.row(
                    t.text("Номер снимка", "Snapshot sequence"),
                    snapshot.sequence.to_string(),
                ));
        }
        page
    }
}

impl Render for Nexus {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = self.lang;
        div()
            .id("nexus")
            .track_focus(&self.focus)
            .key_context("Nexus")
            .tab_group()
            .size_full()
            .flex()
            .flex_col()
            .overflow_y_scroll()
            .bg(rgb(CANVAS))
            .text_color(rgb(INK))
            .font_family("Segoe UI")
            .on_action(cx.listener(|_, _: &FocusNext, window, cx| window.focus_next(cx)))
            .on_action(cx.listener(|_, _: &FocusPrevious, window, cx| window.focus_prev(cx)))
            .on_action(
                cx.listener(|this, _: &ShowOverview, _, cx| this.navigate(Page::Overview, cx)),
            )
            .on_action(
                cx.listener(|this, _: &ShowDiagnostics, _, cx| {
                    this.navigate(Page::Diagnostics, cx)
                }),
            )
            .child(
                div()
                    .w_full()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .border_b_1()
                    .border_color(rgb(RULE))
                    .px_8()
                    .py_4()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_4()
                            .child(
                                div()
                                    .text_xl()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child("Nexus"),
                            )
                            .child(self.nav(
                                cx,
                                Page::Overview,
                                t.text("Обзор", "Overview"),
                                "overview",
                            ))
                            .child(self.nav(
                                cx,
                                Page::Diagnostics,
                                t.text("Диагностика", "Diagnostics"),
                                "diagnostics",
                            )),
                    )
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgb(
                                if matches!(self.connection, Connection::Snapshot(_)) {
                                    SECONDARY
                                } else {
                                    WARNING
                                },
                            ))
                            .child(self.service_status()),
                    ),
            )
            .child(div().px_8().py_10().child(match self.page {
                Page::Overview => self.overview().into_any_element(),
                Page::Diagnostics => self.diagnostics().into_any_element(),
            }))
    }
}

fn main() {
    let args = Args::parse();
    gpui_platform::application().run(move |cx: &mut App| {
        cx.bind_keys([
            KeyBinding::new("ctrl-1", ShowOverview, Some("Nexus")),
            KeyBinding::new("ctrl-2", ShowDiagnostics, Some("Nexus")),
            KeyBinding::new("tab", FocusNext, Some("Nexus")),
            KeyBinding::new("shift-tab", FocusPrevious, Some("Nexus")),
        ]);
        let bounds = Bounds::centered(None, size(px(1000.), px(680.)), cx);
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(580.), px(400.))),
                ..Default::default()
            },
            |window, cx| {
                window.set_window_title("Nexus");
                cx.new(|cx| Nexus::new(args, window, cx))
            },
        )
        .detach_and_log_err(cx);
        cx.on_window_closed(|cx, _| {
            if cx.windows().is_empty() {
                cx.quit();
            }
        })
        .detach();
        cx.activate(true);
    });
}
