use crate::Ui;
use tray_icon::{
    Icon, TrayIcon, TrayIconBuilder,
    menu::{Menu, MenuEvent, MenuItem},
};

pub fn attach() -> Option<TrayIcon> {
    TrayIconBuilder::new()
        .with_tooltip("yokaze")
        .with_menu_on_left_click(true)
        .with_icon(Icon::from_rgba(crate::mark::icon(64), 64, 64).ok()?)
        .build()
        .ok()
}
impl Ui {
    pub fn sync_tray(&mut self) {
        let Some(icon) = &self.tray else { return };
        let mut entries = vec![(
            "open".to_owned(),
            self.t("Открыть yokaze", "Open yokaze").to_owned(),
        )];
        if self.can_toggle() {
            entries.push(("toggle".into(), self.action_label().into()));
        }
        let nodes = self
            .details()
            .into_iter()
            .flat_map(|d| d.members.iter())
            .filter(|m| !self.readonly && self.online() && m.kind == "select" && !m.selected)
            .take(12)
            .map(|m| (m.group.clone(), m.member.clone()))
            .collect::<Vec<_>>();
        for (i, (g, m)) in nodes.iter().enumerate() {
            entries.push((
                format!("node{i}"),
                format!("{}  /  {}", g, m).replace('&', "&&"),
            ));
        }
        entries.push((
            "quit".into(),
            self.t("Закрыть окно и трей", "Quit window and tray").into(),
        ));
        if entries == self.menu {
            return;
        }
        let menu = Menu::new();
        for (id, label) in &entries {
            let _ = menu.append(&MenuItem::with_id(id.as_str(), label, true, None));
        }
        self.menu = entries;
        self.quick = nodes;
        icon.set_menu(Some(Box::new(menu)));
    }
    pub fn listen_tray(&self, w: &gpui::Window, cx: &mut gpui::Context<Self>) {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        MenuEvent::set_event_handler(Some(move |e: MenuEvent| {
            let _ = tx.send(e.id.0);
        }));
        cx.spawn_in(w, async move |ui, cx| {
            while let Some(action) = rx.recv().await {
                if ui
                    .update_in(cx, |ui, w, cx| {
                        match action.as_str() {
                            "open" => {
                                w.activate_window();
                                cx.activate(true);
                            }
                            "quit" => cx.quit(),
                            "toggle" => ui.toggle(),
                            _ => {
                                if let Some((g, m)) = action
                                    .strip_prefix("node")
                                    .and_then(|v| v.parse::<usize>().ok())
                                    .and_then(|i| ui.quick.get(i))
                                    .cloned()
                                {
                                    ui.send(crate::Job::Control(vpn_ipc::Control::SelectGroup {
                                        group: g,
                                        member: m,
                                    }))
                                }
                            }
                        }
                        cx.notify()
                    })
                    .is_err()
                {
                    break;
                }
            }
        })
        .detach();
    }
}
