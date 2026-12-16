use crate::{
    BORDER_CTRL, FG, LAVENDER, MUTED, PANEL_ACTIVE, PANEL_HI, PEARL, Ui, art, interactive, row,
    text,
};
use gpui::{accesskit::Role, prelude::*, *};

pub(crate) const MAX_INPUT_CHARS: usize = 128;

pub(crate) struct TextInputState {
    pub text: String,
    pub cursor: usize,
    pub selected_all: bool,
    pub focus: FocusHandle,
}

impl TextInputState {
    pub(crate) fn new(cx: &mut Context<Ui>) -> Self {
        Self {
            text: String::new(),
            cursor: 0,
            selected_all: false,
            focus: cx.focus_handle().tab_stop(true).tab_index(0),
        }
    }

    pub(crate) fn clear(&mut self) {
        self.text.clear();
        self.cursor = 0;
        self.selected_all = false;
    }

    #[allow(dead_code)]
    pub(crate) fn set_text(&mut self, value: impl Into<String>) {
        self.text = sanitize_insert(&value.into(), MAX_INPUT_CHARS);
        self.cursor = self.text.len();
        self.selected_all = false;
    }

    pub(crate) fn select_all(&mut self) {
        edit_select_all(&self.text, &mut self.cursor, &mut self.selected_all);
    }

    /// Handles a key event while focused. Returns `true` when `Enter` was pressed.
    pub(crate) fn handle_key(
        &mut self,
        e: &KeyDownEvent,
        w: &mut Window,
        cx: &mut Context<Ui>,
    ) -> bool {
        let k = &e.keystroke;
        if k.modifiers.control {
            match k.key.as_str() {
                "a" => edit_select_all(&self.text, &mut self.cursor, &mut self.selected_all),
                "c" => {
                    if !self.text.is_empty() {
                        cx.write_to_clipboard(ClipboardItem::new_string(self.text.clone()));
                    }
                }
                "x" => {
                    if !self.text.is_empty() {
                        cx.write_to_clipboard(ClipboardItem::new_string(self.text.clone()));
                        if self.selected_all {
                            self.clear();
                        }
                    }
                }
                "v" => {
                    if let Some(pasted) = cx.read_from_clipboard().and_then(|item| item.text()) {
                        edit_insert(
                            &mut self.text,
                            &mut self.cursor,
                            &mut self.selected_all,
                            &pasted,
                        );
                    }
                }
                _ => {}
            }
            return false;
        }
        match k.key.as_str() {
            "enter" => return true,
            "left" => edit_move_left(&self.text, &mut self.cursor, &mut self.selected_all),
            "right" => edit_move_right(&self.text, &mut self.cursor, &mut self.selected_all),
            "home" => edit_home(&mut self.cursor, &mut self.selected_all),
            "end" => edit_end(&self.text, &mut self.cursor, &mut self.selected_all),
            "backspace" => edit_backspace(&mut self.text, &mut self.cursor, &mut self.selected_all),
            "delete" => edit_delete(&mut self.text, &mut self.cursor, &mut self.selected_all),
            "escape" => {
                if !self.text.is_empty() {
                    self.clear();
                } else {
                    let _ = w;
                }
            }
            _ => {
                if !k.modifiers.alt
                    && !k.modifiers.platform
                    && let Some(ch) = &k.key_char
                {
                    edit_insert(&mut self.text, &mut self.cursor, &mut self.selected_all, ch);
                }
            }
        }
        false
    }
}

fn clamp_boundary(text: &str, idx: usize) -> usize {
    let mut i = idx.min(text.len());
    while i > 0 && !text.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn sanitize_insert(raw: &str, limit: usize) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .take(limit)
        .collect()
}

pub(crate) fn edit_insert(text: &mut String, cursor: &mut usize, selected_all: &mut bool, s: &str) {
    if *selected_all {
        text.clear();
        *cursor = 0;
        *selected_all = false;
    }
    *cursor = clamp_boundary(text, *cursor);
    let existing = text.chars().count();
    let remaining = MAX_INPUT_CHARS.saturating_sub(existing);
    if remaining == 0 {
        return;
    }
    let clean = sanitize_insert(s, remaining);
    if clean.is_empty() {
        return;
    }
    text.insert_str(*cursor, &clean);
    *cursor += clean.len();
}

pub(crate) fn edit_backspace(text: &mut String, cursor: &mut usize, selected_all: &mut bool) {
    if *selected_all {
        text.clear();
        *cursor = 0;
        *selected_all = false;
        return;
    }
    *cursor = clamp_boundary(text, *cursor);
    if *cursor == 0 {
        return;
    }
    let prev = text[..*cursor]
        .char_indices()
        .next_back()
        .map_or(0, |(i, _)| i);
    text.drain(prev..*cursor);
    *cursor = prev;
}

pub(crate) fn edit_delete(text: &mut String, cursor: &mut usize, selected_all: &mut bool) {
    if *selected_all {
        text.clear();
        *cursor = 0;
        *selected_all = false;
        return;
    }
    *cursor = clamp_boundary(text, *cursor);
    if *cursor >= text.len() {
        return;
    }
    let next = text[*cursor..]
        .chars()
        .next()
        .map_or(text.len(), |c| *cursor + c.len_utf8());
    text.drain(*cursor..next);
}

pub(crate) fn edit_move_left(text: &str, cursor: &mut usize, selected_all: &mut bool) {
    if *selected_all {
        *cursor = 0;
        *selected_all = false;
        return;
    }
    *cursor = clamp_boundary(text, *cursor);
    if *cursor > 0 {
        *cursor = text[..*cursor]
            .char_indices()
            .next_back()
            .map_or(0, |(i, _)| i);
    }
}

pub(crate) fn edit_move_right(text: &str, cursor: &mut usize, selected_all: &mut bool) {
    if *selected_all {
        *cursor = text.len();
        *selected_all = false;
        return;
    }
    *cursor = clamp_boundary(text, *cursor);
    if *cursor < text.len() {
        *cursor = text[*cursor..]
            .chars()
            .next()
            .map_or(text.len(), |c| *cursor + c.len_utf8());
    }
}

pub(crate) fn edit_home(cursor: &mut usize, selected_all: &mut bool) {
    *cursor = 0;
    *selected_all = false;
}

pub(crate) fn edit_end(text: &str, cursor: &mut usize, selected_all: &mut bool) {
    *cursor = text.len();
    *selected_all = false;
}

pub(crate) fn edit_select_all(text: &str, cursor: &mut usize, selected_all: &mut bool) {
    if !text.is_empty() {
        *selected_all = true;
        *cursor = text.len();
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn render_input(
    state: &TextInputState,
    id: &'static str,
    placeholder: &'static str,
    aria_label: &'static str,
    clear_label: &'static str,
    on_clear: impl Fn(&mut Ui, &mut Context<Ui>) + 'static,
    w: &Window,
    cx: &Context<Ui>,
) -> Stateful<Div> {
    let focused = state.focus.is_focused(w);
    let has_text = !state.text.is_empty();
    let focus_handle = state.focus.clone();

    let caret = || {
        div()
            .w(px(1.5))
            .h(px(16.))
            .bg(rgb(LAVENDER))
            .flex_shrink_0()
    };

    let mut content = div()
        .flex()
        .flex_row()
        .items_center()
        .flex_1()
        .min_w_0()
        .overflow_hidden();

    if !has_text {
        if focused {
            content = content.child(caret());
        }
        content = content.child(
            text(placeholder, 13., MUTED)
                .id((id, 2usize))
                .truncate()
                .flex_1()
                .min_w_0()
                .tooltip(crate::tooltip_text(placeholder)),
        );
    } else if state.selected_all && focused {
        content = content
            .child(
                div()
                    .px(px(2.))
                    .rounded(px(3.))
                    .bg(rgb(PANEL_ACTIVE))
                    .text_size(px(14.))
                    .line_height(px(18.))
                    .text_color(rgb(FG))
                    .whitespace_nowrap()
                    .child(state.text.clone()),
            )
            .child(caret());
    } else {
        let split = clamp_boundary(&state.text, state.cursor);
        let (before, after) = state.text.split_at(split);
        if !before.is_empty() {
            content = content.child(
                div()
                    .text_size(px(14.))
                    .line_height(px(18.))
                    .text_color(rgb(FG))
                    .whitespace_nowrap()
                    .child(before.to_owned()),
            );
        }
        if focused {
            content = content.child(caret());
        }
        if !after.is_empty() {
            content = content.child(
                div()
                    .text_size(px(14.))
                    .line_height(px(18.))
                    .text_color(rgb(FG))
                    .whitespace_nowrap()
                    .child(after.to_owned()),
            );
        }
    }

    let mut box_view = row()
        .id(id)
        .track_focus(&state.focus)
        .tab_index(0)
        .role(Role::TextInput)
        .aria_label(aria_label)
        .aria_value(state.text.clone())
        .cursor_text()
        .flex_1()
        .min_w_0()
        .min_h(px(40.))
        .px_3()
        .py_1()
        .gap_2()
        .rounded(px(10.))
        .when(focused, |s| s.border(px(1.25)).border_color(rgb(LAVENDER)))
        .when(!focused, |s| {
            s.border(px(1.25))
                .border_color(rgb(BORDER_CTRL))
                .hover(|h| h.border_color(rgb(crate::BORDER_CTRL_HOVER)))
        })
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |_, _, w, cx| {
                focus_handle.focus(w, cx);
                cx.notify();
            }),
        )
        .child(art::icon(10, 15., if focused { LAVENDER } else { MUTED }))
        .child(content);

    if has_text {
        let clear_btn = interactive(
            row()
                .justify_center()
                .size(px(24.))
                .rounded(px(6.))
                .bg(rgb(PANEL_HI))
                .border_1()
                .border_color(rgb(BORDER_CTRL))
                .text_color(rgb(PEARL))
                .text_size(px(14.))
                .flex_shrink_0(),
            (id, 1usize),
            clear_label,
            Role::Button,
            false,
        )
        .hover(|s| s.bg(rgb(PANEL_ACTIVE)).border_color(rgb(PEARL)))
        .child("×")
        .on_click(cx.listener(move |ui, _, _, cx| {
            on_clear(ui, cx);
            cx.notify();
        }));
        box_view = box_view.child(clear_btn);
    }

    box_view
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn render_header_input(
    state: &TextInputState,
    id: &'static str,
    placeholder: &'static str,
    aria_label: &'static str,
    clear_label: &'static str,
    width_px: f32,
    on_clear: impl Fn(&mut Ui, &mut Context<Ui>) + 'static,
    w: &Window,
    cx: &Context<Ui>,
) -> Stateful<Div> {
    let focused = state.focus.is_focused(w);
    let has_text = !state.text.is_empty();
    let focus_handle = state.focus.clone();

    let caret = || {
        div()
            .w(px(1.5))
            .h(px(14.))
            .bg(rgb(LAVENDER))
            .flex_shrink_0()
    };

    let mut content = div()
        .flex()
        .flex_row()
        .items_center()
        .flex_1()
        .min_w_0()
        .overflow_hidden();

    if !has_text {
        if focused {
            content = content.child(caret());
        }
        content = content.child(
            text(placeholder, 12.5, MUTED)
                .id((id, 2usize))
                .truncate()
                .flex_1()
                .min_w_0()
                .tooltip(crate::tooltip_text(placeholder)),
        );
    } else if state.selected_all && focused {
        content = content
            .child(
                div()
                    .px(px(2.))
                    .rounded(px(3.))
                    .bg(rgb(PANEL_ACTIVE))
                    .text_size(px(14.))
                    .line_height(px(16.))
                    .text_color(rgb(FG))
                    .whitespace_nowrap()
                    .child(state.text.clone()),
            )
            .child(caret());
    } else {
        let split = clamp_boundary(&state.text, state.cursor);
        let (before, after) = state.text.split_at(split);
        if !before.is_empty() {
            content = content.child(
                div()
                    .text_size(px(14.))
                    .line_height(px(16.))
                    .text_color(rgb(FG))
                    .whitespace_nowrap()
                    .child(before.to_owned()),
            );
        }
        if focused {
            content = content.child(caret());
        }
        if !after.is_empty() {
            content = content.child(
                div()
                    .text_size(px(14.))
                    .line_height(px(16.))
                    .text_color(rgb(FG))
                    .whitespace_nowrap()
                    .child(after.to_owned()),
            );
        }
    }

    let mut box_view = row()
        .id(id)
        .track_focus(&state.focus)
        .tab_index(0)
        .role(Role::TextInput)
        .aria_label(aria_label)
        .aria_value(state.text.clone())
        .cursor_text()
        .w(px(width_px))
        .h(px(40.))
        .px(px(12.))
        .gap(px(7.))
        .rounded_full()
        .flex_shrink_0()
        .when(focused, |s| s.border(px(1.25)).border_color(rgb(LAVENDER)))
        .when(!focused, |s| {
            s.border(px(1.25))
                .border_color(rgb(BORDER_CTRL))
                .hover(|h| h.border_color(rgb(crate::BORDER_CTRL_HOVER)))
        })
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |_, _, w, cx| {
                focus_handle.focus(w, cx);
                cx.notify();
            }),
        )
        .child(art::icon(10, 13., if focused { FG } else { MUTED }))
        .child(content);

    if has_text {
        let clear_btn = interactive(
            row()
                .justify_center()
                .size(px(18.))
                .rounded(px(5.))
                .text_color(rgb(MUTED))
                .text_size(px(12.))
                .flex_shrink_0(),
            (id, 1usize),
            clear_label,
            Role::Button,
            false,
        )
        .hover(|s| s.bg(rgb(PANEL_ACTIVE)).text_color(rgb(FG)))
        .child("×")
        .on_click(cx.listener(move |ui, _, _, cx| {
            on_clear(ui, cx);
            cx.notify();
        }));
        box_view = box_view.child(clear_btn);
    }

    box_view
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_INPUT_CHARS, edit_backspace, edit_delete, edit_end, edit_home, edit_insert,
        edit_move_left, edit_move_right, edit_select_all,
    };

    #[test]
    fn insert_move_backspace_delete_and_utf8_cyrillic_safety() {
        let mut text = String::new();
        let mut cursor = 0;
        let mut sel = false;

        edit_insert(&mut text, &mut cursor, &mut sel, "привет");
        assert_eq!(text, "привет");
        assert_eq!(cursor, text.len());

        edit_move_left(&text, &mut cursor, &mut sel);
        edit_move_left(&text, &mut cursor, &mut sel);
        edit_insert(&mut text, &mut cursor, &mut sel, "—");
        assert_eq!(text, "прив—ет");

        edit_backspace(&mut text, &mut cursor, &mut sel);
        assert_eq!(text, "привет");

        edit_delete(&mut text, &mut cursor, &mut sel);
        assert_eq!(text, "привт");

        edit_home(&mut cursor, &mut sel);
        assert_eq!(cursor, 0);
        edit_delete(&mut text, &mut cursor, &mut sel);
        assert_eq!(text, "ривт");

        edit_end(&text, &mut cursor, &mut sel);
        assert_eq!(cursor, text.len());
        edit_move_right(&text, &mut cursor, &mut sel);
        assert_eq!(cursor, text.len());
    }

    #[test]
    fn select_all_replaces_or_clears_and_respects_max_chars() {
        let mut text = String::new();
        let mut cursor = 0;
        let mut sel = false;

        edit_insert(&mut text, &mut cursor, &mut sel, "discord.com\n\t");
        assert_eq!(text, "discord.com");

        edit_select_all(&text, &mut cursor, &mut sel);
        assert!(sel);
        edit_insert(&mut text, &mut cursor, &mut sel, "steam.exe");
        assert!(!sel);
        assert_eq!(text, "steam.exe");

        edit_select_all(&text, &mut cursor, &mut sel);
        edit_backspace(&mut text, &mut cursor, &mut sel);
        assert!(text.is_empty());
        assert_eq!(cursor, 0);
        assert!(!sel);

        let long = "я".repeat(200);
        edit_insert(&mut text, &mut cursor, &mut sel, &long);
        assert_eq!(text.chars().count(), MAX_INPUT_CHARS);
        assert_eq!(cursor, text.len());
    }
}
