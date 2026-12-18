# yokaze Design System — Apple Pro OLED

> **Как пользоваться этим документом.** Ниже сохранена ранняя спецификация. Для текущей полировки открой [визуальные ориентиры](../.agents/skills/yokaze-design/references/system.md) и [примеры экранов](../.agents/skills/yokaze-screens/references/index.md). Для фактических цветов и навигации текущей ветки выполни `rtk proxy python tools/yk.py brief home`. Не восстанавливай прежние размеры и состав меню автоматически.

## Visual World
- **Aesthetic**: Pure OLED pitch-black (`#000000`) outer chrome and inset workspace with zero neon glow, zero 3D raster assets, and zero serif display fonts. Visual hierarchy relies on calibrated dark neutral steps, crisp `1.25px` structural hairlines, generous negative space, and surgical semantic color strictly reserved for live state.
- **Typography**:
  - UI Sans: `Segoe UI Variable Display` / `Segoe UI Variable` (fallback `Segoe UI`).
  - Tabular Telemetry Mono: `Consolas` (ping `178 мс`, session timer `01:42:08`, throughput `84,6 Мбит/с`, ports, rule lines).
- **Color & Contrast (WCAG 2.2 AA)**:
  - Outer Rail / Titlebar / Canvas Ground: `#000000`
  - Elevated Control: `#18181D`, Active Control: `#222229`
  - Structural Divider (`LINE`): `#202028`
  - Interactive Control Border (`BORDER_CTRL`): `#3E3E49` (Hover/Focus `#5C5C6B`)
  - Primary Text: `#F5F5F7` (`19.3:1`), Secondary Text: `#D1D1D6` (`13.8:1`), Muted Text: `#8A8A91` (`6.1:1`)
  - Primary CTA (Connect / Import / Apply): Solid `#F5F5F7` fill with `#000000` text
  - Semantic Accents (state only, never decoration):
    - Connected Tunnel / Active Switches / Low Latency: `#30D158`
    - Speed Curve & Focus Rings: `#5AC8FA`
    - Direct Bypass / Connecting / Caution: `#FF9F0A`
    - Error / WFP Rollback / Destructive: `#FF453A` on `#231012` / `#7D292D`

## Unified Shell & Navigation
- **Frameless Titlebar (`38px`, `#000000`)**: Obsidian cat-spirit brand emblem + `yokaze` + clickable breadcrumb trail (`yokaze / Маршруты / Подписка`) on the left, draggable center spacer, and accessible native Windows minimize / maximize / close-to-tray controls on the right.
- **Unified `52px` Pure-Black Left Rail (`#000000`)**:
  - 4 Consistent Icon Tabs (`tab_index(0)`):
    1. **Главная** (`Home` — page 1)
    2. **Маршруты и правила** (`Routing & rules` — page 2: Программы · Сайты · Подписка)
    3. **Потоки и трассировка** (`Flows & trace` — pages 5 / 4)
    4. **Настройки** (`Settings` — pages 6 / 3 / 7: Общие · Профили · Сеть и узлы · Диагностика)
  - Bottom: Diagnostics/Help (`?`), WFP Protection Shield, and live status dot (`#30D158` connected, `#FF9F0A` connecting/stopped, `#FF453A` rollback, `#3A3A42` idle).
- **Inset Workspace Stage**: Pure `#000000` with `20px` top-left corner radius and `1.25px` `#202028` border.

## Screens
- **Главная (Home — Unified Option A across all states)**:
  - *First-Run Welcome*: Centered cat-spirit emblem, concise headline, primary `Вставить подписку`, secondary `Открыть файл`, outlined `Пропустить`.
  - *Empty Profile*: Focused status + single `Добавить профиль` CTA (no dead routing controls).
  - *Disconnected / Connecting / Connected / Recovery*: Status dot (with calm breathing halo while connecting and one-shot `280ms` green confirmation ring on connect) + headline + tabular timer & backend mode + single primary/secondary CTA + sliding mode switcher (`Правила | Глобально | Напрямую`) + clickable server pill + subscription group/service icon strip + live `↓ / ↑` speed and sparkline footer.
  - *Floating Alert Toast*: Dark semantic `DANGER_BG` / `WARN_BG` pill (suppressed for rollback on Home where the center recovery CTA already dominates).
- **Выбор сервера (Server Picker Sheet)**: Smooth `160ms` Quartic Ease-Out scrim + sheet entrance, search, route options, leaf servers with flags & ping, `Сбросить выбор`, and `Все группы ›`.
- **Маршруты и правила**: Clean 3-tab hub (`Программы | Сайты | Подписка`) with real app/site icons, inline domain search, single-open subscription group accordion, hidden technical groups toggle, and two-step confirmation for bulk resets.
- **Потоки и трассировка**: `Живые потоки | Трассировщик правил` with flat 4-stage trace pipeline (zero redundant nested borders) and searchable rule table.
- **Настройки**: `Общие | Профили | Сеть и узлы | Диагностика`. Active profiles appear first with a `3px` traffic quota progress bar; General Settings consolidates into 2 calm groups with animated switches and two-step confirmed custom-rules reset.

## Motion & Accessibility
- Fast-attack **Quartic Ease-Out** `Slide` transitions (`160–190ms`, bounce `0`, continuous mid-flight reversal) across mode switches, toggle switches, and modal entrance.
- Strictly **0 FPS** idle redraws when resting; full compliance with Windows `SPI_GETCLIENTAREAANIMATION` and in-app Reduced Motion toggle.
- Native system tray (`tray.rs`): matching obsidian cat-spirit icon with live status badge, LMB open/focus window, RMB quick actions menu, one-time native close-to-tray notification, and `--minimized` Windows startup support.
