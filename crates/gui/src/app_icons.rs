use gpui::{prelude::*, *};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    path::{Path, PathBuf},
    ptr::null_mut,
    sync::{Arc, Mutex, OnceLock},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RunningApp {
    pub exe_name: String,
    pub full_path: String,
    pub display_name: String,
    pub default_target: &'static str,
}

type MasterIconMap = HashMap<String, Option<Arc<image::RgbaImage>>>;
type ScaledIconMap = HashMap<(String, u32), Arc<RenderImage>>;

static MASTER_ICON_CACHE: OnceLock<Mutex<MasterIconMap>> = OnceLock::new();
static SCALED_ICON_CACHE: OnceLock<Mutex<ScaledIconMap>> = OnceLock::new();
static KNOWN_PATHS: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();

fn master_icon_cache() -> &'static Mutex<MasterIconMap> {
    MASTER_ICON_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn scaled_icon_cache() -> &'static Mutex<ScaledIconMap> {
    SCALED_ICON_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn known_paths() -> &'static Mutex<HashMap<String, String>> {
    KNOWN_PATHS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn remember_exe_path(exe_name: &str, full_path: &str) {
    if full_path.is_empty() || !Path::new(full_path).is_file() {
        return;
    }
    if let Ok(mut map) = known_paths().lock() {
        map.insert(exe_name.to_ascii_lowercase(), full_path.to_owned());
    }
}

pub(crate) fn is_folder_rule(app: &str) -> bool {
    let trimmed = app.trim();
    trimmed.ends_with(['\\', '/'])
        || (trimmed.contains(['\\', '/']) && !trimmed.to_ascii_lowercase().ends_with(".exe"))
}

/// Clean human-friendly application or folder name (never ugly `.exe` technical noise).
pub(crate) fn friendly_app_title(app_or_path: &str, en: bool) -> String {
    let trimmed = app_or_path.trim();
    if is_folder_rule(trimmed) {
        let clean = trimmed.trim_end_matches(['\\', '/']);
        let parts: Vec<&str> = clean.split(['\\', '/']).filter(|s| !s.is_empty()).collect();
        let leaf = match parts.as_slice() {
            [.., parent, last] if last.eq_ignore_ascii_case("common") => {
                if parent.eq_ignore_ascii_case("steamapps") {
                    return if en {
                        "Steam games".into()
                    } else {
                        "Игры Steam".into()
                    };
                }
                format!("{parent}\\{last}")
            }
            [.., last] => (*last).to_owned(),
            _ => clean.to_owned(),
        };
        return if en {
            format!("Folder · {leaf}")
        } else {
            format!("Папка · {leaf}")
        };
    }

    let base = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed);
    let lower = base.to_ascii_lowercase();
    if let Some(known) = known_app_title(&lower) {
        return known.to_owned();
    }

    let stem = base
        .strip_suffix(".exe")
        .or_else(|| base.strip_suffix(".EXE"))
        .unwrap_or(base);
    prettify_stem(stem)
}

fn known_app_title(exe_lower: &str) -> Option<&'static str> {
    match exe_lower {
        "steam.exe" | "steamwebhelper.exe" => Some("Steam"),
        "cs2.exe" => Some("Counter-Strike 2"),
        "dota2.exe" => Some("Dota 2"),
        "valorant.exe" | "valorant-win64-shipping.exe" => Some("Valorant"),
        "hl2.exe" => Some("Half-Life 2"),
        "deadlock.exe" | "project8.exe" => Some("Deadlock"),
        "pathofexilesteam.exe" | "pathofexile.exe" | "pathofexile_x64.exe" => Some("Path of Exile"),
        "genshinimpact.exe" => Some("Genshin Impact"),
        "starrail.exe" => Some("Honkai: Star Rail"),
        "zenlesszonezero.exe" => Some("Zenless Zone Zero"),
        "javaw.exe" | "minecraft.exe" => Some("Minecraft"),
        "robloxplayerbeta.exe" => Some("Roblox"),
        "fortniteclient-win64-shipping.exe" => Some("Fortnite"),
        "r5apex.exe" => Some("Apex Legends"),
        "overwatch.exe" => Some("Overwatch"),
        "escapefromtarkov.exe" => Some("Escape from Tarkov"),
        "cyberpunk2077.exe" => Some("Cyberpunk 2077"),
        "eldenring.exe" => Some("Elden Ring"),
        "helldivers2.exe" => Some("Helldivers 2"),
        "epicgameslauncher.exe" => Some("Epic Games"),
        "battle.net.exe" => Some("Battle.net"),
        "riotclientservices.exe" => Some("Riot Client"),
        "upc.exe" => Some("Ubisoft Connect"),
        "eadesktop.exe" => Some("EA App"),
        "discord.exe" | "discordptb.exe" | "discordcanary.exe" | "discorddevelopment.exe" => {
            Some("Discord")
        }
        "telegram.exe" => Some("Telegram"),
        "ayugram.exe" => Some("AyuGram"),
        "64gram.exe" | "kotatogram.exe" => Some("Telegram"),
        "spotify.exe" => Some("Spotify"),
        "chrome.exe" => Some("Google Chrome"),
        "msedge.exe" => Some("Microsoft Edge"),
        "firefox.exe" => Some("Firefox"),
        "brave.exe" => Some("Brave"),
        "opera.exe" => Some("Opera"),
        "vivaldi.exe" => Some("Vivaldi"),
        "yandex.exe" | "browser.exe" => Some("Браузер"),
        "obs64.exe" | "obs32.exe" => Some("OBS Studio"),
        "qbittorrent.exe" => Some("qBittorrent"),
        "transmission-qt.exe" => Some("Transmission"),
        "code.exe" => Some("VS Code"),
        "antigravity.exe" => Some("Antigravity"),
        "devenv.exe" => Some("Visual Studio"),
        "rustrover64.exe" => Some("RustRover"),
        "idea64.exe" => Some("IntelliJ IDEA"),
        _ => None,
    }
}

pub(crate) fn default_target_for_exe(exe_lower: &str) -> &'static str {
    if matches!(
        exe_lower,
        "steam.exe"
            | "cs2.exe"
            | "dota2.exe"
            | "valorant.exe"
            | "valorant-win64-shipping.exe"
            | "pathofexilesteam.exe"
            | "pathofexile.exe"
            | "pathofexile_x64.exe"
            | "epicgameslauncher.exe"
            | "battle.net.exe"
            | "riotclientservices.exe"
            | "qbittorrent.exe"
            | "obs64.exe"
            | "escapefromtarkov.exe"
    ) {
        "DIRECT"
    } else {
        "AUTO"
    }
}

fn prettify_stem(stem: &str) -> String {
    let cleaned = stem.replace(['_', '-'], " ");
    let mut out = String::with_capacity(cleaned.len() + 4);
    let chars: Vec<char> = cleaned.chars().collect();
    for (i, &ch) in chars.iter().enumerate() {
        if i > 0 {
            let prev = chars[i - 1];
            let next_is_lower = chars.get(i + 1).is_some_and(|c| c.is_ascii_lowercase());
            let camel_split = ch.is_ascii_uppercase()
                && (prev.is_ascii_lowercase() || (prev.is_ascii_uppercase() && next_is_lower));
            let digit_split = ch.is_ascii_digit() && prev.is_ascii_alphabetic();
            if camel_split || digit_split {
                out.push(' ');
            }
        }
        if i == 0 {
            for up in ch.to_uppercase() {
                out.push(up);
            }
        } else {
            out.push(ch);
        }
    }
    let trimmed = out.split_whitespace().collect::<Vec<_>>().join(" ");
    if trimmed.is_empty() {
        stem.to_owned()
    } else {
        trimmed
    }
}

/// Discovers real user applications with visible top-level taskbar windows (zero helper/daemon noise).
pub(crate) fn discover_running_apps() -> Vec<RunningApp> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GW_OWNER, GWL_EXSTYLE, GetWindow, GetWindowLongPtrW, GetWindowTextLengthW,
        GetWindowThreadProcessId, IsWindowVisible, WS_EX_TOOLWINDOW,
    };

    unsafe extern "system" fn collect_taskbar_pids(
        hwnd: windows_sys::Win32::Foundation::HWND,
        lparam: isize,
    ) -> i32 {
        unsafe {
            if IsWindowVisible(hwnd) == 0 {
                return 1;
            }
            if !GetWindow(hwnd, GW_OWNER).is_null() {
                return 1;
            }
            let ex_style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
            if (ex_style & (WS_EX_TOOLWINDOW as isize)) != 0 {
                return 1;
            }
            if GetWindowTextLengthW(hwnd) <= 0 {
                return 1;
            }
            let mut pid = 0u32;
            GetWindowThreadProcessId(hwnd, &mut pid);
            if pid != 0 {
                let set = &mut *(lparam as *mut BTreeSet<u32>);
                set.insert(pid);
            }
        }
        1
    }

    const IGNORED_EXACT: &[&str] = &[
        "applicationframehost.exe",
        "backgroundtaskhost.exe",
        "cmd.exe",
        "conhost.exe",
        "csrss.exe",
        "ctfmon.exe",
        "dllhost.exe",
        "dwm.exe",
        "explorer.exe",
        "fontdrvhost.exe",
        "gamebar.exe",
        "gamebarftserver.exe",
        "lockapp.exe",
        "microsoftstartfeedprovider.exe",
        "monotificationux.exe",
        "nvcontainer.exe",
        "phoneexperiencehost.exe",
        "powershell.exe",
        "pwsh.exe",
        "python.exe",
        "pythonw.exe",
        "runtimebroker.exe",
        "searchapp.exe",
        "searchhost.exe",
        "securityhealthsystray.exe",
        "shellexperiencehost.exe",
        "shellhost.exe",
        "sihost.exe",
        "smartscreen.exe",
        "startmenuexperiencehost.exe",
        "steamwebhelper.exe",
        "svchost.exe",
        "systemsettings.exe",
        "tabtip.exe",
        "taskhostw.exe",
        "taskmgr.exe",
        "textinputhost.exe",
        "widgets.exe",
        "widgetservice.exe",
        "windowsterminal.exe",
        "xboxpcappft.exe",
        "yokaze-cli.exe",
        "yokaze-service.exe",
        "yokaze.exe",
    ];

    let mut pids = BTreeSet::new();
    unsafe {
        let _ = EnumWindows(
            Some(collect_taskbar_pids),
            (&mut pids as *mut BTreeSet<u32>) as isize,
        );
    }

    let my_sid = vpn_host::identity::ProcessIdentity::from_pid(std::process::id() as u64).sid;
    let mut found = BTreeMap::<String, RunningApp>::new();

    for pid in pids {
        let ident = vpn_host::identity::ProcessIdentity::from_pid(pid as u64);
        if let (Some(expected), Some(actual)) = (&my_sid, &ident.sid)
            && expected != actual
        {
            continue;
        }
        let Some(name) = ident.name() else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if !lower.ends_with(".exe")
            || name.len() > 128
            || name.chars().any(char::is_control)
            || IGNORED_EXACT.contains(&lower.as_str())
            || lower.contains("crashhandler")
            || lower.contains("webhelper")
            || lower.contains("cefview")
            || lower.contains("updater")
        {
            continue;
        }
        let full_path = ident.image.clone().unwrap_or_else(|| name.to_owned());
        remember_exe_path(name, &full_path);
        let display_name = friendly_app_title(&full_path, false);
        let default_target = default_target_for_exe(&lower);
        found.entry(lower).or_insert(RunningApp {
            exe_name: name.to_owned(),
            full_path,
            display_name,
            default_target,
        });
    }

    let mut list: Vec<RunningApp> = found.into_values().collect();
    list.sort_by(|a, b| {
        a.display_name
            .to_ascii_lowercase()
            .cmp(&b.display_name.to_ascii_lowercase())
    });
    list
}

/// Renders a crisp tile with the application's real native Windows `.exe` icon
/// (or a clean full-color vector brand / app fallback when the `.exe` is not installed locally).
pub(crate) fn render_app_icon(app_or_path: &str, tile_px: f32, cx: &App) -> AnyElement {
    let radius = (tile_px * (15.0 / 64.0)).clamp(5.0, 22.0);
    if is_folder_rule(app_or_path) {
        return div()
            .size(px(tile_px))
            .rounded(px(radius))
            .bg(rgb(0x131923))
            .flex()
            .items_center()
            .justify_center()
            .flex_shrink_0()
            .child(crate::art::icon(47, (tile_px * 0.54).round(), 0x5ac8fa))
            .into_any_element();
    }

    let inner = (tile_px - 4.0).max(14.0);
    if let Some(icon_img) = cached_win32_exe_icon(app_or_path, inner) {
        return div()
            .size(px(tile_px))
            .rounded(px(radius))
            .bg(rgb(0x131318))
            .flex()
            .items_center()
            .justify_center()
            .overflow_hidden()
            .flex_shrink_0()
            .child(img(icon_img).size(px(inner)))
            .into_any_element();
    }

    let base = app_or_path
        .trim()
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(app_or_path)
        .to_ascii_lowercase();
    let svg_key = match base.as_str() {
        "steam.exe" | "steamwebhelper.exe" => "steam",
        "discord.exe" | "discordptb.exe" | "discordcanary.exe" | "discorddevelopment.exe" => {
            "discord"
        }
        "telegram.exe" | "ayugram.exe" | "64gram.exe" | "kotatogram.exe" => "telegram",
        "spotify.exe" => "spotify",
        "robloxplayerbeta.exe" => "roblox",
        "cs2.exe" => "app_cs2",
        "dota2.exe" => "app_dota2",
        "valorant.exe" | "valorant-win64-shipping.exe" => "app_valorant",
        _ => "app_generic",
    };
    if let Some(el) = crate::site_icons::render_app_fallback_svg(svg_key, tile_px, cx) {
        return el;
    }

    div()
        .size(px(tile_px))
        .rounded(px(radius))
        .bg(rgb(0x161821))
        .flex()
        .items_center()
        .justify_center()
        .flex_shrink_0()
        .child(crate::art::icon(44, (tile_px * 0.5).round(), 0x9ea4b3))
        .into_any_element()
}

fn cached_win32_exe_icon(app_or_path: &str, inner_logical_px: f32) -> Option<Arc<RenderImage>> {
    let key = app_or_path.trim().to_ascii_lowercase();
    if key.is_empty() {
        return None;
    }
    let dev_px = crate::site_icons::device_px_for(inner_logical_px);
    if let Ok(scaled) = scaled_icon_cache().lock()
        && let Some(hit) = scaled.get(&(key.clone(), dev_px))
    {
        return Some(hit.clone());
    }

    let master_opt = if let Ok(cache) = master_icon_cache().lock()
        && let Some(entry) = cache.get(&key)
    {
        entry.clone()
    } else {
        let resolved = resolve_exe_on_disk(app_or_path);
        let extracted = resolved
            .as_deref()
            .and_then(extract_hicon_rgba_48)
            .map(Arc::new);
        if let Ok(mut cache) = master_icon_cache().lock() {
            if cache.len() > 256 {
                cache.clear();
            }
            cache.insert(key.clone(), extracted.clone());
        }
        extracted
    };

    let master = master_opt?;
    let mut resized = if master.width() == dev_px && master.height() == dev_px {
        (*master).clone()
    } else {
        image::imageops::resize(
            &*master,
            dev_px,
            dev_px,
            image::imageops::FilterType::Lanczos3,
        )
    };
    for px in resized.as_chunks_mut::<4>().0 {
        px.swap(0, 2); // straight BGRA for GPUI RenderImage
    }
    let render_img = Arc::new(RenderImage::new([image::Frame::new(resized)]));
    if let Ok(mut scaled) = scaled_icon_cache().lock() {
        if scaled.len() > 512 {
            scaled.clear();
        }
        scaled.insert((key, dev_px), render_img.clone());
    }
    Some(render_img)
}

fn resolve_exe_on_disk(app_or_path: &str) -> Option<PathBuf> {
    let trimmed = app_or_path.trim();
    let direct = Path::new(trimmed);
    if direct.is_absolute() && direct.is_file() {
        return Some(direct.to_path_buf());
    }

    let base = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed);
    let lower = base.to_ascii_lowercase();

    if let Ok(map) = known_paths().lock()
        && let Some(known) = map.get(&lower)
    {
        let p = PathBuf::from(known);
        if p.is_file() {
            return Some(p);
        }
    }

    if let Some(reg_path) = query_registry_app_path(base)
        && reg_path.is_file()
    {
        return Some(reg_path);
    }

    find_in_standard_install_dirs(&lower)
}

fn query_registry_app_path(exe_name: &str) -> Option<PathBuf> {
    use windows_sys::Win32::System::Registry::{
        HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW,
    };

    let subkey: Vec<u16> =
        format!("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\{exe_name}\0")
            .encode_utf16()
            .collect();

    for root in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
        let mut buf = [0u16; 520];
        let mut byte_len = (buf.len() * 2) as u32;
        let status = unsafe {
            RegGetValueW(
                root,
                subkey.as_ptr(),
                std::ptr::null(),
                RRF_RT_REG_SZ,
                null_mut(),
                buf.as_mut_ptr().cast(),
                &mut byte_len,
            )
        };
        if status == 0 {
            let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            let raw = String::from_utf16_lossy(&buf[..end]);
            let clean = raw.trim().trim_matches('"');
            if !clean.is_empty() {
                let p = PathBuf::from(clean);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    None
}

fn find_in_standard_install_dirs(exe_lower: &str) -> Option<PathBuf> {
    let local_app = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let roaming_app = std::env::var_os("APPDATA").map(PathBuf::from);
    let pf86 = std::env::var_os("ProgramFiles(x86)").map(PathBuf::from);
    let pf = std::env::var_os("ProgramFiles").map(PathBuf::from);

    match exe_lower {
        "steam.exe" => {
            for base in [&pf86, &pf].into_iter().flatten() {
                let p = base.join("Steam\\steam.exe");
                if p.is_file() {
                    return Some(p);
                }
            }
        }
        "discord.exe" | "discordptb.exe" | "discordcanary.exe" | "discorddevelopment.exe" => {
            if let Ok(map) = known_paths().lock() {
                for k in [
                    exe_lower,
                    "discord.exe",
                    "discordptb.exe",
                    "discordcanary.exe",
                    "discorddevelopment.exe",
                ] {
                    if let Some(known) = map.get(k) {
                        let p = PathBuf::from(known);
                        if p.is_file() {
                            return Some(p);
                        }
                    }
                }
            }
            if let Some(la) = &local_app {
                for (folder, bin) in [
                    ("Discord", "Discord.exe"),
                    ("DiscordDevelopment", "DiscordDevelopment.exe"),
                    ("DiscordPTB", "DiscordPTB.exe"),
                    ("DiscordCanary", "DiscordCanary.exe"),
                ] {
                    let root = la.join(folder);
                    if let Ok(entries) = std::fs::read_dir(&root) {
                        let mut best: Option<PathBuf> = None;
                        for e in entries.flatten() {
                            if e.file_name().to_string_lossy().starts_with("app-") {
                                let candidate = e.path().join(bin);
                                if candidate.is_file() {
                                    best = Some(candidate);
                                }
                            }
                        }
                        if best.is_some() {
                            return best;
                        }
                    }
                }
            }
        }
        "telegram.exe" => {
            if let Some(ra) = &roaming_app {
                let p = ra.join("Telegram Desktop\\Telegram.exe");
                if p.is_file() {
                    return Some(p);
                }
            }
        }
        "ayugram.exe" => {
            for base in [&local_app, &roaming_app].into_iter().flatten() {
                for sub in [
                    "AyuGramDesktop\\AyuGram.exe",
                    "AyuGram Desktop\\AyuGram.exe",
                ] {
                    let p = base.join(sub);
                    if p.is_file() {
                        return Some(p);
                    }
                }
            }
        }
        "spotify.exe" => {
            if let Some(ra) = &roaming_app {
                let p = ra.join("Spotify\\Spotify.exe");
                if p.is_file() {
                    return Some(p);
                }
            }
        }
        "chrome.exe" => {
            for base in [&pf, &pf86, &local_app].into_iter().flatten() {
                let p = base.join("Google\\Chrome\\Application\\chrome.exe");
                if p.is_file() {
                    return Some(p);
                }
            }
        }
        "obs64.exe" => {
            for base in [&pf, &pf86].into_iter().flatten() {
                let p = base.join("obs-studio\\bin\\64bit\\obs64.exe");
                if p.is_file() {
                    return Some(p);
                }
            }
        }
        "qbittorrent.exe" => {
            for base in [&pf, &pf86].into_iter().flatten() {
                let p = base.join("qBittorrent\\qbittorrent.exe");
                if p.is_file() {
                    return Some(p);
                }
            }
        }
        "valorant.exe" | "valorant-win64-shipping.exe" => {
            for candidate in [
                "C:\\Riot Games\\VALORANT\\live\\ShooterGame\\Binaries\\Win64\\VALORANT-Win64-Shipping.exe",
                "C:\\Riot Games\\VALORANT\\live\\VALORANT.exe",
                "D:\\Riot Games\\VALORANT\\live\\VALORANT.exe",
            ] {
                let p = PathBuf::from(candidate);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
        "riotclientservices.exe" => {
            for candidate in [
                "C:\\Riot Games\\Riot Client\\RiotClientServices.exe",
                "D:\\Riot Games\\Riot Client\\RiotClientServices.exe",
            ] {
                let p = PathBuf::from(candidate);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
        _ => {}
    }

    if let Some(la) = &local_app {
        let programs = la.join("Programs");
        if let Ok(entries) = std::fs::read_dir(&programs) {
            for entry in entries.flatten().take(48) {
                let p = entry.path();
                if p.is_dir()
                    && let Ok(files) = std::fs::read_dir(&p)
                {
                    for f in files.flatten().take(24) {
                        if f.file_name()
                            .to_string_lossy()
                            .eq_ignore_ascii_case(exe_lower)
                        {
                            let hit = f.path();
                            if hit.is_file() {
                                return Some(hit);
                            }
                        }
                    }
                }
            }
        }
    }

    find_in_steam_libraries(exe_lower)
}

fn parse_vdf_library_paths(vdf_text: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for line in vdf_text.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("\"path\"") else {
            continue;
        };
        let rest = rest.trim_start();
        let Some(after_q) = rest.strip_prefix('"') else {
            continue;
        };
        let Some((raw_val, _)) = after_q.rsplit_once('"') else {
            continue;
        };
        let unescaped = raw_val.replace("\\\\", "\\");
        if !unescaped.is_empty() {
            out.push(PathBuf::from(unescaped));
        }
    }
    out
}

fn steam_common_dirs() -> &'static [PathBuf] {
    static COMMON_DIRS: OnceLock<Vec<PathBuf>> = OnceLock::new();
    COMMON_DIRS.get_or_init(|| {
        let mut roots = Vec::new();
        if let Some(reg_steam) = query_steam_registry_root() {
            roots.push(reg_steam);
        }
        for env_key in ["ProgramFiles(x86)", "ProgramFiles"] {
            if let Some(base) = std::env::var_os(env_key).map(PathBuf::from) {
                let candidate = base.join("Steam");
                if !roots.contains(&candidate) {
                    roots.push(candidate);
                }
            }
        }

        let mut libs = Vec::new();
        for root in roots {
            let vdf = root.join("steamapps\\libraryfolders.vdf");
            if let Ok(content) = std::fs::read_to_string(&vdf) {
                for parsed in parse_vdf_library_paths(&content) {
                    let common = parsed.join("steamapps\\common");
                    if common.is_dir() && !libs.contains(&common) {
                        libs.push(common);
                    }
                }
            }
            let direct_common = root.join("steamapps\\common");
            if direct_common.is_dir() && !libs.contains(&direct_common) {
                libs.push(direct_common);
            }
        }
        libs
    })
}

fn query_steam_registry_root() -> Option<PathBuf> {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_SZ, RegGetValueW};

    let subkey: Vec<u16> = "Software\\Valve\\Steam\0".encode_utf16().collect();
    let value_name: Vec<u16> = "SteamPath\0".encode_utf16().collect();
    let mut buf = [0u16; 520];
    let mut byte_len = (buf.len() * 2) as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            value_name.as_ptr(),
            RRF_RT_REG_SZ,
            null_mut(),
            buf.as_mut_ptr().cast(),
            &mut byte_len,
        )
    };
    if status != 0 {
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let raw = String::from_utf16_lossy(&buf[..end]).replace('/', "\\");
    let clean = raw.trim().trim_matches('"');
    (!clean.is_empty()).then(|| PathBuf::from(clean))
}

fn find_in_steam_libraries(exe_lower: &str) -> Option<PathBuf> {
    let known_rel: &[&str] = match exe_lower {
        "cs2.exe" => &["Counter-Strike Global Offensive\\game\\bin\\win64\\cs2.exe"],
        "dota2.exe" => &["dota 2 beta\\game\\bin\\win64\\dota2.exe"],
        "hl2.exe" => &["Half-Life 2\\hl2.exe"],
        "deadlock.exe" | "project8.exe" => &[
            "Deadlock\\game\\bin\\win64\\deadlock.exe",
            "Deadlock\\game\\bin\\win64\\project8.exe",
        ],
        "pathofexilesteam.exe" | "pathofexile.exe" | "pathofexile_x64.exe" => &[
            "Path of Exile 2\\PathOfExileSteam.exe",
            "Path of Exile 2\\PathOfExile.exe",
            "Path of Exile\\PathOfExileSteam.exe",
            "Path of Exile\\PathOfExile.exe",
        ],
        "helldivers2.exe" => &["Helldivers 2\\bin\\helldivers2.exe"],
        "eldenring.exe" => &["ELDEN RING\\Game\\eldenring.exe"],
        "cyberpunk2077.exe" => &["Cyberpunk 2077\\bin\\x64\\Cyberpunk2077.exe"],
        "r5apex.exe" => &["Apex Legends\\r5apex.exe"],
        _ => &[],
    };

    let commons = steam_common_dirs();
    for common in commons {
        for rel in known_rel {
            let p = common.join(rel);
            if p.is_file() {
                return Some(p);
            }
        }
    }

    let mut visited_dirs = 0usize;
    for common in commons {
        if let Some(hit) = search_dir_shallow(common, exe_lower, 4, &mut visited_dirs) {
            return Some(hit);
        }
    }
    None
}

fn search_dir_shallow(
    dir: &Path,
    exe_lower: &str,
    depth_left: usize,
    visited_dirs: &mut usize,
) -> Option<PathBuf> {
    if *visited_dirs > 360 {
        return None;
    }
    *visited_dirs += 1;
    let entries = std::fs::read_dir(dir).ok()?;
    let mut subdirs = Vec::new();
    for entry in entries.flatten().take(64) {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.eq_ignore_ascii_case(exe_lower) {
            let p = entry.path();
            if p.is_file() {
                return Some(p);
            }
        } else if depth_left > 0 && entry.file_type().is_ok_and(|ft| ft.is_dir()) {
            subdirs.push(entry.path());
        }
    }
    for sub in subdirs {
        if let Some(hit) = search_dir_shallow(&sub, exe_lower, depth_left - 1, visited_dirs) {
            return Some(hit);
        }
    }
    None
}

fn extract_hicon_rgba_48(exe_path: &Path) -> Option<image::RgbaImage> {
    use windows_sys::Win32::{
        Graphics::Gdi::{
            BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateCompatibleDC, CreateDIBSection,
            DIB_RGB_COLORS, DeleteDC, DeleteObject, SelectObject,
        },
        UI::{
            Shell::{SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON, SHGetFileInfoW},
            WindowsAndMessaging::{DI_NORMAL, DestroyIcon, DrawIconEx},
        },
    };

    const SZ: i32 = 48;
    const PIXELS: usize = (SZ * SZ) as usize;
    const BYTES: usize = PIXELS * 4;

    let mut wide: Vec<u16> = exe_path.as_os_str().encode_wide().collect();
    wide.push(0);

    let mut shfi: SHFILEINFOW = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        SHGetFileInfoW(
            wide.as_ptr(),
            0,
            &mut shfi,
            std::mem::size_of::<SHFILEINFOW>() as u32,
            SHGFI_ICON | SHGFI_LARGEICON,
        )
    };
    if ok == 0 || shfi.hIcon.is_null() {
        return None;
    }
    let hicon = shfi.hIcon;

    let hdc = unsafe { CreateCompatibleDC(null_mut()) };
    if hdc.is_null() {
        unsafe {
            DestroyIcon(hicon);
        }
        return None;
    }

    let mut bmi: BITMAPINFO = unsafe { std::mem::zeroed() };
    bmi.bmiHeader = BITMAPINFOHEADER {
        biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
        biWidth: SZ,
        biHeight: -SZ, // top-down DIB
        biPlanes: 1,
        biBitCount: 32,
        biCompression: BI_RGB,
        ..unsafe { std::mem::zeroed() }
    };

    let mut bits_ptr: *mut core::ffi::c_void = null_mut();
    let hbmp = unsafe { CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, &mut bits_ptr, null_mut(), 0) };
    if hbmp.is_null() || bits_ptr.is_null() {
        unsafe {
            if !hbmp.is_null() {
                DeleteObject(hbmp);
            }
            DeleteDC(hdc);
            DestroyIcon(hicon);
        }
        return None;
    }

    let old_obj = unsafe { SelectObject(hdc, hbmp) };
    let mut black_buf = vec![0u8; BYTES];
    let mut white_buf = vec![0u8; BYTES];

    unsafe {
        let slice = std::slice::from_raw_parts_mut(bits_ptr.cast::<u8>(), BYTES);
        slice.fill(0);
        let _ = DrawIconEx(hdc, 0, 0, hicon, SZ, SZ, 0, null_mut(), DI_NORMAL);
        black_buf.copy_from_slice(slice);

        slice.fill(255);
        let _ = DrawIconEx(hdc, 0, 0, hicon, SZ, SZ, 0, null_mut(), DI_NORMAL);
        white_buf.copy_from_slice(slice);

        SelectObject(hdc, old_obj);
        DeleteObject(hbmp);
        DeleteDC(hdc);
        DestroyIcon(hicon);
    }

    let mut bgra = vec![0u8; BYTES];
    let mut has_visible = false;
    for i in 0..PIXELS {
        let o = i * 4;
        let (kb, kg, kr) = (black_buf[o], black_buf[o + 1], black_buf[o + 2]);
        let (wb, wg, wr) = (white_buf[o], white_buf[o + 1], white_buf[o + 2]);
        let diff = (u32::from(wb.saturating_sub(kb))
            + u32::from(wg.saturating_sub(kg))
            + u32::from(wr.saturating_sub(kr)))
            / 3;
        let alpha = 255u32.saturating_sub(diff) as u8;
        if alpha == 0 {
            continue;
        }
        if alpha > 12 {
            has_visible = true;
        }
        let a32 = u32::from(alpha);
        let b = ((u32::from(kb) * 255 + a32 / 2) / a32).min(255) as u8;
        let g = ((u32::from(kg) * 255 + a32 / 2) / a32).min(255) as u8;
        let r = ((u32::from(kr) * 255 + a32 / 2) / a32).min(255) as u8;
        bgra[o] = b;
        bgra[o + 1] = g;
        bgra[o + 2] = r;
        bgra[o + 3] = alpha;
    }

    if !has_visible {
        return None;
    }

    // Store straight RGBA so Lanczos3 resizes cleanly to any target DevicePixels
    for px in bgra.as_chunks_mut::<4>().0 {
        px.swap(0, 2);
    }
    image::RgbaImage::from_raw(SZ as u32, SZ as u32, bgra)
}

use std::os::windows::ffi::OsStrExt as _;

#[cfg(test)]
mod tests {
    use super::{friendly_app_title, is_folder_rule, parse_vdf_library_paths};
    use std::path::PathBuf;

    #[std::prelude::v1::test]
    fn parses_steam_libraryfolders_vdf_paths() {
        let sample = r#"
"libraryfolders"
{
    "0"
    {
        "path"      "C:\\Program Files (x86)\\Steam"
        "label"     ""
    }
    "1"
    {
        "path"      "D:\\Games\\SteamLibrary"
    }
}
"#;
        let paths = parse_vdf_library_paths(sample);
        assert_eq!(
            paths,
            vec![
                PathBuf::from("C:\\Program Files (x86)\\Steam"),
                PathBuf::from("D:\\Games\\SteamLibrary"),
            ]
        );
    }

    #[std::prelude::v1::test]
    fn formats_friendly_titles_for_exes_and_game_folders() {
        assert!(is_folder_rule("D:\\SteamLibrary\\steamapps\\common\\"));
        assert!(!is_folder_rule("C:\\Games\\cs2.exe"));
        assert_eq!(
            friendly_app_title("D:\\SteamLibrary\\steamapps\\common\\", false),
            "Игры Steam"
        );
        assert_eq!(friendly_app_title("cs2.exe", false), "Counter-Strike 2");
    }
}
