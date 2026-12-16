use crate::{
    services,
    setup::{self, Plan},
    worker::Job,
};
use gpui::{prelude::*, *};
use std::{
    collections::HashMap,
    fs,
    path::PathBuf,
    ptr::null_mut,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU32, Ordering},
    },
};
use tokio::sync::mpsc::UnboundedSender;

const MAX_FAVICON_BYTES: usize = 256 * 1024;
const MAX_SVG_FAVICON_BYTES: usize = 128 * 1024;
const MAX_FAVICON_DIM: u32 = 1024;
const MAX_DECODE_ALLOC_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Clone, Copy)]
pub(crate) struct FaviconRequest<'a> {
    pub jobs: &'a UnboundedSender<Job>,
    pub proxy_addr: Option<std::net::SocketAddr>,
    pub allow_network: bool,
    pub persist_cache: bool,
}

pub(crate) enum DecodedFavicon {
    Rgba(image::RgbaImage),
    Svg(Vec<u8>),
}

#[derive(Clone)]
enum FaviconState {
    Pending,
    Ready(Arc<image::RgbaImage>),
    OfflineMiss,
    Failed,
}

type ScaledImageMap = HashMap<(String, u32), Arc<RenderImage>>;

static WINDOW_SCALE_BITS: AtomicU32 = AtomicU32::new(1.0_f32.to_bits());
static BRAND_SVG_CACHE: OnceLock<Mutex<ScaledImageMap>> = OnceLock::new();
static FAVICON_CACHE: OnceLock<Mutex<HashMap<String, FaviconState>>> = OnceLock::new();
static FAVICON_SCALED_CACHE: OnceLock<Mutex<ScaledImageMap>> = OnceLock::new();

pub(crate) fn set_window_scale_factor(scale: f32) {
    if scale.is_finite() && scale >= 0.5 {
        WINDOW_SCALE_BITS.store(scale.clamp(0.5, 4.0).to_bits(), Ordering::Relaxed);
    }
}

pub(crate) fn current_scale_factor() -> f32 {
    f32::from_bits(WINDOW_SCALE_BITS.load(Ordering::Relaxed)).clamp(1.0, 4.0)
}

pub(crate) fn device_px_for(logical_px: f32) -> u32 {
    ((logical_px * current_scale_factor()).round() as u32).clamp(12, 512)
}

fn brand_cache() -> &'static Mutex<ScaledImageMap> {
    BRAND_SVG_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn favicon_cache() -> &'static Mutex<HashMap<String, FaviconState>> {
    FAVICON_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn favicon_scaled_cache() -> &'static Mutex<ScaledImageMap> {
    FAVICON_SCALED_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn favicons_dir() -> PathBuf {
    setup::home().join("favicons")
}

pub(crate) fn domain_cache_slug(domain: &str) -> Option<String> {
    let clean = services::sanitize_domain_suffix(domain)?;
    if clean.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let mut out = String::with_capacity(clean.len());
    for ch in clean.chars() {
        if ch.is_ascii_alphanumeric() || ch == '.' || ch == '-' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() || out.len() > 180 || out.starts_with('.') {
        return None;
    }
    Some(out)
}

fn disk_cache_path(domain: &str) -> Option<PathBuf> {
    let slug = domain_cache_slug(domain)?;
    Some(favicons_dir().join(format!("{slug}.ico.bin")))
}

/// Saves raw validated favicon bytes to `%LOCALAPPDATA%\Yokaze\favicons\` when persistence is enabled.
pub(crate) fn persist_favicon_bytes(domain: &str, bytes: &[u8]) {
    if !looks_like_supported_image(bytes) {
        return;
    }
    let Some(path) = disk_cache_path(domain) else {
        return;
    };
    if let Some(parent) = path.parent()
        && fs::create_dir_all(parent).is_ok()
    {
        let _ = fs::write(path, bytes);
    }
}

/// Loads and decodes a disk-cached favicon off the GPUI UI thread.
pub(crate) fn load_disk_cached_favicon(domain: &str) -> Option<DecodedFavicon> {
    let path = disk_cache_path(domain)?;
    let bytes = fs::read(&path).ok()?;
    if bytes.len() > MAX_FAVICON_BYTES {
        return None;
    }
    decode_favicon_background(&bytes)
}

/// Called on the GPUI main thread when `Event::FaviconLoaded` arrives from the background worker.
pub(crate) fn store_loaded_favicon(
    domain: &str,
    decoded: Option<DecodedFavicon>,
    attempted_network: bool,
    cx: &App,
) {
    let Some(clean) = services::sanitize_domain_suffix(domain) else {
        return;
    };
    let rgba = match decoded {
        Some(DecodedFavicon::Rgba(img)) => Some(img),
        Some(DecodedFavicon::Svg(svg_bytes)) => {
            rasterize_svg_to_rgba(&svg_bytes, &cx.svg_renderer())
        }
        None => None,
    };
    if let Ok(mut scaled) = favicon_scaled_cache().lock() {
        scaled.retain(|(d, _), _| d != &clean);
    }
    if let Ok(mut map) = favicon_cache().lock() {
        if map.len() > 512 {
            map.clear();
        }
        match rgba {
            Some(rgba_img) => {
                map.insert(clean, FaviconState::Ready(Arc::new(rgba_img)));
            }
            None if attempted_network => {
                map.insert(clean, FaviconState::Failed);
            }
            None => {
                map.insert(clean, FaviconState::OfflineMiss);
            }
        }
    }
}

/// Renders an official full-color brand icon for built-in services, or a live-fetched
/// website favicon (cached in memory + `%LOCALAPPDATA%\Yokaze\favicons\`) for user-added sites.
pub(crate) fn render_service_by_id(
    plan: &Plan,
    service_id: &str,
    tile_px: f32,
    request: Option<FaviconRequest<'_>>,
    cx: &App,
) -> AnyElement {
    if let Some(svg_img) = cached_brand_svg(service_id, tile_px, cx) {
        return img(svg_img)
            .size(px(tile_px))
            .rounded(px(tile_px * (15.0 / 64.0)))
            .flex_shrink_0()
            .into_any_element();
    }

    let entry = services::find_service(plan, service_id);
    let primary_domain = entry
        .as_ref()
        .and_then(|e| e.domains.first().map(String::as_str))
        .or_else(|| {
            service_id
                .strip_prefix("custom_")
                .map(|_| service_id)
                .filter(|s| s.contains('.'))
        });
    let display_name = entry
        .as_ref()
        .map(|e| e.name.as_str())
        .or(primary_domain)
        .unwrap_or(service_id);

    render_custom_domain_icon(primary_domain, display_name, tile_px, request, cx)
}

/// Renders a live-downloaded (or disk-cached) favicon for a custom domain, triggering an async
/// background lookup/fetch on first sight if not yet cached.
pub(crate) fn render_custom_domain_icon(
    domain: Option<&str>,
    label_hint: &str,
    tile_px: f32,
    request: Option<FaviconRequest<'_>>,
    cx: &App,
) -> AnyElement {
    let radius = (tile_px * (15.0 / 64.0)).clamp(5.0, 22.0);

    if let Some(raw_dom) = domain
        && let Some(clean_dom) = services::sanitize_domain_suffix(raw_dom)
    {
        // Built-in domain match shortcut (e.g. if user types `youtube.com` or `discord.gg`)
        if let Some(cat) = services::CATALOG.iter().find(|s| {
            s.domains
                .iter()
                .any(|d| clean_dom == *d || clean_dom.ends_with(&format!(".{d}")))
        }) && let Some(svg_img) = cached_brand_svg(cat.id, tile_px, cx)
        {
            return img(svg_img)
                .size(px(tile_px))
                .rounded(px(radius))
                .flex_shrink_0()
                .into_any_element();
        }

        let inner = (tile_px - 4.0).max(14.0);
        if let Some(ready_img) = lookup_or_queue_favicon(&clean_dom, inner, request) {
            return div()
                .size(px(tile_px))
                .rounded(px(radius))
                .bg(rgb(0x131318))
                .flex()
                .items_center()
                .justify_center()
                .overflow_hidden()
                .flex_shrink_0()
                .child(
                    img(ready_img)
                        .size(px(inner))
                        .rounded(px((radius - 2.0).max(3.0))),
                )
                .into_any_element();
        }
    }

    domain_monogram_tile(domain.unwrap_or(label_hint), tile_px, radius)
}

/// Renders the Yokaze dark-obsidian cat-spirit mascot emblem at exact 1:1 device pixels
/// with analytical GPU SDF rounded corners.
pub(crate) fn render_yokaze_logo(tile_px: f32, cx: &App) -> AnyElement {
    if let Some(svg_img) = cached_brand_svg("yokaze_brand", tile_px, cx) {
        return img(svg_img)
            .size(px(tile_px))
            .rounded(px(tile_px * (15.35 / 64.0)))
            .flex_shrink_0()
            .into_any_element();
    }
    div().size(px(tile_px)).flex_shrink_0().into_any_element()
}

/// Rasterizes the exact Yokaze cat-spirit mascot emblem into `64x64` RGBA for the Windows
/// system tray, with anti-aliased rounded corners and an optional live status badge dot.
pub(crate) fn yokaze_tray_rgba(
    svg_renderer: &SvgRenderer,
    badge_rgb: Option<u32>,
) -> Option<Vec<u8>> {
    let base = builtin_brand_svg("yokaze_brand")?;
    let rounded = base.replacen(
        r#"<rect width="64" height="64" fill="url(#yk_bg)"/>"#,
        r#"<rect width="64" height="64" rx="15" fill="url(#yk_bg)"/>"#,
        1,
    );
    let svg = if let Some(rgb_hex) = badge_rgb {
        let dot = format!(
            r##"<circle cx="51" cy="51" r="11.5" fill="#09090C"/><circle cx="51" cy="51" r="8" fill="#{rgb_hex:06x}"/></svg>"##
        );
        rounded.replacen("</svg>", &dot, 1)
    } else {
        rounded
    };
    rasterize_svg_to_rgba(svg.as_bytes(), svg_renderer).map(|img| img.into_raw())
}

/// Clean vector fallback tile for uninstalled applications (`cs2`, `dota2`, `valorant`, or generic app).
pub(crate) fn render_app_fallback_svg(key: &str, tile_px: f32, cx: &App) -> Option<AnyElement> {
    let svg_img = cached_brand_svg(key, tile_px, cx)?;
    Some(
        img(svg_img)
            .size(px(tile_px))
            .rounded(px(tile_px * (15.0 / 64.0)))
            .flex_shrink_0()
            .into_any_element(),
    )
}

fn scaled_bgra_render_image(
    master_rgba: &image::RgbaImage,
    target_dev_px: u32,
) -> Arc<RenderImage> {
    let resized = if master_rgba.width() == target_dev_px && master_rgba.height() == target_dev_px {
        master_rgba.clone()
    } else {
        image::imageops::resize(
            master_rgba,
            target_dev_px,
            target_dev_px,
            image::imageops::FilterType::Lanczos3,
        )
    };
    let mut bgra = resized;
    for px in bgra.as_chunks_mut::<4>().0 {
        px.swap(0, 2);
    }
    Arc::new(RenderImage::new([image::Frame::new(bgra)]))
}

fn lookup_or_queue_favicon(
    clean_dom: &str,
    inner_logical_px: f32,
    request: Option<FaviconRequest<'_>>,
) -> Option<Arc<RenderImage>> {
    let dev_px = device_px_for(inner_logical_px);
    if let Ok(scaled) = favicon_scaled_cache().lock()
        && let Some(hit) = scaled.get(&(clean_dom.to_owned(), dev_px))
    {
        return Some(hit.clone());
    }

    let master_opt = if let Ok(map) = favicon_cache().lock() {
        map.get(clean_dom).cloned()
    } else {
        None
    };

    if let Some(slot) = master_opt {
        return match slot {
            FaviconState::Ready(master_rgba) => {
                let img = scaled_bgra_render_image(&master_rgba, dev_px);
                if let Ok(mut scaled) = favicon_scaled_cache().lock() {
                    if scaled.len() > 512 {
                        scaled.clear();
                    }
                    scaled.insert((clean_dom.to_owned(), dev_px), img.clone());
                }
                Some(img)
            }
            FaviconState::OfflineMiss => {
                if let Some(req) = request
                    && req.allow_network
                {
                    if let Ok(mut map) = favicon_cache().lock() {
                        map.insert(clean_dom.to_owned(), FaviconState::Pending);
                    }
                    let _ = req.jobs.send(Job::FetchFavicon {
                        domain: clean_dom.to_owned(),
                        persist: req.persist_cache,
                        proxy_addr: req.proxy_addr,
                        allow_network: true,
                    });
                }
                None
            }
            FaviconState::Pending | FaviconState::Failed => None,
        };
    }

    // Offload disk-cache reading and optional VPN-routed network fetch to the worker thread
    // so rendering never blocks the GPUI UI thread.
    if let Some(req) = request {
        if let Ok(mut map) = favicon_cache().lock() {
            map.insert(clean_dom.to_owned(), FaviconState::Pending);
        }
        let _ = req.jobs.send(Job::FetchFavicon {
            domain: clean_dom.to_owned(),
            persist: req.persist_cache,
            proxy_addr: req.proxy_addr,
            allow_network: req.allow_network,
        });
    }

    None
}

fn domain_monogram_tile(host: &str, tile_px: f32, radius: f32) -> AnyElement {
    let trimmed = host
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_start_matches("www.");
    let ch = trimmed
        .chars()
        .find(|c| c.is_alphanumeric())
        .unwrap_or('•')
        .to_uppercase()
        .next()
        .unwrap_or('•');

    // Deterministic muted accent tint from domain hash so custom sites stay distinguishable offline
    let mut hash = 2166136261u32;
    for b in trimmed.as_bytes() {
        hash ^= u32::from(b.to_ascii_lowercase());
        hash = hash.wrapping_mul(16777619);
    }
    const PALETTE: &[(u32, u32)] = &[
        (0x18202c, 0x7ab8ff),
        (0x1c1a2b, 0xa594f9),
        (0x162621, 0x63d297),
        (0x281d17, 0xf2a663),
        (0x261822, 0xeb82b5),
        (0x192328, 0x6ad0e6),
    ];
    let (bg_hex, fg_hex) = PALETTE[(hash as usize) % PALETTE.len()];
    let font_sz = (tile_px * 0.46).round().clamp(11.0, 15.0);

    div()
        .size(px(tile_px))
        .rounded(px(radius))
        .bg(rgb(bg_hex))
        .flex()
        .items_center()
        .justify_center()
        .flex_shrink_0()
        .child(
            div()
                .text_size(px(font_sz))
                .line_height(px(font_sz))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(rgb(fg_hex))
                .child(ch.to_string()),
        )
        .into_any_element()
}

fn is_svg_bytes(bytes: &[u8]) -> bool {
    if bytes.len() < 32 || bytes.len() > MAX_SVG_FAVICON_BYTES {
        return false;
    }
    let head_len = bytes.len().min(512);
    if let Ok(head) = std::str::from_utf8(&bytes[..head_len]) {
        let trimmed = head.trim_start();
        return (trimmed.starts_with("<svg") || trimmed.starts_with("<?xml"))
            && head.contains("<svg");
    }
    false
}

pub(crate) fn looks_like_supported_image(bytes: &[u8]) -> bool {
    if bytes.len() < 32 || bytes.len() > MAX_FAVICON_BYTES {
        return false;
    }
    // PNG
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return true;
    }
    // ICO
    if bytes.starts_with(&[0x00, 0x00, 0x01, 0x00]) {
        let count = u16::from_le_bytes([bytes[4], bytes[5]]);
        return (1..=32).contains(&count);
    }
    // WebP
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return true;
    }
    // JPEG
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return true;
    }
    // GIF
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return true;
    }
    // SVG (strictly capped at <= 128 KiB)
    is_svg_bytes(bytes)
}

fn rasterize_svg_to_rgba(bytes: &[u8], svg_renderer: &SvgRenderer) -> Option<image::RgbaImage> {
    if !is_svg_bytes(bytes) {
        return None;
    }
    let parsed = svg_renderer.parse_svg(bytes).ok()?;
    let rendered = svg_renderer
        .render_parsed(
            &parsed,
            SvgSize::ExactSize(size(DevicePixels(64), DevicePixels(64))),
        )
        .ok()?;
    let raw_bgra = rendered.as_bytes(0)?;
    let mut rgba = raw_bgra.to_vec();
    for px in rgba.as_chunks_mut::<4>().0 {
        px.swap(0, 2);
    }
    image::RgbaImage::from_raw(64, 64, rgba)
}

/// Decodes raster/ICO favicons completely off the GPUI UI thread, enforcing strict
/// decompression-bomb limits, and defers bounded SVG bytes for GPU rasterization.
pub(crate) fn decode_favicon_background(bytes: &[u8]) -> Option<DecodedFavicon> {
    if !looks_like_supported_image(bytes) {
        return None;
    }
    if is_svg_bytes(bytes) {
        return Some(DecodedFavicon::Svg(bytes.to_vec()));
    }
    if bytes.starts_with(&[0x00, 0x00, 0x01, 0x00])
        && let Some(ico_rgba) = decode_ico_container_rgba(bytes)
    {
        return Some(DecodedFavicon::Rgba(ico_rgba));
    }
    decode_raster_to_rgba(bytes).map(DecodedFavicon::Rgba)
}

#[cfg(test)]
pub(crate) fn decode_favicon_rgba(
    bytes: &[u8],
    svg_renderer: &SvgRenderer,
) -> Option<image::RgbaImage> {
    match decode_favicon_background(bytes)? {
        DecodedFavicon::Rgba(img) => Some(img),
        DecodedFavicon::Svg(svg_bytes) => rasterize_svg_to_rgba(&svg_bytes, svg_renderer),
    }
}

fn decode_raster_to_rgba(bytes: &[u8]) -> Option<image::RgbaImage> {
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_FAVICON_DIM);
    limits.max_image_height = Some(MAX_FAVICON_DIM);
    limits.max_alloc = Some(MAX_DECODE_ALLOC_BYTES);

    let mut reader = image::ImageReader::new(std::io::Cursor::new(bytes))
        .with_guessed_format()
        .ok()?;
    reader.limits(limits);
    let decoded = reader.decode().ok()?;
    let (w, h) = (decoded.width(), decoded.height());
    if w == 0 || h == 0 || w > MAX_FAVICON_DIM || h > MAX_FAVICON_DIM {
        return None;
    }
    let resized = if w > 128 || h > 128 {
        decoded.resize(128, 128, image::imageops::FilterType::Lanczos3)
    } else {
        decoded
    };
    Some(resized.into_rgba8())
}

fn decode_ico_container_rgba(bytes: &[u8]) -> Option<image::RgbaImage> {
    if bytes.len() < 22 || !bytes.starts_with(&[0x00, 0x00, 0x01, 0x00]) {
        return None;
    }
    let count = usize::from(u16::from_le_bytes([bytes[4], bytes[5]]));
    if count == 0 || count > 32 || bytes.len() < 6 + count * 16 {
        return None;
    }

    let mut best_slice: Option<&[u8]> = None;
    let mut best_score = 0u32;

    for i in 0..count {
        let base = 6 + i * 16;
        let raw_w = bytes[base];
        let w = if raw_w == 0 { 256u32 } else { u32::from(raw_w) };
        let bpp = u32::from(u16::from_le_bytes([bytes[base + 6], bytes[base + 7]]));
        let size_bytes = u32::from_le_bytes([
            bytes[base + 8],
            bytes[base + 9],
            bytes[base + 10],
            bytes[base + 11],
        ]) as usize;
        let offset = u32::from_le_bytes([
            bytes[base + 12],
            bytes[base + 13],
            bytes[base + 14],
            bytes[base + 15],
        ]) as usize;

        if size_bytes < 16
            || offset
                .checked_add(size_bytes)
                .is_none_or(|end| end > bytes.len())
        {
            continue;
        }
        let slice = &bytes[offset..offset + size_bytes];
        // Prefer crisp 48..=128px frames and 32-bit / embedded PNG entries
        let dim_score = if (48..=128).contains(&w) {
            1000 + w
        } else if w > 128 {
            900
        } else {
            w * 10
        };
        let fmt_bonus = if slice.starts_with(b"\x89PNG\r\n\x1a\n") {
            200
        } else {
            bpp.min(32) * 3
        };
        let score = dim_score + fmt_bonus;
        if score > best_score {
            best_score = score;
            best_slice = Some(slice);
        }
    }

    let chosen = best_slice?;
    if chosen.starts_with(b"\x89PNG\r\n\x1a\n") {
        return decode_raster_to_rgba(chosen);
    }

    decode_ico_dib_win32_rgba(chosen)
}

fn decode_ico_dib_win32_rgba(resource_slice: &[u8]) -> Option<image::RgbaImage> {
    use windows_sys::Win32::{
        Graphics::Gdi::{
            BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateCompatibleDC, CreateDIBSection,
            DIB_RGB_COLORS, DeleteDC, DeleteObject, SelectObject,
        },
        UI::WindowsAndMessaging::{
            CreateIconFromResourceEx, DI_NORMAL, DestroyIcon, DrawIconEx, LR_DEFAULTCOLOR,
        },
    };

    if resource_slice.len() < 40 {
        return None;
    }
    let bi_size = u32::from_le_bytes([
        resource_slice[0],
        resource_slice[1],
        resource_slice[2],
        resource_slice[3],
    ]);
    let bi_width = i32::from_le_bytes([
        resource_slice[4],
        resource_slice[5],
        resource_slice[6],
        resource_slice[7],
    ]);
    let bi_height = i32::from_le_bytes([
        resource_slice[8],
        resource_slice[9],
        resource_slice[10],
        resource_slice[11],
    ]);
    if bi_size < 40
        || bi_width <= 0
        || bi_width > MAX_FAVICON_DIM as i32
        || bi_height == 0
        || bi_height.unsigned_abs() > MAX_FAVICON_DIM * 2
    {
        return None;
    }

    const SZ: i32 = 48;
    const PIXELS: usize = (SZ * SZ) as usize;
    const BYTES: usize = PIXELS * 4;

    let hicon = unsafe {
        CreateIconFromResourceEx(
            resource_slice.as_ptr(),
            resource_slice.len() as u32,
            1,
            0x0003_0000,
            SZ,
            SZ,
            LR_DEFAULTCOLOR,
        )
    };
    if hicon.is_null() {
        return None;
    }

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
        biHeight: -SZ,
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
    let mut visible = false;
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
            visible = true;
        }
        let a32 = u32::from(alpha);
        bgra[o] = ((u32::from(kb) * 255 + a32 / 2) / a32).min(255) as u8;
        bgra[o + 1] = ((u32::from(kg) * 255 + a32 / 2) / a32).min(255) as u8;
        bgra[o + 2] = ((u32::from(kr) * 255 + a32 / 2) / a32).min(255) as u8;
        bgra[o + 3] = alpha;
    }

    if !visible {
        return None;
    }
    // Convert straight BGRA -> straight RGBA for Lanczos3 resizing
    for px in bgra.as_chunks_mut::<4>().0 {
        px.swap(0, 2);
    }
    image::RgbaImage::from_raw(SZ as u32, SZ as u32, bgra)
}

fn cached_brand_svg(service_id: &str, logical_px: f32, cx: &App) -> Option<Arc<RenderImage>> {
    let dev_px = device_px_for(logical_px);
    let key = (service_id.to_owned(), dev_px);
    if let Ok(cache) = brand_cache().lock()
        && let Some(found) = cache.get(&key)
    {
        return Some(found.clone());
    }

    let svg = builtin_brand_svg(service_id)?;
    let renderer = cx.svg_renderer();
    let parsed = renderer.parse_svg(svg.as_bytes()).ok()?;
    let super_px = (dev_px * 2).min(1024);
    let rendered_2x = renderer
        .render_parsed(
            &parsed,
            SvgSize::ExactSize(size(
                DevicePixels(super_px as i32),
                DevicePixels(super_px as i32),
            )),
        )
        .ok()?;

    let rendered = if super_px == dev_px * 2
        && let Some(src) = rendered_2x.as_bytes(0)
        && src.len() == (super_px as usize) * (super_px as usize) * 4
    {
        let stride = (super_px as usize) * 4;
        let mut dst = vec![0u8; (dev_px as usize) * (dev_px as usize) * 4];
        for y in 0..dev_px as usize {
            let r0 = (y * 2) * stride;
            let r1 = r0 + stride;
            for x in 0..dev_px as usize {
                let c0 = x * 8;
                let c1 = c0 + 4;
                let out = (y * dev_px as usize + x) * 4;
                for ch in 0..4 {
                    let sum = u16::from(src[r0 + c0 + ch])
                        + u16::from(src[r0 + c1 + ch])
                        + u16::from(src[r1 + c0 + ch])
                        + u16::from(src[r1 + c1 + ch]);
                    dst[out + ch] = ((sum + 2) >> 2) as u8;
                }
            }
        }
        let buf = image::RgbaImage::from_raw(dev_px, dev_px, dst)?;
        Arc::new(RenderImage::new([image::Frame::new(buf)]))
    } else {
        rendered_2x
    };

    if let Ok(mut cache) = brand_cache().lock() {
        if cache.len() > 256 {
            cache.clear();
        }
        cache.insert(key, rendered.clone());
    }
    Some(rendered)
}

fn builtin_brand_svg(service_id: &str) -> Option<&'static str> {
    match service_id {
        "yokaze_brand" => Some(
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="128" height="128" viewBox="0 0 64 64">
  <defs>
    <linearGradient id="yk_bg" x1="0.2" y1="0" x2="0.8" y2="1">
      <stop offset="0%" stop-color="#24242B"/>
      <stop offset="100%" stop-color="#121216"/>
    </linearGradient>
    <linearGradient id="yk_rim" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#4A4A57"/>
      <stop offset="100%" stop-color="#222229"/>
    </linearGradient>
    <linearGradient id="yk_face" x1="0.25" y1="0.1" x2="0.85" y2="0.95">
      <stop offset="0%" stop-color="#FFFFFF"/>
      <stop offset="58%" stop-color="#F2F0FC"/>
      <stop offset="100%" stop-color="#DBD7F0"/>
    </linearGradient>
  </defs>
  <rect width="64" height="64" fill="url(#yk_bg)"/>
  <rect x="0.8" y="0.8" width="62.4" height="62.4" rx="14.55" fill="none" stroke="url(#yk_rim)" stroke-width="1.6"/>
  <g transform="translate(8.6, 8.8) scale(0.735)">
    <path d="M 20.5 4.8 C 19.0 4.8, 17.6 6.2, 16.5 8.8 L 12.6 18.8 C 8.4 20.2, 6.8 22.4, 6.8 26.2 L 6.8 41.8 C 6.8 45.4, 8.6 47.6, 12.2 49.4 L 29.2 57.2 C 32.8 58.8, 36.2 58.6, 39.8 56.6 L 52.8 49.2 C 55.8 47.4, 57.2 45.0, 57.2 41.2 L 57.2 27.6 C 57.2 25.0, 56.4 23.6, 55.2 22.6 L 56.6 11.8 C 56.9 9.8, 55.5 9.0, 53.8 10.0 L 44.8 15.2 C 39.2 13.4, 33.0 12.4, 27.2 12.2 L 22.8 6.4 C 22.0 5.2, 21.2 4.8, 20.5 4.8 Z"
          fill="#09090C" stroke="#09090C" stroke-width="7.2" stroke-linejoin="round"/>
    <path d="M 20.5 4.8 C 19.0 4.8, 17.6 6.2, 16.5 8.8 L 12.6 18.8 C 8.4 20.2, 6.8 22.4, 6.8 26.2 L 6.8 41.8 C 6.8 45.4, 8.6 47.6, 12.2 49.4 L 29.2 57.2 C 32.8 58.8, 36.2 58.6, 39.8 56.6 L 52.8 49.2 C 55.8 47.4, 57.2 45.0, 57.2 41.2 L 57.2 27.6 C 57.2 25.0, 56.4 23.6, 55.2 22.6 L 56.6 11.8 C 56.9 9.8, 55.5 9.0, 53.8 10.0 L 44.8 15.2 C 39.2 13.4, 33.0 12.4, 27.2 12.2 L 22.8 6.4 C 22.0 5.2, 21.2 4.8, 20.5 4.8 Z"
          fill="url(#yk_face)"/>
    <path d="M 44.8 15.2 C 43.2 26.5, 42.4 39.0, 35.0 58.3 C 36.7 58.1, 38.3 57.5, 39.8 56.6 L 52.8 49.2 C 55.8 47.4, 57.2 45.0, 57.2 41.2 L 57.2 27.6 C 57.2 25.0, 56.4 23.6, 55.2 22.6 L 56.6 11.8 C 56.9 9.8, 55.5 9.0, 53.8 10.0 Z"
          fill="#D4CFE9" fill-opacity="0.52"/>
    <ellipse cx="13.3" cy="35.6" rx="4.2" ry="8.0" transform="rotate(-3 13.3 35.6)" fill="#0B0B0F"/>
    <ellipse cx="31.0" cy="39.5" rx="5.7" ry="8.9" fill="#0B0B0F"/>
    <path d="M 15.2 44.4 L 17.6 49.2 L 20.3 45.4 L 23.0 50.7 L 25.8 46.8"
          fill="none" stroke="#0B0B0F" stroke-width="3.2" stroke-linecap="round" stroke-linejoin="round"/>
  </g>
</svg>"##,
        ),
        "chatgpt" => Some(
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
  <defs>
    <linearGradient id="g" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#14B38B"/>
      <stop offset="100%" stop-color="#0D8C6C"/>
    </linearGradient>
  </defs>
  <rect width="64" height="64" fill="url(#g)"/>
  <rect x="0.7" y="0.7" width="62.6" height="62.6" rx="14.3" stroke-width="1.4" fill="none" stroke="#FFFFFF" stroke-opacity="0.16"/>
  <g transform="translate(13, 13) scale(1.5833)">
    <path fill="#FFFFFF" d="M22.2819 9.8211a5.9847 5.9847 0 0 0-.5157-4.9108 6.0462 6.0462 0 0 0-6.5098-2.9A6.0651 6.0651 0 0 0 4.9807 4.1818a5.9847 5.9847 0 0 0-3.9977 2.9 6.0462 6.0462 0 0 0 .7427 7.0966 5.98 5.98 0 0 0 .511 4.9107 6.051 6.051 0 0 0 6.5146 2.9001A5.9847 5.9847 0 0 0 13.2599 24a6.0557 6.0557 0 0 0 5.7718-4.2058 5.9894 5.9894 0 0 0 3.9977-2.9001 6.0557 6.0557 0 0 0-.7475-7.0729zm-9.022 12.6081a4.4755 4.4755 0 0 1-2.8764-1.0408l.1419-.0804 4.7783-2.7582a.7948.7948 0 0 0 .3927-.6813v-6.7369l2.02 1.1686a.071.071 0 0 1 .038.052v5.5826a4.504 4.504 0 0 1-4.4945 4.4944zm-9.6607-4.1254a4.4708 4.4708 0 0 1-.5346-3.0137l.142.0852 4.783 2.7582a.7712.7712 0 0 0 .7806 0l5.8428-3.3685v2.3324a.0804.0804 0 0 1-.0332.0615L9.74 19.9502a4.4992 4.4992 0 0 1-6.1408-1.6464zM2.3408 7.8956a4.485 4.485 0 0 1 2.3655-1.9728V11.6a.7664.7664 0 0 0 .3879.6765l5.8144 3.3543-2.0201 1.1685a.0757.0757 0 0 1-.071 0l-4.8303-2.7865A4.504 4.504 0 0 1 2.3408 7.872zm16.5963 3.8558L13.1038 8.364 15.1192 7.2a.0757.0757 0 0 1 .071 0l4.8303 2.7913a4.4944 4.4944 0 0 1-.6765 8.1042v-5.6772a.79.79 0 0 0-.407-.667zm2.0107-3.0231l-.142-.0852-4.7735-2.7818a.7759.7759 0 0 0-.7854 0L9.409 9.2297V6.8974a.0662.0662 0 0 1 .0284-.0615l4.8303-2.7866a4.4992 4.4992 0 0 1 6.6802 4.66zM8.3065 12.863l-2.02-1.1638a.0804.0804 0 0 1-.038-.0567V6.0742a4.4992 4.4992 0 0 1 7.3757-3.4537l-.142.0805L8.704 5.459a.7948.7948 0 0 0-.3927.6813zm1.0976-2.3654l2.602-1.4998 2.6069 1.4998v2.9994l-2.5974 1.4997-2.6067-1.4997Z"/>
  </g>
</svg>"##,
        ),
        "claude" => Some(
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
  <defs>
    <linearGradient id="g" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#E07D5B"/>
      <stop offset="100%" stop-color="#C96442"/>
    </linearGradient>
  </defs>
  <rect width="64" height="64" fill="url(#g)"/>
  <rect x="0.7" y="0.7" width="62.6" height="62.6" rx="14.3" stroke-width="1.4" fill="none" stroke="#FFFFFF" stroke-opacity="0.16"/>
  <g transform="translate(13, 13) scale(1.5833)">
    <path fill="#FFFFFF" d="m4.7144 15.9555 4.7174-2.6471.079-.2307-.079-.1275h-.2307l-.7893-.0486-2.6956-.0729-2.3375-.0971-2.2646-.1214-.5707-.1215-.5343-.7042.0546-.3522.4797-.3218.686.0608 1.5179.1032 2.2767.1578 1.6514.0972 2.4468.255h.3886l.0546-.1579-.1336-.0971-.1032-.0972L6.973 9.8356l-2.55-1.6879-1.3356-.9714-.7225-.4918-.3643-.4614-.1578-1.0078.6557-.7225.8803.0607.2246.0607.8925.686 1.9064 1.4754 2.4893 1.8336.3643.3035.1457-.1032.0182-.0728-.164-.2733-1.3539-2.4467-1.445-2.4893-.6435-1.032-.17-.6194c-.0607-.255-.1032-.4674-.1032-.7285L6.287.1335 6.6997 0l.9957.1336.419.3642.6192 1.4147 1.0018 2.2282 1.5543 3.0296.4553.8985.2429.8318.091.255h.1579v-.1457l.1275-1.706.2368-2.0947.2307-2.6957.0789-.7589.3764-.9107.7468-.4918.5828.2793.4797.686-.0668.4433-.2853 1.8517-.5586 2.9021-.3643 1.9429h.2125l.2429-.2429.9835-1.3053 1.6514-2.0643.7286-.8196.85-.9046.5464-.4311h1.0321l.759 1.1293-.34 1.1657-1.0625 1.3478-.8804 1.1414-1.2628 1.7-.7893 1.36.0729.1093.1882-.0183 2.8535-.607 1.5421-.2794 1.8396-.3157.8318.3886.091.3946-.3278.8075-1.967.4857-2.3072.4614-3.4364.8136-.0425.0304.0486.0607 1.5482.1457.6618.0364h1.621l3.0175.2247.7892.522.4736.6376-.079.4857-1.2142.6193-1.6393-.3886-3.825-.9107-1.3113-.3279h-.1822v.1093l1.0929 1.0686 2.0035 1.8092 2.5075 2.3314.1275.5768-.3218.4554-.34-.0486-2.2039-1.6575-.85-.7468-1.9246-1.621h-.1275v.17l.4432.6496 2.3436 3.5214.1214 1.0807-.17.3521-.6071.2125-.6679-.1214-1.3721-1.9246L14.38 17.959l-1.1414-1.9428-.1397.079-.674 7.2552-.3156.3703-.7286.2793-.6071-.4614-.3218-.7468.3218-1.4753.3886-1.9246.3157-1.53.2853-1.9004.17-.6314-.0121-.0425-.1397.0182-1.4328 1.9672-2.1796 2.9446-1.7243 1.8456-.4128.164-.7164-.3704.0667-.6618.4008-.5889 2.386-3.0357 1.4389-1.882.929-1.0868-.0062-.1579h-.0546l-6.3385 4.1164-1.1293.1457-.4857-.4554.0608-.7467.2307-.2429 1.9064-1.3114Z"/>
  </g>
</svg>"##,
        ),
        "gemini" => Some(
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
  <defs>
    <linearGradient id="gem" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#4796E3"/>
      <stop offset="52%" stop-color="#9177C7"/>
      <stop offset="100%" stop-color="#D36574"/>
    </linearGradient>
  </defs>
  <rect width="64" height="64" fill="#131620"/>
  <rect x="0.7" y="0.7" width="62.6" height="62.6" rx="14.3" stroke-width="1.4" fill="none" stroke="#FFFFFF" stroke-opacity="0.11"/>
  <g transform="translate(12, 12) scale(1.6667)">
    <path fill="url(#gem)" d="M11.04 19.32Q12 21.51 12 24q0-2.49.93-4.68.96-2.19 2.58-3.81t3.81-2.55Q21.51 12 24 12q-2.49 0-4.68-.93a12.3 12.3 0 0 1-3.81-2.58 12.3 12.3 0 0 1-2.58-3.81Q12 2.49 12 0q0 2.49-.96 4.68-.93 2.19-2.55 3.81a12.3 12.3 0 0 1-3.81 2.58Q2.49 12 0 12q2.49 0 4.68.96 2.19.93 3.81 2.55t2.55 3.81"/>
  </g>
</svg>"##,
        ),
        "youtube" => Some(
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
  <rect width="64" height="64" fill="#16161B"/>
  <rect x="0.7" y="0.7" width="62.6" height="62.6" rx="14.3" stroke-width="1.4" fill="none" stroke="#FFFFFF" stroke-opacity="0.11"/>
  <g transform="translate(11, 11) scale(1.75)">
    <path fill="#FF0033" d="M23.498 6.186a3.016 3.016 0 0 0-2.122-2.136C19.505 3.545 12 3.545 12 3.545s-7.505 0-9.377.505A3.017 3.017 0 0 0 .502 6.186C0 8.07 0 12 0 12s0 3.93.502 5.814a3.016 3.016 0 0 0 2.122 2.136c1.871.505 9.376.505 9.376.505s7.505 0 9.377-.505a3.015 3.015 0 0 0 2.122-2.136C24 15.93 24 12 24 12s0-3.93-.502-5.814z"/>
    <path fill="#FFFFFF" d="M9.545 15.568V8.432L15.818 12l-6.273 3.568z"/>
  </g>
</svg>"##,
        ),
        "discord" => Some(
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
  <rect width="64" height="64" fill="#5865F2"/>
  <rect x="0.7" y="0.7" width="62.6" height="62.6" rx="14.3" stroke-width="1.4" fill="none" stroke="#FFFFFF" stroke-opacity="0.16"/>
  <g transform="translate(13, 13) scale(1.5833)">
    <path fill="#FFFFFF" d="M20.317 4.3698a19.7913 19.7913 0 00-4.8851-1.5152.0741.0741 0 00-.0785.0371c-.211.3753-.4447.8648-.6083 1.2495-1.8447-.2762-3.68-.2762-5.4868 0-.1636-.3933-.4058-.8742-.6177-1.2495a.077.077 0 00-.0785-.037 19.7363 19.7363 0 00-4.8852 1.515.0699.0699 0 00-.0321.0277C.5334 9.0458-.319 13.5799.0992 18.0578a.0824.0824 0 00.0312.0561c2.0528 1.5076 4.0413 2.4228 5.9929 3.0294a.0777.0777 0 00.0842-.0276c.4616-.6304.8731-1.2952 1.226-1.9942a.076.076 0 00-.0416-.1057c-.6528-.2476-1.2743-.5495-1.8722-.8923a.077.077 0 01-.0076-.1277c.1258-.0943.2517-.1923.3718-.2914a.0743.0743 0 01.0776-.0105c3.9278 1.7933 8.18 1.7933 12.0614 0a.0739.0739 0 01.0785.0095c.1202.099.246.1981.3728.2924a.077.077 0 01-.0066.1276 12.2986 12.2986 0 01-1.873.8914.0766.0766 0 00-.0407.1067c.3604.698.7719 1.3628 1.225 1.9932a.076.076 0 00.0842.0286c1.961-.6067 3.9495-1.5219 6.0023-3.0294a.077.077 0 00.0313-.0552c.5004-5.177-.8382-9.6739-3.5485-13.6604a.061.061 0 00-.0312-.0286zM8.02 15.3312c-1.1825 0-2.1569-1.0857-2.1569-2.419 0-1.3332.9555-2.4189 2.157-2.4189 1.2108 0 2.1757 1.0952 2.1568 2.419 0 1.3332-.9555 2.4189-2.1569 2.4189zm7.9748 0c-1.1825 0-2.1569-1.0857-2.1569-2.419 0-1.3332.9554-2.4189 2.1569-2.4189 1.2108 0 2.1757 1.0952 2.1568 2.419 0 1.3332-.946 2.4189-2.1568 2.4189Z"/>
  </g>
</svg>"##,
        ),
        "telegram" => Some(
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
  <defs>
    <linearGradient id="tg" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#33B7F6"/>
      <stop offset="100%" stop-color="#1D93D2"/>
    </linearGradient>
  </defs>
  <rect width="64" height="64" fill="url(#tg)"/>
  <rect x="0.7" y="0.7" width="62.6" height="62.6" rx="14.3" stroke-width="1.4" fill="none" stroke="#FFFFFF" stroke-opacity="0.18"/>
  <g transform="translate(8, 8) scale(2.0)">
    <path fill="#FFFFFF" d="M16.906 7.224c.1-.002.321.023.465.14a.506.506 0 0 1 .171.325c.016.093.036.306.02.472-.18 1.898-.962 6.502-1.36 8.627-.168.9-.499 1.201-.82 1.23-.696.065-1.225-.46-1.9-.902-1.056-.693-1.653-1.124-2.678-1.8-1.185-.78-.417-1.21.258-1.91.177-.184 3.247-2.977 3.307-3.23.007-.032.014-.15-.056-.212s-.174-.041-.249-.024c-.106.024-1.793 1.14-5.061 3.345-.48.33-.913.49-1.302.48-.428-.008-1.252-.241-1.865-.44-.752-.245-1.349-.374-1.297-.789.027-.216.325-.437.893-.663 3.498-1.524 5.83-2.529 6.998-3.014 3.332-1.386 4.025-1.627 4.476-1.635z"/>
  </g>
</svg>"##,
        ),
        "x" => Some(
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
  <rect width="64" height="64" fill="#111115"/>
  <rect x="0.7" y="0.7" width="62.6" height="62.6" rx="14.3" stroke-width="1.4" fill="none" stroke="#FFFFFF" stroke-opacity="0.15"/>
  <g transform="translate(14, 14) scale(1.5)">
    <path fill="#FFFFFF" d="M18.244 2.25h3.308l-7.227 8.26 8.502 11.24H16.17l-5.214-6.817L4.99 21.75H1.68l7.73-8.835L1.254 2.25H8.08l4.713 6.231zm-1.161 17.52h1.833L7.084 4.126H5.117z"/>
  </g>
</svg>"##,
        ),
        "instagram" => Some(
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
  <defs>
    <linearGradient id="ig" x1="0.1" y1="0.95" x2="0.9" y2="0.05">
      <stop offset="0%" stop-color="#FFCF52"/>
      <stop offset="28%" stop-color="#F76B2C"/>
      <stop offset="58%" stop-color="#D92B7A"/>
      <stop offset="100%" stop-color="#6B42DC"/>
    </linearGradient>
  </defs>
  <rect width="64" height="64" fill="url(#ig)"/>
  <rect x="0.7" y="0.7" width="62.6" height="62.6" rx="14.3" stroke-width="1.4" fill="none" stroke="#FFFFFF" stroke-opacity="0.20"/>
  <g transform="translate(13, 13) scale(1.5833)">
    <path fill="#FFFFFF" d="M7.0301.084c-1.2768.0602-2.1487.264-2.911.5634-.7888.3075-1.4575.72-2.1228 1.3877-.6652.6677-1.075 1.3368-1.3802 2.127-.2954.7638-.4956 1.6365-.552 2.914-.0564 1.2775-.0689 1.6882-.0626 4.947.0062 3.2586.0206 3.6671.0825 4.9473.061 1.2765.264 2.1482.5635 2.9107.308.7889.72 1.4573 1.388 2.1228.6679.6655 1.3365 1.0743 2.1285 1.38.7632.295 1.6361.4961 2.9134.552 1.2773.056 1.6884.069 4.9462.0627 3.2578-.0062 3.668-.0207 4.9478-.0814 1.28-.0607 2.147-.2652 2.9098-.5633.7889-.3086 1.4578-.72 2.1228-1.3881.665-.6682 1.0745-1.3378 1.3795-2.1284.2957-.7632.4966-1.636.552-2.9124.056-1.2809.0692-1.6898.063-4.948-.0063-3.2583-.021-3.6668-.0817-4.9465-.0607-1.2797-.264-2.1487-.5633-2.9117-.3084-.7889-.72-1.4568-1.3876-2.1228C21.2982 1.33 20.628.9208 19.8378.6165 19.074.321 18.2017.1197 16.9244.0645 15.6471.0093 15.236-.005 11.977.0014 8.718.0076 8.31.0215 7.0301.0839m.1402 21.6932c-1.17-.0509-1.8053-.2453-2.2287-.408-.5606-.216-.96-.4771-1.3819-.895-.422-.4178-.6811-.8186-.9-1.378-.1644-.4234-.3624-1.058-.4171-2.228-.0595-1.2645-.072-1.6442-.079-4.848-.007-3.2037.0053-3.583.0607-4.848.05-1.169.2456-1.805.408-2.2282.216-.5613.4762-.96.895-1.3816.4188-.4217.8184-.6814 1.3783-.9003.423-.1651 1.0575-.3614 2.227-.4171 1.2655-.06 1.6447-.072 4.848-.079 3.2033-.007 3.5835.005 4.8495.0608 1.169.0508 1.8053.2445 2.228.408.5608.216.96.4754 1.3816.895.4217.4194.6816.8176.9005 1.3787.1653.4217.3617 1.056.4169 2.2263.0602 1.2655.0739 1.645.0796 4.848.0058 3.203-.0055 3.5834-.061 4.848-.051 1.17-.245 1.8055-.408 2.2294-.216.5604-.4763.96-.8954 1.3814-.419.4215-.8181.6811-1.3783.9-.4224.1649-1.0577.3617-2.2262.4174-1.2656.0595-1.6448.072-4.8493.079-3.2045.007-3.5825-.006-4.848-.0608M16.953 5.5864A1.44 1.44 0 1 0 18.39 4.144a1.44 1.44 0 0 0-1.437 1.4424M5.8385 12.012c.0067 3.4032 2.7706 6.1557 6.173 6.1493 3.4026-.0065 6.157-2.7701 6.1506-6.1733-.0065-3.4032-2.771-6.1565-6.174-6.1498-3.403.0067-6.156 2.771-6.1496 6.1738M8 12.0077a4 4 0 1 1 4.008 3.9921A3.9996 3.9996 0 0 1 8 12.0077"/>
  </g>
</svg>"##,
        ),
        "twitch" => Some(
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
  <rect width="64" height="64" fill="#9146FF"/>
  <rect x="0.7" y="0.7" width="62.6" height="62.6" rx="14.3" stroke-width="1.4" fill="none" stroke="#FFFFFF" stroke-opacity="0.18"/>
  <g transform="translate(14, 14) scale(1.5)">
    <path fill="#FFFFFF" d="M11.571 4.714h1.715v5.143H11.57zm4.715 0H18v5.143h-1.714zM6 0L1.714 4.286v15.428h5.143V24l4.286-4.286h3.428L22.286 12V0zm14.571 11.143l-3.428 3.428h-3.429l-3 3v-3H6.857V1.714h13.714Z"/>
  </g>
</svg>"##,
        ),
        "spotify" => Some(
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
  <rect width="64" height="64" fill="#141518"/>
  <rect x="0.7" y="0.7" width="62.6" height="62.6" rx="14.3" stroke-width="1.4" fill="none" stroke="#FFFFFF" stroke-opacity="0.11"/>
  <g transform="translate(11, 11) scale(1.75)">
    <path fill="#1ED760" d="M12 0C5.4 0 0 5.4 0 12s5.4 12 12 12 12-5.4 12-12S18.66 0 12 0zm5.521 17.34c-.24.359-.66.48-1.021.24-2.82-1.74-6.36-2.101-10.561-1.141-.418.122-.779-.179-.899-.539-.12-.421.18-.78.54-.9 4.56-1.021 8.52-.6 11.64 1.32.42.18.479.659.301 1.02zm1.44-3.3c-.301.42-.841.6-1.262.3-3.239-1.98-8.159-2.58-11.939-1.38-.479.12-1.02-.12-1.14-.6-.12-.48.12-1.021.6-1.141C9.6 9.9 15 10.561 18.72 12.84c.361.181.54.78.241 1.2zm.12-3.36C15.24 8.4 8.82 8.16 5.16 9.301c-.6.179-1.2-.181-1.38-.721-.18-.601.18-1.2.72-1.381 4.26-1.26 11.28-1.02 15.721 1.621.539.3.719 1.02.419 1.56-.299.421-1.02.599-1.559.3z"/>
  </g>
</svg>"##,
        ),
        "soundcloud" => Some(
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
  <defs>
    <linearGradient id="sc" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#FF7700"/>
      <stop offset="100%" stop-color="#FF3A00"/>
    </linearGradient>
  </defs>
  <rect width="64" height="64" fill="url(#sc)"/>
  <rect x="0.7" y="0.7" width="62.6" height="62.6" rx="14.3" stroke-width="1.4" fill="none" stroke="#FFFFFF" stroke-opacity="0.18"/>
  <g transform="translate(11, 11.5) scale(1.75)">
    <path fill="#FFFFFF" d="M23.999 14.165c-.052 1.796-1.612 3.169-3.4 3.169h-8.18a.68.68 0 0 1-.675-.683V7.862a.747.747 0 0 1 .452-.724s.75-.513 2.333-.513a5.364 5.364 0 0 1 2.763.755 5.433 5.433 0 0 1 2.57 3.54c.282-.08.574-.121.868-.12.884 0 1.73.358 2.347.992s.948 1.49.922 2.373ZM10.721 8.421c.247 2.98.427 5.697 0 8.672a.264.264 0 0 1-.53 0c-.395-2.946-.22-5.718 0-8.672a.264.264 0 0 1 .53 0ZM9.072 9.448c.285 2.659.37 4.986-.006 7.655a.277.277 0 0 1-.55 0c-.331-2.63-.256-5.02 0-7.655a.277.277 0 0 1 .556 0Zm-1.663-.257c.27 2.726.39 5.171 0 7.904a.266.266 0 0 1-.532 0c-.38-2.69-.257-5.21 0-7.904a.266.266 0 0 1 .532 0Zm-1.647.77a26.108 26.108 0 0 1-.008 7.147.272.272 0 0 1-.542 0 27.955 27.955 0 0 1 0-7.147.275.275 0 0 1 .55 0Zm-1.67 1.769c.421 1.865.228 3.5-.029 5.388a.257.257 0 0 1-.514 0c-.21-1.858-.398-3.549 0-5.389a.272.272 0 0 1 .543 0Zm-1.655-.273c.388 1.897.26 3.508-.01 5.412-.026.28-.514.283-.54 0-.244-1.878-.347-3.54-.01-5.412a.283.283 0 0 1 .56 0Zm-1.668.911c.4 1.268.257 2.292-.026 3.572a.257.257 0 0 1-.514 0c-.241-1.262-.354-2.312-.023-3.572a.283.283 0 0 1 .563 0Z"/>
  </g>
</svg>"##,
        ),
        "netflix" => Some(
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
  <rect width="64" height="64" fill="#121215"/>
  <rect x="0.7" y="0.7" width="62.6" height="62.6" rx="14.3" stroke-width="1.4" fill="none" stroke="#FFFFFF" stroke-opacity="0.12"/>
  <g transform="translate(13, 13) scale(1.5833)">
    <path fill="#B1060F" d="M13.887 0v9.172l4.715 13.33V0h-4.715zM5.398 1.5V24c1.873-.225 2.81-.312 4.715-.398V14.83L5.398 1.5z"/>
    <path fill="#E50914" d="m5.398 0 8.348 23.602c2.346.059 4.856.398 4.856.398L10.113 0H5.398z"/>
  </g>
</svg>"##,
        ),
        "tiktok" => Some(
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
  <rect width="64" height="64" fill="#101014"/>
  <rect x="0.7" y="0.7" width="62.6" height="62.6" rx="14.3" stroke-width="1.4" fill="none" stroke="#FFFFFF" stroke-opacity="0.13"/>
  <g transform="translate(12.2, 12.2) scale(1.56)">
    <path fill="#25F4EE" d="M12.525.02c1.31-.02 2.61-.01 3.91-.02.08 1.53.63 3.09 1.75 4.17 1.12 1.11 2.7 1.62 4.24 1.79v4.03c-1.44-.05-2.89-.35-4.2-.97-.57-.26-1.1-.59-1.62-.93-.01 2.92.01 5.84-.02 8.75-.08 1.4-.54 2.79-1.35 3.94-1.31 1.92-3.58 3.17-5.91 3.21-1.43.08-2.86-.31-4.08-1.03-2.02-1.19-3.44-3.37-3.65-5.71-.02-.5-.03-1-.01-1.49.18-1.9 1.12-3.72 2.58-4.96 1.66-1.44 3.98-2.13 6.15-1.72.02 1.48-.04 2.96-.04 4.44-.99-.32-2.15-.23-3.02.37-.63.41-1.11 1.04-1.36 1.75-.21.51-.15 1.07-.14 1.61.24 1.64 1.82 3.02 3.5 2.87 1.12-.01 2.19-.66 2.77-1.61.19-.33.4-.67.41-1.06.1-1.79.06-3.57.07-5.36.01-4.03-.01-8.05.02-12.07z"/>
  </g>
  <g transform="translate(14.4, 14.0) scale(1.56)">
    <path fill="#FE2C55" d="M12.525.02c1.31-.02 2.61-.01 3.91-.02.08 1.53.63 3.09 1.75 4.17 1.12 1.11 2.7 1.62 4.24 1.79v4.03c-1.44-.05-2.89-.35-4.2-.97-.57-.26-1.1-.59-1.62-.93-.01 2.92.01 5.84-.02 8.75-.08 1.4-.54 2.79-1.35 3.94-1.31 1.92-3.58 3.17-5.91 3.21-1.43.08-2.86-.31-4.08-1.03-2.02-1.19-3.44-3.37-3.65-5.71-.02-.5-.03-1-.01-1.49.18-1.9 1.12-3.72 2.58-4.96 1.66-1.44 3.98-2.13 6.15-1.72.02 1.48-.04 2.96-.04 4.44-.99-.32-2.15-.23-3.02.37-.63.41-1.11 1.04-1.36 1.75-.21.51-.15 1.07-.14 1.61.24 1.64 1.82 3.02 3.5 2.87 1.12-.01 2.19-.66 2.77-1.61.19-.33.4-.67.41-1.06.1-1.79.06-3.57.07-5.36.01-4.03-.01-8.05.02-12.07z"/>
  </g>
  <g transform="translate(13.3, 13.1) scale(1.56)">
    <path fill="#FFFFFF" d="M12.525.02c1.31-.02 2.61-.01 3.91-.02.08 1.53.63 3.09 1.75 4.17 1.12 1.11 2.7 1.62 4.24 1.79v4.03c-1.44-.05-2.89-.35-4.2-.97-.57-.26-1.1-.59-1.62-.93-.01 2.92.01 5.84-.02 8.75-.08 1.4-.54 2.79-1.35 3.94-1.31 1.92-3.58 3.17-5.91 3.21-1.43.08-2.86-.31-4.08-1.03-2.02-1.19-3.44-3.37-3.65-5.71-.02-.5-.03-1-.01-1.49.18-1.9 1.12-3.72 2.58-4.96 1.66-1.44 3.98-2.13 6.15-1.72.02 1.48-.04 2.96-.04 4.44-.99-.32-2.15-.23-3.02.37-.63.41-1.11 1.04-1.36 1.75-.21.51-.15 1.07-.14 1.61.24 1.64 1.82 3.02 3.5 2.87 1.12-.01 2.19-.66 2.77-1.61.19-.33.4-.67.41-1.06.1-1.79.06-3.57.07-5.36.01-4.03-.01-8.05.02-12.07z"/>
  </g>
</svg>"##,
        ),
        "facebook" => Some(
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
  <rect width="64" height="64" fill="#1877F2"/>
  <rect x="0.7" y="0.7" width="62.6" height="62.6" rx="14.3" stroke-width="1.4" fill="none" stroke="#FFFFFF" stroke-opacity="0.18"/>
  <path fill="#FFFFFF" d="M36.5 52V35.2h5.6l.85-6.5H36.5v-4.15c0-1.88.53-3.16 3.22-3.16h3.44v-5.82c-.6-.08-2.64-.26-5.02-.26-4.97 0-8.37 3.03-8.37 8.6v4.79H24.2v6.5h5.57V52h6.73z"/>
</svg>"##,
        ),
        "steam" => Some(
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
  <defs>
    <linearGradient id="st" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#132238"/>
      <stop offset="100%" stop-color="#1B4D7A"/>
    </linearGradient>
  </defs>
  <rect width="64" height="64" fill="url(#st)"/>
  <rect x="0.7" y="0.7" width="62.6" height="62.6" rx="14.3" stroke-width="1.4" fill="none" stroke="#FFFFFF" stroke-opacity="0.16"/>
  <g transform="translate(11, 11) scale(1.75)">
    <path fill="#FFFFFF" d="M11.979 0C5.678 0 .511 4.86.022 11.037l6.432 2.658c.545-.371 1.203-.59 1.912-.59.063 0 .125.004.188.006l2.861-4.142V8.91c0-2.495 2.028-4.524 4.524-4.524 2.494 0 4.524 2.031 4.524 4.527s-2.03 4.525-4.524 4.525h-.105l-4.076 2.911c0 .052.004.105.004.159 0 1.875-1.515 3.396-3.39 3.396-1.635 0-3.016-1.173-3.331-2.727L.436 15.27C1.862 20.307 6.486 24 11.979 24c6.627 0 11.999-5.373 11.999-12S18.605 0 11.979 0zM7.54 18.21l-1.473-.61c.262.543.714.999 1.314 1.25 1.297.539 2.793-.076 3.332-1.375.263-.63.264-1.319.005-1.949s-.75-1.121-1.377-1.383c-.624-.26-1.29-.249-1.878-.03l1.523.63c.956.4 1.409 1.5 1.009 2.455-.397.957-1.497 1.41-2.454 1.012H7.54zm11.415-9.303c0-1.662-1.353-3.015-3.015-3.015-1.665 0-3.015 1.353-3.015 3.015 0 1.665 1.35 3.015 3.015 3.015 1.663 0 3.015-1.35 3.015-3.015zm-5.273-.005c0-1.252 1.013-2.266 2.265-2.266 1.249 0 2.266 1.014 2.266 2.266 0 1.251-1.017 2.265-2.266 2.265-1.253 0-2.265-1.014-2.265-2.265z"/>
  </g>
</svg>"##,
        ),
        "roblox" => Some(
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
  <defs>
    <linearGradient id="rb" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#1E68FF"/>
      <stop offset="100%" stop-color="#0047D4"/>
    </linearGradient>
  </defs>
  <rect width="64" height="64" fill="url(#rb)"/>
  <rect x="0.7" y="0.7" width="62.6" height="62.6" rx="14.3" stroke-width="1.4" fill="none" stroke="#FFFFFF" stroke-opacity="0.18"/>
  <g transform="translate(14, 14) scale(1.5)">
    <path fill="#FFFFFF" fill-rule="evenodd" d="M5.164 0L.16 18.928L18.836 24L23.84 5.072L5.164 0ZM14.04 14.94L9.06 13.62L10.38 8.64L15.36 9.96L14.04 14.94Z"/>
  </g>
</svg>"##,
        ),
        "chess" => Some(
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
  <rect width="64" height="64" fill="#1D2718"/>
  <rect x="0.7" y="0.7" width="62.6" height="62.6" rx="14.3" stroke-width="1.4" fill="none" stroke="#FFFFFF" stroke-opacity="0.12"/>
  <g transform="translate(13, 13) scale(1.5833)">
    <path fill="#81B64C" d="M12 0a3.85 3.85 0 0 0-3.875 3.846A3.84 3.84 0 0 0 9.73 6.969l-2.79 1.85c0 .622.144 1.114.434 1.649H9.83c-.014.245-.014.549-.014.925 0 .025.003.048.006.071-.064 1.353-.507 3.472-3.62 5.842-.816.625-1.423 1.495-1.806 2.533a.33.33 0 0 0-.045.084 8.124 8.124 0 0 0-.39 2.516c0 .1.216 1.561 8.038 1.561s8.038-1.46 8.038-1.561c0-2.227-.824-4.048-2.24-5.133-4.034-3.08-3.586-5.74-3.644-6.838h2.458c.29-.535.434-1.027.434-1.649l-2.79-1.836a3.86 3.86 0 0 0 1.604-3.123A3.873 3.873 0 0 0 13.445.275c-.004-.002-.01.004-.015.004A3.76 3.76 0 0 0 12 0Z"/>
  </g>
</svg>"##,
        ),
        "github" => Some(
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
  <rect width="64" height="64" fill="#1A1D22"/>
  <rect x="0.7" y="0.7" width="62.6" height="62.6" rx="14.3" stroke-width="1.4" fill="none" stroke="#FFFFFF" stroke-opacity="0.14"/>
  <g transform="translate(13, 13) scale(1.5833)">
    <path fill="#FFFFFF" d="M12 .297c-6.63 0-12 5.373-12 12 0 5.303 3.438 9.8 8.205 11.385.6.113.82-.258.82-.577 0-.285-.01-1.04-.015-2.04-3.338.724-4.042-1.61-4.042-1.61C4.422 18.07 3.633 17.7 3.633 17.7c-1.087-.744.084-.729.084-.729 1.205.084 1.838 1.236 1.838 1.236 1.07 1.835 2.809 1.305 3.495.998.108-.776.417-1.305.76-1.605-2.665-.3-5.466-1.332-5.466-5.93 0-1.31.465-2.38 1.235-3.22-.135-.303-.54-1.523.105-3.176 0 0 1.005-.322 3.3 1.23.96-.267 1.98-.399 3-.405 1.02.006 2.04.138 3 .405 2.28-1.552 3.285-1.23 3.285-1.23.645 1.653.24 2.873.12 3.176.765.84 1.23 1.91 1.23 3.22 0 4.61-2.805 5.625-5.475 5.92.42.36.81 1.096.81 2.22 0 1.606-.015 2.896-.015 3.286 0 .315.21.69.825.57C20.565 22.092 24 17.592 24 12.297c0-6.627-5.373-12-12-12"/>
  </g>
</svg>"##,
        ),
        // Vector fallbacks for uninstalled desktop games & apps (zero monospace text boxes)
        "app_cs2" => Some(
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
  <defs>
    <linearGradient id="cs" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#F09819"/>
      <stop offset="100%" stop-color="#C86D0A"/>
    </linearGradient>
  </defs>
  <rect width="64" height="64" fill="url(#cs)"/>
  <rect x="0.7" y="0.7" width="62.6" height="62.6" rx="14.3" stroke-width="1.4" fill="none" stroke="#FFFFFF" stroke-opacity="0.22"/>
  <circle cx="32" cy="32" r="14" fill="none" stroke="#111318" stroke-width="3.4"/>
  <circle cx="32" cy="32" r="3.2" fill="#111318"/>
  <line x1="32" y1="12" x2="32" y2="21" stroke="#111318" stroke-width="3.4" stroke-linecap="round"/>
  <line x1="32" y1="43" x2="32" y2="52" stroke="#111318" stroke-width="3.4" stroke-linecap="round"/>
  <line x1="12" y1="32" x2="21" y2="32" stroke="#111318" stroke-width="3.4" stroke-linecap="round"/>
  <line x1="43" y1="32" x2="52" y2="32" stroke="#111318" stroke-width="3.4" stroke-linecap="round"/>
</svg>"##,
        ),
        "app_dota2" => Some(
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
  <defs>
    <linearGradient id="d2" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#C73022"/>
      <stop offset="100%" stop-color="#7D1810"/>
    </linearGradient>
  </defs>
  <rect width="64" height="64" fill="url(#d2)"/>
  <rect x="0.7" y="0.7" width="62.6" height="62.6" rx="14.3" stroke-width="1.4" fill="none" stroke="#FFFFFF" stroke-opacity="0.18"/>
  <polygon points="15,21 22,15 49,43 42,49" fill="#FFF2EE"/>
  <polygon points="15,38 25,38 25,48 15,48" fill="#FFF2EE"/>
  <polygon points="39,16 49,16 49,26 39,26" fill="#FFF2EE"/>
</svg>"##,
        ),
        "app_valorant" => Some(
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
  <rect width="64" height="64" fill="#FF4655"/>
  <rect x="0.7" y="0.7" width="62.6" height="62.6" rx="14.3" stroke-width="1.4" fill="none" stroke="#FFFFFF" stroke-opacity="0.20"/>
  <polygon points="14,19 14,32 28,48 37,48" fill="#FFFFFF"/>
  <polygon points="50,19 50,32 41,42 32,42" fill="#FFFFFF"/>
</svg>"##,
        ),
        "app_generic" => Some(
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
  <defs>
    <linearGradient id="ap" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="#202430"/>
      <stop offset="100%" stop-color="#141720"/>
    </linearGradient>
  </defs>
  <rect width="64" height="64" fill="url(#ap)"/>
  <rect x="0.7" y="0.7" width="62.6" height="62.6" rx="14.3" stroke-width="1.4" fill="none" stroke="#FFFFFF" stroke-opacity="0.14"/>
  <rect x="14" y="16" width="36" height="32" rx="6" fill="none" stroke="#B4BCCF" stroke-width="2.8"/>
  <line x1="14" y1="24.5" x2="50" y2="24.5" stroke="#B4BCCF" stroke-width="2.4"/>
  <circle cx="20" cy="20.2" r="1.5" fill="#5AC8FA"/>
  <circle cx="25" cy="20.2" r="1.5" fill="#8E96A8"/>
</svg>"##,
        ),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{ImageEncoder as _, codecs::png::PngEncoder};

    #[std::prelude::v1::test]
    fn all_18_catalog_services_have_valid_brand_svgs() {
        let renderer = SvgRenderer::new(Arc::new(()));
        for svc in services::CATALOG {
            let svg = builtin_brand_svg(svc.id)
                .unwrap_or_else(|| panic!("missing brand SVG for {}", svc.id));
            let rendered = renderer
                .render_single_frame(svg.as_bytes(), 1.0)
                .unwrap_or_else(|e| panic!("failed to rasterize {} SVG: {e}", svc.id));
            let sz = rendered.size(0);
            // GPUI's SvgRenderer applies SMOOTH_SVG_SCALE_FACTOR (2x Retina supersampling -> 128x128)
            assert!(i32::from(sz.width) >= 64);
            assert_eq!(sz.width, sz.height);
        }
        for app_key in [
            "yokaze_brand",
            "app_cs2",
            "app_dota2",
            "app_valorant",
            "app_generic",
        ] {
            let svg = builtin_brand_svg(app_key).unwrap();
            assert!(renderer.render_single_frame(svg.as_bytes(), 1.0).is_ok());
        }
    }

    #[std::prelude::v1::test]
    fn decodes_png_and_embedded_png_ico_into_straight_bgra() {
        let mut rgba = vec![0u8; 32 * 32 * 4];
        for px in rgba.as_chunks_mut::<4>().0 {
            px[0] = 0xFF; // R
            px[1] = 0x55; // G
            px[2] = 0x11; // B
            px[3] = 0xFF; // A
        }
        let mut png_bytes = Vec::new();
        PngEncoder::new(&mut png_bytes)
            .write_image(&rgba, 32, 32, image::ExtendedColorType::Rgba8)
            .unwrap();

        let renderer = SvgRenderer::new(Arc::new(()));
        let rgba_img = decode_favicon_rgba(&png_bytes, &renderer).expect("PNG decoded");
        let img = scaled_bgra_render_image(&rgba_img, 24);
        let raw = img.as_bytes(0).unwrap();
        // GPUI RenderImage stores [B, G, R, A]
        assert_eq!(&raw[0..4], &[0x11, 0x55, 0xFF, 0xFF]);

        // Wrap PNG inside a standard 1-entry .ico container
        let mut ico = Vec::new();
        ico.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01, 0x00]);
        ico.extend_from_slice(&[32, 32, 0, 0, 1, 0, 32, 0]);
        ico.extend_from_slice(&(png_bytes.len() as u32).to_le_bytes());
        ico.extend_from_slice(&22u32.to_le_bytes());
        ico.extend_from_slice(&png_bytes);

        let ico_rgba = decode_favicon_rgba(&ico, &renderer).expect("ICO decoded");
        let ico_img = scaled_bgra_render_image(&ico_rgba, 24);
        assert_eq!(
            &ico_img.as_bytes(0).unwrap()[0..4],
            &[0x11, 0x55, 0xFF, 0xFF]
        );
    }

    #[std::prelude::v1::test]
    fn domain_slug_sanitizes_urls_and_rejects_invalid_hosts() {
        assert_eq!(
            domain_cache_slug("https://www.Kinopoisk.ru/film/123"),
            Some("kinopoisk.ru".into())
        );
        assert_eq!(domain_cache_slug("localhost"), None);
        assert_eq!(domain_cache_slug("127.0.0.1"), None);
    }

    fn png_crc32(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &byte in data {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }

    #[std::prelude::v1::test]
    fn rejects_png_decompression_bomb_before_allocating_and_caps_svg_at_128_kib() {
        // Craft a tiny PNG whose IHDR claims 4096x4096 pixels (> 1024px limit & 64 MiB RGBA).
        let mut png_bytes = Vec::new();
        PngEncoder::new(&mut png_bytes)
            .write_image(
                &[0xFF, 0x00, 0x00, 0xFF],
                1,
                1,
                image::ExtendedColorType::Rgba8,
            )
            .unwrap();
        png_bytes[16..20].copy_from_slice(&4096u32.to_be_bytes());
        png_bytes[20..24].copy_from_slice(&4096u32.to_be_bytes());
        let crc = png_crc32(&png_bytes[12..29]);
        png_bytes[29..33].copy_from_slice(&crc.to_be_bytes());

        assert!(looks_like_supported_image(&png_bytes));
        assert!(decode_raster_to_rgba(&png_bytes).is_none());
        assert!(decode_favicon_background(&png_bytes).is_none());

        // Oversized SVG (> 128 KiB) must be rejected while bounded SVG passes.
        let small_svg =
            br#"<svg xmlns="http://www.w3.org/2000/svg" width="32" height="32"><rect width="32" height="32"/></svg>"#;
        assert!(looks_like_supported_image(small_svg));
        assert!(matches!(
            decode_favicon_background(small_svg),
            Some(DecodedFavicon::Svg(_))
        ));

        let mut huge_svg = Vec::with_capacity(MAX_SVG_FAVICON_BYTES + 64);
        huge_svg.extend_from_slice(br#"<svg xmlns="http://www.w3.org/2000/svg">"#);
        huge_svg.resize(MAX_SVG_FAVICON_BYTES + 1, b' ');
        assert!(!looks_like_supported_image(&huge_svg));
        assert!(decode_favicon_background(&huge_svg).is_none());
    }
}
