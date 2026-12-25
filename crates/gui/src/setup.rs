use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read, Seek, SeekFrom},
    os::windows::ffi::OsStrExt,
    path::{Path, PathBuf},
    ptr::null_mut,
    time::{SystemTime, UNIX_EPOCH},
};
use vpn_host::network::NetworkLifecycle;
use vpn_subscription::groups::RoutingSource;
use vpn_subscription::secrets::{protect, read as secret};
use windows_service::{service::*, service_manager::*};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::*, *},
    Storage::FileSystem::{
        CreateDirectoryW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    },
    System::Threading::*,
    UI::Shell::*,
};
pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
#[derive(Default, Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct CustomService {
    pub id: String,
    pub name: String,
    pub domains: Vec<String>,
}

#[derive(Default, Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct Plan {
    pub profile: u64,
    pub dns: bool,
    pub tun: bool,
    pub uplink: u32,
    pub auto: bool,
    pub guard: Option<PathBuf>,
    pub game: Option<PathBuf>,
    pub service: Option<String>,
    pub choices: BTreeMap<String, String>,
    pub service_routes: BTreeMap<String, String>,
    pub custom_services: Vec<CustomService>,
    pub app_rules: Vec<vpn_ipc::AppRule>,
    pub full_mode: bool,
    pub full_server: Option<String>,
    pub welcome_done: bool,
}
impl Plan {
    pub fn carry_settings_from(&mut self, previous: &Plan) {
        self.tun |= previous.tun;
        self.auto = previous.auto;
        self.game = previous.game.clone();
        self.service = previous.service.clone();
        self.guard = previous.guard.clone();
        self.uplink = previous.uplink;
        if self.choices.is_empty() {
            self.choices = previous.choices.clone();
        }
        if self.service_routes.is_empty() {
            self.service_routes = previous.service_routes.clone();
        }
        if self.custom_services.is_empty() {
            self.custom_services = previous.custom_services.clone();
        }
        if self.app_rules.is_empty() {
            self.app_rules = previous.app_rules.clone();
        }
        self.full_mode = previous.full_mode;
        self.full_server = previous.full_server.clone();
        self.welcome_done = previous.welcome_done;
    }

    pub fn matches_service(&self, other: &Plan) -> bool {
        self.profile == other.profile
            && self.dns == other.dns
            && self.tun == other.tun
            && self.choices == other.choices
            && self.service_routes == other.service_routes
            && self.custom_services == other.custom_services
            && self.app_rules == other.app_rules
            && self.full_mode == other.full_mode
            && (!self.tun
                || (self.uplink == other.uplink
                    && self.guard == other.guard
                    && self.game == other.game
                    && self.service == other.service))
    }
}
pub fn home() -> PathBuf {
    PathBuf::from(std::env::var_os("LOCALAPPDATA").expect("local profile")).join("yokaze")
}
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
pub fn path(id: u64) -> PathBuf {
    home().join(id.to_string())
}
pub fn plan() -> Plan {
    fs::read(home().join("draft.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}
fn write_atomic_file(target: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = target
        .parent()
        .ok_or_else(|| io::Error::other("missing parent directory"))?;
    fs::create_dir_all(parent)?;
    let name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let tmp = parent.join(format!("{name}.tmp.{}", std::process::id()));
    fs::write(&tmp, bytes)?;
    let src_w = wide(&tmp);
    let dst_w = wide(target);
    let moved = unsafe {
        MoveFileExW(
            src_w.as_ptr(),
            dst_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if moved == 0 {
        let err = io::Error::last_os_error();
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

pub fn save(p: &Plan) -> Result<()> {
    save_in(&home(), p)
}

fn save_in(base: &Path, p: &Plan) -> Result<()> {
    let bytes = serde_json::to_vec(p)?;
    write_atomic_file(&base.join("draft.json"), &bytes)?;
    Ok(())
}
pub fn list() -> Vec<u64> {
    let mut ids = fs::read_dir(home())
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .filter(|&id| {
            path(id).join("profile.yaml").is_file() || path(id).join("awg.conf").is_file()
        })
        .collect::<Vec<_>>();
    ids.sort_unstable_by(|a, b| b.cmp(a));
    ids
}
pub fn source(id: u64) -> io::Result<RoutingSource> {
    let source = RoutingSource::open(&path(id).join("profile.yaml"))?;
    source.require_supported_transports()?;
    source.compiled_outbounds()?;
    Ok(source)
}

pub use vpn_subscription::SubscriptionMetadata as SubscriptionUserInfo;

#[cfg(test)]
fn parse_subscription_userinfo(header: &str) -> Option<SubscriptionUserInfo> {
    vpn_subscription::parse_subscription_headers(
        vpn_subscription::RawSubscriptionHeaders {
            userinfo: Some(header),
            ..Default::default()
        },
        None,
    )
}

pub fn read_userinfo(dir: &Path) -> Option<SubscriptionUserInfo> {
    let bytes = bounded(&dir.join("userinfo.json"), 8192).ok()?;
    let mut info: SubscriptionUserInfo = serde_json::from_slice(&bytes).ok()?;
    if info.expire == Some(0) {
        info.expire = None;
    }
    if !info.has_any() {
        return None;
    }
    Some(info)
}

/// Opens a strictly validated `https://` URL in the user's default Windows browser.
pub fn open_https_url(raw: &str) -> bool {
    const SW_SHOWNORMAL: i32 = 1;
    let Some(safe) = vpn_subscription::sanitize_subscription_url(raw) else {
        return false;
    };
    let verb = wide("open");
    let target = wide(&safe);
    let mut shell = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as _,
        lpVerb: verb.as_ptr(),
        lpFile: target.as_ptr(),
        nShow: SW_SHOWNORMAL,
        ..Default::default()
    };
    unsafe { ShellExecuteExW(&mut shell) != 0 }
}

fn civil_from_days(days_since_1970: i64) -> (i32, u32, u32) {
    let z = days_since_1970 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year as i32, m as u32, d as u32)
}

pub fn format_utc_date(unix_ts: u64) -> String {
    let secs = if unix_ts > 100_000_000_000 {
        unix_ts / 1000
    } else {
        unix_ts
    };
    let days = (secs / 86_400) as i64;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}")
}

fn format_utc_timestamp(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

fn format_short_float(v: f64) -> String {
    let rounded1 = (v * 10.0).round() / 10.0;
    if (rounded1 - rounded1.round()).abs() < 1e-6 {
        format!("{rounded1:.0}")
    } else {
        format!("{rounded1:.1}")
    }
}

fn format_quota_pair(used: u64, total: u64) -> String {
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const TIB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;
    let basis = total.max(used) as f64;
    let (div, unit) = if basis >= TIB {
        (TIB, "TiB")
    } else if basis >= GIB {
        (GIB, "GiB")
    } else {
        (MIB, "MiB")
    };
    let used_str = if used == 0 {
        "0".to_owned()
    } else {
        let u = used as f64 / div;
        if u < 0.1 {
            format!("{u:.2}")
        } else {
            format_short_float(u)
        }
    };
    if total > 0 {
        let total_str = format_short_float(total as f64 / div);
        format!("{used_str} / {total_str} {unit}")
    } else {
        format!("{used_str} {unit} / ∞")
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProfileSummary {
    pub is_https: bool,
    pub is_awg_file: bool,
    pub proxies: usize,
    pub vless: usize,
    pub xhttp: usize,
    pub trojan: usize,
    pub awg: usize,
    pub other_supported: usize,
    pub groups: usize,
    pub rule_providers: usize,
    pub rules: usize,
    pub dns: bool,
    pub fake_ip: bool,
    pub upload: Option<u64>,
    pub download: Option<u64>,
    pub total: Option<u64>,
    pub expire: Option<u64>,
    pub updated_at: Option<u64>,
    pub title: Option<String>,
    pub update_interval_hours: Option<u64>,
    pub web_page_url: Option<String>,
    pub support_url: Option<String>,
    pub announce: Option<String>,
    pub announce_url: Option<String>,
}

impl ProfileSummary {
    #[allow(dead_code)]
    pub fn kind_label(&self) -> &'static str {
        if self.is_https {
            "HTTPS"
        } else if self.is_awg_file {
            "AmneziaWG"
        } else {
            "Mihomo"
        }
    }

    pub fn format_meta(&self, en: bool) -> String {
        if self.is_awg_file {
            return if en {
                "AmneziaWG tunnel · Full TUN".to_owned()
            } else {
                "Туннель AmneziaWG · Full TUN".to_owned()
            };
        }
        let mut parts: Vec<String> = Vec::new();
        if self.proxies > 0 {
            let mut protos = Vec::new();
            if self.vless > 0 {
                protos.push(if self.xhttp > 0 {
                    "VLESS/XHTTP"
                } else {
                    "VLESS"
                });
            }
            if self.trojan > 0 {
                protos.push("Trojan");
            }
            if self.awg > 0 {
                protos.push("AWG");
            }
            if self.other_supported > 0 {
                protos.push(if en { "Multi" } else { "Другие" });
            }
            let node_word = if en {
                if self.proxies == 1 { "node" } else { "nodes" }
            } else {
                ru_plural(self.proxies, "узел", "узла", "узлов")
            };
            if protos.is_empty() {
                parts.push(format!("{} {node_word}", self.proxies));
            } else {
                parts.push(format!(
                    "{} {node_word} ({})",
                    self.proxies,
                    protos.join(" · ")
                ));
            }
        }
        if self.groups > 0 {
            let grp_word = if en {
                if self.groups == 1 { "group" } else { "groups" }
            } else {
                ru_plural(self.groups, "группа", "группы", "групп")
            };
            parts.push(format!("{} {grp_word}", self.groups));
        }
        if self.rules > 0 {
            let rule_word = if en {
                if self.rules == 1 { "rule" } else { "rules" }
            } else {
                ru_plural(self.rules, "правило", "правила", "правил")
            };
            parts.push(format!("{} {rule_word}", self.rules));
        }
        if self.rule_providers > 0 {
            let prov_word = if en {
                if self.rule_providers == 1 {
                    "list"
                } else {
                    "lists"
                }
            } else {
                ru_plural(self.rule_providers, "список", "списка", "списков")
            };
            parts.push(format!("{} {prov_word}", self.rule_providers));
        }
        if self.fake_ip {
            parts.push("Fake-IP DNS".to_owned());
        } else if self.dns {
            parts.push("DNS".to_owned());
        }
        parts.join("  ·  ")
    }

    pub fn used_bytes(&self) -> Option<u64> {
        if self.upload.is_some() || self.download.is_some() {
            Some(
                self.upload
                    .unwrap_or(0)
                    .saturating_add(self.download.unwrap_or(0)),
            )
        } else {
            None
        }
    }

    pub fn format_quota_expiry(&self, en: bool) -> Option<String> {
        let used = self.used_bytes().unwrap_or(0);
        let total = self.total.unwrap_or(0);
        let has_quota = total > 0 || used > 0;
        let quota_part = has_quota.then(|| format_quota_pair(used, total));
        let expiry_part = self.expire.filter(|&ts| ts > 0).map(|ts| {
            let date = format_utc_date(ts);
            if en {
                format!("until {date}")
            } else {
                format!("до {date}")
            }
        });
        match (quota_part, expiry_part) {
            (Some(q), Some(e)) => Some(format!("{q} · {e}")),
            (Some(q), None) => Some(q),
            (None, Some(e)) => Some(e),
            (None, None) => None,
        }
    }
}

fn ru_plural(n: usize, one: &'static str, few: &'static str, many: &'static str) -> &'static str {
    let m100 = n % 100;
    let m10 = n % 10;
    if (11..=14).contains(&m100) {
        many
    } else if m10 == 1 {
        one
    } else if (2..=4).contains(&m10) {
        few
    } else {
        many
    }
}

pub fn profile_summary(id: u64) -> ProfileSummary {
    let dir = path(id);
    let is_https = dir.join("source.json").exists();
    let userinfo = read_userinfo(&dir);
    let apply_userinfo = |mut s: ProfileSummary| {
        if let Some(info) = userinfo {
            if info.upload > 0 || info.download > 0 || info.total > 0 {
                s.upload = Some(info.upload);
                s.download = Some(info.download);
                s.total = Some(info.total);
            }
            s.expire = info.expire;
            s.updated_at = info.updated_at;
            s.title = info.title;
            s.update_interval_hours = info.update_interval_hours;
            s.web_page_url = info.web_page_url;
            s.support_url = info.support_url;
            s.announce = info.announce;
            s.announce_url = info.announce_url;
        }
        s
    };
    if dir.join("awg.conf").is_file() {
        return apply_userinfo(ProfileSummary {
            is_https,
            is_awg_file: true,
            proxies: 1,
            awg: 1,
            ..ProfileSummary::default()
        });
    }
    let mut summary = ProfileSummary {
        is_https,
        ..ProfileSummary::default()
    };
    if let Ok(p) = vpn_subscription::preview_file(&dir.join("profile.yaml")) {
        summary.proxies = p.proxies;
        summary.vless = p.vless;
        summary.xhttp = p.xhttp;
        summary.trojan = p.trojan;
        summary.awg = p.awg;
        summary.other_supported = p.other_supported;
        summary.groups = p.groups;
        summary.rule_providers = p.rule_providers;
        summary.rules = p.rules;
        summary.dns = p.dns;
        summary.fake_ip = p.fake_ip;
    }
    apply_userinfo(summary)
}
const WINTUN_ADDRESS: &str = "198.19.254.2/30";
const WINTUN_IPV6_ADDRESS: &str = "fd32:4::2/126";
const WINTUN_DNS: &str = "198.19.254.1";

fn dedup_uplink_candidates(primary: u32, uplink_candidates: &[u32]) -> Vec<u32> {
    let mut candidates = Vec::new();
    for &idx in uplink_candidates {
        if idx != 0 && idx != primary && !candidates.contains(&idx) {
            candidates.push(idx);
            if candidates.len() == 8 {
                break;
            }
        }
    }
    candidates
}

#[allow(unexpected_cfgs)]
fn wintun_backend(
    dir: &Path,
    dll: &Path,
    uplink: u32,
    uplink_candidates: &[u32],
    guard: &Option<PathBuf>,
) -> serde_json::Value {
    let candidates = dedup_uplink_candidates(uplink, uplink_candidates);
    json!({
        "mode": "wintun",
        "dll": dll,
        "uplink_index": uplink,
        "uplink_candidates": candidates,
        "guard_apps": guard.iter().collect::<Vec<_>>(),
        "kill_switch": cfg!(feature = "experimental-persistent-guard") && guard.is_some(),
        "routes": {
            "journal": dir.join("lease.json"),
            "addresses": [WINTUN_ADDRESS, WINTUN_IPV6_ADDRESS],
            "dns_ipv4": [WINTUN_DNS],
            "full_tun": true
        }
    })
}

fn validate_tun_fields(p: &Plan) -> Result<()> {
    for app in p.guard.iter().chain(p.game.iter()) {
        if !app.is_absolute()
            || !app
                .to_string_lossy()
                .as_bytes()
                .get(1)
                .is_some_and(|&v| v == b':')
            || app
                .extension()
                .is_none_or(|s| !s.eq_ignore_ascii_case("exe"))
        {
            return Err("invalid app".into());
        }
    }
    if let Some(name) = &p.service
        && (name.is_empty()
            || name.len() > 100
            || !name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)))
    {
        return Err("invalid name".into());
    }
    Ok(())
}

fn stage_initial_settings(
    dir: &Path,
    prev_dir: Option<&Path>,
    p: &Plan,
    is_awg: bool,
) -> Result<()> {
    let prev_doc = prev_dir
        .and_then(|old| bounded(&old.join("settings.json"), 65536).ok())
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok());
    let auto_connect = prev_doc
        .as_ref()
        .and_then(|v| v.get("auto_connect").and_then(|b| b.as_bool()))
        .unwrap_or(false);
    let prev_gaming = prev_doc
        .as_ref()
        .and_then(|v| v.get("gaming").and_then(|b| b.as_bool()))
        .unwrap_or(false);
    let gaming = prev_gaming && (!p.tun || p.game.is_some());
    let route_mode = if p.full_mode {
        vpn_ipc::RouteMode::Global
    } else {
        vpn_ipc::RouteMode::Rule
    };
    let mode = (!is_awg).then_some(if p.tun {
        vpn_ipc::BackendMode::FullTun
    } else {
        vpn_ipc::BackendMode::SystemProxy
    });
    let domain_rules = if is_awg {
        Vec::new()
    } else {
        crate::services::build_domain_rules(p)
    };
    let app_rules = if is_awg {
        Vec::new()
    } else {
        p.app_rules.clone()
    };
    let doc = json!({
        "profile": "default",
        "gaming": gaming,
        "auto_connect": auto_connect,
        "mode": mode,
        "route_mode": route_mode,
        "domain_rules": domain_rules,
        "app_rules": app_rules,
    });
    fs::write(dir.join("settings.json"), serde_json::to_vec(&doc)?)?;
    Ok(())
}

fn stage_config(
    dir: &Path,
    p: &Plan,
    remote: bool,
    tun_stage: Option<(PathBuf, u32)>,
    uplink_candidates: &[u32],
) -> Result<PathBuf> {
    let mut policy = json!({"profile":dir.join("profile.yaml"),"provider_cache":dir.join("cache"),"selections":dir.join("groups.json"),"import_dns":p.dns});
    let domain_rules = crate::services::build_domain_rules(p);
    if !domain_rules.is_empty() {
        policy["domain_rules"] = json!(domain_rules);
    }
    if !p.app_rules.is_empty() {
        policy["app_rules"] = json!(p.app_rules);
    }
    if remote {
        policy["subscription_source"] = json!(dir.join("source.json"));
        let refresh_secs = read_userinfo(dir)
            .and_then(|u| u.update_interval_hours)
            .filter(|&h| h > 0)
            .map(|h| h.clamp(1, 720) * 3600)
            .unwrap_or(21600);
        policy["refresh_seconds"] = json!(refresh_secs);
    }
    if p.tun || tun_stage.is_some() {
        validate_tun_fields(p)?;
        if let Some(name) = &p.service {
            policy["services"] = json!({(name):"DIRECT"});
        }
        policy["gaming_apps"] = json!(p.game.iter().collect::<Vec<_>>());
    }
    let proxy_inbound = json!({"protocol":"http","tag":"http","listen":"127.0.0.1","port":17871});
    let tun_inbound = json!({"protocol":"tun","tag":"tun"});
    let mut backend = json!({"mode":"system_proxy"});
    let mut inbound = proxy_inbound.clone();
    if p.tun {
        inbound = tun_inbound.clone();
        let (dll, uplink) = tun_stage
            .as_ref()
            .map(|(dll, u)| (dll.clone(), *u))
            .unwrap_or_else(|| (dir.join("wintun.dll"), p.uplink));
        backend = wintun_backend(dir, &dll, uplink, uplink_candidates, &p.guard);
    }
    let awg = dir.join("awg.conf");
    if awg.is_file() {
        if !p.tun {
            return Err("AWG requires TUN".into());
        }
        backend["routes"] =
            vpn_host::network::awg_routes(&secret(&awg, 1 << 20)?.0, &dir.join("lease.json"))?;
        let file = dir.join("network.json");
        fs::write(
            &file,
            json!({"backend":backend,"awg_profile":awg,"settings":dir.join("settings.json")})
                .to_string(),
        )?;
        return Ok(file);
    }
    let freedom = json!([{"tag":"base","protocol":"freedom"}]);
    let core = dir.join("core.json");
    fs::write(
        &core,
        json!({"inbounds":[inbound],"outbounds":freedom}).to_string(),
    )?;
    let core_proxy = dir.join("core-proxy.json");
    fs::write(
        &core_proxy,
        json!({"inbounds":[proxy_inbound],"outbounds":freedom}).to_string(),
    )?;
    let core_tun = dir.join("core-tun.json");
    fs::write(
        &core_tun,
        json!({"inbounds":[tun_inbound],"outbounds":freedom}).to_string(),
    )?;
    let mut doc = json!({
        "backend": backend,
        "core_profile": core,
        "proxy_core_profile": core_proxy,
        "settings": dir.join("settings.json"),
        "health_url": "http://www.gstatic.com/generate_204",
        "remnawave": policy
    });
    if let Some((dll, uplink)) = tun_stage {
        doc["tun_core_profile"] = json!(core_tun);
        doc["tun_backend"] = wintun_backend(dir, &dll, uplink, uplink_candidates, &p.guard);
    }
    let file = dir.join("network.json");
    fs::write(&file, doc.to_string())?;
    Ok(file)
}

#[cfg_attr(not(test), allow(dead_code))]
fn config(dir: &Path, p: &Plan, remote: bool) -> Result<PathBuf> {
    stage_config(
        dir,
        p,
        remote,
        p.tun.then(|| (dir.join("wintun.dll"), p.uplink)),
        &[],
    )
}
fn bounded(file: &Path, max: u64) -> io::Result<Vec<u8>> {
    let mut v = vec![];
    fs::File::open(file)?.take(max + 1).read_to_end(&mut v)?;
    if v.len() as u64 > max {
        return Err(io::Error::other("size limit"));
    }
    Ok(v)
}
pub enum Input {
    File(PathBuf),
    Url(String),
    Standalone(String),
    Refresh(u64),
}
#[link(name = "winhttp")]
unsafe extern "system" {
    fn WinHttpOpen(
        psz_agent_w: *const u16,
        dw_access_type: u32,
        psz_proxy_w: *const u16,
        psz_proxy_bypass_w: *const u16,
        dw_flags: u32,
    ) -> *mut core::ffi::c_void;
    fn WinHttpSetTimeouts(
        h_internet: *mut core::ffi::c_void,
        n_resolve_timeout: i32,
        n_connect_timeout: i32,
        n_send_timeout: i32,
        n_receive_timeout: i32,
    ) -> i32;
    fn WinHttpConnect(
        h_session: *mut core::ffi::c_void,
        pswz_server_name: *const u16,
        n_server_port: u16,
        dw_reserved: u32,
    ) -> *mut core::ffi::c_void;
    fn WinHttpOpenRequest(
        h_connect: *mut core::ffi::c_void,
        pwsz_verb: *const u16,
        pwsz_object_name: *const u16,
        pwsz_version: *const u16,
        pwsz_referrer: *const u16,
        ppwsz_accept_types: *const *const u16,
        dw_flags: u32,
    ) -> *mut core::ffi::c_void;
    fn WinHttpSetOption(
        h_internet: *mut core::ffi::c_void,
        dw_option: u32,
        lp_buffer: *const core::ffi::c_void,
        dw_buffer_length: u32,
    ) -> i32;
    fn WinHttpSendRequest(
        h_request: *mut core::ffi::c_void,
        lpsz_headers: *const u16,
        dw_headers_length: u32,
        lp_optional: *const core::ffi::c_void,
        dw_optional_length: u32,
        dw_total_length: u32,
        dw_context: usize,
    ) -> i32;
    fn WinHttpReceiveResponse(
        h_request: *mut core::ffi::c_void,
        lp_reserved: *mut core::ffi::c_void,
    ) -> i32;
    fn WinHttpQueryHeaders(
        h_request: *mut core::ffi::c_void,
        dw_info_level: u32,
        pwsz_name: *const u16,
        lp_buffer: *mut core::ffi::c_void,
        lpdw_buffer_length: *mut u32,
        lpdw_index: *mut u32,
    ) -> i32;
    fn WinHttpReadData(
        h_request: *mut core::ffi::c_void,
        lp_buffer: *mut core::ffi::c_void,
        dw_number_of_bytes_to_read: u32,
        lpdw_number_of_bytes_read: *mut u32,
    ) -> i32;
    fn WinHttpCloseHandle(h_internet: *mut core::ffi::c_void) -> i32;
}

struct WinHttpGuard(*mut core::ffi::c_void);
impl Drop for WinHttpGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                WinHttpCloseHandle(self.0);
            }
        }
    }
}

pub(crate) fn format_winhttp_proxy(proxy: std::net::SocketAddr) -> String {
    format!("http={proxy};https={proxy}")
}

fn open_winhttp_session(
    agent: &str,
    proxy_addr: Option<std::net::SocketAddr>,
) -> Option<WinHttpGuard> {
    const WINHTTP_ACCESS_TYPE_NO_PROXY: u32 = 1;
    const WINHTTP_ACCESS_TYPE_NAMED_PROXY: u32 = 3;

    let agent_w = wide(agent);
    let handle = match proxy_addr {
        Some(proxy) => {
            if !proxy.ip().is_loopback() {
                return None;
            }
            let proxy_w = wide(format_winhttp_proxy(proxy));
            unsafe {
                WinHttpOpen(
                    agent_w.as_ptr(),
                    WINHTTP_ACCESS_TYPE_NAMED_PROXY,
                    proxy_w.as_ptr(),
                    std::ptr::null(),
                    0,
                )
            }
        }
        None => unsafe {
            WinHttpOpen(
                agent_w.as_ptr(),
                WINHTTP_ACCESS_TYPE_NO_PROXY,
                std::ptr::null(),
                std::ptr::null(),
                0,
            )
        },
    };
    (!handle.is_null()).then_some(WinHttpGuard(handle))
}

pub(crate) struct ProxyHttpResponse {
    pub status_code: u16,
    pub location: Option<String>,
    pub body: Vec<u8>,
}

pub(crate) fn fetch_https_via_proxy_blocking(
    url: &url::Url,
    proxy: std::net::SocketAddr,
    max_body: usize,
) -> Option<ProxyHttpResponse> {
    const WINHTTP_FLAG_SECURE: u32 = 0x0080_0000;
    const WINHTTP_OPTION_DISABLE_FEATURE: u32 = 63;
    const WINHTTP_DISABLE_REDIRECTS: u32 = 0x0000_0002;
    const WINHTTP_QUERY_STATUS_CODE: u32 = 19;
    const WINHTTP_QUERY_CUSTOM: u32 = 65535;
    const WINHTTP_QUERY_FLAG_NUMBER: u32 = 0x2000_0000;

    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || !proxy.ip().is_loopback()
    {
        return None;
    }
    let host = url.host_str()?.trim_matches(['[', ']']);
    if host.is_empty() {
        return None;
    }
    let port = url.port_or_known_default()?;
    let mut object_path = url.path().to_owned();
    if let Some(q) = url.query() {
        object_path.push('?');
        object_path.push_str(q);
    }

    let session = open_winhttp_session(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Yokaze/1.0",
        Some(proxy),
    )?;
    let host_w = wide(host);
    let verb_w = wide("GET");
    let path_w = wide(&object_path);
    let extra_hdr = wide("Accept-Encoding: identity\r\n");

    unsafe {
        let _ = WinHttpSetTimeouts(session.0, 3200, 3200, 3200, 3200);
        let connect = WinHttpGuard(WinHttpConnect(session.0, host_w.as_ptr(), port, 0));
        if connect.0.is_null() {
            return None;
        }
        let request = WinHttpGuard(WinHttpOpenRequest(
            connect.0,
            verb_w.as_ptr(),
            path_w.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            WINHTTP_FLAG_SECURE,
        ));
        if request.0.is_null() {
            return None;
        }
        let disable_flags: u32 = WINHTTP_DISABLE_REDIRECTS;
        let _ = WinHttpSetOption(
            request.0,
            WINHTTP_OPTION_DISABLE_FEATURE,
            (&raw const disable_flags).cast(),
            std::mem::size_of::<u32>() as u32,
        );
        let hdr_len = extra_hdr.len().saturating_sub(1) as u32;
        if WinHttpSendRequest(
            request.0,
            extra_hdr.as_ptr(),
            hdr_len,
            std::ptr::null(),
            0,
            0,
            0,
        ) == 0
        {
            return None;
        }
        if WinHttpReceiveResponse(request.0, null_mut()) == 0 {
            return None;
        }
        let mut raw_status: u32 = 0;
        let mut status_len = std::mem::size_of::<u32>() as u32;
        if WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            std::ptr::null(),
            (&raw mut raw_status).cast(),
            &mut status_len,
            null_mut(),
        ) == 0
        {
            return None;
        }
        let status_code = u16::try_from(raw_status).ok()?;
        if (300..400).contains(&status_code) {
            let header_name = wide("location");
            let mut buf = [0u16; 1024];
            let mut byte_len = (buf.len() * std::mem::size_of::<u16>()) as u32;
            let location = if WinHttpQueryHeaders(
                request.0,
                WINHTTP_QUERY_CUSTOM,
                header_name.as_ptr(),
                buf.as_mut_ptr().cast(),
                &mut byte_len,
                null_mut(),
            ) != 0
            {
                let u16_len = (byte_len as usize / 2).min(buf.len());
                let val = String::from_utf16_lossy(&buf[..u16_len]);
                let trimmed = val.trim_end_matches('\0').trim();
                (!trimmed.is_empty()).then(|| trimmed.to_owned())
            } else {
                None
            };
            return Some(ProxyHttpResponse {
                status_code,
                location,
                body: Vec::new(),
            });
        }
        if !(200..300).contains(&status_code) {
            return Some(ProxyHttpResponse {
                status_code,
                location: None,
                body: Vec::new(),
            });
        }
        let mut body = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let mut read_bytes: u32 = 0;
            if WinHttpReadData(
                request.0,
                chunk.as_mut_ptr().cast(),
                chunk.len() as u32,
                &mut read_bytes,
            ) == 0
            {
                return None;
            }
            if read_bytes == 0 {
                break;
            }
            let n = read_bytes as usize;
            if body.len().saturating_add(n) > max_body {
                return None;
            }
            body.extend_from_slice(&chunk[..n]);
        }
        Some(ProxyHttpResponse {
            status_code,
            location: None,
            body,
        })
    }
}

fn query_https_headers_once(
    url_str: &str,
    method: &str,
    agent: &str,
    hwid: Option<&str>,
    proxy_addr: Option<std::net::SocketAddr>,
) -> Option<(SubscriptionUserInfo, bool)> {
    const WINHTTP_FLAG_SECURE: u32 = 0x0080_0000;
    const WINHTTP_OPTION_DISABLE_FEATURE: u32 = 63;
    const WINHTTP_DISABLE_REDIRECTS: u32 = 0x0000_0002;
    const WINHTTP_QUERY_STATUS_CODE: u32 = 19;
    const WINHTTP_QUERY_CUSTOM: u32 = 65535;
    const WINHTTP_QUERY_FLAG_NUMBER: u32 = 0x2000_0000;

    let u = url::Url::parse(url_str.trim()).ok()?;
    if u.scheme() != "https" || !u.username().is_empty() || u.password().is_some() {
        return None;
    }
    let host = u.host_str()?.trim_matches(['[', ']']);
    if host.is_empty() {
        return None;
    }
    let port = u.port_or_known_default()?;
    let mut object_path = u.path().to_owned();
    if let Some(q) = u.query() {
        object_path.push('?');
        object_path.push_str(q);
    }

    let session = open_winhttp_session(agent, proxy_addr)?;
    let host_w = wide(host);
    let verb_w = wide(method);
    let path_w = wide(&object_path);
    let extra_hdr = hwid
        .filter(|s| {
            !s.trim().is_empty()
                && s.len() <= 256
                && s.is_ascii()
                && !s.contains('\r')
                && !s.contains('\n')
        })
        .map(|h| wide(format!("x-hwid: {h}\r\n")));

    unsafe {
        let _ = WinHttpSetTimeouts(session.0, 4000, 4000, 4000, 4000);
        let connect = WinHttpGuard(WinHttpConnect(session.0, host_w.as_ptr(), port, 0));
        if connect.0.is_null() {
            return None;
        }
        let request = WinHttpGuard(WinHttpOpenRequest(
            connect.0,
            verb_w.as_ptr(),
            path_w.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            WINHTTP_FLAG_SECURE,
        ));
        if request.0.is_null() {
            return None;
        }
        let disable_flags: u32 = WINHTTP_DISABLE_REDIRECTS;
        let _ = WinHttpSetOption(
            request.0,
            WINHTTP_OPTION_DISABLE_FEATURE,
            (&raw const disable_flags).cast(),
            std::mem::size_of::<u32>() as u32,
        );
        let (hdr_ptr, hdr_len) = match &extra_hdr {
            Some(w) => (w.as_ptr(), w.len().saturating_sub(1) as u32),
            None => (std::ptr::null(), 0),
        };
        if WinHttpSendRequest(request.0, hdr_ptr, hdr_len, std::ptr::null(), 0, 0, 0) == 0 {
            return None;
        }
        if WinHttpReceiveResponse(request.0, null_mut()) == 0 {
            return None;
        }
        let mut status_code: u32 = 0;
        let mut status_len = std::mem::size_of::<u32>() as u32;
        if WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            std::ptr::null(),
            (&raw mut status_code).cast(),
            &mut status_len,
            null_mut(),
        ) == 0
            || status_code != 200
        {
            return None;
        }
        let query_custom = |name: &str| -> Option<String> {
            let header_name = wide(name);
            let mut buf = [0u16; 2048];
            let mut byte_len = (buf.len() * std::mem::size_of::<u16>()) as u32;
            if WinHttpQueryHeaders(
                request.0,
                WINHTTP_QUERY_CUSTOM,
                header_name.as_ptr(),
                buf.as_mut_ptr().cast(),
                &mut byte_len,
                null_mut(),
            ) == 0
            {
                return None;
            }
            let u16_len = (byte_len as usize / 2).min(buf.len());
            let raw_val = String::from_utf16_lossy(&buf[..u16_len]);
            let trimmed = raw_val.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        };
        let userinfo = query_custom("subscription-userinfo");
        let profile_title = query_custom("profile-title");
        let content_disposition = query_custom("content-disposition");
        let update_interval = query_custom("profile-update-interval");
        let web_page_url = query_custom("profile-web-page-url");
        let support_url = query_custom("support-url");
        let announce = query_custom("announce");
        let announce_url = query_custom("announce-url");
        let has_explicit_title = profile_title.is_some();
        let meta = vpn_subscription::parse_subscription_headers(
            vpn_subscription::RawSubscriptionHeaders {
                userinfo: userinfo.as_deref(),
                profile_title: profile_title.as_deref(),
                content_disposition: content_disposition.as_deref(),
                update_interval: update_interval.as_deref(),
                web_page_url: web_page_url.as_deref(),
                support_url: support_url.as_deref(),
                announce: announce.as_deref(),
                announce_url: announce_url.as_deref(),
            },
            Some(now() / 1000),
        )?;
        Some((meta, has_explicit_title))
    }
}

fn query_https_userinfo_blocking(
    url_str: &str,
    user_agent: Option<&str>,
    hwid: Option<&str>,
    proxy_addr: Option<std::net::SocketAddr>,
) -> Option<SubscriptionUserInfo> {
    let agent = user_agent
        .filter(|s| {
            !s.trim().is_empty()
                && s.len() <= 256
                && s.is_ascii()
                && !s.contains('\r')
                && !s.contains('\n')
        })
        .unwrap_or("mihomo");
    let primary = query_https_headers_once(url_str, "GET", agent, hwid, proxy_addr);
    let (mut meta, has_explicit_title) = match primary {
        Some((m, explicit)) => (Some(m), explicit),
        None => (None, false),
    };
    let needs_happ = !agent.to_ascii_lowercase().starts_with("happ")
        && meta
            .as_ref()
            .is_none_or(|m| m.announce.is_none() || !has_explicit_title || m.support_url.is_none());
    if needs_happ
        && let Some((happ_meta, happ_explicit_title)) =
            query_https_headers_once(url_str, "HEAD", "Happ/2.0.0", hwid, proxy_addr)
    {
        match &mut meta {
            Some(existing) => {
                if !has_explicit_title && happ_explicit_title {
                    existing.title = happ_meta.title.clone();
                }
                existing.merge_missing(happ_meta);
            }
            None => meta = Some(happ_meta),
        }
    }
    meta
}

async fn save_https_userinfo_if_present(
    dir: &Path,
    url_str: &str,
    user_agent: Option<String>,
    hwid: Option<String>,
    proxy_addr: Option<std::net::SocketAddr>,
    overwrite: bool,
) {
    if !overwrite && dir.join("userinfo.json").is_file() {
        return;
    }
    let url_owned = url_str.to_owned();
    let fetched = tokio::task::spawn_blocking(move || {
        query_https_userinfo_blocking(
            &url_owned,
            user_agent.as_deref(),
            hwid.as_deref(),
            proxy_addr,
        )
    })
    .await
    .ok()
    .flatten();
    if let Some(info) = fetched
        && let Ok(payload) = serde_json::to_vec(&info)
    {
        let _ = fs::write(dir.join("userinfo.json"), payload);
    }
}

pub async fn import(input: Input, proxy_addr: Option<std::net::SocketAddr>) -> Result<Plan> {
    let is_refresh = matches!(input, Input::Refresh(_));
    let id = match &input {
        Input::Refresh(old) => *old,
        _ => now(),
    };
    let dir = path(id);
    if is_refresh {
        if !dir.is_dir() {
            return Err("missing profile".into());
        }
    } else {
        fs::create_dir_all(home())?;
        fs::create_dir(&dir)?;
    }
    let mut p = Plan {
        profile: id,
        ..Plan::default()
    };
    let load = async {
        let yaml = dir.join("profile.yaml");
        let mut standalone_https: Option<String> = None;
        let mut refresh_meta: Option<(Option<String>, Option<String>)> = None;
        let local = match input {
            Input::Standalone(url) => {
                if url.trim().starts_with("https://") {
                    standalone_https = Some(url.trim().to_owned());
                }
                Ok(vpn_host::network::standalone_vless(&url).await?)
            }
            Input::File(file) => Ok(bounded(&file, 1 << 20)?),
            Input::Url(s) if !s.trim().starts_with("https://") => Ok(s.into_bytes()),
            Input::Url(s) => Err(s),
            Input::Refresh(old) => {
                let doc = serde_json::from_slice::<serde_json::Value>(
                    &secret(&path(old).join("source.json"), 8192)?.0,
                )?;
                refresh_meta = Some((
                    doc.get("user_agent")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned),
                    doc.get("hwid").and_then(|v| v.as_str()).map(str::to_owned),
                ));
                Err(doc["url"].as_str().ok_or("missing URL")?.to_owned())
            }
        };
        match local {
            Ok(b) => {
                if b.len() > 1 << 20 {
                    return Err("size".into());
                }
                if vpn_host::network::awg_routes(&b, &dir.join("lease.json")).is_ok() {
                    fs::write(dir.join("awg.conf"), protect(&b, false)?)?;
                    p.tun = true;
                    return Ok(p);
                }
                let b = vpn_host::network::normalize_profile(&b).await?;
                vpn_subscription::preview(&b)?;
                fs::write(&yaml, protect(&b, false)?)?;
                if let Some(https_url) = standalone_https {
                    save_https_userinfo_if_present(&dir, &https_url, None, None, proxy_addr, true)
                        .await;
                }
            }
            Err(url) => {
                let u = url::Url::parse(url.trim())?;
                if u.scheme() != "https"
                    || !u.username().is_empty()
                    || u.password().is_some()
                    || u.as_str().len() > 8192
                {
                    return Err("invalid URL".into());
                }
                let file = dir.join("source.json");
                if !is_refresh {
                    fs::write(
                        &file,
                        protect(json!({"url":u.as_str()}).to_string().as_bytes(), false)?,
                    )?;
                }
                let network = NetworkLifecycle::from_file(&config(&dir, &p, true)?)?;
                network.refresh_subscription(&file).await?;
                let (ua, hwid) = refresh_meta.unwrap_or((None, None));
                save_https_userinfo_if_present(&dir, u.as_str(), ua, hwid, proxy_addr, false).await;
            }
        }
        let mut s = source(id)?;
        p.dns = s.import_dns().is_ok();
        Ok(p)
    }
    .await;
    if !is_refresh && load.is_err() {
        let _ = fs::remove_dir_all(dir);
    }
    load
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ServiceInfoView {
    pub installed: bool,
    pub auto: bool,
    pub stopped: bool,
    pub binary_outdated: bool,
}

fn parse_service_executable_path(raw: &Path) -> PathBuf {
    let s = raw.to_string_lossy();
    let trimmed = s.trim();
    if let Some(rest) = trimmed.strip_prefix('"')
        && let Some((inside, _)) = rest.split_once('"')
    {
        return PathBuf::from(inside);
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(idx) = lower.find(".exe") {
        return PathBuf::from(&trimmed[..idx + 4]);
    }
    raw.to_path_buf()
}

pub fn service_info() -> Option<ServiceInfoView> {
    let manager =
        ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).ok()?;
    let s = manager
        .open_service(
            "Yokaze",
            ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG,
        )
        .ok()?;
    let cfg = s.query_config().ok()?;
    let status = s.query_status().ok()?;
    let exe = parse_service_executable_path(&cfg.executable_path);
    Some(ServiceInfoView {
        installed: true,
        auto: cfg.start_type == ServiceStartType::AutoStart,
        stopped: status.current_state == ServiceState::Stopped,
        binary_outdated: !service_binary_matches(&exe),
    })
}
pub fn pid() -> Option<u32> {
    let manager =
        ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).ok()?;
    let s = manager
        .open_service("Yokaze", ServiceAccess::QUERY_STATUS)
        .ok()?
        .query_status()
        .ok()?;
    s.process_id
        .filter(|&pid| pid != 0 && s.current_state == ServiceState::Running)
}
fn wide(s: impl AsRef<std::ffi::OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdminContext {
    pub caller_sid: Option<String>,
    pub caller_home: Option<PathBuf>,
    pub caller_handoff: Option<PathBuf>,
}

pub fn validate_windows_sid(value: &str) -> std::result::Result<String, &'static str> {
    let tail = value
        .strip_prefix("S-1-")
        .ok_or("expected a canonical SID")?;
    if value.len() > 184 || tail.is_empty() {
        return Err("expected a canonical SID");
    }
    let mut parts = 0usize;
    for part in tail.split('-') {
        if part.is_empty() || !part.bytes().all(|c| c.is_ascii_digit()) {
            return Err("expected a canonical SID");
        }
        parts += 1;
    }
    if !(2..=16).contains(&parts) {
        return Err("expected a canonical SID");
    }
    Ok(value.to_owned())
}

pub fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.bytes().any(|b| matches!(b, b' ' | b'\t' | b'"')) {
        return arg.to_owned();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

pub fn build_elevate_parameters(
    action: &str,
    caller_sid: Option<&str>,
    caller_home: &Path,
    caller_handoff: Option<&Path>,
) -> Result<String> {
    if action.is_empty()
        || !action
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("invalid admin action".into());
    }
    let home_str = caller_home.to_str().ok_or("non-utf8 caller home")?;
    if home_str.chars().any(char::is_control) {
        return Err("invalid caller home".into());
    }
    let mut parts = vec![
        "--admin".to_owned(),
        quote_windows_arg(action),
        "--caller-home".to_owned(),
        quote_windows_arg(home_str),
    ];
    if let Some(sid) = caller_sid {
        let valid_sid = validate_windows_sid(sid).map_err(|_| "invalid caller sid")?;
        parts.push("--caller-sid".to_owned());
        parts.push(quote_windows_arg(&valid_sid));
    }
    if let Some(handoff) = caller_handoff {
        let handoff_str = handoff.to_str().ok_or("non-utf8 caller handoff")?;
        if handoff_str.chars().any(char::is_control) {
            return Err("invalid caller handoff".into());
        }
        parts.push("--caller-handoff".to_owned());
        parts.push(quote_windows_arg(handoff_str));
    }
    Ok(parts.join(" "))
}

fn is_reparse_point(path: &Path) -> io::Result<bool> {
    use std::os::windows::fs::MetadataExt;
    Ok(fs::symlink_metadata(path)?.file_attributes() & 0x400 != 0)
}

fn profile_path_in(base: &Path, id: u64) -> PathBuf {
    base.join(id.to_string())
}

fn admin_error_file_in(base: &Path) -> PathBuf {
    base.join("last-admin-code.txt")
}

fn resolve_caller_home(caller_home: Option<&Path>) -> Result<PathBuf> {
    let Some(path) = caller_home else {
        return Ok(home());
    };
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("invalid caller home".into());
    }
    if path.try_exists()? && is_reparse_point(path)? {
        return Err("reparse".into());
    }
    Ok(path.to_path_buf())
}

fn resolve_caller_handoff(caller_home: &Path, handoff: Option<&Path>) -> Result<Option<PathBuf>> {
    let Some(path) = handoff else {
        return Ok(None);
    };
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        || path.parent() != Some(caller_home)
    {
        return Err("invalid caller handoff".into());
    }
    if !path.try_exists()? {
        return Ok(None);
    }
    if is_reparse_point(path)? {
        return Err("reparse".into());
    }
    Ok(Some(path.to_path_buf()))
}

struct HandoffGuard(PathBuf);
impl Drop for HandoffGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn stage_uac_handoff(caller_home: &Path, caller_sid: &str, plan: &Plan) -> Result<HandoffGuard> {
    let valid_sid = validate_windows_sid(caller_sid).map_err(|_| "invalid caller sid")?;
    fs::create_dir_all(caller_home)?;
    let handoff = caller_home.join(format!("uac-handoff-{}-{}", std::process::id(), now()));
    let sddl = format!("D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FA;;;{valid_sid})");
    let mut sd = null_mut();
    // Restrict the machine-DPAPI handoff directory to SYSTEM, Administrators, and the caller.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide(&sddl).as_ptr(),
            1,
            &mut sd,
            null_mut(),
        ) == 0
        {
            return Err(io::Error::last_os_error().into());
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as _,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let created = CreateDirectoryW(wide(&handoff).as_ptr(), &sa);
        let err = io::Error::last_os_error();
        LocalFree(sd);
        if created == 0 {
            return Err(err.into());
        }
    }
    let guard = HandoffGuard(handoff.clone());
    if is_reparse_point(&handoff)? {
        return Err("reparse".into());
    }
    let src = profile_path_in(caller_home, plan.profile);
    let awg = src.join("awg.conf");
    if awg.is_file() {
        let plain = secret(&awg, 1 << 20)?.0;
        fs::write(handoff.join("awg.conf"), protect(&plain, true)?)?;
    } else {
        let yaml = src.join("profile.yaml");
        if yaml.is_file() {
            let plain = secret(&yaml, 1 << 20)?.0;
            fs::write(handoff.join("profile.yaml"), protect(&plain, true)?)?;
        }
    }
    let source_file = src.join("source.json");
    if source_file.is_file() {
        let plain = secret(&source_file, 8192)?.0;
        fs::write(handoff.join("source.json"), protect(&plain, true)?)?;
    }
    Ok(guard)
}

pub fn classify_admin_error(raw: &str) -> &'static str {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("uac_cancelled") || lower.contains("os error 1223") {
        "uac_cancelled"
    } else if lower.contains("recover first") {
        "recover_first"
    } else if lower.contains("service build mismatch") {
        "service_build_mismatch"
    } else if lower.contains("uplink") {
        "uplink_unavailable"
    } else if lower.contains("wintun") {
        "wintun_missing"
    } else if lower.contains("foreign installation") {
        "foreign_installation"
    } else if lower.contains("stop first") || lower.contains("did not stop") {
        "stop_first"
    } else if lower.contains("awg requires tun") {
        "awg_requires_tun"
    } else if lower.contains("invalid") || lower.contains("profile") || lower.contains("yaml") {
        "profile_invalid"
    } else if lower.contains("access is denied") || lower.contains("os error 5") {
        "access_denied"
    } else if lower.contains("start") || lower.contains("1053") || lower.contains("1067") {
        "service_start_failed"
    } else {
        "admin_failed"
    }
}

pub fn record_admin_error(ctx: &AdminContext, raw: &str) {
    let code = classify_admin_error(raw);
    let base = resolve_caller_home(ctx.caller_home.as_deref()).unwrap_or_else(|_| home());
    let _ = fs::create_dir_all(&base);
    let _ = fs::write(admin_error_file_in(&base), code);
}

fn choose_wintun_bytes(
    external: Option<Vec<u8>>,
    embedded: Option<&[u8]>,
    verified: impl Fn(&[u8]) -> bool,
) -> io::Result<Vec<u8>> {
    if let Some(bytes) = external.filter(|bytes| verified(bytes)) {
        return Ok(bytes);
    }
    if let Some(bytes) = embedded.filter(|bytes| verified(bytes)) {
        return Ok(bytes.to_vec());
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "official AMD64 wintun.dll not found or failed package verification",
    ))
}

fn wintun_bytes(gui: &Path) -> io::Result<Vec<u8>> {
    #[cfg(yokaze_embedded_wintun)]
    let embedded: Option<&[u8]> = Some(include_bytes!(concat!(env!("OUT_DIR"), "/wintun.dll")));
    #[cfg(not(yokaze_embedded_wintun))]
    let embedded = None;
    choose_wintun_bytes(
        bounded(&gui.with_file_name("wintun.dll"), 4 << 20).ok(),
        embedded,
        vpn_host::network::is_official_wintun_package,
    )
}

#[test]
fn wintun_package_selection_checks_sidecar_and_embedded_bytes() {
    let verified = |bytes: &[u8]| bytes.starts_with(b"amd64");
    let pick = |external: &[u8], embedded: &[u8]| {
        choose_wintun_bytes(Some(external.to_vec()), Some(embedded), verified)
    };
    assert_eq!(
        pick(b"amd64 sidecar", b"amd64 embedded").unwrap(),
        b"amd64 sidecar"
    );
    assert_eq!(
        pick(b"arm64 sidecar", b"amd64 embedded").unwrap(),
        b"amd64 embedded"
    );
    assert!(pick(b"arm64 sidecar", b"unverified").is_err());
    assert!(choose_wintun_bytes(None, None, verified).is_err());
}

fn installed_service_stamp_file() -> Option<PathBuf> {
    std::env::var_os("ProgramData").map(|p| {
        PathBuf::from(p)
            .join("Yokaze")
            .join("installed-service.sha256")
    })
}

fn expected_service_digest() -> Option<String> {
    let gui = std::env::current_exe().ok()?;
    let sidecar = gui.with_file_name("yokaze-service.exe");
    if !sidecar.is_file() {
        let cur = bounded(&gui, 128 << 20).ok()?;
        return Some(format!("{:x}", Sha256::digest(&cur)));
    }
    if let Some(expected) = option_env!("YOKAZE_SERVICE_SHA256") {
        return Some(expected.to_ascii_lowercase());
    }
    let bytes = bounded(&sidecar, 128 << 20).ok()?;
    Some(format!("{:x}", Sha256::digest(&bytes)))
}

fn service_binary_matches(exe: &Path) -> bool {
    let existing_digest = match bounded(exe, 128 << 20) {
        Ok(existing) => format!("{:x}", Sha256::digest(&existing)),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            let Some(stamp_path) = installed_service_stamp_file() else {
                return false;
            };
            let Ok(bytes) = bounded(&stamp_path, 256) else {
                return false;
            };
            let Ok(text) = std::str::from_utf8(&bytes) else {
                return false;
            };
            let trimmed = text.trim().to_ascii_lowercase();
            if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                return false;
            }
            trimmed
        }
        Err(_) => return false,
    };
    let Some(expected) = expected_service_digest() else {
        return true;
    };
    existing_digest == expected
}

pub fn elevate(action: &str) -> Result<()> {
    let caller_home = home();
    let err_file = admin_error_file_in(&caller_home);
    let _ = fs::remove_file(&err_file);
    let caller_sid = vpn_host::identity::ProcessIdentity::from_pid(std::process::id() as u64)
        .sid
        .and_then(|s| validate_windows_sid(&s).ok());
    let handoff_guard = if matches!(action, "install" | "start")
        && let Some(ref sid) = caller_sid
        && let Some(draft) = draft_ready_in(&caller_home)
    {
        match stage_uac_handoff(&caller_home, sid, &draft) {
            Ok(guard) => Some(guard),
            Err(err) if action == "install" => return Err(err),
            Err(_) => None,
        }
    } else {
        None
    };
    let params = build_elevate_parameters(
        action,
        caller_sid.as_deref(),
        &caller_home,
        handoff_guard.as_ref().map(|g| g.0.as_path()),
    )?;
    let exe = wide(std::env::current_exe()?);
    let args = wide(&params);
    let verb = wide("runas");
    let mut shell = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as _,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: verb.as_ptr(),
        lpFile: exe.as_ptr(),
        lpParameters: args.as_ptr(),
        ..Default::default()
    };
    // Strings outlive ShellExecuteEx. Only validated action/SID/path parameters cross UAC.
    unsafe {
        if ShellExecuteExW(&mut shell) == 0 {
            let err = io::Error::last_os_error();
            drop(handoff_guard);
            if err.raw_os_error() == Some(1223) {
                return Err("uac_cancelled".into());
            }
            return Err(err.into());
        }
        let mut code = 1;
        WaitForSingleObject(shell.hProcess, INFINITE);
        GetExitCodeProcess(shell.hProcess, &mut code);
        CloseHandle(shell.hProcess);
        drop(handoff_guard);
        if code != 0 {
            let detail = fs::read_to_string(&err_file)
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "admin_failed".into());
            return Err(detail.into());
        }
    }
    Ok(())
}

#[allow(dead_code)]
pub fn running_user_apps() -> Vec<String> {
    use std::collections::BTreeSet;
    use windows_sys::Win32::UI::WindowsAndMessaging::{EnumWindows, GetWindowThreadProcessId};

    unsafe extern "system" fn collect_window_pids(hwnd: HWND, lparam: isize) -> i32 {
        let mut pid = 0u32;
        unsafe {
            GetWindowThreadProcessId(hwnd, &mut pid);
            if pid != 0 {
                let set = &mut *(lparam as *mut BTreeSet<u32>);
                set.insert(pid);
            }
        }
        1
    }

    const IGNORED: &[&str] = &[
        "applicationframehost.exe",
        "backgroundtaskhost.exe",
        "conhost.exe",
        "crossdeviceresume.exe",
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
        "runtimebroker.exe",
        "searchapp.exe",
        "searchhost.exe",
        "securityhealthsystray.exe",
        "shellexperiencehost.exe",
        "shellhost.exe",
        "sihost.exe",
        "smartscreen.exe",
        "startmenuexperiencehost.exe",
        "svchost.exe",
        "systemsettings.exe",
        "tabtip.exe",
        "taskhostw.exe",
        "textinputhost.exe",
        "widgets.exe",
        "widgetservice.exe",
        "xboxpcappft.exe",
        "yokaze-cli.exe",
        "yokaze-service.exe",
        "yokaze.exe",
    ];

    let mut pids = BTreeSet::new();
    unsafe {
        let _ = EnumWindows(
            Some(collect_window_pids),
            (&mut pids as *mut BTreeSet<u32>) as isize,
        );
    }
    let my_sid = vpn_host::identity::ProcessIdentity::from_pid(std::process::id() as u64).sid;
    let mut by_lower = BTreeMap::<String, String>::new();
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
            || IGNORED.contains(&lower.as_str())
        {
            continue;
        }
        by_lower.entry(lower).or_insert_with(|| name.to_owned());
    }
    by_lower.into_values().collect()
}

fn is_foreign_vpn_or_virtual_adapter(alias: &str, desc: &str) -> bool {
    let check = |raw: &str| {
        let s = raw.to_ascii_lowercase();
        const BLOCKED: &[&str] = &[
            "wintun",
            "yokaze",
            "nexus",
            "wireguard",
            "amnezia",
            "tailscale",
            "radmin",
            "openvpn",
            "tap-windows",
            "tap-win",
            "zerotier",
            "hamachi",
            "mihomo",
            "clash",
            "meta tunnel",
            "sing-box",
            "singbox",
            "hiddify",
            "happ",
            "vethernet",
            "hyper-v",
            "virtualbox",
            "vmware",
            "tunnel",
            "vpn",
        ];
        BLOCKED.iter().any(|needle| s.contains(needle)) || s.trim() == "meta"
    };
    check(alias) || check(desc)
}

pub fn uplinks() -> Vec<(u32, String)> {
    use windows_sys::Win32::NetworkManagement::{IpHelper::*, Ndis::IfOperStatusUp};
    let mut table = null_mut();
    // Windows owns the counted rows until FreeMibTable.
    unsafe {
        if GetIfTable2(&mut table) != 0 {
            return vec![];
        }
        let rows = std::slice::from_raw_parts(
            (&raw const (*table).Table).cast::<MIB_IF_ROW2>(),
            (*table).NumEntries as usize,
        );
        let mut result: Vec<_> = rows
            .iter()
            .filter_map(|r| {
                if r.OperStatus != IfOperStatusUp
                    || !matches!(r.Type, 6 | 71)
                    || r.InterfaceAndOperStatusFlags._bitfield & 1 == 0
                {
                    return None;
                }
                let alias =
                    String::from_utf16_lossy(r.Alias.split(|&v| v == 0).next().unwrap_or_default());
                let desc = String::from_utf16_lossy(
                    r.Description.split(|&v| v == 0).next().unwrap_or_default(),
                );
                if is_foreign_vpn_or_virtual_adapter(&alias, &desc) {
                    return None;
                }
                Some((r.InterfaceIndex, alias))
            })
            .collect();
        FreeMibTable(table.cast());
        // Only physical adapters with an explicit default route are eligible.
        // Rank by the same combined route and interface metric, prefer IPv4.
        use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
        let mut costs = BTreeMap::new();
        for family in [AF_INET, AF_INET6] {
            let mut routes = null_mut();
            if GetIpForwardTable2(family, &mut routes) != 0 {
                continue;
            }
            let entries = std::slice::from_raw_parts(
                (&raw const (*routes).Table).cast::<std::mem::MaybeUninit<MIB_IPFORWARD_ROW2>>(),
                (*routes).NumEntries as usize,
            );
            for r in entries {
                let ptr = r.as_ptr();
                if (*ptr).DestinationPrefix.PrefixLength != 0 || (*ptr).ValidLifetime == 0 {
                    continue;
                }
                if family == AF_INET {
                    let bytes = (*ptr).NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes();
                    if bytes[0] == 198 && (bytes[1] & 0xfe) == 18 {
                        continue;
                    }
                }
                let if_index = (*ptr).InterfaceIndex;
                let route_metric = (*ptr).Metric;
                let mut iface = std::mem::MaybeUninit::<MIB_IPINTERFACE_ROW>::zeroed();
                let iface_ptr = iface.as_mut_ptr();
                (*iface_ptr).Family = family;
                (*iface_ptr).InterfaceIndex = if_index;
                if GetIpInterfaceEntry(iface_ptr) != 0 {
                    continue;
                }
                let cost = (
                    family != AF_INET,
                    route_metric.saturating_add((*iface.as_ptr()).Metric),
                    if_index,
                );
                costs
                    .entry(if_index)
                    .and_modify(|v: &mut (bool, u32, u32)| *v = (*v).min(cost))
                    .or_insert(cost);
            }
            FreeMibTable(routes.cast());
        }
        result.retain(|(index, _)| costs.contains_key(index));
        result.sort_by_key(|(index, _)| costs[index]);
        result
    }
}
fn protected() -> Result<PathBuf> {
    let mut buf = [0; 260];
    // Obtain Program Files from the shell, never from an inherited environment variable.
    if unsafe {
        SHGetFolderPathW(
            null_mut(),
            CSIDL_PROGRAM_FILES as i32,
            null_mut(),
            0,
            buf.as_mut_ptr(),
        )
    } != 0
    {
        return Err("program files".into());
    }
    let dir = PathBuf::from(String::from_utf16(
        buf.split(|&v| v == 0).next().unwrap_or_default(),
    )?)
    .join("Yokaze Alpha");
    if !dir.try_exists()? {
        let mut sd = null_mut();
        // No interval with a user-readable directory. Inherit this ACL to files and subfolders.
        unsafe {
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide("D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)").as_ptr(),
                1,
                &mut sd,
                null_mut(),
            ) == 0
            {
                return Err(io::Error::last_os_error().into());
            }
            let sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as _,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            };
            let created = CreateDirectoryW(wide(&dir).as_ptr(), &sa);
            let err = io::Error::last_os_error();
            LocalFree(sd);
            if created == 0 {
                return Err(err.into());
            }
        }
    }
    use std::os::windows::fs::MetadataExt;
    if fs::symlink_metadata(&dir)?.file_attributes() & 0x400 != 0 {
        return Err("reparse".into());
    }
    Ok(dir)
}
fn draft_ready_in(base: &Path) -> Option<Plan> {
    let p: Plan = serde_json::from_slice(&bounded(&base.join("draft.json"), 65536).ok()?).ok()?;
    if p.profile == 0 {
        return None;
    }
    let dir = profile_path_in(base, p.profile);
    (dir.join("profile.yaml").is_file() || dir.join("awg.conf").is_file()).then_some(p)
}

fn wintun_routes_match(backend: &serde_json::Value) -> bool {
    let addresses = backend["routes"]["addresses"].as_array();
    let dns = backend["routes"]["dns_ipv4"].as_array();
    addresses.is_some_and(|addrs| addrs.iter().any(|v| v.as_str() == Some(WINTUN_ADDRESS)))
        && dns.is_some_and(|ips| ips.iter().any(|v| v.as_str() == Some(WINTUN_DNS)))
}

fn network_wintun_routes_match(doc: &serde_json::Value, tun: bool, draft_awg: bool) -> bool {
    if draft_awg {
        return true;
    }
    if (tun || doc["backend"]["mode"].as_str() == Some("wintun"))
        && !wintun_routes_match(&doc["backend"])
    {
        return false;
    }
    if let Some(tun_backend) = doc.get("tun_backend").filter(|v| !v.is_null())
        && !wintun_routes_match(tun_backend)
    {
        return false;
    }
    true
}

fn installed_matches(old: &Path, p: &Plan, draft_awg: bool) -> bool {
    let network_doc = bounded(&old.join("network.json"), 65536)
        .ok()
        .map(|b| serde_json::from_slice::<serde_json::Value>(&b));
    if let Ok(bytes) = bounded(&old.join("plan.json"), 65536)
        && let Ok(installed) = serde_json::from_slice::<Plan>(&bytes)
    {
        if !installed.matches_service(p) {
            return false;
        }
        return match network_doc {
            Some(Ok(doc)) => network_wintun_routes_match(&doc, p.tun, draft_awg),
            Some(Err(_)) => false,
            None => true,
        };
    }
    let Some(Ok(doc)) = network_doc else {
        return false;
    };
    let installed_tun = doc["backend"]["mode"].as_str() == Some("wintun");
    let installed_awg = doc.get("awg_profile").is_some();
    if installed_tun != p.tun || installed_awg != draft_awg {
        return false;
    }
    if !network_wintun_routes_match(&doc, p.tun, draft_awg) {
        return false;
    }
    if !draft_awg {
        if doc["remnawave"]["import_dns"].as_bool() != Some(p.dns) {
            return false;
        }
        let installed_choices: BTreeMap<String, String> = bounded(&old.join("groups.json"), 65536)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        if installed_choices != p.choices {
            return false;
        }
    }
    if p.tun {
        if p.uplink != 0 && doc["backend"]["uplink_index"].as_u64() != Some(u64::from(p.uplink)) {
            return false;
        }
        if p.uplink == 0 && doc["backend"]["uplink_index"].as_u64().unwrap_or(0) == 0 {
            return false;
        }
        let installed_guard: Vec<PathBuf> =
            serde_json::from_value(doc["backend"]["guard_apps"].clone()).unwrap_or_default();
        let expected_guard: Vec<PathBuf> = p.guard.iter().cloned().collect();
        if installed_guard != expected_guard {
            return false;
        }
        if !draft_awg {
            let installed_game: Vec<PathBuf> =
                serde_json::from_value(doc["remnawave"]["gaming_apps"].clone()).unwrap_or_default();
            let expected_game: Vec<PathBuf> = p.game.iter().cloned().collect();
            if installed_game != expected_game {
                return false;
            }
            let installed_services: BTreeMap<String, String> =
                serde_json::from_value(doc["remnawave"]["services"].clone()).unwrap_or_default();
            let mut expected_services = BTreeMap::new();
            if let Some(name) = &p.service {
                expected_services.insert(name.clone(), "DIRECT".into());
            }
            if installed_services != expected_services {
                return false;
            }
        }
    }
    true
}

fn stop_and_wait(service: &Service) -> Result<()> {
    let state = service.query_status()?.current_state;
    if state == ServiceState::Stopped {
        return Ok(());
    }
    if state != ServiceState::StopPending {
        service.stop()?;
    }
    for _ in 0..100 {
        if service.query_status()?.current_state == ServiceState::Stopped {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(150));
    }
    Err("service did not stop".into())
}

pub fn admin(action: &str, ctx: &AdminContext) -> Result<()> {
    let caller_home = resolve_caller_home(ctx.caller_home.as_deref())?;
    let verified_handoff = resolve_caller_handoff(&caller_home, ctx.caller_handoff.as_deref())?;
    let mut handoff_cleanup = verified_handoff.clone().map(HandoffGuard);
    let root = protected()?;
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )?;
    let mut access = ServiceAccess::QUERY_STATUS
        | ServiceAccess::START
        | ServiceAccess::STOP
        | ServiceAccess::QUERY_CONFIG
        | ServiceAccess::CHANGE_CONFIG;
    if action == "uninstall" {
        access |= ServiceAccess::DELETE
    }
    let previous = match manager.open_service("Yokaze", access) {
        Ok(s) => Some(s),
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(1060) => None,
        Err(e) => return Err(e.into()),
    };
    let exe = root.join("yokaze-service.exe");
    let current = root.join("active");
    let mut start_override = None;
    let mut prev_dir = None;
    if let Some(s) = &previous {
        let cfg = s.query_config()?;
        let id = fs::read_to_string(&current)?.parse::<u64>()?;
        let old = root.join(id.to_string());
        prev_dir = Some(old.clone());
        if !cfg
            .executable_path
            .to_string_lossy()
            .starts_with(&format!("\"{}\"", exe.display()))
        {
            return Err("foreign installation".into());
        }
        if matches!(action, "auto" | "manual") {
            use windows_sys::Win32::System::Services::{
                ChangeServiceConfigW, SERVICE_AUTO_START, SERVICE_DEMAND_START, SERVICE_NO_CHANGE,
            };
            let mode = if action == "auto" {
                SERVICE_AUTO_START
            } else {
                SERVICE_DEMAND_START
            };
            // Only change startup type for the verified installation.
            unsafe {
                if ChangeServiceConfigW(
                    s.raw_handle().cast(),
                    SERVICE_NO_CHANGE,
                    mode,
                    SERVICE_NO_CHANGE,
                    std::ptr::null(),
                    std::ptr::null(),
                    null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                ) == 0
                {
                    return Err(io::Error::last_os_error().into());
                }
            }
            return Ok(());
        }
        if action == "stop" {
            stop_and_wait(s)?;
            return Ok(());
        }
        if action == "install" {
            stop_and_wait(s)?;
        } else if s.query_status()?.current_state != ServiceState::Stopped {
            return Err("stop first".into());
        }
        match action {
            "start" => {
                if old.join("lease.json").try_exists()? {
                    // Safely roll back any stale lease from a prior crash before upgrading/starting.
                    let _ = vpn_host::network::recover_network(&old.join("network.json"));
                    if old.join("lease.json").try_exists()? {
                        s.start::<&str>(&[])?;
                        return Ok(());
                    }
                }
                let binary_outdated = !service_binary_matches(&exe);
                let needs_apply = binary_outdated
                    || draft_ready_in(&caller_home).is_some_and(|p| {
                        let draft_awg = profile_path_in(&caller_home, p.profile)
                            .join("awg.conf")
                            .is_file();
                        !installed_matches(&old, &p, draft_awg)
                    });
                if !needs_apply {
                    s.start::<&str>(&[])?;
                    return Ok(());
                }
                // Preserve the existing SCM startup type when re-applying draft settings on start.
                start_override = Some(cfg.start_type);
            }
            "recover" => {
                return Ok(vpn_host::network::recover_network(
                    &old.join("network.json"),
                )?);
            }
            "guard" => {
                vpn_host::network::recover_persistent_guard()?;
                return Ok(());
            }
            _ => {}
        }
        if old.join("lease.json").try_exists()? {
            if action == "install" {
                let _ = vpn_host::network::recover_network(&old.join("network.json"));
            }
            if old.join("lease.json").try_exists()? {
                return Err("recover first".into());
            }
        }
        if action == "uninstall" {
            s.delete()?;
            if let Some(stamp) = installed_service_stamp_file() {
                let _ = fs::remove_file(stamp);
            }
            return Ok(());
        }
    }
    if !matches!(action, "install" | "start") {
        return Err("operation".into());
    }
    if action == "start" && previous.is_none() {
        return Err("operation".into());
    }
    let sid = match ctx.caller_sid.as_deref() {
        Some(raw) => validate_windows_sid(raw).map_err(|_| "invalid caller sid")?,
        None => vpn_host::identity::ProcessIdentity::from_pid(std::process::id() as u64)
            .sid
            .ok_or("sid")?,
    };
    let p: Plan = serde_json::from_slice(&bounded(&caller_home.join("draft.json"), 65536)?)?;
    let src = profile_path_in(&caller_home, p.profile);
    let id = now();
    let dir = root.join(id.to_string());
    fs::create_dir(&dir)?;
    let mut committed = false;
    let apply = || -> Result<()> {
        let read_staged_secret = |name: &str, max: usize| -> Result<Vec<u8>> {
            if let Some(ref handoff) = verified_handoff {
                let staged = handoff.join(name);
                if staged.is_file() {
                    if is_reparse_point(&staged)? {
                        return Err("reparse".into());
                    }
                    return Ok(secret(&staged, max)?.0);
                }
            }
            Ok(secret(&src.join(name), max)?.0)
        };
        let awg = src.join("awg.conf");
        if awg.is_file() {
            fs::write(
                dir.join("awg.conf"),
                protect(&read_staged_secret("awg.conf", 1 << 20)?, true)?,
            )?;
        } else {
            let yaml = read_staged_secret("profile.yaml", 1 << 20)?;
            vpn_subscription::preview(&yaml)?;
            let mut s = RoutingSource::from_bytes(&yaml)?;
            s.require_supported_transports()?;
            let valid_choices = s
                .compiled_outbounds()?
                .groups
                .retain_valid_selections(&p.choices);
            if p.dns {
                s.import_dns()?;
            }
            fs::write(dir.join("profile.yaml"), protect(&yaml, true)?)?;
            fs::write(dir.join("groups.json"), serde_json::to_vec(&valid_choices)?)?;
        }
        let remote = src.join("source.json").try_exists()?;
        if remote {
            let data = read_staged_secret("source.json", 8192)?;
            let doc: serde_json::Value = serde_json::from_slice(&data)?;
            let url = url::Url::parse(doc["url"].as_str().ok_or("source")?)?;
            if url.scheme() != "https" {
                return Err("scheme".into());
            }
            fs::write(
                dir.join("source.json"),
                protect(json!({"url":url.as_str()}).to_string().as_bytes(), true)?,
            )?;
        }
        if let Some(meta) = read_userinfo(&src)
            && let Ok(payload) = serde_json::to_vec(&meta)
        {
            let _ = fs::write(dir.join("userinfo.json"), payload);
        }
        // Clean up the temporary UAC handoff directory as soon as secrets have been read.
        drop(handoff_cleanup.take());
        let gui = std::env::current_exe()?;
        let active_uplinks = uplinks();
        let tun_uplink = if p.uplink == 0 {
            match active_uplinks.first().map(|(i, _)| *i) {
                Some(first) => Some(first),
                None if p.tun => return Err("uplink".into()),
                None => None,
            }
        } else if active_uplinks.iter().any(|(i, _)| *i == p.uplink) {
            Some(p.uplink)
        } else if p.tun {
            return Err("uplink".into());
        } else {
            active_uplinks.first().map(|(i, _)| *i)
        };
        let tun_stage = if p.tun {
            let dll = dir.join("wintun.dll");
            fs::write(&dll, wintun_bytes(&gui)?)?;
            vpn_host::network::verify_wintun(&dll)?;
            tun_uplink.map(|u| (dll, u))
        } else if !awg.is_file() {
            if let Some(u) = tun_uplink {
                let dll = dir.join("wintun.dll");
                let staged = wintun_bytes(&gui).ok().and_then(|bytes| {
                    fs::write(&dll, bytes).ok()?;
                    vpn_host::network::verify_wintun(&dll).ok()?;
                    Some((dll.clone(), u))
                });
                if staged.is_none() {
                    let _ = fs::remove_file(&dll);
                }
                staged
            } else {
                None
            }
        } else {
            None
        };
        let uplink_candidates: Vec<u32> = active_uplinks.iter().map(|(i, _)| *i).collect();
        let network = stage_config(&dir, &p, remote, tun_stage, &uplink_candidates)?;
        stage_initial_settings(&dir, prev_dir.as_deref(), &p, awg.is_file())?;
        NetworkLifecycle::from_file(&network)?;
        fs::write(dir.join("plan.json"), serde_json::to_vec(&p)?)?;
        let sidecar = gui.with_file_name("yokaze-service.exe");
        let use_embedded_service = !sidecar.is_file();
        let binary = if use_embedded_service {
            bounded(&gui, 128 << 20)?
        } else {
            bounded(&sidecar, 128 << 20)?
        };
        let digest = format!("{:x}", Sha256::digest(&binary));
        if !use_embedded_service
            && let Some(expected) = option_env!("YOKAZE_SERVICE_SHA256")
            && digest != expected
        {
            return Err("service build mismatch".into());
        }
        let same_binary = bounded(&exe, 128 << 20)
            .ok()
            .is_some_and(|existing| format!("{:x}", Sha256::digest(&existing)) == digest);
        if !same_binary {
            let tmp = dir.join("verified.exe");
            fs::write(&tmp, &binary)?;
            let mut last_err = None;
            for _ in 0..20 {
                match fs::rename(&tmp, &exe) {
                    Ok(()) => {
                        last_err = None;
                        break;
                    }
                    Err(err) => {
                        last_err = Some(err);
                        std::thread::sleep(std::time::Duration::from_millis(100));
                    }
                }
            }
            if let Some(err) = last_err {
                return Err(err.into());
            }
        }
        let start_type = start_override.unwrap_or(if p.auto {
            ServiceStartType::AutoStart
        } else {
            ServiceStartType::OnDemand
        });
        let mut launch_arguments: Vec<std::ffi::OsString> = Vec::new();
        if use_embedded_service {
            launch_arguments.push("--service".into());
        }
        launch_arguments.extend([
            "--network-config".into(),
            network.into_os_string(),
            "--control-sid".into(),
            sid.into(),
        ]);
        let info = ServiceInfo {
            name: "Yokaze".into(),
            display_name: "Yokaze".into(),
            service_type: ServiceType::OWN_PROCESS,
            start_type,
            error_control: ServiceErrorControl::Normal,
            executable_path: exe.clone(),
            launch_arguments,
            dependencies: vec![],
            account_name: None,
            account_password: None,
        };
        let service = if let Some(s) = previous {
            s.change_config(&info)?;
            s
        } else {
            manager.create_service(&info, access)?
        };
        committed = true;
        fs::write(&current, id.to_string())?;
        if let Some(stamp) = installed_service_stamp_file() {
            if let Some(parent) = stamp.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = fs::write(stamp, &digest);
        }
        service.start::<&str>(&[])?;
        Ok(())
    };
    let result = apply();
    if result.is_err() && !committed {
        let _ = fs::remove_dir_all(&dir);
    }
    result
}

fn is_uuid_at(bytes: &[u8]) -> bool {
    if bytes.len() < 36 {
        return false;
    }
    for (i, &b) in bytes[..36].iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn scrub_uuids_and_user_paths(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut uuid_scrubbed = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 36 <= bytes.len()
            && is_uuid_at(&bytes[i..])
            && (i == 0 || !bytes[i - 1].is_ascii_hexdigit())
            && (i + 36 == bytes.len() || !bytes[i + 36].is_ascii_hexdigit())
        {
            uuid_scrubbed.push_str("[REDACTED_UUID]");
            i += 36;
        } else {
            let ch = input[i..].chars().next().unwrap();
            uuid_scrubbed.push(ch);
            i += ch.len_utf8();
        }
    }

    // Redact Windows user profile directory names (`Users\<name>\` or `Users/<name>/`).
    let mut out = String::with_capacity(uuid_scrubbed.len());
    let lower = uuid_scrubbed.to_ascii_lowercase();
    let mut cursor = 0usize;
    while cursor < uuid_scrubbed.len() {
        let rem_lower = &lower[cursor..];
        let hit_bs = rem_lower.find(":\\users\\");
        let hit_fs = rem_lower.find(":/users/");
        let next_hit = match (hit_bs, hit_fs) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        let Some(rel) = next_hit else {
            out.push_str(&uuid_scrubbed[cursor..]);
            break;
        };
        let prefix_end = cursor + rel + 8; // includes `:\Users\`
        out.push_str(&uuid_scrubbed[cursor..prefix_end]);
        let after_user = &uuid_scrubbed[prefix_end..];
        if let Some(sep_idx) = after_user.find(['\\', '/', ' ', '"', '\'']) {
            out.push_str("[REDACTED_USER]");
            cursor = prefix_end + sep_idx;
        } else {
            out.push_str("[REDACTED_USER]");
            break;
        }
    }
    out
}

pub fn redact_diagnostic_line(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let lower = trimmed.to_ascii_lowercase();
    if [
        "proxies:",
        "proxy-groups:",
        "privatekey",
        "presharedkey",
        "[interface]",
        "[peer]",
        "\"inbounds\"",
        "\"outbounds\"",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
    {
        return "[REDACTED_CONFIG_LINE]".to_owned();
    }

    let pre_scrubbed = scrub_uuids_and_user_paths(trimmed);
    let mut out = String::with_capacity(pre_scrubbed.len().min(360));
    let mut redact_next = false;

    for raw_tok in pre_scrubbed.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        if redact_next {
            out.push_str("[REDACTED]");
            redact_next = false;
            continue;
        }
        let clean = raw_tok.trim_matches(|c: char| {
            matches!(
                c,
                '"' | '\'' | ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}'
            )
        });
        let lower_tok = clean.to_ascii_lowercase();

        if matches!(
            lower_tok.as_str(),
            "bearer" | "authorization:" | "token:" | "password:" | "secret:" | "x-hwid:"
        ) {
            out.push_str(clean);
            redact_next = true;
            continue;
        }

        if lower_tok.contains("://") {
            out.push_str("[REDACTED_URL]");
        } else if lower_tok.starts_with("s-1-5-21-") {
            out.push_str("[REDACTED_SID]");
        } else if let Some((k, v)) = clean.split_once('=')
            && [
                "token",
                "key",
                "privatekey",
                "publickey",
                "presharedkey",
                "psk",
                "pbk",
                "sid",
                "shortid",
                "password",
                "passwd",
                "secret",
                "auth",
                "cookie",
                "hwid",
                "x-hwid",
                "uuid",
            ]
            .iter()
            .any(|s| k.trim().eq_ignore_ascii_case(s))
        {
            out.push_str(k.trim());
            if v.contains("[REDACTED_UUID") {
                out.push_str("=[REDACTED_UUID]");
            } else {
                out.push_str("=[REDACTED]");
            }
        } else if [
            "token=",
            "key=",
            "secret=",
            "password=",
            "pbk=",
            "psk=",
            "auth=",
            "cookie=",
            "hwid=",
        ]
        .iter()
        .any(|m| lower_tok.contains(m))
        {
            out.push_str("[REDACTED]");
        } else if !clean.contains('[')
            && !clean.contains('\\')
            && !clean.contains('/')
            && !clean.contains('=')
            && clean.len() >= 28
            && clean.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_' | b'.')
            })
        {
            // Scrub standalone base64/JWT/hex keys & tokens (>= 28 chars).
            out.push_str("[REDACTED_KEY]");
        } else {
            out.push_str(raw_tok);
        }

        if out.len() >= 360 {
            out.push_str("...");
            break;
        }
    }
    out
}

pub fn redact_log_tail(raw: &str, max_lines: usize) -> Vec<String> {
    let lines: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let skip = lines.len().saturating_sub(max_lines);
    lines[skip..]
        .iter()
        .map(|line| redact_diagnostic_line(line))
        .filter(|line| !line.is_empty())
        .collect()
}

fn read_tail_text(path: &Path, max_bytes: u64) -> Option<String> {
    let mut file = fs::File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    if len > max_bytes {
        let _ = file.seek(SeekFrom::End(-(max_bytes as i64)));
    }
    let mut buf = Vec::with_capacity(len.min(max_bytes) as usize);
    file.take(max_bytes).read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf);
    if len > max_bytes {
        // Drop partial leading line if we seeked into the middle of the file.
        Some(match text.split_once('\n') {
            Some((_, rest)) => rest.to_owned(),
            None => text.as_ref().to_owned(),
        })
    } else {
        Some(text.into_owned())
    }
}

fn current_exe_sha256_prefix() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|exe| bounded(&exe, 128 << 20).ok())
        .map(|bytes| {
            let full = format!("{:x}", Sha256::digest(&bytes));
            full[..16].to_owned()
        })
        .unwrap_or_else(|| "unavailable".to_owned())
}

const RUN_REG_SUBKEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
const RUN_REG_VALUE: &str = "yokaze";

pub fn gui_autostart_command(exe: &Path) -> String {
    format!("\"{}\" --minimized", exe.display())
}

pub fn gui_autostart_enabled() -> bool {
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, REG_SZ, RegCloseKey, RegOpenKeyExW,
        RegQueryValueExW,
    };

    let subkey: Vec<u16> = RUN_REG_SUBKEY.encode_utf16().chain(Some(0)).collect();
    let value: Vec<u16> = RUN_REG_VALUE.encode_utf16().chain(Some(0)).collect();
    let mut hkey: HKEY = std::ptr::null_mut();
    unsafe {
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut hkey,
        ) != ERROR_SUCCESS
        {
            return false;
        }
        let mut kind: u32 = 0;
        let mut size: u32 = 0;
        let status = RegQueryValueExW(
            hkey,
            value.as_ptr(),
            std::ptr::null_mut(),
            &mut kind,
            std::ptr::null_mut(),
            &mut size,
        );
        let _ = RegCloseKey(hkey);
        status == ERROR_SUCCESS && kind == REG_SZ && size > 2
    }
}

pub fn set_gui_autostart(enabled: bool) -> io::Result<()> {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE, REG_SZ, RegCloseKey, RegDeleteValueW,
        RegOpenKeyExW, RegSetValueExW,
    };

    let subkey: Vec<u16> = RUN_REG_SUBKEY.encode_utf16().chain(Some(0)).collect();
    let value: Vec<u16> = RUN_REG_VALUE.encode_utf16().chain(Some(0)).collect();
    let mut hkey: HKEY = std::ptr::null_mut();
    unsafe {
        let open_rc = RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            KEY_SET_VALUE,
            &mut hkey,
        );
        if open_rc != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(open_rc as i32));
        }
        let result = if enabled {
            let exe = std::env::current_exe()?;
            let cmd = gui_autostart_command(&exe);
            let wide: Vec<u16> = cmd.encode_utf16().chain(Some(0)).collect();
            let rc = RegSetValueExW(
                hkey,
                value.as_ptr(),
                0,
                REG_SZ,
                wide.as_ptr().cast(),
                (wide.len() * std::mem::size_of::<u16>()) as u32,
            );
            if rc == ERROR_SUCCESS {
                Ok(())
            } else {
                Err(io::Error::from_raw_os_error(rc as i32))
            }
        } else {
            let rc = RegDeleteValueW(hkey, value.as_ptr());
            if rc == ERROR_SUCCESS || rc == ERROR_FILE_NOT_FOUND {
                Ok(())
            } else {
                Err(io::Error::from_raw_os_error(rc as i32))
            }
        };
        let _ = RegCloseKey(hkey);
        result
    }
}

fn program_data_yokaze_dir() -> PathBuf {
    std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("C:\\ProgramData"))
        .join("Yokaze")
}

fn inspect_lease_summary(lease_path: &Path) -> String {
    match lease_path.try_exists() {
        Ok(true) => match vpn_host::network::journal::inspect(lease_path) {
            Ok(status) => serde_json::to_string(&status)
                .unwrap_or_else(|_| "present (serialize error)".to_owned()),
            Err(_) => "present (unreadable or invalid journal)".to_owned(),
        },
        Ok(false) => "absent".to_owned(),
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
            "protected (admin/service ACL)".to_owned()
        }
        Err(_) => "unknown".to_owned(),
    }
}

fn packet_drop_report(metrics: &vpn_ipc::Metrics) -> String {
    let mut report = String::new();
    if let Some(tun) = &metrics.tun_drops {
        if let (Some(input), Some(budget)) = (tun.inbound, tun.udp_budget) {
            report.push_str(&format!(
                "current_tun: inbound_drops={input} udp_budget={budget}\n"
            ));
        }
        report.push_str(&format!(
            "current_tun: udp_queue_drops={} udp_oversize={} outbound_drops={}\n",
            tun.udp_channel_dropped_packets,
            tun.udp_oversize_datagrams,
            tun.outbound_dropped_packets
        ));
    }
    if let Some(wg) = &metrics.wg_udp {
        report.push_str(&format!(
            "wireguard_since_service_start: udp_rx_full={} udp_tx_full={}\n",
            wg.rx_full, wg.tx_full
        ));
    }
    report
}

pub fn build_diagnostics_report(
    status: Option<&vpn_ipc::ControlStatus>,
    scm: Option<&ServiceInfoView>,
) -> String {
    let unix_secs = now() / 1000;
    let iso_ts = format_utc_timestamp(unix_secs);
    let exe_prefix = current_exe_sha256_prefix();
    let local_plan = plan();
    let details = status.and_then(|s| s.details.as_deref());

    let mut report = String::with_capacity(4096);
    report.push_str("=== Yokaze Redacted Diagnostics Report ===\n");
    report.push_str(&format!("timestamp: {iso_ts} ({unix_secs})\n"));
    report.push_str(&format!("version: {}\n", env!("CARGO_PKG_VERSION")));
    report.push_str(&format!("exe_sha256_prefix: {exe_prefix}\n"));

    match scm {
        Some(info) => {
            let state = if info.stopped { "stopped" } else { "running" };
            let startup = if info.auto { "auto" } else { "manual" };
            report.push_str(&format!(
                "scm: installed={} state={state} startup={startup} binary_outdated={}\n",
                info.installed, info.binary_outdated
            ));
        }
        None => {
            report.push_str("scm: not_installed_or_unavailable\n");
        }
    }

    match status {
        Some(s) => {
            let backend = details.map_or("unknown", |d| d.backend.as_str());
            let full_tun = details.is_some_and(|d| d.full_tun);
            let route_mode = details
                .map(|d| format!("{:?}", d.route_mode))
                .unwrap_or_else(|| "unknown".to_owned());
            let last_error = details
                .and_then(|d| d.last_error.as_deref())
                .map(redact_diagnostic_line)
                .unwrap_or_else(|| "none".to_owned());
            if let Some(d) = details {
                report.push_str(&packet_drop_report(&d.metrics));
            }
            report.push_str("ipc_status: online\n");
            report.push_str(&format!("network_state: {:?}\n", s.network));
            report.push_str(&format!("protection_state: {:?}\n", s.protection));
            report.push_str(&format!("rollback_pending: {}\n", s.rollback_pending));
            report.push_str(&format!(
                "uplink_index: {}\n",
                s.uplink_index
                    .map_or_else(|| "none".to_owned(), |u| u.to_string())
            ));
            report.push_str(&format!("backend_mode: {backend} (full_tun={full_tun})\n"));
            report.push_str(&format!("route_mode: {route_mode}\n"));
            if let Some(pmtu) = details.and_then(|d| d.effective_pmtu) {
                report.push_str(&format!("effective_pmtu: {pmtu}\n"));
            }
            if let Some(routes) = details.and_then(|d| d.offload_routes) {
                report.push_str(&format!("offload_routes: {routes}\n"));
            }
            if let Some(switches) = details.and_then(|d| d.failover_switches) {
                report.push_str(&format!("failover_switches: {switches}\n"));
            }
            report.push_str(&format!("last_error: {last_error}\n"));
        }
        None => {
            let draft_backend = if local_plan.tun {
                "wintun (draft)"
            } else {
                "system_proxy (draft)"
            };
            let draft_route = if local_plan.full_mode {
                "Global (draft)"
            } else {
                "Rule (draft)"
            };
            report.push_str("ipc_status: offline\n");
            report.push_str(&format!("backend_mode: {draft_backend}\n"));
            report.push_str(&format!("route_mode: {draft_route}\n"));
            report.push_str("last_error: none\n");
        }
    }

    let draft_lease = if local_plan.profile != 0 {
        inspect_lease_summary(&path(local_plan.profile).join("lease.json"))
    } else {
        "no_draft_profile".to_owned()
    };
    let proxy_lease_present = home().join("proxy-lease.json").is_file();
    report.push_str(&format!("draft_lease_json: {draft_lease}\n"));
    report.push_str(&format!(
        "proxy_lease_json_present: {proxy_lease_present}\n"
    ));

    if let Some(d) = details
        && !d.events.is_empty()
    {
        report.push_str("\n--- Recent IPC Events ---\n");
        let skip = d.events.len().saturating_sub(20);
        for ev in &d.events[skip..] {
            let reason = ev
                .reason
                .as_deref()
                .map(redact_diagnostic_line)
                .unwrap_or_else(|| "-".to_owned());
            report.push_str(&format!(
                "ts={} op={:?} net={:?} ok={} rollback={} reason={reason}\n",
                ev.unix_seconds, ev.operation, ev.network, ev.success, ev.rollback_pending
            ));
        }
    }

    if let Some(d) = details
        && !d.flow_failures.is_empty()
    {
        report.push_str("\n--- Recent Flow Failures (redacted) ---\n");
        let skip = d.flow_failures.len().saturating_sub(32);
        for ff in &d.flow_failures[skip..] {
            let proto = if ff.tcp { "tcp" } else { "udp" };
            let stage = {
                let s = redact_diagnostic_line(&ff.stage);
                if s.is_empty() { "-".to_owned() } else { s }
            };
            let reason = {
                let r = redact_diagnostic_line(&ff.reason);
                if r.is_empty() { "-".to_owned() } else { r }
            };
            let outbound = ff
                .outbound
                .as_deref()
                .map(redact_diagnostic_line)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "-".to_owned());
            let port = ff.port.map_or_else(|| "-".to_owned(), |p| p.to_string());
            report.push_str(&format!(
                "ts={} proto={proto} stage={stage} reason={reason} outbound={outbound} port={port}\n",
                ff.unix_seconds
            ));
        }
    }

    let pdata = program_data_yokaze_dir();
    let svc_log_path = pdata.join("service.log");
    report.push_str("\n--- service.log (last 60 lines, redacted) ---\n");
    if let Some(raw_log) = read_tail_text(&svc_log_path, 256 * 1024) {
        let lines = redact_log_tail(&raw_log, 60);
        if lines.is_empty() {
            report.push_str("(empty)\n");
        } else {
            for line in lines {
                report.push_str(&line);
                report.push('\n');
            }
        }
    } else {
        report.push_str("(not present)\n");
    }

    let crash_path = pdata.join("last-crash.txt");
    report.push_str("\n--- last-crash.txt (tail, redacted) ---\n");
    if let Some(raw_crash) = read_tail_text(&crash_path, 64 * 1024) {
        let lines = redact_log_tail(&raw_crash, 25);
        if lines.is_empty() {
            report.push_str("(empty)\n");
        } else {
            for line in lines {
                report.push_str(&line);
                report.push('\n');
            }
        }
    } else {
        report.push_str("(not present)\n");
    }

    report
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "yokaze-setup-test-{}-{}-{}",
                name,
                std::process::id(),
                now()
            ));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn carry_settings_preserves_mode_across_imports_and_switches() {
        let prev = Plan {
            profile: 100,
            dns: true,
            tun: true,
            uplink: 11,
            auto: true,
            guard: Some(PathBuf::from("C:\\app.exe")),
            game: Some(PathBuf::from("C:\\game.exe")),
            service: Some("ExampleSvc".into()),
            choices: BTreeMap::from([("g".into(), "a".into())]),
            ..Default::default()
        };
        let mut next = Plan {
            profile: 200,
            dns: false,
            tun: false,
            ..Default::default()
        };
        next.carry_settings_from(&prev);
        assert!(next.tun);
        assert!(next.auto);
        assert_eq!(next.uplink, 11);
        assert_eq!(next.guard, prev.guard);
        assert_eq!(next.game, prev.game);
        assert_eq!(next.service, prev.service);
        assert_eq!(next.choices, prev.choices);
        assert_eq!(next.profile, 200);
        assert!(!next.dns);

        let proxy_prev = Plan {
            profile: 100,
            tun: false,
            ..Default::default()
        };
        let mut awg_next = Plan {
            profile: 300,
            tun: true,
            ..Default::default()
        };
        awg_next.carry_settings_from(&proxy_prev);
        assert!(awg_next.tun);
    }

    #[test]
    fn save_in_writes_draft_atomically_and_matches_service_tracks_rules_and_mode() {
        let dir = TempDir::new("atomic-draft");
        let mut plan = Plan {
            profile: 55,
            dns: true,
            tun: false,
            full_mode: true,
            choices: BTreeMap::from([("YouTube".into(), "DE-01".into())]),
            service_routes: BTreeMap::from([("twitch".into(), "DIRECT".into())]),
            custom_services: vec![CustomService {
                id: "custom_example_org".into(),
                name: "example.org".into(),
                domains: vec!["example.org".into()],
            }],
            app_rules: vec![vpn_ipc::AppRule {
                app: "steam.exe".into(),
                target: "DIRECT".into(),
            }],
            ..Default::default()
        };
        save_in(&dir.0, &plan).unwrap();
        let loaded: Plan =
            serde_json::from_slice(&fs::read(dir.0.join("draft.json")).unwrap()).unwrap();
        assert_eq!(loaded, plan);
        assert!(
            !dir.0
                .join(format!("draft.json.tmp.{}", std::process::id()))
                .exists()
        );

        let mut modified = plan.clone();
        modified
            .service_routes
            .insert("discord".into(), "NL-01".into());
        assert!(!plan.matches_service(&modified));

        let mut modified_app = plan.clone();
        modified_app.app_rules.clear();
        assert!(!plan.matches_service(&modified_app));

        let mut modified_mode = plan.clone();
        modified_mode.full_mode = false;
        assert!(!plan.matches_service(&modified_mode));

        // stage_initial_settings seeds route_mode, domain_rules, app_rules and carries auto_connect.
        let prev_dir = TempDir::new("prev-svc");
        fs::write(
            prev_dir.0.join("settings.json"),
            r#"{"profile":"default","gaming":true,"auto_connect":true}"#,
        )
        .unwrap();
        let next_dir = TempDir::new("next-svc");
        plan.full_mode = true;
        stage_initial_settings(&next_dir.0, Some(&prev_dir.0), &plan, false).unwrap();
        let seeded: serde_json::Value =
            serde_json::from_slice(&fs::read(next_dir.0.join("settings.json")).unwrap()).unwrap();
        assert_eq!(seeded["auto_connect"], json!(true));
        assert_eq!(seeded["gaming"], json!(true));
        assert_eq!(seeded["route_mode"], json!(vpn_ipc::RouteMode::Global));
        assert_eq!(seeded["app_rules"].as_array().unwrap().len(), 1);
        assert!(!seeded["domain_rules"].as_array().unwrap().is_empty());
    }

    #[test]
    fn installed_matches_detects_legacy_tun_vs_proxy_mismatch() {
        let dir = TempDir::new("legacy");
        let tun_plan = Plan {
            profile: 1,
            dns: false,
            tun: true,
            uplink: 11,
            choices: BTreeMap::from([("yokaze".into(), "NL".into())]),
            ..Default::default()
        };
        config(&dir.0, &tun_plan, false).unwrap();
        fs::write(
            dir.0.join("groups.json"),
            serde_json::to_vec(&tun_plan.choices).unwrap(),
        )
        .unwrap();

        assert!(installed_matches(&dir.0, &tun_plan, false));

        let mut proxy_plan = tun_plan.clone();
        proxy_plan.tun = false;
        assert!(!installed_matches(&dir.0, &proxy_plan, false));

        let mut other_uplink = tun_plan.clone();
        other_uplink.uplink = 12;
        assert!(!installed_matches(&dir.0, &other_uplink, false));
    }

    #[test]
    fn installed_matches_uses_plan_json_and_ignores_tun_fields_in_proxy_mode() {
        let dir = TempDir::new("plan");
        let proxy_plan = Plan {
            profile: 42,
            dns: false,
            tun: false,
            uplink: 11,
            choices: BTreeMap::from([("yokaze".into(), "NL".into())]),
            ..Default::default()
        };
        fs::write(
            dir.0.join("plan.json"),
            serde_json::to_vec(&proxy_plan).unwrap(),
        )
        .unwrap();

        let mut different_uplink = proxy_plan.clone();
        different_uplink.uplink = 99;
        assert!(installed_matches(&dir.0, &different_uplink, false));

        let mut switched_to_tun = proxy_plan.clone();
        switched_to_tun.tun = true;
        assert!(!installed_matches(&dir.0, &switched_to_tun, false));

        let mut different_profile = proxy_plan.clone();
        different_profile.profile = 43;
        assert!(!installed_matches(&dir.0, &different_profile, false));
    }

    #[test]
    #[allow(unexpected_cfgs)]
    fn stage_config_writes_dual_backends_and_disables_persistent_kill_switch_by_default() {
        let dir = TempDir::new("dual");
        let guard_exe = PathBuf::from("C:\\Program Files\\Example\\app.exe");
        let proxy_plan = Plan {
            profile: 77,
            dns: true,
            tun: false,
            uplink: 15,
            guard: Some(guard_exe.clone()),
            ..Default::default()
        };
        let dll = dir.0.join("wintun.dll");
        let net_path = stage_config(
            &dir.0,
            &proxy_plan,
            false,
            Some((dll, 15)),
            &[11, 15, 22, 11],
        )
        .unwrap();
        let doc: serde_json::Value = serde_json::from_slice(&fs::read(&net_path).unwrap()).unwrap();

        assert_eq!(doc["backend"]["mode"].as_str(), Some("system_proxy"));
        assert_eq!(
            doc["proxy_core_profile"].as_str(),
            Some(dir.0.join("core-proxy.json").to_string_lossy().as_ref())
        );
        assert_eq!(
            doc["tun_core_profile"].as_str(),
            Some(dir.0.join("core-tun.json").to_string_lossy().as_ref())
        );
        assert_eq!(doc["tun_backend"]["mode"].as_str(), Some("wintun"));
        assert_eq!(doc["tun_backend"]["uplink_index"].as_u64(), Some(15));
        assert_eq!(doc["tun_backend"]["uplink_candidates"], json!([11, 22]));
        assert_eq!(
            doc["tun_backend"]["kill_switch"].as_bool(),
            Some(cfg!(feature = "experimental-persistent-guard"))
        );
        assert_eq!(doc["tun_backend"]["guard_apps"], json!([guard_exe.clone()]));
        assert!(dir.0.join("core-proxy.json").is_file());
        assert!(dir.0.join("core-tun.json").is_file());

        let tun_dir = TempDir::new("tun-ks");
        let tun_plan = Plan {
            profile: 78,
            tun: true,
            uplink: 21,
            guard: Some(guard_exe),
            ..Default::default()
        };
        let tun_net = config(&tun_dir.0, &tun_plan, false).unwrap();
        let tun_doc: serde_json::Value =
            serde_json::from_slice(&fs::read(&tun_net).unwrap()).unwrap();
        assert_eq!(
            tun_doc["backend"]["kill_switch"].as_bool(),
            Some(cfg!(feature = "experimental-persistent-guard"))
        );
        assert_eq!(
            tun_doc["backend"]["routes"]["addresses"],
            json!([WINTUN_ADDRESS, WINTUN_IPV6_ADDRESS])
        );
        assert_eq!(
            tun_doc["backend"]["routes"]["dns_ipv4"],
            json!([WINTUN_DNS])
        );
        assert_eq!(
            doc["tun_backend"]["routes"]["addresses"],
            json!([WINTUN_ADDRESS, WINTUN_IPV6_ADDRESS])
        );
        assert_eq!(
            doc["tun_backend"]["routes"]["dns_ipv4"],
            json!([WINTUN_DNS])
        );
    }

    #[test]
    fn installed_matches_triggers_restage_for_legacy_198_18_subnet() {
        let dir = TempDir::new("legacy-198-18");
        let tun_plan = Plan {
            profile: 88,
            dns: true,
            tun: true,
            uplink: 12,
            ..Default::default()
        };
        config(&dir.0, &tun_plan, false).unwrap();
        fs::write(
            dir.0.join("plan.json"),
            serde_json::to_vec(&tun_plan).unwrap(),
        )
        .unwrap();
        assert!(installed_matches(&dir.0, &tun_plan, false));

        // Simulate an older staged network.json using the conflicting 198.18.0.x Fake-IP subnet.
        let mut stale: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.0.join("network.json")).unwrap()).unwrap();
        stale["backend"]["routes"]["addresses"] = json!(["198.18.0.2/30", "fd32:4::2/126"]);
        stale["backend"]["routes"]["dns_ipv4"] = json!(["198.18.0.1"]);
        fs::write(dir.0.join("network.json"), stale.to_string()).unwrap();

        assert!(!installed_matches(&dir.0, &tun_plan, false));
        let _ = fs::remove_file(dir.0.join("plan.json"));
        assert!(!installed_matches(&dir.0, &tun_plan, false));
    }

    #[test]
    fn classify_admin_error_redacts_paths_and_maps_known_codes() {
        assert_eq!(classify_admin_error("uac_cancelled"), "uac_cancelled");
        assert_eq!(classify_admin_error("os error 1223"), "uac_cancelled");
        assert_eq!(classify_admin_error("recover first"), "recover_first");
        assert_eq!(
            classify_admin_error("service build mismatch"),
            "service_build_mismatch"
        );
        assert_eq!(
            classify_admin_error("C:\\Users\\secret\\wintun.dll failed"),
            "wintun_missing"
        );
        assert_eq!(classify_admin_error("uplink"), "uplink_unavailable");
        assert_eq!(
            classify_admin_error("invalid Wintun uplink configuration"),
            "uplink_unavailable"
        );
        assert_eq!(
            classify_admin_error("something unexpected at C:\\secret"),
            "admin_failed"
        );
    }

    #[test]
    fn profile_summary_formats_multi_protocol_counts_in_ru_and_en() {
        let s = ProfileSummary {
            is_https: true,
            is_awg_file: false,
            proxies: 9,
            vless: 6,
            xhttp: 2,
            trojan: 1,
            awg: 1,
            other_supported: 1,
            groups: 12,
            rule_providers: 26,
            rules: 131,
            dns: true,
            fake_ip: true,
            ..Default::default()
        };
        assert_eq!(s.kind_label(), "HTTPS");
        assert_eq!(
            s.format_meta(false),
            "9 узлов (VLESS/XHTTP · Trojan · AWG · Другие)  ·  12 групп  ·  131 правило  ·  26 списков  ·  Fake-IP DNS"
        );
        assert_eq!(
            s.format_meta(true),
            "9 nodes (VLESS/XHTTP · Trojan · AWG · Multi)  ·  12 groups  ·  131 rules  ·  26 lists  ·  Fake-IP DNS"
        );

        let awg = ProfileSummary {
            is_awg_file: true,
            proxies: 1,
            awg: 1,
            ..Default::default()
        };
        assert_eq!(awg.kind_label(), "AmneziaWG");
        assert_eq!(awg.format_meta(true), "AmneziaWG tunnel · Full TUN");
    }

    #[test]
    fn subscription_userinfo_parses_headers_and_formats_quota_and_expiry() {
        let parsed = parse_subscription_userinfo(
            "upload=2147483648; download=11166914970; total=107374182400; expire=1799971200",
        )
        .expect("valid subscription-userinfo header");
        assert_eq!(parsed.upload, 2_147_483_648);
        assert_eq!(parsed.download, 11_166_914_970);
        assert_eq!(parsed.total, 107_374_182_400);
        assert_eq!(parsed.expire, Some(1_799_971_200));

        let summary = ProfileSummary {
            is_https: true,
            upload: Some(parsed.upload),
            download: Some(parsed.download),
            total: Some(parsed.total),
            expire: parsed.expire,
            ..Default::default()
        };
        assert_eq!(
            summary.format_quota_expiry(false).as_deref(),
            Some("12.4 / 100 GiB · до 2027-01-15")
        );
        assert_eq!(
            summary.format_quota_expiry(true).as_deref(),
            Some("12.4 / 100 GiB · until 2027-01-15")
        );

        // Zero expiry means unlimited/no expiration; case-insensitive & extra keys are tolerated.
        let unlimited_exp = parse_subscription_userinfo(
            "Upload = 0 ; Download = 536870912 ; Total = 0 ; Expire = 0 ; extra = ignored",
        )
        .unwrap();
        assert_eq!(unlimited_exp.expire, None);
        assert_eq!(unlimited_exp.download, 536_870_912);

        // Disk round-trip of userinfo.json contains plain numbers only.
        let dir = TempDir::new("userinfo");
        fs::write(
            dir.0.join("userinfo.json"),
            serde_json::to_vec(&parsed).unwrap(),
        )
        .unwrap();
        let loaded = read_userinfo(&dir.0).expect("read userinfo.json");
        assert_eq!(loaded, parsed);

        assert!(parse_subscription_userinfo("").is_none());
        assert!(parse_subscription_userinfo("not-a-valid-header").is_none());

        // Panel metadata without traffic counters still loads and drives stage_config refresh_seconds.
        let meta_only = SubscriptionUserInfo {
            title: Some("Yomodori".into()),
            update_interval_hours: Some(12),
            announce: Some("Узлы обновлены".into()),
            ..Default::default()
        };
        let meta_dir = TempDir::new("panel-meta");
        fs::write(
            meta_dir.0.join("userinfo.json"),
            serde_json::to_vec(&meta_only).unwrap(),
        )
        .unwrap();
        assert_eq!(read_userinfo(&meta_dir.0), Some(meta_only));
        let staged = stage_config(&meta_dir.0, &Plan::default(), true, None, &[]).unwrap();
        let staged_doc: serde_json::Value =
            serde_json::from_slice(&fs::read(&staged).unwrap()).unwrap();
        assert_eq!(staged_doc["remnawave"]["refresh_seconds"], json!(43200));
    }

    #[test]
    fn stage_config_serializes_deduplicated_uplink_candidates_for_tun_and_proxy() {
        let dir = TempDir::new("uplink-candidates");
        let tun_plan = Plan {
            profile: 91,
            dns: true,
            tun: true,
            uplink: 14,
            ..Default::default()
        };
        let dll = dir.0.join("wintun.dll");
        let net_path = stage_config(
            &dir.0,
            &tun_plan,
            false,
            Some((dll, 14)),
            &[0, 14, 7, 19, 7, 14, 23],
        )
        .unwrap();
        let doc: serde_json::Value = serde_json::from_slice(&fs::read(&net_path).unwrap()).unwrap();
        assert_eq!(doc["backend"]["uplink_index"], json!(14));
        assert_eq!(doc["backend"]["uplink_candidates"], json!([7, 19, 23]));
        assert_eq!(doc["tun_backend"]["uplink_index"], json!(14));
        assert_eq!(doc["tun_backend"]["uplink_candidates"], json!([7, 19, 23]));

        // Auto-uplink (`uplink: 0`) must use the resolved `tun_stage` uplink on `backend` as well.
        let auto_plan = Plan {
            profile: 91,
            dns: true,
            tun: true,
            uplink: 0,
            ..Default::default()
        };
        let auto_path = stage_config(
            &dir.0,
            &auto_plan,
            false,
            Some((dir.0.join("wintun.dll"), 14)),
            &[14, 7],
        )
        .unwrap();
        let auto_doc: serde_json::Value =
            serde_json::from_slice(&fs::read(&auto_path).unwrap()).unwrap();
        assert_eq!(auto_doc["backend"]["uplink_index"], json!(14));
        assert_eq!(auto_doc["backend"]["uplink_candidates"], json!([7]));
        assert_eq!(auto_doc["tun_backend"]["uplink_index"], json!(14));
    }

    #[test]
    fn packet_report_omits_missing_scopes_and_keeps_real_zeroes() {
        let mut metrics = vpn_ipc::Metrics::default();
        assert!(packet_drop_report(&metrics).is_empty());
        metrics.wg_udp = Some(vpn_ipc::WireguardDrops {
            rx_full: 0,
            tx_full: 7,
        });
        let report = packet_drop_report(&metrics);
        assert!(report.contains("udp_rx_full=0 udp_tx_full=7"));
        assert!(!report.contains("current_tun"));
        metrics.tun_drops = Some(vpn_ipc::TunDrops {
            inbound: Some(0),
            udp_budget: Some(2),
            udp_channel_dropped_packets: 4,
            udp_oversize_datagrams: 5,
            outbound_dropped_packets: 6,
        });
        assert!(
            packet_drop_report(&metrics)
                .contains("udp_queue_drops=4 udp_oversize=5 outbound_drops=6")
        );
    }

    #[test]
    fn diagnostics_redaction_scrubs_urls_uuids_keys_and_caps_tail() {
        let mut lines = Vec::new();
        for idx in 0..75 {
            lines.push(format!("ts=17000000{idx:02} stage=connect ok idx={idx}"));
        }
        lines.push(
            "fetch https://sub.secret-provider.example/api/v1/sub?token=TopSecretToken999 failed"
                .into(),
        );
        lines.push(
            "node vless://550e8400-e29b-41d4-a716-446655440000@198.51.100.7:443?pbk=cGFzc3dvcmRfc2VjcmV0X2tleV8xMjM0NTY3ODkwMTI=#NL"
                .into(),
        );
        lines.push(
            "peer uuid=550e8400-e29b-41d4-a716-446655440000 token=mySecret123 path=C:\\Users\\alice\\AppData\\Local\\yokaze"
                .into(),
        );
        lines.push("PrivateKey = YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE=".into());
        lines.push(
            "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.signature".into(),
        );

        let joined = lines.join("\n");
        let tail = redact_log_tail(&joined, 60);
        assert_eq!(tail.len(), 60);
        let combined = tail.join("\n");

        assert!(!combined.contains("secret-provider.example"));
        assert!(!combined.contains("TopSecretToken999"));
        assert!(!combined.contains("550e8400-e29b-41d4-a716-446655440000"));
        assert!(!combined.contains("cGFzc3dvcmRfc2VjcmV0X2tleV8xMjM0NTY3ODkwMTI"));
        assert!(!combined.contains("YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE"));
        assert!(!combined.contains("mySecret123"));
        assert!(!combined.contains("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"));
        assert!(!combined.contains("\\alice\\"));
        assert!(combined.contains("[REDACTED_URL]"));
        assert!(combined.contains("[REDACTED_UUID]"));
        assert!(combined.contains("[REDACTED_USER]"));
        assert!(combined.contains("[REDACTED_CONFIG_LINE]"));
    }

    #[test]
    fn validate_windows_sid_accepts_canonical_and_rejects_malformed_or_sddl_injection() {
        assert_eq!(
            validate_windows_sid("S-1-5-21-3623811015-3361044348-30300820-1013").as_deref(),
            Ok("S-1-5-21-3623811015-3361044348-30300820-1013")
        );
        assert_eq!(validate_windows_sid("S-1-5-18").as_deref(), Ok("S-1-5-18"));
        for bad in [
            "",
            "S-1-",
            "S-1-5",
            "S-2-5-18",
            "S-1-5-21--1001",
            "S-1-5-21-abc",
            "S-1-5-21-1001)(A;;FA;;;WD",
            "BA",
        ] {
            assert!(validate_windows_sid(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn elevate_parameters_quote_paths_with_spaces_quotes_and_trailing_backslashes() {
        assert_eq!(quote_windows_arg("install"), "install");
        assert_eq!(quote_windows_arg(""), "\"\"");
        assert_eq!(
            quote_windows_arg(r"C:\Users\Alice Smith\AppData\Local\yokaze"),
            r#""C:\Users\Alice Smith\AppData\Local\yokaze""#
        );
        assert_eq!(
            quote_windows_arg(r"C:\Users\Alice Smith\"),
            r#""C:\Users\Alice Smith\\""#
        );
        assert_eq!(quote_windows_arg(r#"a\"b"#), r#""a\\\"b""#);

        let home = PathBuf::from(r"C:\Users\Alice Smith\AppData\Local\yokaze");
        let handoff = home.join("uac-handoff-42-99");
        let params = build_elevate_parameters(
            "install",
            Some("S-1-5-21-11-22-33-1001"),
            &home,
            Some(&handoff),
        )
        .unwrap();
        assert_eq!(
            params,
            r#"--admin install --caller-home "C:\Users\Alice Smith\AppData\Local\yokaze" --caller-sid S-1-5-21-11-22-33-1001 --caller-handoff "C:\Users\Alice Smith\AppData\Local\yokaze\uac-handoff-42-99""#
        );
        assert!(build_elevate_parameters("install;calc", None, &home, None).is_err());
        assert!(build_elevate_parameters("install", Some("not-a-sid"), &home, None).is_err());
    }

    #[test]
    fn resolve_caller_paths_reject_traversal_and_enforce_direct_handoff_child() {
        let dir = TempDir::new("uac-caller");
        let child = dir.0.join("uac-handoff-1-2");
        fs::create_dir(&child).unwrap();

        assert_eq!(resolve_caller_home(Some(&dir.0)).unwrap(), dir.0);
        assert!(resolve_caller_home(Some(Path::new("relative\\yokaze"))).is_err());
        assert!(resolve_caller_home(Some(&dir.0.join("..").join("other"))).is_err());

        assert_eq!(
            resolve_caller_handoff(&dir.0, Some(&child)).unwrap(),
            Some(child.clone())
        );
        assert!(resolve_caller_handoff(&dir.0, Some(&std::env::temp_dir())).is_err());
        assert!(resolve_caller_handoff(&dir.0, Some(&dir.0.join("sub").join("nested"))).is_err());
    }

    #[test]
    fn winhttp_proxy_formats_ipv4_and_ipv6_loopback_endpoints() {
        let v4: std::net::SocketAddr = "127.0.0.1:17871".parse().unwrap();
        assert_eq!(
            format_winhttp_proxy(v4),
            "http=127.0.0.1:17871;https=127.0.0.1:17871"
        );
        let v6: std::net::SocketAddr = "[::1]:17871".parse().unwrap();
        assert_eq!(
            format_winhttp_proxy(v6),
            "http=[::1]:17871;https=[::1]:17871"
        );
    }

    #[test]
    fn gui_autostart_command_quotes_exe_with_spaces_and_minimized_flag() {
        let exe = Path::new(r"C:\Program Files\yokaze\yokaze.exe");
        assert_eq!(
            gui_autostart_command(exe),
            r#""C:\Program Files\yokaze\yokaze.exe" --minimized"#
        );
    }

    #[test]
    fn diagnostics_report_includes_redacted_flow_failures_only_when_populated() {
        let make_status = |flow_failures: Vec<vpn_ipc::FlowFailure>| vpn_ipc::ControlStatus {
            details: Some(Box::new(vpn_ipc::Details {
                awg_experiments: None,
                events: Vec::new(),
                flow_failures,
                session: 42,
                connected_seconds: Some(12),
                backend: "wintun".into(),
                full_tun: true,
                gaming: false,
                gaming_path: "direct_inside_tun".into(),
                supports_gaming: false,
                has_selector: true,
                auto_connect: false,
                persistent_settings: true,
                subscription: "idle".into(),
                last_refresh_unix: None,
                refresh_pending_reconnect: false,
                can_switch_mode: true,
                route_mode: vpn_ipc::RouteMode::Rule,
                last_error: None,
                import_dns: true,
                route_explanation: None,
                app_rules: Vec::new(),
                kernel_offload_routes: 0,
                effective_pmtu: None,
                offload_routes: None,
                failover_switches: None,
                metrics: vpn_ipc::Metrics::default(),
                connections: Vec::new(),
                members: Vec::new(),
                more: false,
            })),
            network: vpn_ipc::NetworkState::Connected,
            profile: "default".into(),
            profiles: vec!["default".into()],
            outbound: Some("NL-1".into()),
            rollback_pending: false,
            uplink_index: Some(7),
            proxy_address: None,
            protection: vpn_ipc::ProtectionState::Dynamic,
            persistent_guard_lab: None,
        };

        let empty_report = build_diagnostics_report(Some(&make_status(Vec::new())), None);
        assert!(!empty_report.contains("Recent Flow Failures"));

        let populated = make_status(vec![
            vpn_ipc::FlowFailure {
                unix_seconds: 1_700_000_001,
                tcp: true,
                stage: "dial".into(),
                reason: "timeout".into(),
                outbound: Some("NL-1".into()),
                port: Some(443),
            },
            vpn_ipc::FlowFailure {
                unix_seconds: 1_700_000_002,
                tcp: false,
                stage: "udp_assoc".into(),
                reason: "https://secret.example/token=abc".into(),
                outbound: None,
                port: None,
            },
        ]);
        let report = build_diagnostics_report(Some(&populated), None);
        assert!(report.contains("--- Recent Flow Failures (redacted) ---"));
        assert!(report.contains(
            "ts=1700000001 proto=tcp stage=dial reason=timeout outbound=NL-1 port=443\n"
        ));
        assert!(report.contains(
            "ts=1700000002 proto=udp stage=udp_assoc reason=[REDACTED_URL] outbound=- port=-\n"
        ));
        assert!(!report.contains("secret.example"));
    }

    #[test]
    fn diagnostics_report_includes_live_core_telemetry_only_when_some() {
        let mut status = vpn_ipc::ControlStatus {
            details: Some(Box::new(vpn_ipc::Details {
                awg_experiments: None,
                events: Vec::new(),
                flow_failures: Vec::new(),
                session: 43,
                connected_seconds: Some(30),
                backend: "wintun".into(),
                full_tun: true,
                gaming: false,
                gaming_path: "direct_inside_tun".into(),
                supports_gaming: false,
                has_selector: true,
                auto_connect: false,
                persistent_settings: true,
                subscription: "idle".into(),
                last_refresh_unix: None,
                refresh_pending_reconnect: false,
                can_switch_mode: true,
                route_mode: vpn_ipc::RouteMode::Rule,
                last_error: None,
                import_dns: true,
                route_explanation: None,
                app_rules: Vec::new(),
                kernel_offload_routes: 0,
                effective_pmtu: None,
                offload_routes: None,
                failover_switches: None,
                metrics: vpn_ipc::Metrics::default(),
                connections: Vec::new(),
                members: Vec::new(),
                more: false,
            })),
            network: vpn_ipc::NetworkState::Connected,
            profile: "default".into(),
            profiles: vec!["default".into()],
            outbound: Some("NL-1".into()),
            rollback_pending: false,
            uplink_index: Some(7),
            proxy_address: None,
            protection: vpn_ipc::ProtectionState::Dynamic,
            persistent_guard_lab: None,
        };

        let absent = build_diagnostics_report(Some(&status), None);
        assert!(!absent.contains("effective_pmtu:"));
        assert!(!absent.contains("offload_routes:"));
        assert!(!absent.contains("failover_switches:"));

        let details = status.details.as_deref_mut().unwrap();
        details.effective_pmtu = Some(9000);
        details.offload_routes = Some(17);
        details.failover_switches = Some(2);

        let present = build_diagnostics_report(Some(&status), None);
        assert!(present.contains("effective_pmtu: 9000\n"));
        assert!(present.contains("offload_routes: 17\n"));
        assert!(present.contains("failover_switches: 2\n"));
    }
}
