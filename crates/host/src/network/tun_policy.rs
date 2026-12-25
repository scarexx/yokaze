use std::{
    collections::{BTreeMap, VecDeque},
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    path::PathBuf,
    sync::{Arc, Mutex},
};

use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::Digest;
use tokio::sync::Semaphore;
use vpn_subscription::groups::RoutingSource;
use vpn_vless::SocketProtector;
use xray_config::CoreConfig;
use xray_core_rs::{TunFlowRouter, TunRouteAction, TunRouteInput};
use xray_routing::Network;

use super::owners::{
    Attribution, lookup_tcp_cached, lookup_tcp_fast_hit, lookup_udp_cached, lookup_udp_fast_hit,
};
use crate::{
    identity::ProcessIdentity,
    policy::{Egress, FlowPolicy, LivePolicy},
    providers::ProviderManager,
};

const DIRECT: &str = "yokaze-direct";
const NODE_PREFIX: &str = "yokaze-node:";
const DNS_TAG_PREFIX: &str = "yokaze-dns:";
/// Matches `xray_config`'s per-configuration `dns.servers` limit (`MAX_DNS_SERVERS`).
const MAX_XRAY_DNS_SERVERS: usize = 32;
const FLOW_META_CAPACITY: usize = 4096;
const FLOW_META_PINNED_CAPACITY: usize = 8192;

fn is_non_routable_destination(ip: IpAddr, has_domain: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_link_local()
                || (!has_domain && v4.octets()[0] == 0)
        }
        IpAddr::V6(v6) => {
            v6.is_multicast()
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                || (!has_domain && v6.is_unspecified())
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct FlowMeta {
    pub process: Option<String>,
    pub rule_line: Option<usize>,
    pub rule: Option<String>,
    pub target: Option<String>,
}

#[derive(Clone, Debug)]
struct FlowMetaEntry {
    tcp: bool,
    dest_lower: String,
    port: u16,
    recorded_unix_ms: u64,
    meta: FlowMeta,
}

#[derive(Default)]
pub(crate) struct FlowMetaStore {
    entries: Mutex<VecDeque<FlowMetaEntry>>,
    pinned: Mutex<std::collections::HashMap<u64, FlowMeta>>,
}

impl FlowMetaStore {
    pub(crate) fn record(&self, tcp: bool, dest: &str, port: u16, mut meta: FlowMeta) {
        let dest_lower = normalize_dest(dest);
        if dest_lower.is_empty() {
            return;
        }
        meta.process = sanitize_process_name(meta.process.as_deref());
        meta.rule = sanitize_label(meta.rule.as_deref(), 256);
        meta.target = sanitize_label(meta.target.as_deref(), 256);
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        while entries.len() >= FLOW_META_CAPACITY {
            entries.pop_front();
        }
        entries.push_back(FlowMetaEntry {
            tcp,
            dest_lower,
            port,
            recorded_unix_ms: now_unix_ms(),
            meta,
        });
    }

    pub(crate) fn lookup(&self, tcp: bool, dest: &str, port: u16) -> Option<FlowMeta> {
        let key = normalize_dest(dest);
        if key.is_empty() {
            return None;
        }
        let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        entries
            .iter()
            .rev()
            .find(|entry| entry.tcp == tcp && entry.port == port && entry.dest_lower == key)
            .map(|entry| entry.meta.clone())
    }

    pub(crate) fn lookup_for_started(
        &self,
        tcp: bool,
        dest: &str,
        port: u16,
        started_unix_ms: u64,
    ) -> Option<FlowMeta> {
        if started_unix_ms == 0 {
            return self.lookup(tcp, dest, port);
        }
        let key = normalize_dest(dest);
        if key.is_empty() {
            return None;
        }
        let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let mut best: Option<(u64, &FlowMetaEntry)> = None;
        for entry in entries.iter().rev() {
            if entry.tcp == tcp && entry.port == port && entry.dest_lower == key {
                let delta = entry.recorded_unix_ms.abs_diff(started_unix_ms);
                if best.is_none_or(|(best_delta, _)| delta < best_delta) {
                    best = Some((delta, entry));
                }
            }
        }
        best.map(|(_, entry)| entry.meta.clone())
    }

    /// Resolves metadata for a tracked connection `id`, pinning it while the connection
    /// remains active so long-lived flows (Discord, Telegram, ChatGPT, games) never lose
    /// their process/rule attribution when the short-term ring buffer rolls over.
    pub(crate) fn lookup_or_pin(
        &self,
        conn_id: u64,
        active: bool,
        tcp: bool,
        dest: &str,
        port: u16,
        started_unix_ms: u64,
    ) -> Option<FlowMeta> {
        {
            let mut pinned = self.pinned.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(meta) = if active {
                pinned.get(&conn_id).cloned()
            } else {
                pinned.remove(&conn_id)
            } {
                return Some(meta);
            }
        }
        let found = self.lookup_for_started(tcp, dest, port, started_unix_ms)?;
        if active {
            let mut pinned = self.pinned.lock().unwrap_or_else(|e| e.into_inner());
            if pinned.len() < FLOW_META_PINNED_CAPACITY {
                pinned.insert(conn_id, found.clone());
            }
        }
        Some(found)
    }

    /// Removes pinned entries for connection IDs that are no longer active.
    pub(crate) fn retain_pinned_ids(&self, active_ids: &std::collections::HashSet<u64>) {
        let mut pinned = self.pinned.lock().unwrap_or_else(|e| e.into_inner());
        pinned.retain(|id, _| active_ids.contains(id));
    }

    pub(crate) fn clear(&self) {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.pinned
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }
}

pub(crate) fn clean_outbound_tag(tag: Option<String>) -> Option<String> {
    let raw = tag?;
    let mapped = if raw == DIRECT {
        "DIRECT"
    } else if let Some(node) = raw.strip_prefix(NODE_PREFIX) {
        node
    } else {
        raw.as_str()
    };
    sanitize_label(Some(mapped), 256)
}

fn normalize_dest(dest: &str) -> String {
    dest.trim()
        .trim_end_matches('.')
        .chars()
        .filter(|ch| !ch.is_control())
        .take(253)
        .collect::<String>()
        .to_ascii_lowercase()
}

fn sanitize_process_name(name: Option<&str>) -> Option<String> {
    let raw = name?.trim();
    let base = raw.rsplit(['\\', '/']).next().unwrap_or(raw).trim();
    sanitize_label(Some(base), 128)
}

fn sanitize_label(value: Option<&str>, max_chars: usize) -> Option<String> {
    let raw = value?.trim();
    if raw.is_empty() {
        return None;
    }
    let clean: String = raw
        .chars()
        .filter(|ch| !ch.is_control())
        .take(max_chars)
        .collect();
    (!clean.is_empty()).then_some(clean)
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunPolicyConfig {
    pub profile: PathBuf,
    #[serde(default)]
    pub profiles: BTreeMap<String, PathBuf>,
    pub selections: Option<PathBuf>,
    pub provider_cache: Option<PathBuf>,
    #[serde(default)]
    pub mrs: BTreeMap<String, PathBuf>,
    #[serde(default)]
    pub import_dns: bool,
    pub subscription_source: Option<PathBuf>,
    pub refresh_seconds: Option<u64>,
    #[serde(default)]
    pub gaming_apps: Vec<PathBuf>,
    #[serde(default)]
    pub services: BTreeMap<String, String>,
    #[serde(default)]
    pub domain_rules: Vec<vpn_ipc::DomainRule>,
    #[serde(default)]
    pub app_rules: Vec<vpn_ipc::AppRule>,
}

pub(crate) fn is_folder_app_rule(rule_app: &str) -> bool {
    let trimmed = rule_app.trim();
    if trimmed.is_empty() {
        return false;
    }
    trimmed.ends_with(['\\', '/'])
        || (trimmed.contains(['\\', '/']) && !trimmed.to_ascii_lowercase().ends_with(".exe"))
}

fn folder_rule_matches_path(folder_rule: &str, process_path: &str) -> bool {
    let folder_norm = folder_rule
        .trim()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_owned();
    if folder_norm.is_empty() {
        return false;
    }
    let path_norm = process_path.trim().replace('/', "\\");
    path_norm.len() > folder_norm.len()
        && path_norm.as_bytes()[folder_norm.len()] == b'\\'
        && path_norm[..folder_norm.len()].eq_ignore_ascii_case(&folder_norm)
}

fn format_app_rule_label(rule_app: &str) -> String {
    if is_folder_app_rule(rule_app) {
        let trimmed = rule_app.trim().trim_end_matches(['\\', '/']);
        let parts: Vec<&str> = trimmed
            .split(['\\', '/'])
            .filter(|s| !s.is_empty())
            .collect();
        let short = if parts.len() >= 2 {
            format!("{}\\{}", parts[parts.len() - 2], parts[parts.len() - 1])
        } else {
            trimmed.to_owned()
        };
        format!("Folder: {short}")
    } else {
        let short = rule_app.rsplit(['\\', '/']).next().unwrap_or(rule_app);
        format!("App: {short}")
    }
}

fn is_shared_root_directory(dir_lower: &str) -> bool {
    let trimmed = dir_lower.trim_end_matches('\\');
    let parts: Vec<&str> = trimmed.split('\\').filter(|p| !p.is_empty()).collect();
    // Drive root (`c:`) or single top-level directory (`c:\windows`, `c:\program files`, `c:\tools`).
    if parts.len() < 3 {
        return true;
    }
    let last = *parts.last().unwrap_or(&"");
    if matches!(
        last,
        "windows"
            | "system32"
            | "syswow64"
            | "program files"
            | "program files (x86)"
            | "programdata"
            | "programs"
            | "appdata"
            | "local"
            | "roaming"
            | "locallow"
            | "downloads"
            | "desktop"
            | "documents"
            | "temp"
            | "tmp"
            | "users"
    ) {
        return true;
    }
    // Reject `c:\windows\...` subtrees (system binaries must always match strictly).
    if parts.get(1).is_some_and(|&p| p == "windows") {
        return true;
    }
    // Reject direct user home root (`c:\users\<name>`).
    if parts.len() == 3 && parts[1] == "users" {
        return true;
    }
    false
}

/// For an `.exe` rule located inside an isolated application directory (e.g.
/// `...\Programs\antigravity\Antigravity.exe` or `...\Steam\steam.exe`), matches
/// nested child helper binaries inside subdirectories of that app folder (such as
/// `...\antigravity\resources\bin\language_server.exe` or
/// `...\Steam\bin\cef\cef.win7x64\steamwebhelper.exe`), without ever matching sibling
/// executables in the same directory or binaries under shared OS/user folders.
fn exe_rule_matches_nested_helper(rule_exe: &str, process_path: &str) -> bool {
    let rule_norm = rule_exe.trim().replace('/', "\\");
    let Some((dir, _file)) = rule_norm.rsplit_once('\\') else {
        return false;
    };
    let dir_lower = dir.trim_end_matches('\\').to_ascii_lowercase();
    if dir_lower.is_empty() || is_shared_root_directory(&dir_lower) {
        return false;
    }
    let path_norm = process_path.trim().replace('/', "\\");
    if path_norm.len() <= dir_lower.len() + 1 {
        return false;
    }
    if path_norm.as_bytes()[dir_lower.len()] != b'\\'
        || !path_norm[..dir_lower.len()].eq_ignore_ascii_case(&dir_lower)
    {
        return false;
    }
    // Require at least one nested subdirectory segment (`dir\<sub>\helper.exe`) so
    // unrelated sibling executables in the same flat folder are never matched.
    let relative = &path_norm[dir_lower.len() + 1..];
    relative.contains('\\')
}

pub(crate) fn app_rule_matches(rule_app: &str, name: Option<&str>, path: Option<&str>) -> bool {
    let pattern = rule_app.trim();
    if pattern.is_empty() {
        return false;
    }
    if is_folder_app_rule(pattern) {
        return path.is_some_and(|full| folder_rule_matches_path(pattern, full));
    }
    if pattern.contains(['\\', '/']) {
        if let Some(full) = path
            && (full.eq_ignore_ascii_case(pattern) || exe_rule_matches_nested_helper(pattern, full))
        {
            return true;
        }
        let pat_base = pattern.rsplit(['\\', '/']).next().unwrap_or(pattern);
        name.is_some_and(|n| n.eq_ignore_ascii_case(pat_base))
    } else {
        if let Some(n) = name
            && n.eq_ignore_ascii_case(pattern)
        {
            return true;
        }
        path.and_then(|p| p.rsplit(['\\', '/']).next())
            .is_some_and(|base| base.eq_ignore_ascii_case(pattern))
    }
}

pub(crate) fn domain_matches_suffix(domain: &str, suffix: &str) -> bool {
    let d = domain.trim().trim_end_matches('.');
    let s = suffix.trim().trim_start_matches('.').trim_end_matches('.');
    if d.is_empty() || s.is_empty() || d.len() < s.len() {
        return false;
    }
    if d.len() == s.len() {
        return d.eq_ignore_ascii_case(s);
    }
    let split = d.len() - s.len();
    d.as_bytes()[split - 1] == b'.' && d[split..].eq_ignore_ascii_case(s)
}

pub(crate) struct TunPolicy {
    policy: FlowPolicy,
    gaming: Arc<std::sync::atomic::AtomicBool>,
    apps: Vec<PathBuf>,
    services: Arc<BTreeMap<String, String>>,
    domain_rules: Arc<std::sync::RwLock<Vec<vpn_ipc::DomainRule>>>,
    app_rules: Arc<std::sync::RwLock<Vec<vpn_ipc::AppRule>>>,
    owner_lookups: Arc<Semaphore>,
    route_mode: Arc<std::sync::atomic::AtomicU8>,
    flow_meta: Option<Arc<FlowMetaStore>>,
    offload: Option<Arc<super::offload::KernelOffloadManager>>,
    guard_apps_active: bool,
}

impl TunPolicy {
    pub fn applications(
        mut self,
        config: &TunPolicyConfig,
        gaming: Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        self.gaming = gaming;
        self.apps = config.gaming_apps.clone();
        self.services = Arc::new(config.services.clone());
        self
    }

    pub fn domain_rules(mut self, rules: Arc<std::sync::RwLock<Vec<vpn_ipc::DomainRule>>>) -> Self {
        self.domain_rules = rules;
        self
    }

    pub fn app_rules(mut self, rules: Arc<std::sync::RwLock<Vec<vpn_ipc::AppRule>>>) -> Self {
        self.app_rules = rules;
        self
    }

    pub fn route_mode(mut self, mode: Arc<std::sync::atomic::AtomicU8>) -> Self {
        self.route_mode = mode;
        self
    }

    pub(crate) fn flow_meta(mut self, store: Arc<FlowMetaStore>) -> Self {
        self.flow_meta = Some(store);
        self
    }

    pub(crate) fn kernel_offload(
        mut self,
        offload: Option<Arc<super::offload::KernelOffloadManager>>,
    ) -> Self {
        self.offload = offload;
        self
    }

    pub(crate) fn guard_apps_active(mut self, active: bool) -> Self {
        self.guard_apps_active = active;
        self
    }

    pub(crate) fn new(live: Arc<LivePolicy>) -> Self {
        Self {
            policy: FlowPolicy::Live(live),
            gaming: Arc::default(),
            apps: vec![],
            services: Arc::default(),
            domain_rules: Arc::default(),
            app_rules: Arc::default(),
            owner_lookups: Arc::new(Semaphore::new(8)),
            route_mode: Arc::default(),
            flow_meta: None,
            offload: None,
            guard_apps_active: false,
        }
    }

    fn maybe_offload_direct(&self, flow: &TunRouteInput<'_>) {
        let Some(mgr) = &self.offload else {
            return;
        };
        if self.guard_apps_active {
            return;
        }
        let mut candidates = [flow.destination.ip(), IpAddr::V4(Ipv4Addr::UNSPECIFIED)];
        let mut len = 1usize;
        if let Some(resolved) = flow.ip
            && resolved != candidates[0]
        {
            candidates[1] = resolved;
            len = 2;
        }
        let _ = mgr.offload_ips(&candidates[..len]);
    }

    fn match_domain_rule(&self, domain: Option<&str>) -> Option<vpn_ipc::DomainRule> {
        let host = domain?;
        let rules = self.domain_rules.read().unwrap_or_else(|e| e.into_inner());
        rules
            .iter()
            .find(|r| domain_matches_suffix(host, &r.suffix))
            .cloned()
    }

    fn has_app_rules(&self) -> bool {
        !self
            .app_rules
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty()
    }

    fn has_non_direct_app_rules(&self) -> bool {
        self.app_rules
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|r| !r.target.eq_ignore_ascii_case("DIRECT"))
    }

    fn has_direct_app_bypass(&self) -> bool {
        let gaming =
            self.gaming.load(std::sync::atomic::Ordering::Acquire) && !self.apps.is_empty();
        gaming
            || self
                .app_rules
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .any(|r| r.target.eq_ignore_ascii_case("DIRECT"))
    }

    fn has_non_direct_service_rules(&self) -> bool {
        self.services
            .values()
            .any(|target| !target.eq_ignore_ascii_case("DIRECT"))
    }

    /// Pure destination-IP `DIRECT` rules (`IP-CIDR`, `IP-CIDR6`, `GEOIP`, `IP-ASN`,
    /// `RULE-SET` with `behavior: ipcidr`) can safely install global `/32` / `/128` host
    /// offload routes whenever no kill-switch `guard_apps` or non-`DIRECT` per-app/service
    /// rules could conflict with direct delivery. `DIRECT`-only app rules (e.g. `steam.exe`)
    /// and Gaming Mode never conflict with `DIRECT` offload.
    fn can_offload_pure_ip_direct(&self) -> bool {
        !self.guard_apps_active
            && !self.has_non_direct_app_rules()
            && !self.has_non_direct_service_rules()
    }

    fn has_non_direct_game_launcher_service_rule(&self) -> bool {
        self.services
            .iter()
            .filter(|(_, target)| !target.eq_ignore_ascii_case("DIRECT"))
            .any(|(name, _)| is_game_launcher_name(name))
    }

    fn has_non_direct_game_launcher_app_rule(&self) -> bool {
        self.app_rules
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|r| !r.target.eq_ignore_ascii_case("DIRECT"))
            .any(|r| is_game_launcher_name(&r.app))
    }

    fn can_offload_bulk_cdn_policy(&self) -> bool {
        self.route_mode.load(std::sync::atomic::Ordering::Acquire) != 1
            && !self.guard_apps_active
            && !self.has_non_direct_game_launcher_service_rule()
            && !self.has_non_direct_game_launcher_app_rule()
    }

    fn bulk_cdn_ip_allowed(
        &self,
        ip: IpAddr,
        port: u16,
        rule_network: vpn_subscription::rules::Network,
    ) -> bool {
        if is_shared_anycast_cdn_ip(ip) {
            return false;
        }
        let ip_plan = self.policy.plan_resolved(
            SocketAddr::new(ip, port),
            rule_network,
            None,
            Some(ip),
            None,
            None,
            true,
        );
        match ip_plan.egress {
            Egress::Direct | Egress::Dns(_) => true,
            Egress::Vless(_) => ip_plan
                .decision
                .rule
                .as_deref()
                .is_some_and(|rule| rule.eq_ignore_ascii_case("MATCH")),
            Egress::Reject(_) => false,
        }
    }

    /// Dedicated bulk game-download CDNs (e.g. `*.steamcontent.com`, Valve/Epic/Blizzard/EA/
    /// Xbox/GOG/Riot/VK Play/Wargaming/Lesta/Rockstar/Ubisoft/HoYoverse content depots) can
    /// safely install `/32` / `/128` offload routes when routed `DIRECT`, PROVIDED:
    /// 1. Not in `Global` mode, no `guard_apps` kill-switch, no non-`DIRECT` game-launcher
    ///    service rule, and no non-`DIRECT` game-launcher app rule is active (unrelated VPN
    ///    service or app rules such as Discord, YouTube, ChatGPT, or `Antigravity.exe -> NL`
    ///    do not block dedicated game download CDNs).
    /// 2. The resolved IP is NOT a shared multi-tenant Anycast CDN IP (Cloudflare/Google/Fastly).
    /// 3. Evaluating the subscription policy by IP alone does NOT match an explicit IP proxy
    ///    or reject rule.
    fn can_offload_bulk_cdn_direct(
        &self,
        flow: &TunRouteInput<'_>,
        rule_network: vpn_subscription::rules::Network,
    ) -> bool {
        if !self.can_offload_bulk_cdn_policy() {
            return false;
        }
        let Some(domain) = flow.domain else {
            return false;
        };
        if !is_bulk_game_cdn_domain(domain) {
            return false;
        }
        let ip = flow.ip.unwrap_or_else(|| flow.destination.ip());
        self.bulk_cdn_ip_allowed(ip, flow.destination.port(), rule_network)
    }

    /// Pre-installs `/32` / `/128` kernel offload routes at DNS-resolution time for dedicated
    /// bulk game-download CDNs BEFORE the DNS answer is delivered to Windows, so even the very
    /// first download socket bypasses Wintun completely at 0.0% service CPU.
    pub(crate) fn on_dns_resolved(&self, domain: &str, ips: &[IpAddr]) -> usize {
        let Some(mgr) = &self.offload else {
            return 0;
        };
        if ips.is_empty() || !is_bulk_game_cdn_domain(domain) || !self.can_offload_bulk_cdn_policy()
        {
            return 0;
        }
        let mode = self.route_mode.load(std::sync::atomic::Ordering::Acquire);
        if mode == 0 {
            if let Some(matched) = self.match_domain_rule(Some(domain)) {
                if !matched.target.eq_ignore_ascii_case("DIRECT") {
                    return 0;
                }
            } else if !(self.policy.is_direct_for_bulk_cdn(domain)
                || (self.has_direct_app_bypass()
                    && !self.policy.explicitly_non_direct_domain(domain)))
            {
                return 0;
            }
        }
        let mut eligible = [IpAddr::V4(Ipv4Addr::UNSPECIFIED); 16];
        let mut count = 0usize;
        for &ip in ips {
            if count >= eligible.len() {
                break;
            }
            if is_shared_anycast_cdn_ip(ip) {
                continue;
            }
            if mode == 0
                && !self.bulk_cdn_ip_allowed(ip, 443, vpn_subscription::rules::Network::Tcp)
            {
                continue;
            }
            eligible[count] = ip;
            count += 1;
        }
        if count == 0 {
            return 0;
        }
        mgr.offload_ips(&eligible[..count])
    }

    fn match_app_rule(&self, name: Option<&str>, path: Option<&str>) -> Option<vpn_ipc::AppRule> {
        if name.is_none() && path.is_none() {
            return None;
        }
        let rules = self.app_rules.read().unwrap_or_else(|e| e.into_inner());
        rules
            .iter()
            .find(|r| app_rule_matches(&r.app, name, path))
            .cloned()
    }

    pub(crate) fn explain(
        &self,
        host: Option<&str>,
        process: Option<&str>,
        port: u16,
        tcp: bool,
    ) -> vpn_ipc::RouteDecision {
        let revision = match &self.policy {
            FlowPolicy::Live(live) => live.revision().unwrap_or(0),
            FlowPolicy::Fixed(_, _) => 1,
        };
        match self.route_mode.load(std::sync::atomic::Ordering::Acquire) {
            2 => {
                return vpn_ipc::RouteDecision {
                    revision,
                    rule_line: None,
                    rule: Some("RouteMode::Direct".into()),
                    provider: None,
                    target: Some("DIRECT".into()),
                    group: None,
                    node: None,
                    transport: Some("DIRECT".into()),
                };
            }
            1 => {
                if let FlowPolicy::Live(live) = &self.policy {
                    if let Some(node) = live
                        .primary_node(!tcp)
                        .filter(|n| tcp || !node_disables_udp(live, n))
                    {
                        let transport = live.transport_of(&node).map(str::to_owned);
                        return vpn_ipc::RouteDecision {
                            revision,
                            rule_line: None,
                            rule: Some("RouteMode::Global".into()),
                            provider: None,
                            target: Some(node.clone()),
                            group: primary_group_name(live),
                            node: Some(node),
                            transport,
                        };
                    }
                    let reject_transport = if !tcp && live.primary_node(false).is_some() {
                        udp_reject_transport(port)
                    } else {
                        "REJECT"
                    };
                    return vpn_ipc::RouteDecision {
                        revision,
                        rule_line: None,
                        rule: Some("RouteMode::Global".into()),
                        provider: None,
                        target: Some("REJECT".into()),
                        group: primary_group_name(live),
                        node: None,
                        transport: Some(reject_transport.into()),
                    };
                }
                return vpn_ipc::RouteDecision {
                    revision,
                    rule_line: None,
                    rule: Some("RouteMode::Global".into()),
                    provider: None,
                    target: Some("REJECT".into()),
                    group: None,
                    node: None,
                    transport: Some("REJECT".into()),
                };
            }
            _ => {}
        }

        let cleaned_host = host
            .map(|h| h.trim().trim_end_matches('.'))
            .filter(|h| !h.is_empty());
        let parsed_ip = cleaned_host.and_then(|h| h.parse::<IpAddr>().ok());
        let domain = if parsed_ip.is_some() {
            None
        } else {
            cleaned_host
        };
        let destination =
            SocketAddr::new(parsed_ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)), port);
        let cleaned_process = process.map(str::trim).filter(|p| !p.is_empty());
        let (process_name, process_path) = match cleaned_process {
            Some(raw) if raw.contains(['\\', '/']) => (
                raw.rsplit(['\\', '/']).next().filter(|s| !s.is_empty()),
                Some(raw),
            ),
            Some(raw) => (Some(raw), None),
            None => (None, None),
        };
        let rule_network = if tcp {
            vpn_subscription::rules::Network::Tcp
        } else {
            vpn_subscription::rules::Network::Udp
        };

        // Priority 01: User per-application rules (highest priority inside Rule mode).
        if let Some(matched) = self.match_app_rule(process_name, process_path) {
            let label = format_app_rule_label(&matched.app);
            if matched.target.eq_ignore_ascii_case("DIRECT") {
                return vpn_ipc::RouteDecision {
                    revision,
                    rule_line: None,
                    rule: Some(label),
                    provider: None,
                    target: Some("DIRECT".into()),
                    group: None,
                    node: None,
                    transport: Some("DIRECT".into()),
                };
            }
            if matched.target.eq_ignore_ascii_case("REJECT") {
                return vpn_ipc::RouteDecision {
                    revision,
                    rule_line: None,
                    rule: Some(label),
                    provider: None,
                    target: Some("REJECT".into()),
                    group: None,
                    node: None,
                    transport: Some("REJECT".into()),
                };
            }
            if let FlowPolicy::Live(live) = &self.policy {
                let resolve = |require_udp: bool| {
                    if matched.target.eq_ignore_ascii_case("AUTO")
                        || matched.target.eq_ignore_ascii_case("PROXY")
                    {
                        live.primary_node(require_udp)
                    } else {
                        live.resolve_target(&matched.target, require_udp)
                            .or_else(|| live.primary_node(require_udp))
                    }
                };
                if let Some(node) = resolve(!tcp).filter(|n| tcp || !node_disables_udp(live, n)) {
                    let transport = live.transport_of(&node).map(str::to_owned);
                    return vpn_ipc::RouteDecision {
                        revision,
                        rule_line: None,
                        rule: Some(label),
                        provider: None,
                        target: Some(matched.target),
                        group: primary_group_name(live),
                        node: Some(node),
                        transport,
                    };
                }
                if !tcp && resolve(false).is_some() {
                    return vpn_ipc::RouteDecision {
                        revision,
                        rule_line: None,
                        rule: Some(label),
                        provider: None,
                        target: Some("REJECT".into()),
                        group: primary_group_name(live),
                        node: None,
                        transport: Some(udp_reject_transport(port).into()),
                    };
                }
            }
        }

        // Priority 02: User service / domain overrides.
        if let Some(matched) = self.match_domain_rule(domain) {
            let label = format!("Service: {}", matched.service);
            if matched.target.eq_ignore_ascii_case("DIRECT") {
                return vpn_ipc::RouteDecision {
                    revision,
                    rule_line: None,
                    rule: Some(label),
                    provider: None,
                    target: Some("DIRECT".into()),
                    group: None,
                    node: None,
                    transport: Some("DIRECT".into()),
                };
            }
            if matched.target.eq_ignore_ascii_case("REJECT") {
                return vpn_ipc::RouteDecision {
                    revision,
                    rule_line: None,
                    rule: Some(label),
                    provider: None,
                    target: Some("REJECT".into()),
                    group: None,
                    node: None,
                    transport: Some("REJECT".into()),
                };
            }
            if let FlowPolicy::Live(live) = &self.policy {
                let resolve = |require_udp: bool| {
                    if matched.target.eq_ignore_ascii_case("AUTO")
                        || matched.target.eq_ignore_ascii_case("PROXY")
                    {
                        live.primary_node(require_udp)
                    } else {
                        live.resolve_target(&matched.target, require_udp)
                            .or_else(|| live.primary_node(require_udp))
                    }
                };
                if let Some(node) = resolve(!tcp).filter(|n| tcp || !node_disables_udp(live, n)) {
                    let transport = live.transport_of(&node).map(str::to_owned);
                    return vpn_ipc::RouteDecision {
                        revision,
                        rule_line: None,
                        rule: Some(label),
                        provider: None,
                        target: Some(matched.target),
                        group: primary_group_name(live),
                        node: Some(node),
                        transport,
                    };
                }
                if !tcp && resolve(false).is_some() {
                    return vpn_ipc::RouteDecision {
                        revision,
                        rule_line: None,
                        rule: Some(label),
                        provider: None,
                        target: Some("REJECT".into()),
                        group: primary_group_name(live),
                        node: None,
                        transport: Some(udp_reject_transport(port).into()),
                    };
                }
            }
        }

        // Priority 02b: Automatic torrent / P2P DIRECT bypass in Rule mode when no explicit
        // user AppRule or DomainRule matched and kill-switch guard_apps are inactive.
        if !self.guard_apps_active && is_torrent_client_process(process_name) {
            return vpn_ipc::RouteDecision {
                revision,
                rule_line: None,
                rule: Some("Torrent Bypass".into()),
                provider: None,
                target: Some("DIRECT".into()),
                group: None,
                node: None,
                transport: Some("DIRECT".into()),
            };
        }

        let mut plan = self.policy.plan(
            destination,
            rule_network,
            domain,
            parsed_ip,
            process_name,
            process_path,
        );
        let gaming =
            self.gaming.load(std::sync::atomic::Ordering::Acquire) && !self.apps.is_empty();
        // An explicit rejection always wins, including over a gaming exception.
        if gaming
            && !matches!(plan.egress, Egress::Reject(_))
            && cleaned_process.is_some_and(|proc_input| self.matches_gaming_input(proc_input))
        {
            return vpn_ipc::RouteDecision {
                revision: plan.decision.revision,
                rule_line: None,
                rule: Some("Gaming Mode".into()),
                provider: None,
                target: Some("DIRECT".into()),
                group: None,
                node: None,
                transport: Some("DIRECT".into()),
            };
        }

        match plan.egress {
            Egress::Direct | Egress::Dns(_) => plan.decision,
            Egress::Vless(_) => {
                if !tcp
                    && matches!(
                        &self.policy,
                        FlowPolicy::Live(live)
                            if plan
                                .decision
                                .node
                                .as_deref()
                                .is_some_and(|node| node_disables_udp(live, node))
                    )
                {
                    plan.decision.node = None;
                    plan.decision.transport = Some(udp_reject_transport(port).into());
                }
                plan.decision
            }
            Egress::Reject(reason) => {
                if plan.decision.rule.is_none() {
                    plan.decision.rule = Some(reason.into());
                }
                plan.decision
            }
        }
    }

    fn matches_gaming_path(&self, image: &str) -> bool {
        self.apps.iter().any(|app| {
            app.to_str()
                .is_some_and(|path| path.eq_ignore_ascii_case(image))
        })
    }

    fn matches_gaming_input(&self, input: &str) -> bool {
        if input.contains(['\\', '/']) {
            self.matches_gaming_path(input)
        } else {
            self.apps.iter().any(|app| {
                app.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.eq_ignore_ascii_case(input))
            })
        }
    }

    fn record_flow_meta(&self, flow: &TunRouteInput<'_>, meta: FlowMeta) {
        let Some(store) = &self.flow_meta else {
            return;
        };
        let tcp = flow.network == Network::Tcp;
        let port = flow.destination.port();
        if let Some(domain) = flow.domain {
            store.record(tcp, domain, port, meta.clone());
        }
        let dest_ip = flow.destination.ip();
        if !dest_ip.is_unspecified() || flow.domain.is_none() {
            store.record(tcp, &dest_ip.to_string(), port, meta.clone());
        }
        if let Some(resolved_ip) = flow.ip
            && !resolved_ip.is_unspecified()
            && resolved_ip != dest_ip
        {
            store.record(tcp, &resolved_ip.to_string(), port, meta);
        }
    }

    async fn lookup_owner(
        &self,
        flow: &TunRouteInput<'_>,
        required: bool,
        lookup_services: bool,
    ) -> Option<(ProcessIdentity, Option<String>)> {
        let Some(source) = flow.source else {
            return if required {
                None
            } else {
                Some(Default::default())
            };
        };
        let destination = flow.listener.unwrap_or(flow.destination);
        let network = flow.network;
        let cache_ttl = if required {
            std::time::Duration::from_millis(5)
        } else {
            std::time::Duration::from_millis(20)
        };
        // Zero-syscall synchronous fast path: when a recent coalesced socket snapshot
        // already has this exact 4-tuple (or UDP socket) AND the PID image is warm,
        // avoid `spawn_blocking`, semaphore contention, and Win32 calls completely.
        if !lookup_services && !required {
            let fast = match network {
                Network::Tcp => lookup_tcp_fast_hit(source, destination, cache_ttl),
                Network::Udp => lookup_udp_fast_hit(source, cache_ttl),
            };
            if let Some(owner) = fast {
                match owner {
                    Attribution::Known { pid } => {
                        if let Some(id) = ProcessIdentity::image_from_pid_cached_fast(pid.into()) {
                            return Some((id, None));
                        }
                    }
                    Attribution::Missing | Attribution::Ambiguous => {
                        return Some(Default::default());
                    }
                }
            }
        }
        let Ok(Ok(permit)) = tokio::time::timeout(
            std::time::Duration::from_millis(150),
            self.owner_lookups.clone().acquire_owned(),
        )
        .await
        else {
            return if required {
                None
            } else {
                Some(Default::default())
            };
        };
        let services = lookup_services.then(|| self.services.clone());
        let result = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let owner = match network {
                Network::Tcp => lookup_tcp_cached(source, destination, cache_ttl),
                Network::Udp => lookup_udp_cached(source, cache_ttl),
            };
            match owner {
                Ok(Attribution::Known { pid }) => {
                    let identity = if required {
                        ProcessIdentity::image_from_pid(pid.into())
                    } else {
                        ProcessIdentity::image_from_pid_fast(pid.into())
                    };
                    (
                        identity,
                        services.as_deref().and_then(|map| service_target(pid, map)),
                    )
                }
                _ => Default::default(),
            }
        })
        .await
        .unwrap_or_default();
        Some(result)
    }
}

fn is_game_launcher_name(value: &str) -> bool {
    const LAUNCHERS: &[&str] = &[
        "steam",
        "epicgames",
        "epicwebhelper",
        "battle.net",
        "blizzard",
        "agent.exe",
        "eadesktop",
        "eabackgroundservice",
        "origin",
        "xbox",
        "gamingservices",
        "galaxyclient",
        "galaxycommunication",
        "goggalaxy",
        "riotclient",
        "vanguard",
        "ubisoft",
        "uplay",
        "upc.exe",
        "vkplay",
        "rockstar",
        "wargaming",
        "lesta",
        "hoyoverse",
        "mihoyo",
    ];
    let lower = value.trim().to_ascii_lowercase();
    lower == "vgc" || LAUNCHERS.iter().any(|k| lower.contains(k))
}

const TORRENT_CLIENT_PROCESSES: &[&str] = &[
    "qbittorrent.exe",
    "utorrent.exe",
    "bittorrent.exe",
    "transmission-qt.exe",
    "transmission-daemon.exe",
    "deluge.exe",
    "deluged.exe",
    "tixati.exe",
    "biglybt.exe",
    "vuze.exe",
    "picotorrent.exe",
    "webtorrent.exe",
    "zona.exe",
    "mediaget.exe",
];

pub(crate) fn is_torrent_client_process(name: Option<&str>) -> bool {
    let Some(raw) = name else {
        return false;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let base = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed);
    TORRENT_CLIENT_PROCESSES
        .iter()
        .any(|client| base.eq_ignore_ascii_case(client))
}

fn is_bittorrent_protocol(protocol: Option<&str>) -> bool {
    protocol.is_some_and(|proto| proto.eq_ignore_ascii_case("bittorrent"))
}

const BULK_GAME_CDN_SUFFIXES: &[&str] = &[
    // Valve / Steam dedicated content depots & static media caches
    "steamcontent.com",
    "steamstatic.com",
    // Epic Games dedicated content download hosts
    "epicgames-download1.akamaized.net",
    "download.epicgames.com",
    "download2.epicgames.com",
    "download3.epicgames.com",
    "download4.epicgames.com",
    // Blizzard / Battle.net dedicated patch & game download CDNs
    "blzddist1-a.akamaihd.net",
    "blzddist2-a.akamaihd.net",
    "blzddist3-a.akamaihd.net",
    "level3.blizzard.com",
    "cdn.blz-contentstack.com",
    // EA / Origin dedicated content download CDNs
    "origin-a.akamaihd.net",
    "ssl-lvlt.cdn.ea.com",
    "lvlt.cdn.ea.com",
    // Xbox / Microsoft Store game download CDNs
    "assets1.xboxlive.com",
    "assets2.xboxlive.com",
    "dlassets.xboxlive.com",
    "dlassets2.xboxlive.com",
    "xvcf1.xboxlive.com",
    "xvcf2.xboxlive.com",
    // GOG dedicated content download CDNs
    "gog-cdn-l3.gog.com",
    "cdn-hw.gog.com",
    "gog-cdn-lumen.secure2.footprint.net",
    "gog-cdn-fastly.gog.com",
    // Riot Games dedicated patcher CDNs
    "lol.secure.dyn.riotcdn.net",
    "valorant.secure.dyn.riotcdn.net",
    "ks-foundation.dyn.riotcdn.net",
    // VK Play dedicated game download CDNs
    "cdn.vkplay.ru",
    "dl.vkplay.ru",
    // Wargaming / Lesta dedicated game download CDNs
    "dl-wot-gc.wargaming.net",
    "dl-wows-gc.wargaming.net",
    "wgcdn.co",
    "dl-wot-cdx.lesta.ru",
    "dl-wows-cdx.lesta.ru",
    // Rockstar Games dedicated patch & game download CDNs
    "gamedownloads.rockstargames.com",
    "patches.rockstargames.com",
    // Ubisoft Connect dedicated game download CDN
    "uplaypc-s-ubisoft.cdn.ubi.com",
    // HoYoverse dedicated game patcher CDNs
    "autopatchhk.yuanshen.com",
    "autopatchos.starrails.com",
    "autopatchos.zenlesszonezero.com",
];

pub(crate) fn is_bulk_game_cdn_domain(domain: &str) -> bool {
    let host = domain.trim().trim_end_matches('.');
    if host.is_empty() {
        return false;
    }
    BULK_GAME_CDN_SUFFIXES.iter().any(|suffix| {
        host.eq_ignore_ascii_case(suffix)
            || (host.len() > suffix.len()
                && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
                && host[host.len() - suffix.len()..].eq_ignore_ascii_case(suffix))
    })
}

/// Returns `true` for shared multi-tenant Anycast CDN ranges (Cloudflare, Google, Fastly)
/// where co-hosted blocked sites or Discord/ChatGPT may share the exact same IPv4/IPv6 edge
/// as a game download host (e.g. `cloudflare.steamcontent.com`). Global `/32` offload must
/// never install a direct host route for these ranges on domain-based CDN matches.
fn is_shared_anycast_cdn_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            // Cloudflare IPv4 prefixes (https://www.cloudflare.com/ips-v4/)
            (a == 104 && (16..=31).contains(&b))
                || (a == 172 && (64..=71).contains(&b))
                || (a == 162 && (158..=159).contains(&b))
                || (a == 188 && b == 114 && (96..=99).contains(&c))
                || (a == 198 && b == 41 && c >= 128)
                || (a == 190 && b == 93 && (240..=255).contains(&c))
                || (a == 197 && b == 234 && (240..=243).contains(&c))
                || (a == 103 && b == 21 && (244..=247).contains(&c))
                || (a == 103 && b == 22 && (200..=203).contains(&c))
                || (a == 103 && b == 31 && (4..=7).contains(&c))
                || (a == 141 && b == 101 && (64..=127).contains(&c))
                || (a == 108 && b == 162 && (192..=255).contains(&c))
                || (a == 131 && b == 0 && (72..=75).contains(&c))
                || (a == 173 && b == 245 && (48..=63).contains(&c))
                // Google global edge prefixes
                || (a == 142 && (250..=251).contains(&b))
                || (a == 172 && b == 217)
                || (a == 216 && b == 58 && (192..=223).contains(&c))
                || (a == 74 && b == 125)
                // Fastly shared Anycast prefixes
                || (a == 151 && b == 101)
                || (a == 199 && b == 232)
        }
        IpAddr::V6(v6) => {
            let [s0, s1, ..] = v6.segments();
            // Cloudflare IPv6 prefixes
            (s0 == 0x2606 && s1 == 0x4700)
                || (s0 == 0x2803 && s1 == 0xf800)
                || (s0 == 0x2400 && s1 == 0xcb00)
                || (s0 == 0x2405 && (s1 == 0xb500 || s1 == 0x8100))
                || (s0 == 0x2a06 && (s1 & 0xfff8) == 0x98c0)
                || (s0 == 0x2c0f && s1 == 0xf248)
                // Google IPv6 prefixes
                || (s0 == 0x2607 && s1 == 0xf8b0)
                || (s0 == 0x2a00 && s1 == 0x1450)
                // Fastly IPv6 prefixes
                || (s0 == 0x2a04 && (s1 == 0x4e40 || s1 == 0x4e42))
        }
    }
}

fn udp_reject_transport(port: u16) -> &'static str {
    if port == 443 {
        "quic_fast_fallback"
    } else {
        "udp_disabled"
    }
}

fn node_disables_udp(live: &LivePolicy, node: &str) -> bool {
    live.udp_disabled(node) || matches!(live.transport_of(node), Some("HTTP"))
}

fn primary_group_name(live: &LivePolicy) -> Option<String> {
    let mut first_group = None;
    let mut offset = 0;
    loop {
        let page = live.members(offset);
        let more = page.len() > 16;
        for row in page.into_iter().take(16) {
            if first_group.is_none() {
                first_group = Some(row.group.clone());
            }
            if row.kind == "select" {
                return Some(row.group);
            }
        }
        if !more {
            break;
        }
        offset += 16;
    }
    first_group
}

#[async_trait::async_trait]
impl TunFlowRouter for TunPolicy {
    fn real_dns(&self, domain: &str) -> bool {
        match self.route_mode.load(std::sync::atomic::Ordering::Acquire) {
            2 => return true,
            1 => return false,
            _ => {}
        }
        if let Some(matched) = self.match_domain_rule(Some(domain)) {
            return matched.target.eq_ignore_ascii_case("DIRECT");
        }
        if is_bulk_game_cdn_domain(domain)
            && self.can_offload_bulk_cdn_policy()
            && (self.policy.is_direct_for_bulk_cdn(domain)
                || (self.has_direct_app_bypass()
                    && !self.policy.explicitly_non_direct_domain(domain)))
        {
            return true;
        }
        matches!(&self.policy, FlowPolicy::Live(p) if p.real_dns(domain))
    }
    fn dns_policy(&self, domain: &str) -> Option<usize> {
        match &self.policy {
            FlowPolicy::Live(p) => p.dns_policy(domain),
            _ => None,
        }
    }
    fn dns_upstreams(&self) -> &[xray_config::DnsConfig] {
        match &self.policy {
            FlowPolicy::Live(p) => &p.resolvers,
            _ => &[],
        }
    }
    fn dns_rcode(&self, domain: &str) -> Option<u8> {
        match &self.policy {
            FlowPolicy::Live(p) => p.dns_rcode(domain),
            _ => None,
        }
    }
    fn dns_outbound_tag(&self, dns_tag: &str) -> Option<String> {
        let target = dns_tag.strip_prefix(DNS_TAG_PREFIX)?;
        if target == "DIRECT" {
            return Some(DIRECT.into());
        }
        match &self.policy {
            FlowPolicy::Live(p) => match p.resolve_dns_target(target)? {
                crate::policy::ResolvedTarget::Direct => Some(DIRECT.into()),
                crate::policy::ResolvedTarget::Node(node) => Some(node_tag(&node)),
            },
            _ => None,
        }
    }
    fn fake_ip_ipv6_pool(&self) -> Option<(std::net::Ipv6Addr, u8)> {
        match &self.policy {
            FlowPolicy::Live(p) => p.fake_ip_ipv6_pool,
            _ => None,
        }
    }
    fn disable_ipv6_dns(&self) -> bool {
        match &self.policy {
            FlowPolicy::Live(p) => !p.filter.ipv6_enabled,
            _ => false,
        }
    }
    async fn route(&self, flow: TunRouteInput<'_>) -> TunRouteAction {
        self.route_internal(flow, None, None).await
    }
    async fn route_with_protocol(
        &self,
        flow: TunRouteInput<'_>,
        protocol: Option<&str>,
    ) -> TunRouteAction {
        self.route_internal(flow, None, protocol).await
    }
}

impl TunPolicy {
    async fn route_internal(
        &self,
        flow: TunRouteInput<'_>,
        override_owner: Option<(ProcessIdentity, Option<String>)>,
        sniffed_protocol: Option<&str>,
    ) -> TunRouteAction {
        if is_non_routable_destination(flow.destination.ip(), flow.domain.is_some()) {
            return TunRouteAction::Reject;
        }
        let is_bt_protocol = is_bittorrent_protocol(sniffed_protocol);
        match self.route_mode.load(std::sync::atomic::Ordering::Acquire) {
            2 => {
                let owner = if override_owner.is_some() {
                    override_owner
                } else if flow.source.is_some()
                    && (self.flow_meta.is_some() || self.offload.is_some())
                {
                    self.lookup_owner(&flow, false, false).await
                } else {
                    None
                };
                let process = owner
                    .as_ref()
                    .and_then(|(id, _)| sanitize_process_name(id.name()));
                let is_torrent_flow = is_bt_protocol
                    || is_torrent_client_process(owner.as_ref().and_then(|(id, _)| id.name()));
                if self.flow_meta.is_some() {
                    self.record_flow_meta(
                        &flow,
                        FlowMeta {
                            process,
                            rule_line: None,
                            rule: Some("RouteMode::Direct".into()),
                            target: Some("DIRECT".into()),
                        },
                    );
                }
                if !is_torrent_flow {
                    self.maybe_offload_direct(&flow);
                }
                return TunRouteAction::Outbound(DIRECT.into());
            }
            1 => {
                let udp = flow.network == Network::Udp;
                if let FlowPolicy::Live(live) = &self.policy
                    && let Some(node) = live
                        .primary_node(udp)
                        .filter(|n| !udp || !node_disables_udp(live, n))
                {
                    if self.flow_meta.is_some() {
                        let process = if let Some((id, _)) = &override_owner {
                            sanitize_process_name(id.name())
                        } else if flow.source.is_some() {
                            self.lookup_owner(&flow, false, false)
                                .await
                                .and_then(|(id, _)| sanitize_process_name(id.name()))
                        } else {
                            None
                        };
                        self.record_flow_meta(
                            &flow,
                            FlowMeta {
                                process,
                                rule_line: None,
                                rule: Some("RouteMode::Global".into()),
                                target: Some(node.clone()),
                            },
                        );
                    }
                    return TunRouteAction::Outbound(node_tag(&node));
                }
                // Fail closed in Global mode when no eligible proxy node is available
                // instead of falling through to DIRECT rules.
                return TunRouteAction::Reject;
            }
            _ => {}
        }
        let rule_network = match flow.network {
            Network::Tcp => vpn_subscription::rules::Network::Tcp,
            Network::Udp => vpn_subscription::rules::Network::Udp,
        };
        let used_override = override_owner.is_some();
        let cached_owner: Option<(ProcessIdentity, Option<String>)> = if used_override {
            override_owner
        } else if flow.source.is_some() && (self.has_app_rules() || !self.guard_apps_active) {
            self.lookup_owner(&flow, false, false).await
        } else {
            None
        };
        let mut is_torrent_flow = is_bt_protocol
            || cached_owner
                .as_ref()
                .is_some_and(|(id, _)| is_torrent_client_process(id.name()));
        // Priority 01: User per-application rules (instant IPC split-tunneling).
        if self.has_app_rules()
            && let Some((identity, _)) = &cached_owner
            && let Some(matched) = self.match_app_rule(identity.name(), identity.image.as_deref())
        {
            let rule_label = format_app_rule_label(&matched.app);
            let process = sanitize_process_name(identity.name());
            if matched.target.eq_ignore_ascii_case("DIRECT") {
                if !is_torrent_flow && self.can_offload_bulk_cdn_direct(&flow, rule_network) {
                    self.maybe_offload_direct(&flow);
                }
                self.record_flow_meta(
                    &flow,
                    FlowMeta {
                        process,
                        rule_line: None,
                        rule: Some(rule_label),
                        target: Some("DIRECT".into()),
                    },
                );
                return TunRouteAction::Outbound(DIRECT.into());
            }
            if matched.target.eq_ignore_ascii_case("REJECT") {
                return TunRouteAction::Reject;
            }
            if let FlowPolicy::Live(live) = &self.policy {
                let udp = flow.network == Network::Udp;
                let resolve = |require_udp: bool| {
                    if matched.target.eq_ignore_ascii_case("AUTO")
                        || matched.target.eq_ignore_ascii_case("PROXY")
                    {
                        live.primary_node(require_udp)
                    } else {
                        live.resolve_target(&matched.target, require_udp)
                            .or_else(|| live.primary_node(require_udp))
                    }
                };
                if let Some(node) = resolve(udp).filter(|n| !udp || !node_disables_udp(live, n)) {
                    self.record_flow_meta(
                        &flow,
                        FlowMeta {
                            process,
                            rule_line: None,
                            rule: Some(rule_label),
                            target: Some(node.clone()),
                        },
                    );
                    return TunRouteAction::Outbound(node_tag(&node));
                }
                if udp && resolve(false).is_some() {
                    // Fast-reject UDP (including QUIC UDP/443) when the matched proxy target
                    // does not support UDP, so browsers fall back to TCP/443 immediately
                    // instead of stalling or falling through to DIRECT rules.
                    return TunRouteAction::Reject;
                }
            }
        }
        // Priority 02: User service / domain overrides.
        if let Some(matched) = self.match_domain_rule(flow.domain) {
            let rule_label = format!("Service: {}", matched.service);
            let process = if let Some((id, _)) = &cached_owner {
                sanitize_process_name(id.name())
            } else if self.flow_meta.is_some() && flow.source.is_some() {
                self.lookup_owner(&flow, false, false)
                    .await
                    .and_then(|(id, _)| sanitize_process_name(id.name()))
            } else {
                None
            };
            if matched.target.eq_ignore_ascii_case("DIRECT") {
                if !is_torrent_flow && self.can_offload_bulk_cdn_direct(&flow, rule_network) {
                    self.maybe_offload_direct(&flow);
                }
                self.record_flow_meta(
                    &flow,
                    FlowMeta {
                        process,
                        rule_line: None,
                        rule: Some(rule_label),
                        target: Some("DIRECT".into()),
                    },
                );
                return TunRouteAction::Outbound(DIRECT.into());
            }
            if matched.target.eq_ignore_ascii_case("REJECT") {
                return TunRouteAction::Reject;
            }
            if let FlowPolicy::Live(live) = &self.policy {
                let udp = flow.network == Network::Udp;
                let resolve = |require_udp: bool| {
                    if matched.target.eq_ignore_ascii_case("AUTO")
                        || matched.target.eq_ignore_ascii_case("PROXY")
                    {
                        live.primary_node(require_udp)
                    } else {
                        live.resolve_target(&matched.target, require_udp)
                            .or_else(|| live.primary_node(require_udp))
                    }
                };
                if let Some(node) = resolve(udp).filter(|n| !udp || !node_disables_udp(live, n)) {
                    self.record_flow_meta(
                        &flow,
                        FlowMeta {
                            process,
                            rule_line: None,
                            rule: Some(rule_label),
                            target: Some(node.clone()),
                        },
                    );
                    return TunRouteAction::Outbound(node_tag(&node));
                }
                if udp && resolve(false).is_some() {
                    return TunRouteAction::Reject;
                }
            }
        }
        // Priority 02b: Automatic torrent / P2P DIRECT bypass in Rule mode when no explicit
        // AppRule or DomainRule overrides it and kill-switch guard_apps are inactive.
        // CRITICAL: Never install `/32` kernel offload routes for P2P / torrent flows so
        // thousands of random peer IPs never pollute Windows routes or evict Steam CDN slots.
        if !self.guard_apps_active && is_torrent_flow {
            let process = cached_owner
                .as_ref()
                .and_then(|(id, _)| sanitize_process_name(id.name()));
            let rule_label = if is_bt_protocol {
                "Torrent Bypass (BitTorrent)"
            } else {
                "Torrent Bypass"
            };
            self.record_flow_meta(
                &flow,
                FlowMeta {
                    process,
                    rule_line: None,
                    rule: Some(rule_label.into()),
                    target: Some("DIRECT".into()),
                },
            );
            return TunRouteAction::Outbound(DIRECT.into());
        }
        let mut plan = self.policy.plan(
            flow.destination,
            rule_network,
            flow.domain,
            flow.ip,
            None,
            None,
        );
        let gaming =
            self.gaming.load(std::sync::atomic::Ordering::Acquire) && !self.apps.is_empty();
        let needs_process_for_policy = gaming
            || !self.services.is_empty()
            || matches!(plan.egress, Egress::Reject("rule_needs_process"));
        let mut process = cached_owner
            .as_ref()
            .and_then(|(id, _)| sanitize_process_name(id.name()));
        if needs_process_for_policy {
            let strict_owner = gaming || !self.services.is_empty();
            let (identity, service) = if used_override {
                cached_owner.clone().unwrap_or_default()
            } else if !strict_owner
                && self.services.is_empty()
                && let Some(pair) = cached_owner.as_ref()
            {
                pair.clone()
            } else {
                match self
                    .lookup_owner(&flow, strict_owner, !self.services.is_empty())
                    .await
                {
                    Some(pair) => pair,
                    None if strict_owner => return TunRouteAction::Reject,
                    None => Default::default(),
                }
            };
            is_torrent_flow |= is_torrent_client_process(identity.name());
            process = sanitize_process_name(identity.name());
            plan = self.policy.plan_resolved(
                flow.destination,
                rule_network,
                flow.domain,
                flow.ip,
                identity.name(),
                identity.image.as_deref(),
                true,
            );
            // An explicit rejection always wins, including over a gaming exception.
            if !matches!(plan.egress, Egress::Reject(_)) {
                if let Some(target) = service {
                    if target == "DIRECT" {
                        self.record_flow_meta(
                            &flow,
                            FlowMeta {
                                process,
                                rule_line: None,
                                rule: Some("ServiceOverride".into()),
                                target: Some(target),
                            },
                        );
                        return TunRouteAction::Outbound(DIRECT.into());
                    }
                    let udp = flow.network == Network::Udp;
                    if let FlowPolicy::Live(live) = &self.policy
                        && let Some(node) = live
                            .resolve_target(&target, udp)
                            .filter(|n| !udp || !node_disables_udp(live, n))
                    {
                        self.record_flow_meta(
                            &flow,
                            FlowMeta {
                                process,
                                rule_line: None,
                                rule: Some("ServiceOverride".into()),
                                target: Some(target),
                            },
                        );
                        return TunRouteAction::Outbound(node_tag(&node));
                    }
                    return TunRouteAction::Reject;
                }
                if gaming
                    && identity
                        .image
                        .as_deref()
                        .is_some_and(|image| self.matches_gaming_path(image))
                {
                    if !is_torrent_flow && self.can_offload_bulk_cdn_direct(&flow, rule_network) {
                        self.maybe_offload_direct(&flow);
                    }
                    self.record_flow_meta(
                        &flow,
                        FlowMeta {
                            process,
                            rule_line: None,
                            rule: Some("Gaming Mode".into()),
                            target: Some("DIRECT".into()),
                        },
                    );
                    return TunRouteAction::Outbound(DIRECT.into());
                }
            }
        }
        let action = match plan.egress {
            Egress::Direct => {
                // Install global `/32` / `/128` host offload routes only for non-torrent flows:
                // 1. Pure destination-IP rules (`IP-CIDR`, `IP-CIDR6`, `GEOIP`, `IP-ASN`,
                //    `RULE-SET` with `behavior: ipcidr`) when no `guard_apps` or non-`DIRECT`
                //    per-app/service rules could conflict.
                // 2. Dedicated bulk game-download CDNs (`*.steamcontent.com`, etc.) whose
                //    resolved IP is NOT a shared Anycast CDN and NOT proxied by an explicit IP rule.
                if !is_torrent_flow
                    && ((plan.pure_ip_rule && self.can_offload_pure_ip_direct())
                        || self.can_offload_bulk_cdn_direct(&flow, rule_network))
                {
                    self.maybe_offload_direct(&flow);
                }
                TunRouteAction::Outbound(DIRECT.into())
            }
            Egress::Dns(node) => TunRouteAction::Outbound(node_tag(&node)),
            Egress::Vless(_) => plan
                .decision
                .node
                .as_deref()
                .filter(|node| {
                    flow.network != Network::Udp
                        || !matches!(&self.policy, FlowPolicy::Live(live) if node_disables_udp(live, node))
                })
                .map_or(TunRouteAction::Reject, |node| {
                    TunRouteAction::Outbound(node_tag(node))
                }),
            Egress::Reject("rule_needs_ip") => TunRouteAction::Resolve,
            Egress::Reject(_) => TunRouteAction::Reject,
        };
        if matches!(action, TunRouteAction::Outbound(_)) && self.flow_meta.is_some() {
            if !needs_process_for_policy && cached_owner.is_none() && flow.source.is_some() {
                process = self
                    .lookup_owner(&flow, false, false)
                    .await
                    .and_then(|(id, _)| sanitize_process_name(id.name()));
            }
            self.record_flow_meta(
                &flow,
                FlowMeta {
                    process,
                    rule_line: plan.decision.rule_line,
                    rule: plan.decision.rule.clone(),
                    target: plan.decision.target.clone(),
                },
            );
        }
        action
    }
}

pub(crate) fn load_offline_policy(
    options: &TunPolicyConfig,
    selected_profile: &str,
    gaming: Arc<std::sync::atomic::AtomicBool>,
    route_mode: Arc<std::sync::atomic::AtomicU8>,
    domain_rules: Arc<std::sync::RwLock<Vec<vpn_ipc::DomainRule>>>,
    app_rules: Arc<std::sync::RwLock<Vec<vpn_ipc::AppRule>>>,
) -> io::Result<TunPolicy> {
    let profile = if selected_profile == "default" {
        &options.profile
    } else {
        options
            .profiles
            .get(selected_profile)
            .ok_or_else(|| io::Error::other("unknown Remnawave profile"))?
    };
    let source = RoutingSource::open(profile)?;
    let mut paths = options.mrs.clone();
    if let Some(cache) = &options.provider_cache {
        for spec in source.remote_providers()? {
            if paths.contains_key(&spec.name) {
                continue;
            }
            let identity = serde_json::to_vec(&(&spec.name, &spec.url, &spec.proxy))?;
            let path = cache.join(format!(
                "{:x}.{}",
                sha2::Sha256::digest(identity),
                spec.format.extension()
            ));
            if path.is_file() {
                paths.insert(spec.name, path);
            }
        }
    }
    let live = Arc::new(LivePolicy::from_compiled(
        source.compiled_outbounds()?,
        options.selections.as_deref(),
        false,
        None,
        source.udp_disabled_nodes(),
        Default::default(),
    )?);
    live.publish(source.rules(&paths)?, 1);
    Ok(TunPolicy::new(live)
        .applications(options, gaming)
        .domain_rules(domain_rules)
        .app_rules(app_rules)
        .route_mode(route_mode))
}

pub(crate) async fn prepare(
    options: &TunPolicyConfig,
    selected_profile: &str,
    core: &mut CoreConfig,
    protection: Option<Arc<dyn SocketProtector>>,
    experiments: vpn_ipc::AwgExperiments,
) -> io::Result<(Arc<LivePolicy>, Option<ProviderManager>)> {
    let profile = if selected_profile == "default" {
        &options.profile
    } else {
        options
            .profiles
            .get(selected_profile)
            .ok_or_else(|| io::Error::other("unknown Remnawave profile"))?
    };
    prepare_source(
        options,
        RoutingSource::open(profile)?,
        core,
        protection,
        experiments,
    )
    .await
}

pub(super) async fn prepare_source(
    options: &TunPolicyConfig,
    mut source: RoutingSource,
    core: &mut CoreConfig,
    protection: Option<Arc<dyn SocketProtector>>,
    experiments: vpn_ipc::AwgExperiments,
) -> io::Result<(Arc<LivePolicy>, Option<ProviderManager>)> {
    let mut excluded_builder = xray_config::DomainMatcherSet::builder();
    for entry in source.sniffer_skip_domains() {
        let matcher = match entry {
            vpn_subscription::SnifferSkipDomain::Suffix(domain) => {
                xray_config::DomainMatcher::Suffix(domain)
            }
            vpn_subscription::SnifferSkipDomain::Full(domain) => {
                xray_config::DomainMatcher::Full(domain)
            }
        };
        excluded_builder.insert(&matcher, xray_config::DomainNameMode::Routing);
    }
    let domains_excluded = excluded_builder.build().unwrap_or_default();
    for inbound in &mut core.inbounds {
        if inbound.sniffing.is_none() {
            inbound.sniffing = Some(xray_config::InboundSniffingConfig {
                enabled: true,
                dest_override: vec![
                    xray_config::SniffingDestination::Http,
                    xray_config::SniffingDestination::Tls,
                    xray_config::SniffingDestination::Quic,
                ],
                metadata_only: false,
                route_only: true,
                domains_excluded: domains_excluded.clone(),
                ..Default::default()
            });
        }
    }
    let compiled = source.compiled_outbounds()?;
    let raw_initial_selections = options
        .selections
        .as_deref()
        .and_then(|path| {
            path.try_exists()
                .ok()
                .filter(|exists| *exists)
                .map(|_| path)
        })
        .and_then(|path| crate::policy::read_selections(path).ok())
        .unwrap_or_default();
    let initial_selections = compiled
        .groups
        .retain_valid_selections(&raw_initial_selections);
    let empty_health = Default::default();
    let empty_auto = Default::default();
    let mut generated = vec![json!({"tag": DIRECT, "protocol": "freedom"})];
    if core.outbounds.iter().any(|value| {
        value
            .tag
            .as_deref()
            .is_some_and(|tag| tag == DIRECT || tag.starts_with(NODE_PREFIX))
    }) {
        return Err(io::Error::other(
            "core profile uses a reserved Yokaze outbound tag",
        ));
    }
    for (name, value) in &compiled.xray_nodes {
        let mut outbound = value.clone();
        outbound["tag"] = json!(node_tag(name));
        if let Some(raw_detour) = outbound
            .pointer("/streamSettings/sockopt/dialerProxy")
            .and_then(Value::as_str)
            .map(str::to_owned)
        {
            let resolved_tag = if raw_detour.eq_ignore_ascii_case("DIRECT")
                || compiled.direct_nodes.contains(&raw_detour)
            {
                DIRECT.to_owned()
            } else if compiled.xray_nodes.contains_key(&raw_detour)
                || compiled.awg_nodes.contains_key(&raw_detour)
            {
                node_tag(&raw_detour)
            } else if let Some(member) = compiled.groups.resolve(
                &raw_detour,
                &initial_selections,
                &empty_health,
                &empty_auto,
            ) {
                if member == "DIRECT" || compiled.direct_nodes.contains(member) {
                    DIRECT.to_owned()
                } else {
                    node_tag(member)
                }
            } else {
                node_tag(&raw_detour)
            };
            outbound["streamSettings"]["sockopt"]["dialerProxy"] = json!(resolved_tag);
        }
        generated.push(outbound);
    }
    for name in &compiled.dns_nodes {
        generated.push(json!({"tag": node_tag(name), "protocol": "dns"}));
    }
    let mut config = json!({"outbounds": generated});
    if options.import_dns {
        config["dns"] = compile_dns(source.dns())?;
    }
    let parsed = xray_config::parse_xray_json(&config.to_string())
        .map_err(|_| io::Error::other("invalid Remnawave outbounds or DNS settings"))?;
    if !parsed.diagnostics.is_empty() {
        return Err(io::Error::other(
            "unsupported Remnawave outbounds or DNS settings",
        ));
    }
    // Keep the base profile's default outbound for internal DNS. The TUN hook
    // requires an explicit tag for every application flow.
    if core.outbounds.is_empty() {
        return Err(io::Error::other(
            "core profile requires an outbound for internal DNS",
        ));
    }
    core.outbounds.extend(parsed.config.outbounds);
    if options.import_dns {
        core.dns = parsed.config.dns;
        core.dns.enable_parallel_query = true;
        core.dns.serve_stale = true;
        core.dns.serve_expired_ttl = 3600;
        apply_multi_server_dns_timeout(&mut core.dns);
    }
    let mut live = LivePolicy::from_compiled(
        compiled,
        options.selections.as_deref(),
        false,
        protection,
        source.udp_disabled_nodes(),
        experiments,
    )?;
    if options.import_dns {
        live.filter = source.import_dns()?;
        let dns = source.dns().unwrap();
        if dns.get("enhanced-mode").and_then(Value::as_str) == Some("fake-ip") {
            let pool = normalize_fake_ip_range(
                dns.get("fake-ip-range")
                    .and_then(Value::as_str)
                    .unwrap_or("198.18.0.0/16"),
            );
            live.fake_ip_ipv4_pool = pool.parse::<ipnet::Ipv4Net>().ok();
        }
        live.fake_ip_ipv6_pool = parse_fake_ip_ipv6_pool(dns)?;
        let query_strategy = if dns.get("ipv6") == Some(&Value::Bool(false)) {
            "UseIPv4"
        } else {
            "UseIP"
        };
        for key in ["default-nameserver", "proxy-server-nameserver"] {
            if let Some(servers) = dns.get(key) {
                live.bootstrap
                    .push(compile_dns_stage(servers, query_strategy, true)?);
            }
        }
        if live.filter.policies.len() > 128 {
            return Err(io::Error::other("too many DNS policies"));
        }
        for (_, addresses) in &live.filter.policies {
            live.resolvers
                .push(compile_dns_stage(&json!(addresses), query_strategy, false)?);
        }
    }
    if !live.bootstrap.is_empty() {
        live.bootstrap_resolver = Some(xray_core_rs::Core::protected_bootstrap(
            core,
            live.protection.clone(),
            &live.bootstrap,
        ));
    }
    let live = Arc::new(live);
    let providers = match &options.provider_cache {
        Some(cache) => {
            Some(ProviderManager::prepare(source, live.clone(), &options.mrs, cache).await?)
        }
        None => {
            live.publish(source.rules(&options.mrs)?, 1);
            None
        }
    };
    Ok((live, providers))
}

pub(crate) fn node_tag(node: &str) -> String {
    format!("{NODE_PREFIX}{node}")
}

/// Top public IPv4 resolvers whose plain UDP/53 queries are transparently
/// hijacked to MSK-IX (`res-nsdi.ru`) by Russian TSPU/ISP middleboxes,
/// returning forged `NXDOMAIN` in 1–2 ms and losing parallel-query races.
/// DoH, DoT, and TCP/53 to the exact same IP literals have 0% hijack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HijackedPublicUdpDns {
    /// Resolvers whose TLS certificates include the IPv4 literal in their SAN
    /// and support RFC 8484 DoH (`/dns-query`), RFC 7858 DoT (`:853`), and TCP/53.
    DohDotTcp(Ipv4Addr),
    /// OpenDNS resolvers: lack IP-SAN DoH/DoT certificates, upgraded to TCP/53.
    TcpOnly(Ipv4Addr),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HardenedDnsRoute {
    /// `default-nameserver` / `proxy-server-nameserver` executed directly by
    /// `Core::protected_bootstrap` via `DirectDnsQueryTransport` with protected sockets.
    Bootstrap,
    /// Explicit `#DIRECT` entry in `nameserver` or `nameserver-policy`.
    Direct,
    /// Untagged entry in `nameserver` or `nameserver-policy`, routed through the
    /// base core profile's default outbound (`core.outbounds[0]`, `freedom` in
    /// Yokaze Remnawave setups, or a custom default outbound if configured).
    DefaultRouted,
}

fn detect_hijacked_public_udp_dns(
    parsed: &vpn_subscription::dns::ParsedUpstream,
) -> Option<HijackedPublicUdpDns> {
    if parsed.is_system || parsed.transport != vpn_subscription::dns::DnsTransport::Udp {
        return None;
    }
    let ip = if let Ok(ip) = parsed.address.parse::<Ipv4Addr>() {
        ip
    } else if let Ok(socket) = parsed.address.parse::<SocketAddrV4>() {
        if socket.port() != 53 {
            return None;
        }
        *socket.ip()
    } else {
        return None;
    };
    match ip.octets() {
        [1, 1, 1, 1] | [1, 0, 0, 1] | [8, 8, 8, 8] | [8, 8, 4, 4] => {
            Some(HijackedPublicUdpDns::DohDotTcp(ip))
        }
        [208, 67, 222, 222] | [208, 67, 220, 220] => Some(HijackedPublicUdpDns::TcpOnly(ip)),
        _ => None,
    }
}

fn harden_hijacked_public_udp_dns(
    target: HijackedPublicUdpDns,
    route: HardenedDnsRoute,
) -> Vec<Value> {
    // `xray-config` recognizes `https+local://`, `https://`, `tls://`,
    // `tcp+local://`, and `tcp://` (it does not support a `tls+local://` scheme;
    // passing `tls+local://` falls through to a broken Classic UDP/53 domain).
    //
    // - In `Bootstrap`, `Core::protected_bootstrap` uses `DirectDnsQueryTransport`,
    //   which executes `tls://` directly over protected TCP+TLS with IP-SAN
    //   verification alongside `https+local://` and `tcp+local://`.
    // - In `Direct`, `https+local://` and `tcp+local://` bypass routing directly,
    //   while `tls://` carries `tag: "yokaze-dns:DIRECT"` so `RoutedDnsQueryTransport`
    //   routes DoT through `yokaze-direct` (`freedom`).
    // - In `DefaultRouted`, routed `https://`, `tls://`, and `tcp://` follow
    //   `core.outbounds[0]` (eliminating UDP/53 hijack on `freedom` without
    //   bypassing any custom default outbound).
    match (target, route) {
        (HijackedPublicUdpDns::DohDotTcp(ip), HardenedDnsRoute::Bootstrap) => vec![
            json!(format!("https+local://{ip}/dns-query")),
            json!(format!("tls://{ip}:853")),
            json!(format!("tcp+local://{ip}:53")),
        ],
        // - In `Direct`, all three transports carry `tag: "yokaze-dns:DIRECT"` so
        //   `xray-config` assigns them one shared `policy_id` and `enable_parallel_query`
        //   races DoH, DoT, and TCP/53 (plus any sibling `#DIRECT` servers) together
        //   instead of splitting them into sequential single-server groups. Local
        //   schemes (`https+local://`, `tcp+local://`) still bypass routing directly,
        //   while `tls://` routes through `yokaze-direct` (`freedom`).
        (HijackedPublicUdpDns::DohDotTcp(ip), HardenedDnsRoute::Direct) => vec![
            dns_server_object_with_tag(&format!("https+local://{ip}/dns-query"), "DIRECT"),
            dns_server_object_with_tag(&format!("tls://{ip}:853"), "DIRECT"),
            dns_server_object_with_tag(&format!("tcp+local://{ip}:53"), "DIRECT"),
        ],
        (HijackedPublicUdpDns::DohDotTcp(ip), HardenedDnsRoute::DefaultRouted) => vec![
            json!(format!("https://{ip}/dns-query")),
            json!(format!("tls://{ip}:853")),
            json!(format!("tcp://{ip}:53")),
        ],
        (HijackedPublicUdpDns::TcpOnly(ip), HardenedDnsRoute::Bootstrap) => {
            vec![json!(format!("tcp+local://{ip}:53"))]
        }
        (HijackedPublicUdpDns::TcpOnly(ip), HardenedDnsRoute::Direct) => {
            vec![dns_server_object_with_tag(
                &format!("tcp+local://{ip}:53"),
                "DIRECT",
            )]
        }
        (HijackedPublicUdpDns::TcpOnly(ip), HardenedDnsRoute::DefaultRouted) => {
            vec![json!(format!("tcp://{ip}:53"))]
        }
    }
}

/// Tighter per-server DNS timeout for compiled Mihomo stages that have 2+
/// fallback/racing servers, so a blackholed primary server fails over well
/// inside the 5s TUN DNS deadline while single-server stages retain Xray's 4s.
const MULTI_SERVER_DNS_TIMEOUT_MS: u64 = 2_000;

fn apply_multi_server_dns_timeout(dns_cfg: &mut xray_config::DnsConfig) {
    if dns_cfg.servers.len() < 2 {
        return;
    }
    for server in &mut dns_cfg.servers {
        match server {
            xray_config::DnsServerConfig::Policy(policy) => {
                if policy.timeout_ms == 0 {
                    policy.timeout_ms = MULTI_SERVER_DNS_TIMEOUT_MS;
                }
            }
            xray_config::DnsServerConfig::Ip(addr) => {
                *server = xray_config::DnsServerConfig::Policy(Box::new(
                    xray_config::DnsNameServerConfig {
                        endpoint: xray_config::DnsServerEndpoint::Ip(*addr),
                        transport: xray_config::DnsServerTransport::Classic,
                        https_path: None,
                        domains: Default::default(),
                        expected_ips: Default::default(),
                        unexpected_ips: Default::default(),
                        tag: String::new(),
                        timeout_ms: MULTI_SERVER_DNS_TIMEOUT_MS,
                        skip_fallback: false,
                        query_strategy: xray_config::DnsQueryStrategy::UseIp,
                        check_system_routes: false,
                        final_query: false,
                        client_ip: None,
                        policy_key: xray_config::DEFAULT_DNS_POLICY_KEY.to_owned(),
                    },
                ));
            }
            xray_config::DnsServerConfig::Domain { domain, port } => {
                let endpoint = xray_config::DnsServerEndpoint::Domain {
                    domain: std::mem::take(domain),
                    port: *port,
                };
                *server = xray_config::DnsServerConfig::Policy(Box::new(
                    xray_config::DnsNameServerConfig {
                        endpoint,
                        transport: xray_config::DnsServerTransport::Classic,
                        https_path: None,
                        domains: Default::default(),
                        expected_ips: Default::default(),
                        unexpected_ips: Default::default(),
                        tag: String::new(),
                        timeout_ms: MULTI_SERVER_DNS_TIMEOUT_MS,
                        skip_fallback: false,
                        query_strategy: xray_config::DnsQueryStrategy::UseIp,
                        check_system_routes: false,
                        final_query: false,
                        client_ip: None,
                        policy_key: xray_config::DEFAULT_DNS_POLICY_KEY.to_owned(),
                    },
                ));
            }
        }
    }
}

fn compile_dns_stage(
    servers: &Value,
    query_strategy: &str,
    bootstrap: bool,
) -> io::Result<xray_config::DnsConfig> {
    let invalid = || io::Error::other("invalid DNS resolver stage");
    let list = servers
        .as_array()
        .filter(|v| !v.is_empty())
        .ok_or_else(invalid)?;
    let translated = compile_dns_servers(list, bootstrap)?;
    let raw = json!({
        "dns": {"servers": translated, "queryStrategy": query_strategy},
        "outbounds": [{"protocol": "freedom"}]
    });
    let parsed = xray_config::parse_xray_json(&raw.to_string()).map_err(|_| invalid())?;
    if !parsed.diagnostics.is_empty() {
        return Err(invalid());
    }
    let mut dns_cfg = parsed.config.dns;
    dns_cfg.enable_parallel_query = true;
    dns_cfg.serve_stale = true;
    dns_cfg.serve_expired_ttl = 3600;
    apply_multi_server_dns_timeout(&mut dns_cfg);
    Ok(dns_cfg)
}

fn compile_dns_servers(list: &[Value], bootstrap: bool) -> io::Result<Vec<Value>> {
    let mut translated = Vec::with_capacity(list.len().min(MAX_XRAY_DNS_SERVERS));
    for entry in list {
        let raw = entry
            .as_str()
            .ok_or_else(|| io::Error::other("invalid DNS resolver stage"))?;
        for server in compile_dns_server_entries(raw, bootstrap)? {
            if translated.len() < MAX_XRAY_DNS_SERVERS && !translated.contains(&server) {
                translated.push(server);
            }
        }
    }
    Ok(translated)
}

fn compile_dns_server_entries(raw: &str, bootstrap: bool) -> io::Result<Vec<Value>> {
    let parsed = vpn_subscription::dns::parse_upstream(raw)
        .map_err(|_| io::Error::other("invalid Mihomo DNS server entry"))?;
    if let Some(hijacked) = detect_hijacked_public_udp_dns(&parsed) {
        if bootstrap {
            return Ok(harden_hijacked_public_udp_dns(
                hijacked,
                HardenedDnsRoute::Bootstrap,
            ));
        }
        match parsed.proxy.as_deref() {
            Some(proxy) if proxy.eq_ignore_ascii_case("DIRECT") => {
                return Ok(harden_hijacked_public_udp_dns(
                    hijacked,
                    HardenedDnsRoute::Direct,
                ));
            }
            None => {
                return Ok(harden_hijacked_public_udp_dns(
                    hijacked,
                    HardenedDnsRoute::DefaultRouted,
                ));
            }
            Some(_) => {}
        }
    }
    Ok(vec![compile_dns_server(raw, bootstrap)?])
}

fn compile_dns_server(raw: &str, bootstrap: bool) -> io::Result<Value> {
    let parsed = vpn_subscription::dns::parse_upstream(raw)
        .map_err(|_| io::Error::other("invalid Mihomo DNS server entry"))?;
    if parsed.is_system {
        return Ok(json!("localhost"));
    }
    let addr = parsed.address;
    let is_explicit_direct = parsed
        .proxy
        .as_deref()
        .is_some_and(|p| p.eq_ignore_ascii_case("DIRECT"));
    if bootstrap {
        if let Some(rest) = addr.strip_prefix("https://") {
            return Ok(json!(format!("https+local://{rest}")));
        }
        if let Some(rest) = addr.strip_prefix("h3://") {
            return Ok(json!(format!("h3+local://{rest}")));
        }
        if let Some(rest) = addr.strip_prefix("tls://") {
            return Ok(json!(format!("tls+local://{rest}")));
        }
        if let Some(rest) = addr.strip_prefix("tcp://") {
            return Ok(json!(format!("tcp+local://{rest}")));
        }
        if let Some(rest) = addr.strip_prefix("quic://") {
            return Ok(json!(format!("quic+local://{rest}")));
        }
        return Ok(json!(addr));
    }
    if is_explicit_direct {
        // Tag every `#DIRECT` entry uniformly with `yokaze-dns:DIRECT` so
        // `xray-config` assigns one shared `policy_id` and `enable_parallel_query`
        // races all `#DIRECT` servers together regardless of transport.
        let local_or_direct = if let Some(rest) = addr.strip_prefix("https://") {
            format!("https+local://{rest}")
        } else if let Some(rest) = addr.strip_prefix("h3://") {
            format!("h3+local://{rest}")
        } else if let Some(rest) = addr.strip_prefix("tcp://") {
            format!("tcp+local://{rest}")
        } else if let Some(rest) = addr.strip_prefix("quic://") {
            format!("quic+local://{rest}")
        } else {
            addr
        };
        return Ok(dns_server_object_with_tag(&local_or_direct, "DIRECT"));
    }
    if let Some(proxy) = parsed.proxy {
        return Ok(dns_server_object_with_tag(&addr, &proxy));
    }
    Ok(json!(addr))
}

fn dns_server_object_with_tag(addr: &str, target: &str) -> Value {
    let tag = format!("{DNS_TAG_PREFIX}{target}");
    if addr.contains("://") {
        return json!({"address": addr, "tag": tag});
    }
    if let Ok(socket) = addr.parse::<SocketAddr>() {
        return json!({
            "address": socket.ip().to_string(),
            "port": socket.port(),
            "tag": tag,
        });
    }
    if let Some((host, port)) = addr.rsplit_once(':')
        && !host.contains(':')
        && let Ok(port) = port.parse::<u16>()
        && port != 0
    {
        return json!({
            "address": host,
            "port": port,
            "tag": tag,
        });
    }
    json!({"address": addr, "tag": tag})
}

fn normalize_fake_ip_range(raw: &str) -> String {
    if let Ok(net) = raw.trim().parse::<ipnet::Ipv4Net>() {
        return net.trunc().to_string();
    }
    raw.trim().to_owned()
}

fn parse_fake_ip_ipv6_pool(
    dns: &Map<String, Value>,
) -> io::Result<Option<(std::net::Ipv6Addr, u8)>> {
    if dns.get("enhanced-mode").and_then(Value::as_str) != Some("fake-ip") {
        return Ok(None);
    }
    let ipv6_enabled = dns.get("ipv6").and_then(Value::as_bool).unwrap_or(true);
    if !ipv6_enabled {
        return Ok(None);
    }
    if let Some(raw) = dns.get("fake-ip-range6").and_then(Value::as_str) {
        let net: ipnet::Ipv6Net = raw
            .trim()
            .parse()
            .map_err(|_| io::Error::other("invalid fake-ip-range6 CIDR"))?;
        if net.prefix_len() > 96 {
            return Err(io::Error::other("fake-ip-range6 prefix must be <= 96"));
        }
        return Ok(Some((net.network(), net.prefix_len())));
    }
    // Standard Clash/Mihomo IPv6 Fake-IP pool (`fc00::/18`) when ipv6 is enabled.
    Ok(Some((
        std::net::Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0),
        18,
    )))
}

fn compile_dns(dns: Option<&Map<String, Value>>) -> io::Result<Value> {
    let invalid = || {
        io::Error::other(
            "unsupported Remnawave DNS setting; use the explicit core DNS profile for this policy",
        )
    };
    let Some(dns) = dns else {
        return Err(invalid());
    };
    if dns.keys().any(|key| {
        !matches!(
            key.as_str(),
            "enable"
                | "ipv6"
                | "enhanced-mode"
                | "fake-ip-range"
                | "fake-ip-range6"
                | "fake-ip-ttl"
                | "nameserver"
                | "nameserver-policy"
                | "fake-ip-filter"
                | "fake-ip-filter-mode"
                | "default-nameserver"
                | "proxy-server-nameserver"
                | "direct-nameserver"
                | "prefer-h3"
                | "use-hosts"
                | "use-system-hosts"
                | "respect-rules"
                | "fallback"
                | "fallback-filter"
                | "cache-algorithm"
                | "listen"
        )
    }) {
        return Err(invalid());
    }
    if dns
        .get("enable")
        .is_some_and(|value| value.as_bool() != Some(true))
        || dns.get("ipv6").is_some_and(|value| !value.is_boolean())
        || dns
            .get("enhanced-mode")
            .is_some_and(|value| !value.is_string())
        || dns
            .get("fake-ip-range")
            .is_some_and(|value| !value.is_string())
        || dns
            .get("fake-ip-range6")
            .is_some_and(|value| !value.is_string())
        || dns
            .get("fake-ip-ttl")
            .is_some_and(|value| value.as_u64().is_none())
    {
        return Err(invalid());
    }
    let _ = parse_fake_ip_ipv6_pool(dns).map_err(|_| invalid())?;
    let mut config = json!({"queryStrategy": if dns.get("ipv6").and_then(Value::as_bool) == Some(false) { "UseIPv4" } else { "UseIP" }});
    match dns.get("enhanced-mode").and_then(Value::as_str) {
        Some("fake-ip") => {
            let pool = normalize_fake_ip_range(
                dns.get("fake-ip-range")
                    .and_then(Value::as_str)
                    .unwrap_or("198.18.0.0/16"),
            );
            config["fakeIp"] = json!({
                "enabled": true,
                "ipv4Pool": pool,
                "ttl": dns.get("fake-ip-ttl").and_then(Value::as_u64).unwrap_or(60),
            });
        }
        None | Some("redir-host") => {}
        _ => return Err(invalid()),
    }
    let default = dns
        .get("nameserver")
        .and_then(Value::as_array)
        .ok_or_else(invalid)?;
    if default.is_empty() || default.iter().any(|value| !value.is_string()) {
        return Err(invalid());
    }
    let servers = compile_dns_servers(default, false)?;
    config["servers"] = Value::Array(servers);
    Ok(config)
}

// SCM reports shared hosts as SHARE_PROCESS. Never infer one service from a shared PID.
fn service_target(pid: u32, services: &BTreeMap<String, String>) -> Option<String> {
    use windows_service::{
        service::{ServiceAccess, ServiceState, ServiceType},
        service_manager::{ServiceManager, ServiceManagerAccess},
    };
    if services.is_empty() || pid == 0 {
        return None;
    }
    let scm = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).ok()?;
    services.iter().find_map(|(name, target)| {
        let status = scm
            .open_service(name, ServiceAccess::QUERY_STATUS)
            .ok()?
            .query_status()
            .ok()?;
        (status.process_id == Some(pid)
            && status.current_state == ServiceState::Running
            && status.service_type.contains(ServiceType::OWN_PROCESS))
        .then(|| target.clone())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::atomic::{AtomicU8, Ordering};

    #[tokio::test]
    async fn tun_policy_routes_rule_global_and_direct_modes() {
        let yaml = br#"
proxies:
  - {name: node-a, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-1111-1111-1111-111111111111, udp: true}
  - {name: node-b, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-1111-1111-1111-111111111111, udp: false}
proxy-groups:
  - {name: Proxy, type: select, proxies: [node-a, node-b]}
rules:
  - DOMAIN,direct.example,DIRECT
  - DOMAIN,blocked.example,REJECT
  - MATCH,Proxy
"#;
        let source = RoutingSource::from_bytes(yaml).unwrap();
        let live = Arc::new(LivePolicy::bootstrap(&source, None).unwrap());
        live.publish(source.rules(&BTreeMap::new()).unwrap(), 1);
        let route_mode = Arc::new(AtomicU8::new(0));
        let policy = TunPolicy::new(live.clone()).route_mode(route_mode.clone());
        let dest = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443);

        let flow = |network, domain| TunRouteInput {
            network,
            destination: dest,
            domain: Some(domain),
            ip: None,
            source: None,
            listener: None,
        };
        let label = |action| match action {
            TunRouteAction::Outbound(tag) => format!("outbound:{tag}"),
            TunRouteAction::Reject => "reject".into(),
            TunRouteAction::Resolve => "resolve".into(),
        };

        assert_eq!(
            label(policy.route(flow(Network::Tcp, "direct.example")).await),
            format!("outbound:{DIRECT}")
        );
        assert_eq!(
            label(policy.route(flow(Network::Tcp, "blocked.example")).await),
            "reject"
        );
        assert_eq!(
            label(policy.route(flow(Network::Tcp, "other.example")).await),
            format!("outbound:{}", node_tag("node-a"))
        );

        route_mode.store(2, Ordering::Release);
        assert_eq!(
            label(policy.route(flow(Network::Tcp, "blocked.example")).await),
            format!("outbound:{DIRECT}")
        );
        assert_eq!(
            label(policy.route(flow(Network::Tcp, "other.example")).await),
            format!("outbound:{DIRECT}")
        );

        route_mode.store(1, Ordering::Release);
        assert_eq!(
            label(policy.route(flow(Network::Tcp, "direct.example")).await),
            format!("outbound:{}", node_tag("node-a"))
        );
        assert_eq!(
            label(policy.route(flow(Network::Tcp, "blocked.example")).await),
            format!("outbound:{}", node_tag("node-a"))
        );

        live.select("Proxy", "node-b").unwrap();
        assert_eq!(
            label(policy.route(flow(Network::Tcp, "direct.example")).await),
            format!("outbound:{}", node_tag("node-b"))
        );
        // Global mode fails closed (Reject) when the selected node cannot carry UDP,
        // rather than falling through to DIRECT rules.
        assert_eq!(
            label(policy.route(flow(Network::Udp, "direct.example")).await),
            "reject"
        );
    }

    #[test]
    fn flow_meta_store_records_looks_up_evicts_and_clears() {
        let store = FlowMetaStore::default();
        store.record(
            true,
            "Discord.COM.",
            443,
            FlowMeta {
                process: Some(r"C:\Users\alice\AppData\Local\Discord\discord.exe".into()),
                rule_line: Some(4),
                rule: Some("DOMAIN-SUFFIX".into()),
                target: Some("Proxy".into()),
            },
        );
        let found = store.lookup(true, "discord.com", 443).unwrap();
        assert_eq!(found.process.as_deref(), Some("discord.exe"));
        assert!(!found.process.as_deref().unwrap().contains(":\\"));
        assert_eq!(found.rule_line, Some(4));
        assert_eq!(found.rule.as_deref(), Some("DOMAIN-SUFFIX"));
        assert_eq!(found.target.as_deref(), Some("Proxy"));

        // Separate protocol and port keys do not collide.
        assert!(store.lookup(false, "discord.com", 443).is_none());
        assert!(store.lookup(true, "discord.com", 8443).is_none());

        // Newest-first wins for duplicate keys.
        store.record(
            true,
            "discord.com",
            443,
            FlowMeta {
                process: Some("chrome.exe".into()),
                rule_line: Some(9),
                rule: Some("MATCH".into()),
                target: Some("DIRECT".into()),
            },
        );
        let newest = store.lookup(true, "DISCORD.COM", 443).unwrap();
        assert_eq!(newest.process.as_deref(), Some("chrome.exe"));
        assert_eq!(newest.rule_line, Some(9));

        // Bounded capacity evicts the oldest entries beyond 512.
        store.clear();
        assert!(store.lookup(true, "discord.com", 443).is_none());
        for i in 0..(FLOW_META_CAPACITY + 8) {
            store.record(
                true,
                &format!("host-{i}.example"),
                443,
                FlowMeta {
                    process: Some(format!("app-{i}.exe")),
                    rule_line: Some(i + 1),
                    rule: Some("DOMAIN".into()),
                    target: Some("Proxy".into()),
                },
            );
        }
        assert!(store.lookup(true, "host-0.example", 443).is_none());
        assert!(store.lookup(true, "host-7.example", 443).is_none());
        let retained_oldest = store.lookup(true, "host-8.example", 443).unwrap();
        assert_eq!(retained_oldest.process.as_deref(), Some("app-8.exe"));
        let retained_newest = store
            .lookup(
                true,
                &format!("host-{}.example", FLOW_META_CAPACITY + 7),
                443,
            )
            .unwrap();
        assert_eq!(
            retained_newest.process.as_deref(),
            Some(format!("app-{}.exe", FLOW_META_CAPACITY + 7).as_str())
        );

        store.clear();
        assert!(
            store
                .lookup(
                    true,
                    &format!("host-{}.example", FLOW_META_CAPACITY + 7),
                    443
                )
                .is_none()
        );

        // Pinned active connection survives ring-buffer rollover and unpins when closed.
        store.record(
            true,
            "149.154.167.41",
            443,
            FlowMeta {
                process: Some("AyuGram.exe".into()),
                rule_line: Some(106),
                rule: Some("RULE-SET".into()),
                target: Some("Telegram".into()),
            },
        );
        let pinned = store
            .lookup_or_pin(42, true, true, "149.154.167.41", 443, 0)
            .unwrap();
        assert_eq!(pinned.process.as_deref(), Some("AyuGram.exe"));
        for i in 0..(FLOW_META_CAPACITY + 32) {
            store.record(
                true,
                &format!("churn-{i}.example"),
                443,
                FlowMeta {
                    process: Some("browser.exe".into()),
                    rule_line: Some(1),
                    rule: Some("MATCH".into()),
                    target: Some("DIRECT".into()),
                },
            );
        }
        assert!(store.lookup(true, "149.154.167.41", 443).is_none());
        let still_pinned = store
            .lookup_or_pin(42, true, true, "149.154.167.41", 443, 0)
            .unwrap();
        assert_eq!(still_pinned.process.as_deref(), Some("AyuGram.exe"));
        assert_eq!(still_pinned.target.as_deref(), Some("Telegram"));
        let final_on_close = store
            .lookup_or_pin(42, false, true, "149.154.167.41", 443, 0)
            .unwrap();
        assert_eq!(final_on_close.process.as_deref(), Some("AyuGram.exe"));
        assert!(
            store
                .lookup_or_pin(42, false, true, "149.154.167.41", 443, 0)
                .is_none()
        );
    }

    #[test]
    fn clean_outbound_tag_maps_direct_strips_node_prefix_and_truncates() {
        assert_eq!(clean_outbound_tag(None), None);
        assert_eq!(
            clean_outbound_tag(Some(DIRECT.into())),
            Some("DIRECT".into())
        );
        assert_eq!(
            clean_outbound_tag(Some(node_tag("NL-01"))),
            Some("NL-01".into())
        );
        assert_eq!(clean_outbound_tag(Some(NODE_PREFIX.into())), None);
        assert_eq!(
            clean_outbound_tag(Some("custom-outbound".into())),
            Some("custom-outbound".into())
        );
        let long_node = "n".repeat(300);
        let cleaned = clean_outbound_tag(Some(node_tag(&long_node))).unwrap();
        assert_eq!(cleaned.len(), 256);
        assert_eq!(
            clean_outbound_tag(Some("yokaze-node:clean\nname".into())),
            Some("cleanname".into())
        );
    }

    #[test]
    fn tun_policy_explain_covers_rule_global_direct_gaming_and_process_rules() {
        let yaml = br#"
proxies:
  - {name: node-a, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-1111-1111-1111-111111111111, udp: true}
  - {name: node-b, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-1111-1111-1111-111111111111, udp: false}
proxy-groups:
  - {name: Proxy, type: select, proxies: [node-a, node-b]}
rules:
  - PROCESS-NAME,discord.exe,Proxy
  - DOMAIN,direct.example,DIRECT
  - DOMAIN,blocked.example,REJECT
  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
  - MATCH,Proxy
"#;
        let source = RoutingSource::from_bytes(yaml).unwrap();
        let live = Arc::new(LivePolicy::bootstrap(&source, None).unwrap());
        live.publish(source.rules(&BTreeMap::new()).unwrap(), 7);

        let gaming = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let route_mode = Arc::new(AtomicU8::new(0));
        let config = TunPolicyConfig {
            profile: PathBuf::from("unused.yaml"),
            profiles: BTreeMap::new(),
            selections: None,
            provider_cache: None,
            mrs: BTreeMap::new(),
            import_dns: false,
            subscription_source: None,
            refresh_seconds: None,
            gaming_apps: vec![PathBuf::from(r"C:\Games\CS2\cs2.exe")],
            services: BTreeMap::new(),
            domain_rules: vec![],
            app_rules: vec![],
        };
        let policy = TunPolicy::new(live.clone())
            .applications(&config, gaming.clone())
            .route_mode(route_mode.clone());

        // PROCESS-NAME rule matches with process input.
        let discord = policy.explain(Some("direct.example"), Some("discord.exe"), 443, true);
        assert_eq!(discord.revision, 7);
        assert_eq!(discord.rule_line, Some(1));
        assert_eq!(discord.rule.as_deref(), Some("PROCESS-NAME"));
        assert_eq!(discord.target.as_deref(), Some("Proxy"));
        assert_eq!(discord.group.as_deref(), Some("Proxy"));
        assert_eq!(discord.node.as_deref(), Some("node-a"));
        assert_eq!(discord.transport.as_deref(), Some("VLESS RAW"));

        // Missing process stops at PROCESS-NAME with rule_needs_process.
        let needs_proc = policy.explain(Some("direct.example"), None, 443, true);
        assert_eq!(needs_proc.rule_line, Some(1));
        assert_eq!(needs_proc.rule.as_deref(), Some("rule_needs_process"));

        // Non-matching process evaluates subsequent rules.
        let direct = policy.explain(Some("direct.example"), Some("curl.exe"), 443, true);
        assert_eq!(direct.rule_line, Some(2));
        assert_eq!(direct.rule.as_deref(), Some("DOMAIN"));
        assert_eq!(direct.target.as_deref(), Some("DIRECT"));
        assert_eq!(direct.transport.as_deref(), Some("DIRECT"));

        let cidr = policy.explain(Some("10.1.2.3"), Some("curl.exe"), 443, true);
        assert_eq!(cidr.rule_line, Some(4));
        assert_eq!(cidr.rule.as_deref(), Some("IP-CIDR"));
        assert_eq!(cidr.target.as_deref(), Some("DIRECT"));

        let matched = policy.explain(Some("other.example"), Some("curl.exe"), 443, true);
        assert_eq!(matched.rule_line, Some(5));
        assert_eq!(matched.rule.as_deref(), Some("MATCH"));
        assert_eq!(matched.group.as_deref(), Some("Proxy"));
        assert_eq!(matched.node.as_deref(), Some("node-a"));

        // Gaming Mode overrides non-rejected flows by basename or full path.
        gaming.store(true, Ordering::Release);
        let game_by_name = policy.explain(Some("other.example"), Some("CS2.exe"), 27015, false);
        assert_eq!(game_by_name.rule.as_deref(), Some("Gaming Mode"));
        assert_eq!(game_by_name.target.as_deref(), Some("DIRECT"));
        assert_eq!(game_by_name.transport.as_deref(), Some("DIRECT"));

        let game_by_path = policy.explain(
            Some("other.example"),
            Some(r"c:\games\cs2\cs2.exe"),
            27015,
            false,
        );
        assert_eq!(game_by_path.rule.as_deref(), Some("Gaming Mode"));
        assert_eq!(game_by_path.target.as_deref(), Some("DIRECT"));

        let wrong_path = policy.explain(
            Some("other.example"),
            Some(r"D:\Other\cs2.exe"),
            27015,
            false,
        );
        assert_eq!(wrong_path.rule.as_deref(), Some("MATCH"));
        assert_eq!(wrong_path.node.as_deref(), Some("node-a"));

        // Explicit rejection always wins over Gaming Mode.
        let blocked_game = policy.explain(Some("blocked.example"), Some("cs2.exe"), 443, true);
        assert_eq!(blocked_game.rule.as_deref(), Some("DOMAIN"));
        assert_eq!(blocked_game.target.as_deref(), Some("REJECT"));
        assert_eq!(blocked_game.node, None);

        // Global mode resolves primary node and transport.
        route_mode.store(1, Ordering::Release);
        let global = policy.explain(Some("direct.example"), Some("cs2.exe"), 443, true);
        assert_eq!(global.rule.as_deref(), Some("RouteMode::Global"));
        assert_eq!(global.target.as_deref(), Some("node-a"));
        assert_eq!(global.group.as_deref(), Some("Proxy"));
        assert_eq!(global.node.as_deref(), Some("node-a"));
        assert_eq!(global.transport.as_deref(), Some("VLESS RAW"));

        live.select("Proxy", "node-b").unwrap();
        let global_udp_reject =
            policy.explain(Some("direct.example"), Some("curl.exe"), 443, false);
        assert_eq!(global_udp_reject.rule.as_deref(), Some("RouteMode::Global"));
        assert_eq!(global_udp_reject.target.as_deref(), Some("REJECT"));
        assert_eq!(global_udp_reject.node, None);

        // Direct mode overrides everything.
        route_mode.store(2, Ordering::Release);
        let direct_mode = policy.explain(Some("blocked.example"), Some("discord.exe"), 443, true);
        assert_eq!(direct_mode.rule.as_deref(), Some("RouteMode::Direct"));
        assert_eq!(direct_mode.target.as_deref(), Some("DIRECT"));
        assert_eq!(direct_mode.transport.as_deref(), Some("DIRECT"));
    }

    #[tokio::test]
    async fn tun_policy_route_records_flow_meta_and_never_rejects_when_opportunistic_lookup_busy() {
        let yaml = br#"
proxies:
  - {name: node-a, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-1111-1111-1111-111111111111, udp: true}
proxy-groups:
  - {name: Proxy, type: select, proxies: [node-a]}
rules:
  - DOMAIN,direct.example,DIRECT
  - MATCH,Proxy
"#;
        let source = RoutingSource::from_bytes(yaml).unwrap();
        let live = Arc::new(LivePolicy::bootstrap(&source, None).unwrap());
        live.publish(source.rules(&BTreeMap::new()).unwrap(), 1);
        let route_mode = Arc::new(AtomicU8::new(0));
        let store = Arc::new(FlowMetaStore::default());
        let policy = TunPolicy::new(live)
            .route_mode(route_mode.clone())
            .flow_meta(store.clone());
        let dest = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443);

        // Exhaust all 8 owner lookup permits to verify opportunistic attribution does not reject.
        let _permits = policy
            .owner_lookups
            .clone()
            .acquire_many_owned(8)
            .await
            .unwrap();
        let action = policy
            .route(TunRouteInput {
                network: Network::Tcp,
                destination: dest,
                domain: Some("other.example"),
                ip: None,
                source: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 55555)),
                listener: None,
            })
            .await;
        assert!(matches!(action, TunRouteAction::Outbound(tag) if tag == node_tag("node-a")));

        let by_domain = store.lookup(true, "other.example", 443).unwrap();
        assert_eq!(by_domain.process, None);
        assert_eq!(by_domain.rule_line, Some(2));
        assert_eq!(by_domain.rule.as_deref(), Some("MATCH"));
        assert_eq!(by_domain.target.as_deref(), Some("Proxy"));
        let by_ip = store.lookup(true, "93.184.216.34", 443).unwrap();
        assert_eq!(by_ip, by_domain);

        route_mode.store(1, Ordering::Release);
        let action = policy
            .route(TunRouteInput {
                network: Network::Tcp,
                destination: dest,
                domain: Some("direct.example"),
                ip: None,
                source: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 55556)),
                listener: None,
            })
            .await;
        assert!(matches!(action, TunRouteAction::Outbound(tag) if tag == node_tag("node-a")));
        let global_meta = store.lookup(true, "direct.example", 443).unwrap();
        assert_eq!(global_meta.rule.as_deref(), Some("RouteMode::Global"));
        assert_eq!(global_meta.target.as_deref(), Some("node-a"));

        route_mode.store(2, Ordering::Release);
        let action = policy
            .route(TunRouteInput {
                network: Network::Tcp,
                destination: dest,
                domain: Some("direct.example"),
                ip: None,
                source: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 55557)),
                listener: None,
            })
            .await;
        assert!(matches!(action, TunRouteAction::Outbound(tag) if tag == DIRECT));
        let direct_meta = store.lookup(true, "direct.example", 443).unwrap();
        assert_eq!(direct_meta.rule.as_deref(), Some("RouteMode::Direct"));
        assert_eq!(direct_meta.target.as_deref(), Some("DIRECT"));
    }

    #[tokio::test]
    async fn tun_policy_handles_rcode_routed_dns_needs_process_and_dns_out() {
        let yaml = br#"
proxies:
  - {name: node-a, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-1111-1111-1111-111111111111, udp: true}
  - {name: direct-node, type: direct}
  - {name: dns-node, type: dns}
proxy-groups:
  - {name: Proxy, type: select, proxies: [node-a, direct-node]}
dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  nameserver:
    - https://dns.google/dns-query#Proxy
    - system
  nameserver-policy:
    "ads.example,+.tracker.example": rcode://success
    "ru.example": https://dns.yandex.net/dns-query#DIRECT
rules:
  - DST-PORT,53,dns-node
  - PROCESS-NAME,game.exe,direct-node
  - DOMAIN-SUFFIX,example.com,Proxy
  - MATCH,Proxy
"#;
        let mut source = RoutingSource::from_bytes(yaml).unwrap();
        let mut live = LivePolicy::bootstrap(&source, None).unwrap();
        live.filter = source.import_dns().unwrap();
        let live = Arc::new(live);
        live.publish(source.rules(&BTreeMap::new()).unwrap(), 1);
        let policy = TunPolicy::new(live.clone());

        // 1. rcode://success returns NOERROR (0) and bypasses Fake-IP.
        assert_eq!(policy.dns_rcode("ads.example"), Some(0));
        assert_eq!(policy.dns_rcode("sub.tracker.example"), Some(0));
        assert_eq!(policy.dns_rcode("ok.example"), None);
        assert!(policy.real_dns("ads.example"));
        assert!(policy.real_dns("sub.tracker.example"));

        // 2. #<group> DNS tags resolve through live group selection / DIRECT.
        assert_eq!(
            policy.dns_outbound_tag("yokaze-dns:Proxy").as_deref(),
            Some(node_tag("node-a").as_str())
        );
        assert_eq!(
            policy.dns_outbound_tag("yokaze-dns:DIRECT").as_deref(),
            Some(DIRECT)
        );
        live.select("Proxy", "direct-node").unwrap();
        assert_eq!(
            policy.dns_outbound_tag("yokaze-dns:Proxy").as_deref(),
            Some(DIRECT)
        );
        live.select("Proxy", "node-a").unwrap();

        // 3. DST-PORT,53 -> dns proxy node routes to the registered dns outbound tag.
        let dns_dest = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53);
        let action = policy
            .route(TunRouteInput {
                network: Network::Udp,
                destination: dns_dest,
                domain: None,
                ip: Some(dns_dest.ip()),
                source: None,
                listener: None,
            })
            .await;
        assert!(matches!(action, TunRouteAction::Outbound(tag) if tag == node_tag("dns-node")));

        // 4. PROCESS-NAME rule with unattributed flow falls through instead of rejecting.
        let web_dest = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443);
        let action = policy
            .route(TunRouteInput {
                network: Network::Tcp,
                destination: web_dest,
                domain: Some("app.example.com"),
                ip: None,
                source: None,
                listener: None,
            })
            .await;
        assert!(matches!(action, TunRouteAction::Outbound(tag) if tag == node_tag("node-a")));

        // 5. DNS compiler normalizes fake-ip-range 198.18.0.1/16 -> 198.18.0.0/16 and system -> localhost.
        let compiled = compile_dns(source.dns()).unwrap();
        assert_eq!(compiled["fakeIp"]["ipv4Pool"], "198.18.0.0/16");
        let servers = compiled["servers"].as_array().unwrap();
        assert_eq!(servers[0]["tag"], "yokaze-dns:Proxy");
        assert_eq!(servers[1], "localhost");
        assert_eq!(
            parse_fake_ip_ipv6_pool(source.dns().unwrap()).unwrap(),
            None
        );

        // 6. Dual-stack Fake-IP parses explicit fake-ip-range6 and defaults to fc00::/18 when ipv6: true.
        let dual_default: Map<String, Value> = serde_json::from_value(json!({
            "enable": true,
            "ipv6": true,
            "enhanced-mode": "fake-ip",
            "nameserver": ["https://dns.google/dns-query"]
        }))
        .unwrap();
        assert_eq!(
            parse_fake_ip_ipv6_pool(&dual_default).unwrap(),
            Some((std::net::Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 18))
        );
        let dual_custom: Map<String, Value> = serde_json::from_value(json!({
            "enable": true,
            "ipv6": true,
            "enhanced-mode": "fake-ip",
            "fake-ip-range6": "fdfe:dcba:9876::1/64",
            "nameserver": ["https://dns.google/dns-query"]
        }))
        .unwrap();
        assert_eq!(
            parse_fake_ip_ipv6_pool(&dual_custom).unwrap(),
            Some(("fdfe:dcba:9876::".parse().unwrap(), 64))
        );
        assert!(compile_dns(Some(&dual_custom)).is_ok());
        assert_eq!(
            compile_dns_server("tls://1.1.1.1:853", true).unwrap(),
            json!("tls+local://1.1.1.1:853")
        );
        assert_eq!(
            compile_dns_server("h3://dns.google/dns-query#DIRECT", false).unwrap(),
            json!({"address": "h3+local://dns.google/dns-query", "tag": "yokaze-dns:DIRECT"})
        );
    }

    #[test]
    fn anti_tspu_hardens_bootstrap_public_udp_dns_and_deduplicates() {
        use xray_config::{DnsServerEndpoint, DnsServerTransport};

        let raw_list = vec![
            json!("8.8.8.8"),
            json!("8.8.8.8:53"),
            json!("udp://8.8.8.8"),
            json!("1.1.1.1"),
            json!("https://1.1.1.1/dns-query"),
        ];
        let compiled = compile_dns_servers(&raw_list, true).unwrap();
        assert_eq!(
            compiled,
            vec![
                json!("https+local://8.8.8.8/dns-query"),
                json!("tls://8.8.8.8:853"),
                json!("tcp+local://8.8.8.8:53"),
                json!("https+local://1.1.1.1/dns-query"),
                json!("tls://1.1.1.1:853"),
                json!("tcp+local://1.1.1.1:53"),
            ]
        );

        let xray_json = json!({
            "dns": {"servers": compiled, "queryStrategy": "UseIP"},
            "outbounds": [{"protocol": "freedom"}],
        });
        let parsed = xray_config::parse_xray_json(&xray_json.to_string()).unwrap();
        assert!(
            parsed.diagnostics.is_empty(),
            "unexpected diagnostics: {:?}",
            parsed.diagnostics
        );
        let servers = &parsed.config.dns.servers;
        assert_eq!(servers.len(), 6);
        assert!(
            servers
                .iter()
                .all(|s| s.transport() != DnsServerTransport::Classic),
            "no plain UDP/53 server may remain in hardened bootstrap stage"
        );
        let summary: Vec<_> = servers
            .iter()
            .map(|s| (s.transport(), s.endpoint(), s.https_path()))
            .collect();
        assert_eq!(
            summary,
            vec![
                (
                    DnsServerTransport::HttpsLocal,
                    DnsServerEndpoint::Ip("8.8.8.8:443".parse().unwrap()),
                    Some("/dns-query"),
                ),
                (
                    DnsServerTransport::TlsRouted,
                    DnsServerEndpoint::Ip("8.8.8.8:853".parse().unwrap()),
                    None,
                ),
                (
                    DnsServerTransport::TcpLocal,
                    DnsServerEndpoint::Ip("8.8.8.8:53".parse().unwrap()),
                    None,
                ),
                (
                    DnsServerTransport::HttpsLocal,
                    DnsServerEndpoint::Ip("1.1.1.1:443".parse().unwrap()),
                    Some("/dns-query"),
                ),
                (
                    DnsServerTransport::TlsRouted,
                    DnsServerEndpoint::Ip("1.1.1.1:853".parse().unwrap()),
                    None,
                ),
                (
                    DnsServerTransport::TcpLocal,
                    DnsServerEndpoint::Ip("1.1.1.1:53".parse().unwrap()),
                    None,
                ),
            ]
        );

        // Secondary Google/Cloudflare IPv4 resolvers upgrade identically and parse cleanly.
        let stage =
            compile_dns_stage(&json!(["8.8.4.4:53", "udp://1.0.0.1:53"]), "UseIP", true).unwrap();
        assert!(stage.enable_parallel_query);
        assert!(stage.serve_stale);
        assert_eq!(stage.servers.len(), 6);
        assert!(
            stage
                .servers
                .iter()
                .all(|s| s.transport() != DnsServerTransport::Classic)
        );
        assert_eq!(
            stage.servers[0].endpoint(),
            DnsServerEndpoint::Ip("8.8.4.4:443".parse().unwrap())
        );
        assert_eq!(
            stage.servers[3].endpoint(),
            DnsServerEndpoint::Ip("1.0.0.1:443".parse().unwrap())
        );
    }

    #[test]
    fn anti_tspu_hardens_opendns_to_tcp_and_leaves_safe_or_non_udp_servers_untouched() {
        use xray_config::{DnsServerEndpoint, DnsServerTransport};

        // OpenDNS IPv4 resolvers upgrade to TCP/53 only (no IP-SAN DoH/DoT cert).
        assert_eq!(
            compile_dns_server_entries("208.67.222.222", true).unwrap(),
            vec![json!("tcp+local://208.67.222.222:53")]
        );
        assert_eq!(
            compile_dns_server_entries("udp://208.67.220.220:53", true).unwrap(),
            vec![json!("tcp+local://208.67.220.220:53")]
        );
        assert_eq!(
            compile_dns_server_entries("208.67.222.222#DIRECT", false).unwrap(),
            vec![json!({"address": "tcp+local://208.67.222.222:53", "tag": "yokaze-dns:DIRECT"})]
        );
        assert_eq!(
            compile_dns_server_entries("208.67.222.222", false).unwrap(),
            vec![json!("tcp://208.67.222.222:53")]
        );
        let stage =
            compile_dns_stage(&json!(["208.67.222.222", "208.67.220.220"]), "UseIP", true).unwrap();
        assert_eq!(stage.servers.len(), 2);
        assert_eq!(stage.servers[0].transport(), DnsServerTransport::TcpLocal);
        assert_eq!(
            stage.servers[0].endpoint(),
            DnsServerEndpoint::Ip("208.67.222.222:53".parse().unwrap())
        );
        assert_eq!(stage.servers[1].transport(), DnsServerTransport::TcpLocal);
        assert_eq!(
            stage.servers[1].endpoint(),
            DnsServerEndpoint::Ip("208.67.220.220:53".parse().unwrap())
        );

        // Non-hijacked, LAN/loopback, custom-port, IPv6, system, and already-encrypted/TCP
        // resolvers MUST NOT be altered by anti-TSPU UDP/53 hardening.
        for (raw, bootstrap, expected) in [
            ("9.9.9.9", true, json!("9.9.9.9")),
            ("9.9.9.9", false, json!("9.9.9.9")),
            ("192.168.1.1", true, json!("192.168.1.1")),
            ("192.168.1.1", false, json!("192.168.1.1")),
            ("127.0.0.1:5353", true, json!("127.0.0.1:5353")),
            ("127.0.0.1:5353", false, json!("127.0.0.1:5353")),
            ("8.8.8.8:5353", true, json!("8.8.8.8:5353")),
            ("udp://8.8.8.8:5353", false, json!("8.8.8.8:5353")),
            ("tls://1.1.1.1:853", false, json!("tls://1.1.1.1:853")),
            ("tls://1.1.1.1:853", true, json!("tls+local://1.1.1.1:853")),
            ("tcp://8.8.8.8:53", true, json!("tcp+local://8.8.8.8:53")),
            (
                "https://dns.google/dns-query#Proxy",
                false,
                json!({"address": "https://dns.google/dns-query", "tag": "yokaze-dns:Proxy"}),
            ),
            ("system", true, json!("localhost")),
            ("system", false, json!("localhost")),
            (
                "[2606:4700:4700::1111]:53",
                true,
                json!("[2606:4700:4700::1111]:53"),
            ),
        ] {
            assert_eq!(
                compile_dns_server_entries(raw, bootstrap).unwrap(),
                vec![expected],
                "entry `{raw}` (bootstrap={bootstrap}) must not be modified by anti-TSPU hardening"
            );
        }
    }

    #[test]
    fn anti_tspu_hardens_direct_and_untagged_nameservers_but_preserves_proxy_tagged() {
        use xray_config::{DnsServerEndpoint, DnsServerTransport};

        assert_eq!(
            compile_dns_server_entries("8.8.8.8#DIRECT", false).unwrap(),
            vec![
                json!({"address": "https+local://8.8.8.8/dns-query", "tag": "yokaze-dns:DIRECT"}),
                json!({"address": "tls://8.8.8.8:853", "tag": "yokaze-dns:DIRECT"}),
                json!({"address": "tcp+local://8.8.8.8:53", "tag": "yokaze-dns:DIRECT"}),
            ]
        );
        assert_eq!(
            compile_dns_server_entries("8.8.8.8#Proxy", false).unwrap(),
            vec![json!({"address": "8.8.8.8", "tag": "yokaze-dns:Proxy"})]
        );

        let dns_map: Map<String, Value> = serde_json::from_value(json!({
            "enable": true,
            "ipv6": false,
            "nameserver": [
                "8.8.8.8#DIRECT",
                "8.8.8.8#Proxy",
                "1.1.1.1",
                "9.9.9.9",
            ]
        }))
        .unwrap();
        let compiled = compile_dns(Some(&dns_map)).unwrap();
        assert_eq!(
            compiled["servers"],
            json!([
                {"address": "https+local://8.8.8.8/dns-query", "tag": "yokaze-dns:DIRECT"},
                {"address": "tls://8.8.8.8:853", "tag": "yokaze-dns:DIRECT"},
                {"address": "tcp+local://8.8.8.8:53", "tag": "yokaze-dns:DIRECT"},
                {"address": "8.8.8.8", "tag": "yokaze-dns:Proxy"},
                "https://1.1.1.1/dns-query",
                "tls://1.1.1.1:853",
                "tcp://1.1.1.1:53",
                "9.9.9.9",
            ])
        );

        let xray_json = json!({
            "dns": compiled,
            "outbounds": [{"protocol": "freedom"}],
        });
        let parsed = xray_config::parse_xray_json(&xray_json.to_string()).unwrap();
        assert!(
            parsed.diagnostics.is_empty(),
            "unexpected diagnostics: {:?}",
            parsed.diagnostics
        );
        let servers = &parsed.config.dns.servers;
        assert_eq!(servers.len(), 8);
        assert_eq!(servers[0].transport(), DnsServerTransport::HttpsLocal);
        assert_eq!(servers[0].effective_tag(""), "yokaze-dns:DIRECT");
        assert_eq!(servers[1].transport(), DnsServerTransport::TlsRouted);
        assert_eq!(servers[1].effective_tag(""), "yokaze-dns:DIRECT");
        assert_eq!(
            servers[1].endpoint(),
            DnsServerEndpoint::Ip("8.8.8.8:853".parse().unwrap())
        );
        assert_eq!(servers[2].transport(), DnsServerTransport::TcpLocal);
        assert_eq!(servers[2].effective_tag(""), "yokaze-dns:DIRECT");
        // All three hardened #DIRECT entries must share one policy_key so
        // enable_parallel_query races them in one group instead of serially.
        assert_eq!(servers[0].policy_key(), servers[1].policy_key());
        assert_eq!(servers[1].policy_key(), servers[2].policy_key());
        assert_ne!(servers[2].policy_key(), servers[3].policy_key());
        assert_eq!(servers[3].transport(), DnsServerTransport::Classic);
        assert_eq!(servers[3].effective_tag(""), "yokaze-dns:Proxy");
        assert_eq!(servers[4].transport(), DnsServerTransport::HttpsRouted);
        assert_eq!(servers[5].transport(), DnsServerTransport::TlsRouted);
        assert_eq!(servers[6].transport(), DnsServerTransport::TcpRouted);
        assert_eq!(servers[7].transport(), DnsServerTransport::Classic);
        assert_eq!(
            servers[7].endpoint(),
            DnsServerEndpoint::Ip("9.9.9.9:53".parse().unwrap())
        );
    }

    #[test]
    fn anti_tspu_dns_stage_caps_at_xray_max_servers_and_validates_all_entries() {
        let mut servers = vec![
            json!("8.8.8.8"),
            json!("8.8.4.4"),
            json!("1.1.1.1"),
            json!("1.0.0.1"),
            json!("208.67.222.222"),
            json!("208.67.220.220"),
        ];
        for host in 1..=22u8 {
            servers.push(json!(format!("198.51.100.{host}")));
        }
        // Without capping, the 6 hijacked servers (14 entries) + 22 others would exceed 32.
        let stage = compile_dns_stage(&Value::Array(servers.clone()), "UseIP", true).unwrap();
        assert_eq!(stage.servers.len(), MAX_XRAY_DNS_SERVERS);

        // Even entries beyond the 32-server cap must still be syntax-validated.
        servers.push(json!("://invalid-upstream"));
        assert!(compile_dns_stage(&Value::Array(servers), "UseIP", true).is_err());
    }

    #[tokio::test]
    async fn prepare_source_hardens_bootstrap_main_and_policy_dns_stages() {
        use xray_config::{DnsServerEndpoint, DnsServerTransport};

        let yaml = br#"
proxies:
  - {name: node-a, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-1111-1111-1111-111111111111, udp: true}
proxy-groups:
  - {name: Proxy, type: select, proxies: [node-a]}
dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  default-nameserver:
    - 8.8.8.8
    - 1.1.1.1
  proxy-server-nameserver:
    - 208.67.222.222
    - 9.9.9.9
  nameserver:
    - 8.8.8.8#DIRECT
    - 1.1.1.1#Proxy
  nameserver-policy:
    "+.ru":
      - 1.1.1.1#DIRECT
rules:
  - MATCH,Proxy
"#;
        let source = RoutingSource::from_bytes(yaml).unwrap();
        let options = TunPolicyConfig {
            profile: PathBuf::from("unused.yaml"),
            profiles: BTreeMap::new(),
            selections: None,
            provider_cache: None,
            mrs: BTreeMap::new(),
            import_dns: true,
            subscription_source: None,
            refresh_seconds: None,
            gaming_apps: vec![],
            services: BTreeMap::new(),
            domain_rules: vec![],
            app_rules: vec![],
        };
        let mut core = xray_config::parse_xray_json(
            r#"{"inbounds":[{"protocol":"tun","tag":"tun"}],"outbounds":[{"tag":"base","protocol":"freedom"}]}"#,
        )
        .unwrap()
        .config;

        let (live, _) = prepare_source(&options, source, &mut core, None, Default::default())
            .await
            .unwrap();

        // 1. Bootstrap stages: default-nameserver hardened to DoH/DoT/TCP; proxy-server-nameserver
        //    upgrades OpenDNS to TcpLocal and leaves Quad9 untouched.
        assert_eq!(live.bootstrap.len(), 2);
        assert_eq!(live.bootstrap[0].servers.len(), 6);
        assert!(live.bootstrap[0].enable_parallel_query);
        assert!(
            live.bootstrap[0]
                .servers
                .iter()
                .all(|s| s.transport() != DnsServerTransport::Classic)
        );
        assert_eq!(live.bootstrap[1].servers.len(), 2);
        assert_eq!(
            live.bootstrap[1].servers[0].transport(),
            DnsServerTransport::TcpLocal
        );
        assert_eq!(
            live.bootstrap[1].servers[0].endpoint(),
            DnsServerEndpoint::Ip("208.67.222.222:53".parse().unwrap())
        );
        assert_eq!(
            live.bootstrap[1].servers[1].transport(),
            DnsServerTransport::Classic
        );
        assert_eq!(
            live.bootstrap[1].servers[1].endpoint(),
            DnsServerEndpoint::Ip("9.9.9.9:53".parse().unwrap())
        );

        // 2. Main nameserver: 8.8.8.8#DIRECT hardened (3 entries), 1.1.1.1#Proxy untouched.
        assert_eq!(core.dns.servers.len(), 4);
        assert_eq!(
            core.dns.servers[0].transport(),
            DnsServerTransport::HttpsLocal
        );
        assert_eq!(
            core.dns.servers[1].transport(),
            DnsServerTransport::TlsRouted
        );
        assert_eq!(core.dns.servers[1].effective_tag(""), "yokaze-dns:DIRECT");
        assert_eq!(
            core.dns.servers[2].transport(),
            DnsServerTransport::TcpLocal
        );
        assert_eq!(core.dns.servers[3].transport(), DnsServerTransport::Classic);
        assert_eq!(core.dns.servers[3].effective_tag(""), "yokaze-dns:Proxy");

        // 3. nameserver-policy: 1.1.1.1#DIRECT hardened (3 entries), all sharing one
        //    policy_key and receiving the multi-server 2000ms failover timeout.
        assert_eq!(live.resolvers.len(), 1);
        assert_eq!(live.resolvers[0].servers.len(), 3);
        assert_eq!(
            live.resolvers[0].servers[0].transport(),
            DnsServerTransport::HttpsLocal
        );
        assert_eq!(
            live.resolvers[0].servers[1].transport(),
            DnsServerTransport::TlsRouted
        );
        assert_eq!(
            live.resolvers[0].servers[1].effective_tag(""),
            "yokaze-dns:DIRECT"
        );
        assert_eq!(
            live.resolvers[0].servers[2].transport(),
            DnsServerTransport::TcpLocal
        );
        assert_eq!(
            live.resolvers[0].servers[0].policy_key(),
            live.resolvers[0].servers[1].policy_key()
        );
        assert_eq!(
            live.resolvers[0].servers[1].policy_key(),
            live.resolvers[0].servers[2].policy_key()
        );
        assert!(
            live.resolvers[0]
                .servers
                .iter()
                .all(|s| s.timeout_ms() == MULTI_SERVER_DNS_TIMEOUT_MS)
        );
        assert!(
            core.dns
                .servers
                .iter()
                .all(|s| s.timeout_ms() == MULTI_SERVER_DNS_TIMEOUT_MS)
        );
    }

    #[test]
    fn compiled_direct_dns_stage_unifies_policy_key_and_scales_timeout_by_server_count() {
        // Mixed #DIRECT transports (DoH + DoT + plain UDP) must share one policy_key
        // so parallel_query races all of them together and fails over in 2000ms.
        let multi = compile_dns_stage(
            &json!([
                "https://8.8.8.8/dns-query#DIRECT",
                "tls://1.1.1.1:853#DIRECT",
                "77.88.8.8#DIRECT",
                "https://94.140.14.14/dns-query#DIRECT",
            ]),
            "UseIPv4",
            false,
        )
        .unwrap();
        assert_eq!(multi.servers.len(), 4);
        let first_key = multi.servers[0].policy_key();
        for server in &multi.servers {
            assert_eq!(server.policy_key(), first_key);
            assert_eq!(server.effective_tag(""), "yokaze-dns:DIRECT");
            assert_eq!(server.timeout_ms(), MULTI_SERVER_DNS_TIMEOUT_MS);
        }

        // Single-server stage keeps Xray's full 4000ms timeout headroom.
        let single = compile_dns_stage(
            &json!(["https://94.140.14.14/dns-query#DIRECT"]),
            "UseIPv4",
            false,
        )
        .unwrap();
        assert_eq!(single.servers.len(), 1);
        assert_eq!(
            single.servers[0].timeout_ms(),
            xray_config::DEFAULT_DNS_SERVER_TIMEOUT_MS
        );
    }

    #[tokio::test]
    async fn priority_cascade_evaluates_app_then_service_then_panel_rules() {
        let yaml = br#"
proxies:
  - {name: node-a, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-1111-1111-1111-111111111111, udp: true}
  - {name: node-b, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-1111-1111-1111-111111111111, udp: true}
proxy-groups:
  - {name: Proxy, type: select, proxies: [node-a, node-b]}
rules:
  - DOMAIN-SUFFIX,bank.ru,DIRECT
  - DOMAIN-SUFFIX,blocked.test,REJECT
  - MATCH,Proxy
"#;
        let source = RoutingSource::from_bytes(yaml).unwrap();
        let live = Arc::new(LivePolicy::bootstrap(&source, None).unwrap());
        live.publish(source.rules(&BTreeMap::new()).unwrap(), 1);
        let domain_rules = Arc::new(std::sync::RwLock::new(vec![vpn_ipc::DomainRule {
            service: "YouTube".into(),
            suffix: "youtube.com".into(),
            target: "node-b".into(),
        }]));
        let app_rules = Arc::new(std::sync::RwLock::new(vec![
            vpn_ipc::AppRule {
                app: "cs2.exe".into(),
                target: "DIRECT".into(),
            },
            vpn_ipc::AppRule {
                app: "chrome.exe".into(),
                target: "node-a".into(),
            },
            vpn_ipc::AppRule {
                app: "telemetry.exe".into(),
                target: "REJECT".into(),
            },
        ]));
        let policy = TunPolicy::new(live)
            .domain_rules(domain_rules)
            .app_rules(app_rules);

        // 01 App rule DIRECT beats 02 Service rule (youtube.com -> node-b) and 03 Panel (MATCH -> Proxy).
        let d1 = policy.explain(Some("www.youtube.com"), Some("cs2.exe"), 443, true);
        assert_eq!(d1.rule.as_deref(), Some("App: cs2.exe"));
        assert_eq!(d1.target.as_deref(), Some("DIRECT"));

        // 01 App rule node-a beats 03 Panel DIRECT (bank.ru -> DIRECT).
        let d2 = policy.explain(Some("online.bank.ru"), Some("chrome.exe"), 443, true);
        assert_eq!(d2.rule.as_deref(), Some("App: chrome.exe"));
        assert_eq!(d2.node.as_deref(), Some("node-a"));

        // 01 App rule REJECT blocks cleanly.
        let d3 = policy.explain(Some("api.example.com"), Some("telemetry.exe"), 443, true);
        assert_eq!(d3.rule.as_deref(), Some("App: telemetry.exe"));
        assert_eq!(d3.target.as_deref(), Some("REJECT"));

        // 02 Service rule beats 03 Panel when app has no rule.
        let d4 = policy.explain(Some("m.youtube.com"), Some("firefox.exe"), 443, true);
        assert_eq!(d4.rule.as_deref(), Some("Service: YouTube"));
        assert_eq!(d4.node.as_deref(), Some("node-b"));

        // 03 Panel rules decide when neither app nor service override matches.
        let d5 = policy.explain(Some("online.bank.ru"), Some("firefox.exe"), 443, true);
        assert_eq!(d5.target.as_deref(), Some("DIRECT"));
        let d6 = policy.explain(Some("docs.rust-lang.org"), Some("firefox.exe"), 443, true);
        assert_eq!(d6.node.as_deref(), Some("node-a"));
    }

    #[test]
    fn app_rule_matches_game_library_folder_prefixes_with_strict_boundary() {
        let folder = r"D:\SteamLibrary\steamapps\common\";
        assert!(super::is_folder_app_rule(folder));
        assert!(super::is_folder_app_rule(r"C:\Riot Games"));
        assert!(!super::is_folder_app_rule("cs2.exe"));
        assert!(!super::is_folder_app_rule(r"C:\Games\cs2.exe"));

        assert!(super::app_rule_matches(
            folder,
            Some("cs2.exe"),
            Some(
                r"D:\SteamLibrary\steamapps\common\Counter-Strike Global Offensive\game\bin\win64\cs2.exe"
            ),
        ));
        assert!(!super::app_rule_matches(
            folder,
            Some("foo.exe"),
            Some(r"D:\SteamLibrary\steamapps\common_backup\foo.exe"),
        ));
        assert!(!super::app_rule_matches(folder, Some("cs2.exe"), None));
    }

    #[tokio::test]
    async fn tun_policy_rejects_multicast_broadcast_and_link_local_in_all_route_modes() {
        let yaml = br#"
proxies:
  - {name: node-a, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-1111-1111-1111-111111111111, udp: true}
proxy-groups:
  - {name: Proxy, type: select, proxies: [node-a]}
rules:
  - MATCH,DIRECT
"#;
        let source = RoutingSource::from_bytes(yaml).unwrap();
        let live = Arc::new(LivePolicy::bootstrap(&source, None).unwrap());
        live.publish(source.rules(&BTreeMap::new()).unwrap(), 1);
        let route_mode = Arc::new(AtomicU8::new(0));
        let policy = TunPolicy::new(live).route_mode(route_mode.clone());

        let blocked_targets: [SocketAddr; 6] = [
            "224.0.0.251:5353".parse().unwrap(),
            "224.0.0.252:5355".parse().unwrap(),
            "239.255.255.250:1900".parse().unwrap(),
            "255.255.255.255:67".parse().unwrap(),
            "169.254.1.1:80".parse().unwrap(),
            "[ff02::1:3]:5355".parse().unwrap(),
        ];

        for mode in [0u8, 1, 2] {
            route_mode.store(mode, Ordering::Release);
            for destination in blocked_targets {
                let action = policy
                    .route(TunRouteInput {
                        network: Network::Udp,
                        destination,
                        domain: None,
                        ip: Some(destination.ip()),
                        source: None,
                        listener: None,
                    })
                    .await;
                assert!(
                    matches!(action, TunRouteAction::Reject),
                    "mode {mode} must reject non-routable {destination}"
                );
            }
        }
    }

    #[tokio::test]
    async fn kernel_offload_skips_domain_port_and_app_direct_rules_but_allows_pure_ip_and_direct_mode()
     {
        use crate::network::offload::{KernelOffloadManager, MockOffloadBackend};

        let yaml = br#"
proxies:
  - {name: node-a, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-1111-1111-1111-111111111111, udp: true}
proxy-groups:
  - {name: Proxy, type: select, proxies: [node-a]}
rules:
  - DOMAIN,panel-direct.example,DIRECT
  - DST-PORT,8443,DIRECT
  - IP-CIDR,155.133.248.0/24,DIRECT,no-resolve
  - MATCH,Proxy
"#;
        let source = RoutingSource::from_bytes(yaml).unwrap();
        let live = Arc::new(LivePolicy::bootstrap(&source, None).unwrap());
        live.publish(source.rules(&BTreeMap::new()).unwrap(), 1);

        let mock = Arc::new(MockOffloadBackend::new());
        let mgr = Arc::new(KernelOffloadManager::with_backend(
            mock.clone(),
            Some((10, "192.168.1.1".parse().unwrap())),
            None,
            std::collections::HashSet::new(),
        ));
        let route_mode = Arc::new(AtomicU8::new(0));
        let domain_rules = Arc::new(std::sync::RwLock::new(vec![vpn_ipc::DomainRule {
            service: "CustomDirect".into(),
            suffix: "user-direct.example".into(),
            target: "DIRECT".into(),
        }]));
        let app_rules = Arc::new(std::sync::RwLock::new(Vec::<vpn_ipc::AppRule>::new()));

        let policy = TunPolicy::new(live.clone())
            .route_mode(route_mode.clone())
            .domain_rules(domain_rules)
            .app_rules(app_rules.clone())
            .kernel_offload(Some(mgr.clone()));

        let domain_ip: IpAddr = "155.133.248.10".parse().unwrap();
        let port_ip: IpAddr = "155.133.248.11".parse().unwrap();
        let user_domain_ip: IpAddr = "155.133.248.12".parse().unwrap();
        let cidr_ip: IpAddr = "155.133.248.13".parse().unwrap();
        let direct_mode_ip: IpAddr = "155.133.248.14".parse().unwrap();

        // 1. User DomainRule DIRECT must NOT install global /32 offload route.
        let action = policy
            .route(TunRouteInput {
                network: Network::Tcp,
                destination: SocketAddr::new(user_domain_ip, 443),
                domain: Some("cdn.user-direct.example"),
                ip: Some(user_domain_ip),
                source: None,
                listener: None,
            })
            .await;
        assert!(matches!(action, TunRouteAction::Outbound(tag) if tag == DIRECT));
        assert!(!mgr.contains(user_domain_ip));

        // 2. Panel DOMAIN DIRECT must NOT install global /32 offload route.
        let action = policy
            .route(TunRouteInput {
                network: Network::Tcp,
                destination: SocketAddr::new(domain_ip, 443),
                domain: Some("panel-direct.example"),
                ip: Some(domain_ip),
                source: None,
                listener: None,
            })
            .await;
        assert!(matches!(action, TunRouteAction::Outbound(tag) if tag == DIRECT));
        assert!(!mgr.contains(domain_ip));

        // 3. Panel DST-PORT DIRECT must NOT install global /32 offload route.
        let action = policy
            .route(TunRouteInput {
                network: Network::Tcp,
                destination: SocketAddr::new(port_ip, 8443),
                domain: None,
                ip: Some(port_ip),
                source: None,
                listener: None,
            })
            .await;
        assert!(matches!(action, TunRouteAction::Outbound(tag) if tag == DIRECT));
        assert!(!mgr.contains(port_ip));

        // 4. Pure IP-CIDR DIRECT DOES offload when no app_rules or guard_apps are active.
        let action = policy
            .route(TunRouteInput {
                network: Network::Tcp,
                destination: SocketAddr::new(cidr_ip, 443),
                domain: None,
                ip: Some(cidr_ip),
                source: None,
                listener: None,
            })
            .await;
        assert!(matches!(action, TunRouteAction::Outbound(tag) if tag == DIRECT));
        assert!(mgr.contains(cidr_ip));

        // 5. DIRECT-only AppRules (e.g. steam.exe -> DIRECT) MUST still allow pure IP offload,
        //    while non-DIRECT AppRules (e.g. discord.exe -> Proxy) disable global /32 routes.
        mgr.clear_all();
        app_rules.write().unwrap().push(vpn_ipc::AppRule {
            app: "steam.exe".into(),
            target: "DIRECT".into(),
        });
        let action = policy
            .route(TunRouteInput {
                network: Network::Tcp,
                destination: SocketAddr::new(cidr_ip, 443),
                domain: None,
                ip: Some(cidr_ip),
                source: None,
                listener: None,
            })
            .await;
        assert!(matches!(action, TunRouteAction::Outbound(tag) if tag == DIRECT));
        assert!(mgr.contains(cidr_ip));

        mgr.clear_all();
        app_rules.write().unwrap().push(vpn_ipc::AppRule {
            app: "discord.exe".into(),
            target: "Proxy".into(),
        });
        let action = policy
            .route(TunRouteInput {
                network: Network::Tcp,
                destination: SocketAddr::new(cidr_ip, 443),
                domain: None,
                ip: Some(cidr_ip),
                source: None,
                listener: None,
            })
            .await;
        assert!(matches!(action, TunRouteAction::Outbound(tag) if tag == DIRECT));
        assert!(!mgr.contains(cidr_ip));

        // 6. RouteMode::Direct offloads when guard_apps are inactive, but skips when active.
        route_mode.store(2, Ordering::Release);
        let action = policy
            .route(TunRouteInput {
                network: Network::Tcp,
                destination: SocketAddr::new(direct_mode_ip, 443),
                domain: None,
                ip: Some(direct_mode_ip),
                source: None,
                listener: None,
            })
            .await;
        assert!(matches!(action, TunRouteAction::Outbound(tag) if tag == DIRECT));
        assert!(mgr.contains(direct_mode_ip));

        mgr.clear_all();
        let guarded_policy = TunPolicy::new(live)
            .route_mode(route_mode)
            .kernel_offload(Some(mgr.clone()))
            .guard_apps_active(true);
        let action = guarded_policy
            .route(TunRouteInput {
                network: Network::Tcp,
                destination: SocketAddr::new(direct_mode_ip, 443),
                domain: None,
                ip: Some(direct_mode_ip),
                source: None,
                listener: None,
            })
            .await;
        assert!(matches!(action, TunRouteAction::Outbound(tag) if tag == DIRECT));
        assert!(!mgr.contains(direct_mode_ip));
    }

    #[tokio::test]
    async fn kernel_offload_supports_ipcidr_rule_sets_and_safe_bulk_game_cdns() {
        use crate::network::offload::{KernelOffloadManager, MockOffloadBackend};

        let yaml = br#"
proxies:
  - {name: node-a, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-1111-1111-1111-111111111111, udp: true}
proxy-groups:
  - {name: Proxy, type: select, proxies: [node-a]}
  - {name: DirectGroup, type: select, proxies: [DIRECT, node-a]}
rule-providers:
  geoip-for-ru:
    type: inline
    behavior: ipcidr
    payload:
      - 77.88.55.0/24
  discord-voice-ips:
    type: inline
    behavior: ipcidr
    payload:
      - 66.22.196.0/24
rules:
  - RULE-SET,discord-voice-ips,Proxy
  - RULE-SET,geoip-for-ru,DirectGroup
  - MATCH,DirectGroup
"#;
        let source = RoutingSource::from_bytes(yaml).unwrap();
        let live = Arc::new(LivePolicy::bootstrap(&source, None).unwrap());
        live.publish(source.rules(&BTreeMap::new()).unwrap(), 1);

        let mock = Arc::new(MockOffloadBackend::new());
        let mgr = Arc::new(KernelOffloadManager::with_backend(
            mock,
            Some((10, "192.168.1.1".parse().unwrap())),
            None,
            std::collections::HashSet::new(),
        ));
        let route_mode = Arc::new(AtomicU8::new(0));
        let app_rules = Arc::new(std::sync::RwLock::new(vec![vpn_ipc::AppRule {
            app: "steam.exe".into(),
            target: "DIRECT".into(),
        }]));
        let policy = TunPolicy::new(live)
            .route_mode(route_mode.clone())
            .app_rules(app_rules.clone())
            .kernel_offload(Some(mgr.clone()));

        // 1. RULE-SET with behavior: ipcidr (geoip-for-ru) offloads /32 even with steam.exe -> DIRECT.
        let ru_ip: IpAddr = "77.88.55.80".parse().unwrap();
        let action = policy
            .route(TunRouteInput {
                network: Network::Tcp,
                destination: SocketAddr::new(ru_ip, 443),
                domain: Some("yandex.ru"),
                ip: Some(ru_ip),
                source: None,
                listener: None,
            })
            .await;
        assert!(matches!(action, TunRouteAction::Outbound(tag) if tag == DIRECT));
        assert!(mgr.contains(ru_ip));

        // 2. Steam dedicated depot CDN gets Real-IP DNS AND safe /32 offload on Valve IP.
        assert!(policy.real_dns("cache1-ams1.steamcontent.com"));
        let valve_ip: IpAddr = "155.133.248.34".parse().unwrap();
        let action = policy
            .route(TunRouteInput {
                network: Network::Tcp,
                destination: SocketAddr::new(valve_ip, 443),
                domain: Some("cache1-ams1.steamcontent.com"),
                ip: Some(valve_ip),
                source: None,
                listener: None,
            })
            .await;
        assert!(matches!(action, TunRouteAction::Outbound(tag) if tag == DIRECT));
        assert!(mgr.contains(valve_ip));

        // 3. Steam CDN edge backed by Cloudflare shared Anycast MUST NOT install global /32 offload.
        let cf_ip: IpAddr = "104.16.132.229".parse().unwrap();
        let action = policy
            .route(TunRouteInput {
                network: Network::Tcp,
                destination: SocketAddr::new(cf_ip, 443),
                domain: Some("cloudflare.steamcontent.com"),
                ip: Some(cf_ip),
                source: None,
                listener: None,
            })
            .await;
        assert!(matches!(action, TunRouteAction::Outbound(tag) if tag == DIRECT));
        assert!(!mgr.contains(cf_ip));

        // 4. Unrelated VPN app rule (e.g. Antigravity.exe -> node-a) blocks generic pure-IP
        //    offload (zero leak risk) while STILL allowing dedicated game CDN /32 offload.
        {
            let mut rules = app_rules.write().unwrap();
            rules.clear();
            rules.push(vpn_ipc::AppRule {
                app: r"C:\Users\scare\AppData\Local\Programs\antigravity\Antigravity.exe".into(),
                target: "node-a".into(),
            });
        }
        mgr.clear_all();
        let ru_ip2: IpAddr = "77.88.55.81".parse().unwrap();
        let _ = policy
            .route(TunRouteInput {
                network: Network::Tcp,
                destination: SocketAddr::new(ru_ip2, 443),
                domain: Some("yandex.ru"),
                ip: Some(ru_ip2),
                source: None,
                listener: None,
            })
            .await;
        assert!(!mgr.contains(ru_ip2));
        assert!(policy.real_dns("cache2-ams1.steamcontent.com"));
        let valve_ip2: IpAddr = "155.133.248.35".parse().unwrap();
        let _ = policy
            .route(TunRouteInput {
                network: Network::Tcp,
                destination: SocketAddr::new(valve_ip2, 443),
                domain: Some("cache2-ams1.steamcontent.com"),
                ip: Some(valve_ip2),
                source: None,
                listener: None,
            })
            .await;
        assert!(mgr.contains(valve_ip2));

        // 5. Explicitly routing Steam itself through VPN blocks Steam CDN offload.
        {
            let mut rules = app_rules.write().unwrap();
            rules.push(vpn_ipc::AppRule {
                app: "steam.exe".into(),
                target: "node-a".into(),
            });
        }
        mgr.clear_all();
        assert!(!policy.real_dns("cache3-ams1.steamcontent.com"));
        let valve_ip3: IpAddr = "155.133.248.36".parse().unwrap();
        let _ = policy
            .route(TunRouteInput {
                network: Network::Tcp,
                destination: SocketAddr::new(valve_ip3, 443),
                domain: Some("cache3-ams1.steamcontent.com"),
                ip: Some(valve_ip3),
                source: None,
                listener: None,
            })
            .await;
        assert!(!mgr.contains(valve_ip3));

        // 6. In Global mode, bulk game CDN MUST NOT leak via Real-IP DNS.
        app_rules.write().unwrap().clear();
        route_mode.store(1, Ordering::Release);
        assert!(!policy.real_dns("cache1-ams1.steamcontent.com"));
    }

    #[test]
    fn exe_app_rule_matches_nested_helpers_inside_isolated_app_dirs_only() {
        // Antigravity Electron shell + nested language_server.exe
        let agy = r"C:\Users\scare\AppData\Local\Programs\antigravity\Antigravity.exe";
        assert!(app_rule_matches(
            agy,
            Some("language_server.exe"),
            Some(
                r"C:\Users\scare\AppData\Local\Programs\antigravity\resources\bin\language_server.exe"
            ),
        ));
        // Steam + nested steamwebhelper.exe
        let steam = r"C:\Program Files (x86)\Steam\steam.exe";
        assert!(app_rule_matches(
            steam,
            Some("steamwebhelper.exe"),
            Some(r"C:\Program Files (x86)\Steam\bin\cef\cef.win7x64\steamwebhelper.exe"),
        ));
        // Unrelated sibling in same folder must NOT match
        assert!(!app_rule_matches(
            r"C:\Users\scare\AppData\Local\Programs\antigravity\Antigravity.exe",
            Some("other.exe"),
            Some(r"C:\Users\scare\AppData\Local\Programs\antigravity\other.exe"),
        ));
        // Shared roots (Windows, System32, Downloads, Program Files root, shallow C:\Tools) must NOT match nested binaries
        assert!(!app_rule_matches(
            r"C:\Windows\System32\cmd.exe",
            Some("helper.exe"),
            Some(r"C:\Windows\System32\drivers\helper.exe"),
        ));
        assert!(!app_rule_matches(
            r"C:\Users\scare\Downloads\app.exe",
            Some("other.exe"),
            Some(r"C:\Users\scare\Downloads\sub\other.exe"),
        ));
        assert!(!app_rule_matches(
            r"C:\Program Files\launcher.exe",
            Some("bar.exe"),
            Some(r"C:\Program Files\OtherApp\bar.exe"),
        ));
        assert!(!app_rule_matches(
            r"C:\Tools\a.exe",
            Some("b.exe"),
            Some(r"C:\Tools\sub\b.exe"),
        ));
    }

    #[tokio::test]
    async fn parallel_dns_puts_repeatedly_hanging_server_into_cooldown_and_falls_back() {
        use std::sync::Mutex as StdMutex;
        use xray_routing::DomainHostIndex;
        use xray_transport::{
            ConfiguredDnsResolver, DnsQueryMetadata, DnsQueryStrategy, DnsQueryTransport,
            DnsQueryTransportKind, DnsResolver as _, NameServer, NameServerPolicy,
        };

        struct RaceTransport {
            dead_server: NameServer,
            healthy_fails: std::sync::atomic::AtomicBool,
            asked: StdMutex<Vec<NameServer>>,
        }

        fn build_a_response(query: &[u8], ip: [u8; 4]) -> Vec<u8> {
            // Find the end of the single Question record (skip labels until 0x00, then +4 bytes QTYPE/QCLASS).
            let mut pos = 12usize;
            while pos < query.len() {
                let len = usize::from(query[pos]);
                pos += 1;
                if len == 0 {
                    break;
                }
                pos += len;
            }
            let question_end = (pos + 4).min(query.len());
            let mut resp = Vec::with_capacity(question_end + 16);
            resp.extend_from_slice(&query[..2]);
            resp.extend_from_slice(&[0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0]);
            resp.extend_from_slice(&query[12..question_end]);
            resp.extend_from_slice(&[
                0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0x00, 0x04, ip[0], ip[1], ip[2],
                ip[3],
            ]);
            resp
        }

        #[async_trait::async_trait]
        impl DnsQueryTransport for RaceTransport {
            async fn exchange(
                &self,
                server: &NameServer,
                _transport: DnsQueryTransportKind,
                _metadata: DnsQueryMetadata<'_>,
                query: &[u8],
            ) -> io::Result<Vec<u8>> {
                self.asked.lock().unwrap().push(server.clone());
                if *server == self.dead_server {
                    if self.healthy_fails.load(Ordering::Acquire) {
                        return Ok(build_a_response(query, [198, 51, 100, 11]));
                    }
                    std::future::pending::<()>().await;
                }
                if self.healthy_fails.load(Ordering::Acquire) {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "healthy server down",
                    ));
                }
                Ok(build_a_response(query, [198, 51, 100, 22]))
            }
        }

        let dead = NameServer::Socket("192.0.2.1:53".parse().unwrap());
        let healthy = NameServer::Socket("192.0.2.2:53".parse().unwrap());
        let transport = Arc::new(RaceTransport {
            dead_server: dead.clone(),
            healthy_fails: std::sync::atomic::AtomicBool::new(false),
            asked: StdMutex::new(Vec::new()),
        });
        let mut p1 = NameServerPolicy::new(dead.clone());
        p1.policy_id = 1;
        let mut p2 = NameServerPolicy::new(healthy.clone());
        p2.policy_id = 1;
        let resolver = ConfiguredDnsResolver::new(
            DomainHostIndex::default(),
            Vec::new(),
            Arc::new(xray_transport::SystemDnsResolver),
        )
        .with_name_server_policies(vec![p1, p2])
        .with_query_transport(transport.clone())
        .with_query_strategy(DnsQueryStrategy::UseIpv4)
        .with_parallel_query(true);

        // First 4 lookups race both servers; healthy wins 4x -> dead enters 120s cooldown.
        for _ in 0..4 {
            let addr = resolver.resolve("example.test", 443).await.unwrap();
            assert_eq!(addr.ip(), IpAddr::V4(Ipv4Addr::new(198, 51, 100, 22)));
        }
        transport.asked.lock().unwrap().clear();

        // 5th lookup must skip cooled-down dead server and query ONLY healthy!
        let addr = resolver.resolve("example.test", 443).await.unwrap();
        assert_eq!(addr.ip(), IpAddr::V4(Ipv4Addr::new(198, 51, 100, 22)));
        assert_eq!(*transport.asked.lock().unwrap(), vec![healthy.clone()]);

        // If healthy subsequently fails, fallback must still try the cooled-down server!
        transport.asked.lock().unwrap().clear();
        transport.healthy_fails.store(true, Ordering::Release);
        let addr = resolver.resolve("example.test", 443).await.unwrap();
        assert_eq!(addr.ip(), IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11)));
        assert_eq!(*transport.asked.lock().unwrap(), vec![healthy, dead]);
    }

    #[tokio::test]
    async fn quic_udp_443_fast_rejects_on_udp_disabled_node_without_breaking_tcp_or_direct() {
        let yaml = br#"
proxies:
  - {name: node-no-udp, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-1111-1111-1111-111111111111, udp: false}
  - {name: node-xhttp-no-udp, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-1111-1111-1111-111111111111, network: xhttp, xhttp-opts: {path: /x, mode: packet-up}, udp: false}
  - {name: node-udp, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-1111-1111-1111-111111111111, udp: true}
proxy-groups:
  - {name: Proxy, type: select, proxies: [node-no-udp, node-xhttp-no-udp, node-udp]}
rules:
  - DOMAIN,direct.example,DIRECT
  - DOMAIN,proxied.example,Proxy
  - MATCH,DIRECT
"#;
        let source = RoutingSource::from_bytes(yaml).unwrap();
        let live = Arc::new(LivePolicy::bootstrap(&source, None).unwrap());
        live.publish(source.rules(&BTreeMap::new()).unwrap(), 1);
        let domain_rules = Arc::new(std::sync::RwLock::new(vec![vpn_ipc::DomainRule {
            service: "YouTube".into(),
            suffix: "youtube.com".into(),
            target: "Proxy".into(),
        }]));
        let policy = TunPolicy::new(live.clone()).domain_rules(domain_rules);

        let dest: SocketAddr = "93.184.216.34:443".parse().unwrap();

        // 1. UDP/443 (QUIC) on a udp_disabled node is IMMEDIATELY rejected via panel rule.
        let udp_panel = policy
            .route(TunRouteInput {
                network: Network::Udp,
                destination: dest,
                domain: Some("proxied.example"),
                ip: Some(dest.ip()),
                source: None,
                listener: None,
            })
            .await;
        assert!(matches!(udp_panel, TunRouteAction::Reject));

        let explained_quic = policy.explain(Some("proxied.example"), None, 443, false);
        assert_eq!(explained_quic.node, None);
        assert_eq!(
            explained_quic.transport.as_deref(),
            Some("quic_fast_fallback")
        );

        let explained_other_udp = policy.explain(Some("proxied.example"), None, 5353, false);
        assert_eq!(explained_other_udp.node, None);
        assert_eq!(
            explained_other_udp.transport.as_deref(),
            Some("udp_disabled")
        );

        // 2. TCP/443 to the SAME udp_disabled node routes normally through the proxy.
        let tcp_panel = policy
            .route(TunRouteInput {
                network: Network::Tcp,
                destination: dest,
                domain: Some("proxied.example"),
                ip: Some(dest.ip()),
                source: None,
                listener: None,
            })
            .await;
        assert!(
            matches!(tcp_panel, TunRouteAction::Outbound(tag) if tag == node_tag("node-no-udp"))
        );

        // 3. Domain override routing to Proxy with udp_disabled node fast-rejects UDP/443
        //    instead of falling through to MATCH,DIRECT.
        let udp_override = policy
            .route(TunRouteInput {
                network: Network::Udp,
                destination: dest,
                domain: Some("www.youtube.com"),
                ip: Some(dest.ip()),
                source: None,
                listener: None,
            })
            .await;
        assert!(matches!(udp_override, TunRouteAction::Reject));

        let explained_override = policy.explain(Some("www.youtube.com"), None, 443, false);
        assert_eq!(explained_override.target.as_deref(), Some("REJECT"));
        assert_eq!(
            explained_override.transport.as_deref(),
            Some("quic_fast_fallback")
        );

        let tcp_override = policy
            .route(TunRouteInput {
                network: Network::Tcp,
                destination: dest,
                domain: Some("www.youtube.com"),
                ip: Some(dest.ip()),
                source: None,
                listener: None,
            })
            .await;
        assert!(
            matches!(tcp_override, TunRouteAction::Outbound(tag) if tag == node_tag("node-no-udp"))
        );

        // 4. XHTTP node with udp: false also fast-rejects UDP/443 while allowing TCP/443.
        live.select("Proxy", "node-xhttp-no-udp").unwrap();
        let udp_xhttp = policy
            .route(TunRouteInput {
                network: Network::Udp,
                destination: dest,
                domain: Some("proxied.example"),
                ip: Some(dest.ip()),
                source: None,
                listener: None,
            })
            .await;
        assert!(matches!(udp_xhttp, TunRouteAction::Reject));
        let tcp_xhttp = policy
            .route(TunRouteInput {
                network: Network::Tcp,
                destination: dest,
                domain: Some("proxied.example"),
                ip: Some(dest.ip()),
                source: None,
                listener: None,
            })
            .await;
        assert!(
            matches!(tcp_xhttp, TunRouteAction::Outbound(tag) if tag == node_tag("node-xhttp-no-udp"))
        );

        // 5. DIRECT UDP/443 stays allowed.
        let udp_direct = policy
            .route(TunRouteInput {
                network: Network::Udp,
                destination: dest,
                domain: Some("direct.example"),
                ip: Some(dest.ip()),
                source: None,
                listener: None,
            })
            .await;
        assert!(matches!(udp_direct, TunRouteAction::Outbound(tag) if tag == DIRECT));

        // 6. UDP-capable proxy node continues to allow UDP/443.
        live.select("Proxy", "node-udp").unwrap();
        let udp_allowed = policy
            .route(TunRouteInput {
                network: Network::Udp,
                destination: dest,
                domain: Some("proxied.example"),
                ip: Some(dest.ip()),
                source: None,
                listener: None,
            })
            .await;
        assert!(
            matches!(udp_allowed, TunRouteAction::Outbound(tag) if tag == node_tag("node-udp"))
        );
    }

    #[tokio::test]
    async fn unrelated_non_direct_service_rules_allow_bulk_game_cdn_offload_while_launcher_global_and_guard_block_it()
     {
        use crate::network::offload::{KernelOffloadManager, MockOffloadBackend};

        let yaml = br#"
proxies:
  - {name: node-a, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-1111-1111-1111-111111111111, udp: true}
proxy-groups:
  - {name: Proxy, type: select, proxies: [node-a]}
  - {name: DirectGroup, type: select, proxies: [DIRECT, node-a]}
rules:
  - MATCH,DirectGroup
"#;
        let source = RoutingSource::from_bytes(yaml).unwrap();
        let live = Arc::new(LivePolicy::bootstrap(&source, None).unwrap());
        live.publish(source.rules(&BTreeMap::new()).unwrap(), 1);

        let mock = Arc::new(MockOffloadBackend::new());
        let mgr = Arc::new(KernelOffloadManager::with_backend(
            mock,
            Some((10, "192.168.1.1".parse().unwrap())),
            None,
            std::collections::HashSet::new(),
        ));
        let route_mode = Arc::new(AtomicU8::new(0));
        let gaming = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let app_rules = Arc::new(std::sync::RwLock::new(Vec::<vpn_ipc::AppRule>::new()));
        let domain_rules = Arc::new(std::sync::RwLock::new(vec![
            vpn_ipc::DomainRule {
                service: "Discord".into(),
                suffix: "discord.com".into(),
                target: "Proxy".into(),
            },
            vpn_ipc::DomainRule {
                service: "YouTube".into(),
                suffix: "youtube.com".into(),
                target: "Proxy".into(),
            },
            vpn_ipc::DomainRule {
                service: "ChatGPT".into(),
                suffix: "openai.com".into(),
                target: "Proxy".into(),
            },
        ]));

        // 1. Unrelated non-DIRECT service rules (Discord, YouTube, Telegram, OpenAI, Instagram)
        //    MUST NOT block dedicated Steam / bulk game CDN /32 offload.
        let mut unrelated_services = BTreeMap::new();
        unrelated_services.insert("Discord".into(), "Proxy".into());
        unrelated_services.insert("YouTube".into(), "Proxy".into());
        unrelated_services.insert("Telegram".into(), "Proxy".into());
        unrelated_services.insert("OpenAI".into(), "Proxy".into());
        unrelated_services.insert("Instagram".into(), "Proxy".into());
        let cfg = TunPolicyConfig {
            profile: PathBuf::from("unused.yaml"),
            profiles: BTreeMap::new(),
            selections: None,
            provider_cache: None,
            mrs: BTreeMap::new(),
            import_dns: false,
            subscription_source: None,
            refresh_seconds: None,
            gaming_apps: vec![],
            services: unrelated_services,
            domain_rules: vec![],
            app_rules: vec![],
        };
        let policy = TunPolicy::new(live.clone())
            .applications(&cfg, gaming.clone())
            .domain_rules(domain_rules.clone())
            .app_rules(app_rules.clone())
            .route_mode(route_mode.clone())
            .kernel_offload(Some(mgr.clone()));

        assert!(policy.real_dns("cache1-ams1.steamcontent.com"));
        let valve_ip: IpAddr = "155.133.248.34".parse().unwrap();
        let steam_owner = (
            ProcessIdentity {
                image: Some(r"C:\Program Files (x86)\Steam\steam.exe".into()),
                ..Default::default()
            },
            None,
        );
        let action = policy
            .route_internal(
                TunRouteInput {
                    network: Network::Tcp,
                    destination: SocketAddr::new(valve_ip, 443),
                    domain: Some("cache1-ams1.steamcontent.com"),
                    ip: Some(valve_ip),
                    source: None,
                    listener: None,
                },
                Some(steam_owner.clone()),
                None,
            )
            .await;
        assert!(matches!(action, TunRouteAction::Outbound(tag) if tag == DIRECT));
        assert!(mgr.contains(valve_ip));

        // 2. Shared Anycast CDN IP is STILL refused even when unrelated services are active.
        let cf_ip: IpAddr = "104.16.132.229".parse().unwrap();
        let _ = policy
            .route_internal(
                TunRouteInput {
                    network: Network::Tcp,
                    destination: SocketAddr::new(cf_ip, 443),
                    domain: Some("cloudflare.steamcontent.com"),
                    ip: Some(cf_ip),
                    source: None,
                    listener: None,
                },
                Some(steam_owner.clone()),
                None,
            )
            .await;
        assert!(!mgr.contains(cf_ip));

        // 3. Explicit game-launcher service rule (e.g. "Steam Client Service" -> Proxy)
        //    DOES block bulk game CDN offload.
        mgr.clear_all();
        let mut steam_service_cfg = cfg.clone();
        steam_service_cfg
            .services
            .insert("Steam Client Service".into(), "Proxy".into());
        let blocked_svc_policy = TunPolicy::new(live.clone())
            .applications(&steam_service_cfg, gaming.clone())
            .domain_rules(domain_rules.clone())
            .app_rules(app_rules.clone())
            .route_mode(route_mode.clone())
            .kernel_offload(Some(mgr.clone()));
        assert!(!blocked_svc_policy.real_dns("cache2-ams1.steamcontent.com"));
        let valve_ip2: IpAddr = "155.133.248.35".parse().unwrap();
        let _ = blocked_svc_policy
            .route_internal(
                TunRouteInput {
                    network: Network::Tcp,
                    destination: SocketAddr::new(valve_ip2, 443),
                    domain: Some("cache2-ams1.steamcontent.com"),
                    ip: Some(valve_ip2),
                    source: None,
                    listener: None,
                },
                Some(steam_owner.clone()),
                None,
            )
            .await;
        assert!(!mgr.contains(valve_ip2));

        // 4. Explicit `steam.exe -> Proxy` app rule blocks bulk game CDN offload.
        mgr.clear_all();
        app_rules.write().unwrap().push(vpn_ipc::AppRule {
            app: "steam.exe".into(),
            target: "node-a".into(),
        });
        assert!(!policy.real_dns("cache3-ams1.steamcontent.com"));
        assert_eq!(
            policy.on_dns_resolved("cache3-ams1.steamcontent.com", &[valve_ip2]),
            0
        );
        assert!(!mgr.contains(valve_ip2));

        // 5. Global mode blocks bulk game CDN offload.
        app_rules.write().unwrap().clear();
        route_mode.store(1, Ordering::Release);
        assert!(!policy.real_dns("cache4-ams1.steamcontent.com"));
        assert_eq!(
            policy.on_dns_resolved("cache4-ams1.steamcontent.com", &[valve_ip2]),
            0
        );
        assert!(!mgr.contains(valve_ip2));

        // 6. guard_apps kill-switch blocks bulk game CDN offload.
        route_mode.store(0, Ordering::Release);
        let guarded = TunPolicy::new(live)
            .applications(&cfg, gaming)
            .domain_rules(domain_rules)
            .app_rules(app_rules)
            .route_mode(route_mode)
            .kernel_offload(Some(mgr.clone()))
            .guard_apps_active(true);
        assert!(!guarded.real_dns("cache5-ams1.steamcontent.com"));
        assert_eq!(
            guarded.on_dns_resolved("cache5-ams1.steamcontent.com", &[valve_ip2]),
            0
        );
        assert!(!mgr.contains(valve_ip2));
    }

    #[test]
    fn dns_pre_offload_installs_dedicated_game_cdns_and_refuses_anycast_and_proxied_ips() {
        use crate::network::offload::{KernelOffloadManager, MockOffloadBackend};

        let yaml = br#"
proxies:
  - {name: node-a, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-1111-1111-1111-111111111111, udp: true}
proxy-groups:
  - {name: Proxy, type: select, proxies: [node-a]}
rules:
  - IP-CIDR,66.22.196.0/24,Proxy,no-resolve
  - DOMAIN-SUFFIX,steamcontent.com,DIRECT
  - DOMAIN-SUFFIX,cdn.vkplay.ru,DIRECT
  - DOMAIN-SUFFIX,wgcdn.co,DIRECT
  - DOMAIN-SUFFIX,gamedownloads.rockstargames.com,DIRECT
  - DOMAIN-SUFFIX,uplaypc-s-ubisoft.cdn.ubi.com,DIRECT
  - DOMAIN-SUFFIX,autopatchhk.yuanshen.com,DIRECT
  - DOMAIN-SUFFIX,gog-cdn-lumen.secure2.footprint.net,DIRECT
  - DOMAIN-SUFFIX,gog-cdn-fastly.gog.com,DIRECT
  - MATCH,Proxy
"#;
        let source = RoutingSource::from_bytes(yaml).unwrap();
        let live = Arc::new(LivePolicy::bootstrap(&source, None).unwrap());
        live.publish(source.rules(&BTreeMap::new()).unwrap(), 1);

        let mock = Arc::new(MockOffloadBackend::new());
        let mgr = Arc::new(KernelOffloadManager::with_backend(
            mock,
            Some((10, "192.168.1.1".parse().unwrap())),
            Some((10, "fe80::1".parse().unwrap())),
            std::collections::HashSet::new(),
        ));
        let policy = TunPolicy::new(live).kernel_offload(Some(mgr.clone()));

        // Steam CDN: non-Anycast Valve IPv4 + IPv6 pre-offload, while Cloudflare Anycast
        // and explicitly proxied Discord voice IP are refused.
        let valve_v4: IpAddr = "155.133.248.40".parse().unwrap();
        let valve_v6: IpAddr = "2a01:bc80:2:100::40".parse().unwrap();
        let cf_v4: IpAddr = "104.16.132.229".parse().unwrap();
        let cf_v6: IpAddr = "2606:4700:4700::1111".parse().unwrap();
        let fastly_v4: IpAddr = "151.101.65.140".parse().unwrap();
        let proxied_ip: IpAddr = "66.22.196.15".parse().unwrap();

        let installed = policy.on_dns_resolved(
            "cache9-ams1.steamcontent.com",
            &[valve_v4, cf_v4, cf_v6, proxied_ip, valve_v6],
        );
        assert_eq!(installed, 2);
        assert!(mgr.contains(valve_v4));
        assert!(mgr.contains(valve_v6));
        assert!(!mgr.contains(cf_v4));
        assert!(!mgr.contains(cf_v6));
        assert!(!mgr.contains(proxied_ip));

        // Expanded dedicated game download CDNs pre-offload dedicated IPs and reject Fastly Anycast.
        let expanded_cases: [(&str, &str); 6] = [
            ("cdn.vkplay.ru", "95.163.248.10"),
            ("edge1.wgcdn.co", "92.223.124.10"),
            ("gamedownloads.rockstargames.com", "192.81.241.10"),
            ("uplaypc-s-ubisoft.cdn.ubi.com", "203.132.26.10"),
            ("autopatchhk.yuanshen.com", "47.246.19.10"),
            ("gog-cdn-lumen.secure2.footprint.net", "4.26.42.10"),
        ];
        for (domain, ip_raw) in expanded_cases {
            assert!(
                is_bulk_game_cdn_domain(domain),
                "expected bulk CDN: {domain}"
            );
            let ip: IpAddr = ip_raw.parse().unwrap();
            assert_eq!(policy.on_dns_resolved(domain, &[ip]), 1, "domain={domain}");
            assert!(mgr.contains(ip));
        }

        // GOG Fastly hostname resolves to Fastly Anycast -> MUST NOT offload.
        assert!(is_bulk_game_cdn_domain("gog-cdn-fastly.gog.com"));
        assert_eq!(
            policy.on_dns_resolved("gog-cdn-fastly.gog.com", &[fastly_v4]),
            0
        );
        assert!(!mgr.contains(fastly_v4));

        // Non-CDN domain MUST NOT pre-offload even on non-Anycast IP.
        let other_ip: IpAddr = "93.184.216.34".parse().unwrap();
        assert_eq!(policy.on_dns_resolved("example.com", &[other_ip]), 0);
        assert!(!mgr.contains(other_ip));
    }

    #[tokio::test]
    async fn torrent_clients_and_bittorrent_protocol_bypass_direct_without_offload_and_respect_overrides()
     {
        use crate::network::offload::{KernelOffloadManager, MockOffloadBackend};

        let yaml = br#"
proxies:
  - {name: node-a, type: vless, server: 127.0.0.1, port: 443, uuid: 11111111-1111-1111-1111-111111111111, udp: true}
proxy-groups:
  - {name: Proxy, type: select, proxies: [node-a]}
rules:
  - IP-CIDR,198.51.100.0/24,DIRECT,no-resolve
  - MATCH,Proxy
"#;
        let source = RoutingSource::from_bytes(yaml).unwrap();
        let live = Arc::new(LivePolicy::bootstrap(&source, None).unwrap());
        live.publish(source.rules(&BTreeMap::new()).unwrap(), 1);

        let mock = Arc::new(MockOffloadBackend::new());
        let mgr = Arc::new(KernelOffloadManager::with_backend(
            mock,
            Some((10, "192.168.1.1".parse().unwrap())),
            None,
            std::collections::HashSet::new(),
        ));
        let route_mode = Arc::new(AtomicU8::new(0));
        let app_rules = Arc::new(std::sync::RwLock::new(Vec::<vpn_ipc::AppRule>::new()));
        let store = Arc::new(FlowMetaStore::default());
        let policy = TunPolicy::new(live.clone())
            .route_mode(route_mode.clone())
            .app_rules(app_rules.clone())
            .flow_meta(store.clone())
            .kernel_offload(Some(mgr.clone()));

        for proc_name in [
            "qbittorrent.exe",
            r"C:\Program Files\qBittorrent\qBittorrent.exe",
            "utorrent.exe",
            "bittorrent.exe",
            "transmission-qt.exe",
            "transmission-daemon.exe",
            "deluge.exe",
            "deluged.exe",
            "tixati.exe",
            "biglybt.exe",
            "vuze.exe",
            "picotorrent.exe",
            "webtorrent.exe",
            "zona.exe",
            "mediaget.exe",
        ] {
            assert!(
                is_torrent_client_process(Some(proc_name)),
                "must detect torrent client: {proc_name}"
            );
        }
        assert!(!is_torrent_client_process(Some("chrome.exe")));
        assert!(!is_torrent_client_process(Some("steam.exe")));
        assert!(!is_torrent_client_process(None));

        let peer_ip: IpAddr = "185.20.40.80".parse().unwrap();
        let direct_cidr_peer: IpAddr = "198.51.100.42".parse().unwrap();
        let qbit_owner = (
            ProcessIdentity {
                image: Some(r"C:\Program Files\qBittorrent\qbittorrent.exe".into()),
                ..Default::default()
            },
            None,
        );

        // 1. qbittorrent.exe routes DIRECT by default in Rule mode and NEVER installs /32 offload.
        let action = policy
            .route_internal(
                TunRouteInput {
                    network: Network::Tcp,
                    destination: SocketAddr::new(peer_ip, 51413),
                    domain: None,
                    ip: Some(peer_ip),
                    source: None,
                    listener: None,
                },
                Some(qbit_owner.clone()),
                None,
            )
            .await;
        assert!(matches!(action, TunRouteAction::Outbound(tag) if tag == DIRECT));
        assert!(!mgr.contains(peer_ip));
        let meta = store.lookup(true, "185.20.40.80", 51413).unwrap();
        assert_eq!(meta.rule.as_deref(), Some("Torrent Bypass"));
        assert_eq!(meta.target.as_deref(), Some("DIRECT"));

        // ExplainRoute agrees with live routing for qbittorrent.exe in Rule mode.
        let explained = policy.explain(Some("185.20.40.80"), Some("qbittorrent.exe"), 51413, true);
        assert_eq!(explained.rule.as_deref(), Some("Torrent Bypass"));
        assert_eq!(explained.target.as_deref(), Some("DIRECT"));

        // 2. Sniffed `bittorrent` protocol routes DIRECT in Rule mode without installing /32 offload.
        let bt_peer: IpAddr = "185.20.40.81".parse().unwrap();
        let bt_action = policy
            .route_internal(
                TunRouteInput {
                    network: Network::Tcp,
                    destination: SocketAddr::new(bt_peer, 6881),
                    domain: None,
                    ip: Some(bt_peer),
                    source: None,
                    listener: None,
                },
                None,
                Some("bittorrent"),
            )
            .await;
        assert!(matches!(bt_action, TunRouteAction::Outbound(tag) if tag == DIRECT));
        assert!(!mgr.contains(bt_peer));
        let bt_meta = store.lookup(true, "185.20.40.81", 6881).unwrap();
        assert_eq!(bt_meta.rule.as_deref(), Some("Torrent Bypass (BitTorrent)"));

        // Even when a torrent client hits a pure IP-CIDR DIRECT rule or Direct mode,
        // it MUST NOT install /32 offload routes.
        route_mode.store(2, Ordering::Release);
        let direct_mode_qbit = policy
            .route_internal(
                TunRouteInput {
                    network: Network::Udp,
                    destination: SocketAddr::new(direct_cidr_peer, 51413),
                    domain: None,
                    ip: Some(direct_cidr_peer),
                    source: None,
                    listener: None,
                },
                Some(qbit_owner.clone()),
                None,
            )
            .await;
        assert!(matches!(direct_mode_qbit, TunRouteAction::Outbound(tag) if tag == DIRECT));
        assert!(!mgr.contains(direct_cidr_peer));

        // 3. Explicit user override `qbittorrent.exe -> node-a` routes via VPN in Rule mode.
        route_mode.store(0, Ordering::Release);
        app_rules.write().unwrap().push(vpn_ipc::AppRule {
            app: "qbittorrent.exe".into(),
            target: "node-a".into(),
        });
        let forced_vpn = policy
            .route_internal(
                TunRouteInput {
                    network: Network::Tcp,
                    destination: SocketAddr::new(peer_ip, 51413),
                    domain: None,
                    ip: Some(peer_ip),
                    source: None,
                    listener: None,
                },
                Some(qbit_owner.clone()),
                None,
            )
            .await;
        assert!(matches!(forced_vpn, TunRouteAction::Outbound(tag) if tag == node_tag("node-a")));
        let explained_override =
            policy.explain(Some("185.20.40.80"), Some("qbittorrent.exe"), 51413, true);
        assert_eq!(explained_override.node.as_deref(), Some("node-a"));

        // 4. Global mode routes qbittorrent.exe and sniffed bittorrent through VPN.
        app_rules.write().unwrap().clear();
        route_mode.store(1, Ordering::Release);
        let global_qbit = policy
            .route_internal(
                TunRouteInput {
                    network: Network::Tcp,
                    destination: SocketAddr::new(peer_ip, 51413),
                    domain: None,
                    ip: Some(peer_ip),
                    source: None,
                    listener: None,
                },
                Some(qbit_owner.clone()),
                None,
            )
            .await;
        assert!(matches!(global_qbit, TunRouteAction::Outbound(tag) if tag == node_tag("node-a")));
        let global_bt = policy
            .route_internal(
                TunRouteInput {
                    network: Network::Tcp,
                    destination: SocketAddr::new(bt_peer, 6881),
                    domain: None,
                    ip: Some(bt_peer),
                    source: None,
                    listener: None,
                },
                None,
                Some("bittorrent"),
            )
            .await;
        assert!(matches!(global_bt, TunRouteAction::Outbound(tag) if tag == node_tag("node-a")));

        // 5. guard_apps kill-switch disables automatic torrent DIRECT bypass in Rule mode.
        route_mode.store(0, Ordering::Release);
        let guarded = TunPolicy::new(live)
            .route_mode(route_mode)
            .kernel_offload(Some(mgr.clone()))
            .guard_apps_active(true);
        let guarded_qbit = guarded
            .route_internal(
                TunRouteInput {
                    network: Network::Tcp,
                    destination: SocketAddr::new(peer_ip, 51413),
                    domain: None,
                    ip: Some(peer_ip),
                    source: None,
                    listener: None,
                },
                Some(qbit_owner),
                None,
            )
            .await;
        assert!(matches!(guarded_qbit, TunRouteAction::Outbound(tag) if tag == node_tag("node-a")));
        assert!(!mgr.contains(peer_ip));
    }
}
