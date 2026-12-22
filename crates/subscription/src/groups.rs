use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io,
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use serde_json::Value;

use crate::{
    Group, awg, invalid,
    outbound::{ProxyTarget, compile_proxy, extract_raw_dialer_proxy},
    parse, read_file,
    rules::{ProviderFormat, RoutePolicy},
    target_names,
};

const DEFAULT_LOAD_BALANCE_URL: &str = "http://www.gstatic.com/generate_204";
const MAX_STICKY_SESSIONS: usize = 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SnifferSkipDomain {
    Suffix(String),
    Full(String),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LoadBalanceStrategy {
    #[default]
    ConsistentHashing,
    RoundRobin,
    StickySessions,
}

pub struct CompiledOutbounds {
    pub groups: ProxyGroups,
    pub xray_nodes: BTreeMap<String, Value>,
    pub awg_nodes: BTreeMap<String, awg::Standalone>,
    pub direct_nodes: BTreeSet<String>,
    pub reject_nodes: BTreeSet<String>,
    pub dns_nodes: BTreeSet<String>,
    pub dialer_proxies: BTreeMap<String, String>,
}

impl CompiledOutbounds {
    pub fn dialable_node_names(&self) -> BTreeSet<String> {
        self.xray_nodes
            .keys()
            .chain(self.awg_nodes.keys())
            .cloned()
            .collect()
    }
}

pub struct RoutingProfile {
    pub policy: RoutePolicy,
    pub groups: ProxyGroups,
    pub vless_nodes: BTreeMap<String, Value>,
}

pub struct RoutingSource(crate::Document);

pub struct ProviderSpec {
    pub name: String,
    pub url: String,
    pub interval: u64,
    pub proxy: Option<String>,
    pub format: ProviderFormat,
}

impl RoutingProfile {
    pub fn load(path: &Path, mrs: &BTreeMap<String, PathBuf>) -> io::Result<Self> {
        let source = RoutingSource::open(path)?;
        let policy = source.rules(mrs)?;
        let (groups, vless_nodes) = source.outbounds()?;
        Ok(Self {
            policy,
            groups,
            vless_nodes,
        })
    }
}

impl RoutingSource {
    pub fn udp_disabled_nodes(&self) -> BTreeSet<String> {
        let proxies = self
            .0
            .expand_outbounds(true)
            .map(|(proxies, _)| proxies)
            .unwrap_or_else(|_| self.0.proxies.clone().unwrap_or_default());
        proxies
            .into_iter()
            .filter(|proxy| {
                proxy.kind == "http"
                    || proxy.config.get("udp").and_then(Value::as_bool) == Some(false)
                    || (proxy.kind == "vless"
                        && proxy
                            .config
                            .get("packet-encoding")
                            .and_then(Value::as_str)
                            .is_some_and(|encoding| encoding != "xudp"))
            })
            .map(|proxy| proxy.name)
            .collect()
    }

    pub fn import_dns(&mut self) -> io::Result<crate::dns::Filter> {
        let filter =
            crate::dns::Filter::compile(self.dns().ok_or_else(|| invalid("missing DNS profile"))?)?;
        self.0.dns_providers = filter.providers().map(str::to_owned).collect();
        Ok(filter)
    }

    pub fn dns(&self) -> Option<&serde_json::Map<String, Value>> {
        self.0.dns.as_ref()
    }

    /// Returns cleaned `sniffer.skip-domain` patterns from the Mihomo / Remnawave
    /// document, translated into suffix or exact domain exclusions for Xray sniffing.
    pub fn sniffer_skip_domains(&self) -> Vec<SnifferSkipDomain> {
        const MAX_SKIP_DOMAINS: usize = 256;
        let Some(entries) = self.0.sniffer.as_ref().and_then(|s| s.skip_domain.as_ref()) else {
            return Vec::new();
        };
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for raw in entries {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.len() > 255 || trimmed.chars().any(char::is_control) {
                continue;
            }
            let parsed = if let Some(rest) = trimmed
                .strip_prefix("+.")
                .or_else(|| trimmed.strip_prefix("*."))
                .or_else(|| trimmed.strip_prefix('.'))
            {
                let host = rest.trim().trim_end_matches('.').to_ascii_lowercase();
                if host.is_empty() || host.contains('*') || host.contains(' ') {
                    continue;
                }
                SnifferSkipDomain::Suffix(host)
            } else if let Some(rest) = trimmed
                .strip_prefix("full:")
                .or_else(|| trimmed.strip_prefix("FULL:"))
            {
                let host = rest.trim().trim_end_matches('.').to_ascii_lowercase();
                if host.is_empty() || host.contains('*') {
                    continue;
                }
                SnifferSkipDomain::Full(host)
            } else {
                let host = trimmed.trim_end_matches('.').to_ascii_lowercase();
                if host.is_empty() || host.contains('*') {
                    continue;
                }
                SnifferSkipDomain::Full(host)
            };
            let key = match &parsed {
                SnifferSkipDomain::Suffix(d) => format!("s:{d}"),
                SnifferSkipDomain::Full(d) => format!("f:{d}"),
            };
            if seen.insert(key) {
                out.push(parsed);
                if out.len() >= MAX_SKIP_DOMAINS {
                    break;
                }
            }
        }
        out
    }

    pub fn open(path: &Path) -> io::Result<Self> {
        let mut source = Self::from_bytes(&read_file(path)?)?;
        source.0.base_dir = path.parent().map(Path::to_owned);
        Ok(source)
    }

    pub fn open_with_providers(
        path: &Path,
        provider_cache: BTreeMap<String, PathBuf>,
    ) -> io::Result<Self> {
        let mut source = Self::open(path)?;
        source.0.provider_cache = provider_cache;
        Ok(source)
    }

    pub fn set_proxy_provider_cache(&mut self, provider_cache: BTreeMap<String, PathBuf>) {
        self.0.provider_cache = provider_cache;
    }

    pub fn rule_lines(&self) -> &[String] {
        &self.0.rules
    }

    pub fn from_bytes(bytes: &[u8]) -> io::Result<Self> {
        Ok(Self(parse(bytes)?))
    }

    pub fn require_supported_transports(&self) -> io::Result<()> {
        self.compiled_outbounds().map(|_| ())
    }

    pub fn rules(&self, mrs: &BTreeMap<String, PathBuf>) -> io::Result<RoutePolicy> {
        RoutePolicy::compile_document(&self.0, mrs)
    }

    pub fn rules_allowing_missing(
        &self,
        mrs: &BTreeMap<String, PathBuf>,
    ) -> io::Result<RoutePolicy> {
        RoutePolicy::compile_document_allowing_missing_http(&self.0, mrs)
    }

    pub fn compiled_outbounds(&self) -> io::Result<CompiledOutbounds> {
        let (proxies, expanded_groups) = self.0.expand_outbounds(false)?;
        target_names(&proxies, &expanded_groups, &self.0.proxy_providers)?;
        let groups = ProxyGroups::new(expanded_groups)?;
        let mut xray_nodes = BTreeMap::new();
        let mut awg_nodes = BTreeMap::new();
        let mut direct_nodes = BTreeSet::new();
        let mut reject_nodes = BTreeSet::new();
        let mut dns_nodes = BTreeSet::new();
        let mut dialer_proxies = BTreeMap::new();
        for proxy in proxies {
            let name = proxy.name.clone();
            if let Some(detour) = extract_raw_dialer_proxy(&proxy)? {
                dialer_proxies.insert(name.clone(), detour);
            }
            match compile_proxy(proxy)? {
                ProxyTarget::Xray(outbound) => {
                    xray_nodes.insert(name, outbound);
                }
                ProxyTarget::Awg(standalone) => {
                    awg_nodes.insert(name, standalone);
                }
                ProxyTarget::Direct => {
                    direct_nodes.insert(name);
                }
                ProxyTarget::Reject => {
                    reject_nodes.insert(name);
                }
                ProxyTarget::Dns => {
                    dns_nodes.insert(name);
                }
            }
        }
        for (node_name, target) in &dialer_proxies {
            if node_name == target {
                return Err(invalid("dialer-proxy cannot reference itself"));
            }
            let target_exists = xray_nodes.contains_key(target)
                || awg_nodes.contains_key(target)
                || direct_nodes.contains(target)
                || target == "DIRECT"
                || groups.contains(target);
            if !target_exists {
                return Err(invalid("dialer-proxy references an unknown proxy or group"));
            }
        }
        for start in dialer_proxies.keys() {
            let mut visited = BTreeSet::new();
            visited.insert(start.as_str());
            let mut current = start.as_str();
            while let Some(next) = dialer_proxies.get(current) {
                if visited.len() >= 64 || !visited.insert(next.as_str()) {
                    return Err(invalid("dialer-proxy chain contains a cycle"));
                }
                current = next.as_str();
            }
        }
        Ok(CompiledOutbounds {
            groups,
            xray_nodes,
            awg_nodes,
            direct_nodes,
            reject_nodes,
            dns_nodes,
            dialer_proxies,
        })
    }

    pub fn outbounds(&self) -> io::Result<(ProxyGroups, BTreeMap<String, Value>)> {
        let compiled = self.compiled_outbounds()?;
        Ok((compiled.groups, compiled.xray_nodes))
    }

    pub fn remote_providers(&self) -> io::Result<Vec<ProviderSpec>> {
        let names: BTreeSet<_> = self
            .0
            .rules
            .iter()
            .chain(self.0.sub_rules.values().flatten())
            .filter_map(|line| crate::rules::shape(line).map(|(_, providers)| providers))
            .flatten()
            .chain(self.0.dns_providers.iter().map(String::as_str))
            .collect();
        names
            .into_iter()
            .filter_map(|name| {
                let provider = self.0.rule_providers.get(name)?;
                (provider.get("type")?.as_str()? == "http").then_some((name, provider))
            })
            .map(|(name, provider)| {
                Ok(ProviderSpec {
                    name: name.into(),
                    format: ProviderFormat::from_provider(provider).map_err(invalid)?,
                    url: provider
                        .get("url")
                        .and_then(Value::as_str)
                        .ok_or_else(|| invalid("HTTP rule provider requires a URL"))?
                        .into(),
                    interval: provider
                        .get("interval")
                        .map(|value| {
                            value
                                .as_u64()
                                .ok_or_else(|| invalid("invalid HTTP rule provider interval"))
                        })
                        .transpose()?
                        .unwrap_or(86_400),
                    proxy: provider
                        .get("proxy")
                        .map(|value| {
                            value
                                .as_str()
                                .map(str::to_owned)
                                .ok_or_else(|| invalid("invalid HTTP rule provider proxy"))
                        })
                        .transpose()?,
                })
            })
            .collect()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Select,
    Fallback,
    UrlTest,
    LoadBalance(LoadBalanceStrategy),
}

struct ProxyGroup {
    kind: Kind,
    members: Vec<String>,
    url: Option<String>,
    interval: u64,
    tolerance: u64,
    timeout_ms: Option<u64>,
    expected_status: Option<String>,
    lazy: bool,
    hidden: bool,
    rr_counter: AtomicUsize,
    sticky_sessions: Mutex<VecDeque<(u64, String)>>,
}

fn hash_bytes_64(parts: &[&[u8]]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for part in parts {
        for &b in *part {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h ^= 0xff;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    // SplitMix64 finalizer for uniform avalanche in Rendezvous hashing.
    h = (h ^ (h >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h = (h ^ (h >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^ (h >> 31)
}

fn rendezvous_pick<'a>(key: &str, candidates: &[&'a str]) -> Option<&'a str> {
    candidates
        .iter()
        .copied()
        .max_by_key(|node| hash_bytes_64(&[key.as_bytes(), node.as_bytes()]))
}

pub struct ProxyGroups {
    groups: BTreeMap<String, ProxyGroup>,
    order: Vec<String>,
}

pub struct HealthCheck {
    pub group: String,
    pub url: String,
    pub interval_secs: u64,
    pub timeout_ms: Option<u64>,
    pub expected_status: Option<String>,
    pub nodes: Vec<String>,
}

pub type Health = BTreeMap<String, BTreeMap<String, u64>>;
pub type Selections = BTreeMap<String, String>;

fn expected_status_text(value: Option<Value>) -> io::Result<Option<String>> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok((!s.trim().is_empty()).then_some(s.trim().to_owned())),
        Some(Value::Number(n)) => Ok(Some(n.to_string())),
        _ => Err(invalid("invalid proxy group expected-status")),
    }
}

impl ProxyGroups {
    fn new(groups: Vec<Group>) -> io::Result<Self> {
        let mut compiled = BTreeMap::new();
        let mut order = Vec::with_capacity(groups.len());
        for group in groups {
            let strategy = match group.strategy.as_deref() {
                None | Some("consistent-hashing") => LoadBalanceStrategy::ConsistentHashing,
                Some("round-robin") => LoadBalanceStrategy::RoundRobin,
                Some("sticky-sessions") => LoadBalanceStrategy::StickySessions,
                Some(_) => return Err(invalid("unsupported load-balance strategy")),
            };
            let kind = match group.kind.as_str() {
                "select" => Kind::Select,
                "fallback" => Kind::Fallback,
                "url-test" => Kind::UrlTest,
                "load-balance" => Kind::LoadBalance(strategy),
                _ => return Err(invalid("unsupported proxy group type")),
            };
            if !group.providers.is_empty() {
                return Err(invalid(
                    "dynamic proxy providers are unsupported by the live route",
                ));
            }
            if matches!(kind, Kind::Fallback | Kind::UrlTest)
                && (group.url.as_deref().is_none_or(str::is_empty) || group.interval == Some(0))
            {
                return Err(invalid(
                    "automatic proxy group requires a health URL and positive interval",
                ));
            }
            if matches!(kind, Kind::LoadBalance(_))
                && (group.url.as_deref() == Some("") || group.interval == Some(0))
            {
                return Err(invalid(
                    "automatic proxy group requires a health URL and positive interval",
                ));
            }
            let url = match (kind, group.url) {
                (Kind::LoadBalance(_), None) => Some(DEFAULT_LOAD_BALANCE_URL.to_owned()),
                (_, other) => other,
            };
            if !compiled.contains_key(&group.name) {
                order.push(group.name.clone());
            }
            compiled.insert(
                group.name,
                ProxyGroup {
                    kind,
                    members: group.proxies.unwrap_or_default(),
                    url,
                    interval: group.interval.unwrap_or(300),
                    // Suppress small latency oscillations only when the profile omits a tolerance.
                    tolerance: group.tolerance.unwrap_or(15),
                    timeout_ms: group.timeout.filter(|&v| v > 0),
                    expected_status: expected_status_text(group.expected_status)?,
                    lazy: group.lazy.unwrap_or(true),
                    hidden: group.hidden,
                    rr_counter: AtomicUsize::new(0),
                    sticky_sessions: Mutex::new(VecDeque::new()),
                },
            );
        }
        let tree = Self {
            groups: compiled,
            order,
        };
        let mut checked = BTreeSet::new();
        for name in tree.groups.keys() {
            tree.validate(name, &mut BTreeSet::new(), &mut checked)?;
        }
        Ok(tree)
    }

    fn validate<'a>(
        &'a self,
        name: &'a str,
        stack: &mut BTreeSet<&'a str>,
        checked: &mut BTreeSet<&'a str>,
    ) -> io::Result<()> {
        let Some(group) = self.groups.get(name) else {
            return Ok(());
        };
        if checked.contains(name) {
            return Ok(());
        }
        if stack.len() >= 64 || !stack.insert(name) {
            return Err(invalid(
                "proxy groups contain a cycle or exceed the nesting limit",
            ));
        }
        for member in &group.members {
            self.validate(member, stack, checked)?;
        }
        stack.remove(name);
        checked.insert(name);
        Ok(())
    }

    pub fn members(&self) -> impl Iterator<Item = (&str, &str, &str, bool)> {
        self.order
            .iter()
            .filter_map(move |name| {
                let group = self.groups.get(name)?;
                let kind = match group.kind {
                    Kind::Select => "select",
                    Kind::Fallback => "fallback",
                    Kind::UrlTest => "url-test",
                    Kind::LoadBalance(_) => "load-balance",
                };
                Some(
                    group
                        .members
                        .iter()
                        .enumerate()
                        .map(move |(i, member)| (name.as_str(), kind, member.as_str(), i == 0)),
                )
            })
            .flatten()
    }

    pub fn is_hidden(&self, group: &str) -> bool {
        self.groups.get(group).is_some_and(|g| g.hidden)
    }

    /// Returns `changed` plus every group whose currently selected/configured member chain
    /// passes through `changed` (so switching a shared group like `PROXY` or `Недоступные сайты`
    /// identifies all dependent groups whose active connections should migrate cleanly).
    pub fn dependent_groups(&self, changed: &str, selections: &Selections) -> BTreeSet<String> {
        let mut affected = BTreeSet::new();
        if !self.groups.contains_key(changed) {
            return affected;
        }
        affected.insert(changed.to_owned());
        loop {
            let mut grew = false;
            for (name, group) in &self.groups {
                if affected.contains(name) {
                    continue;
                }
                let references_affected = match group.kind {
                    Kind::Select => {
                        let active = selections
                            .get(name)
                            .or_else(|| group.members.first())
                            .map(String::as_str);
                        active.is_some_and(|m| affected.contains(m))
                    }
                    Kind::Fallback | Kind::UrlTest | Kind::LoadBalance(_) => {
                        group.members.iter().any(|m| affected.contains(m))
                    }
                };
                if references_affected {
                    affected.insert(name.clone());
                    grew = true;
                }
            }
            if !grew {
                break;
            }
        }
        affected
    }

    pub fn contains(&self, name: &str) -> bool {
        self.groups.contains_key(name)
    }

    pub fn is_load_balance(&self, group: &str) -> bool {
        self.groups
            .get(group)
            .is_some_and(|g| matches!(g.kind, Kind::LoadBalance(_)))
    }

    pub fn load_balance_strategy(&self, group: &str) -> Option<LoadBalanceStrategy> {
        match self.groups.get(group)?.kind {
            Kind::LoadBalance(strategy) => Some(strategy),
            _ => None,
        }
    }

    pub fn is_lazy(&self, group: &str) -> bool {
        self.groups.get(group).is_some_and(|g| g.lazy)
    }

    /// Selects a leaf node for a `load-balance` group using its configured strategy
    /// (`consistent-hashing`, `round-robin`, or `sticky-sessions`), falling back to
    /// normal group resolution for non-`load-balance` targets.
    pub fn select_load_balance<'a>(
        &'a self,
        target: &'a str,
        key: &str,
        selections: &'a Selections,
        health: &Health,
        previous: &Selections,
    ) -> Option<&'a str> {
        let Some(group) = self.groups.get(target) else {
            return Some(target);
        };
        let Kind::LoadBalance(strategy) = group.kind else {
            return self.resolve(target, selections, health, previous);
        };
        let resolved: Vec<&'a str> = group
            .members
            .iter()
            .filter_map(|member| self.resolve(member, selections, health, previous))
            .collect();
        if resolved.is_empty() {
            return None;
        }
        let candidates: Vec<&'a str> = match health.get(target) {
            Some(group_health) => resolved
                .into_iter()
                .filter(|node| group_health.contains_key(*node))
                .collect(),
            None => resolved,
        };
        if candidates.is_empty() {
            return None;
        }
        match strategy {
            LoadBalanceStrategy::RoundRobin => {
                let idx = group.rr_counter.fetch_add(1, Ordering::Relaxed) % candidates.len();
                Some(candidates[idx])
            }
            LoadBalanceStrategy::ConsistentHashing => rendezvous_pick(key, &candidates),
            LoadBalanceStrategy::StickySessions => {
                let key_hash = hash_bytes_64(&[key.as_bytes()]);
                let mut table = group
                    .sticky_sessions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if let Some((_, saved)) = table.iter().find(|(h, _)| *h == key_hash)
                    && let Some(alive) = candidates.iter().copied().find(|&c| c == saved)
                {
                    return Some(alive);
                }
                let chosen = if key.is_empty() {
                    previous
                        .get(target)
                        .and_then(|prev| candidates.iter().copied().find(|&c| c == prev))
                        .or_else(|| rendezvous_pick(key, &candidates))?
                } else {
                    rendezvous_pick(key, &candidates)?
                };
                if let Some(slot) = table.iter_mut().find(|(h, _)| *h == key_hash) {
                    slot.1 = chosen.to_owned();
                } else {
                    if table.len() >= MAX_STICKY_SESSIONS {
                        table.pop_front();
                    }
                    table.push_back((key_hash, chosen.to_owned()));
                }
                Some(chosen)
            }
        }
    }

    pub fn validate_selections(&self, selections: &Selections) -> io::Result<()> {
        for (name, member) in selections {
            if !self
                .groups
                .get(name)
                .is_some_and(|group| group.kind == Kind::Select && group.members.contains(member))
            {
                return Err(invalid(
                    "saved selection must be a member of a select group",
                ));
            }
        }
        Ok(())
    }

    /// Keeps only selections that still refer to a valid member of a `select` group.
    /// Used when loading persisted selections after a subscription update or profile refresh
    /// where a provider may have renamed or removed a node.
    pub fn retain_valid_selections(&self, selections: &Selections) -> Selections {
        selections
            .iter()
            .filter(|(name, member)| {
                self.groups.get(*name).is_some_and(|group| {
                    group.kind == Kind::Select && group.members.contains(*member)
                })
            })
            .map(|(name, member)| (name.clone(), member.clone()))
            .collect()
    }

    /// Resolve a group using measurements for its own test URL.
    pub fn resolve<'a>(
        &'a self,
        target: &'a str,
        selections: &'a Selections,
        health: &Health,
        previous: &Selections,
    ) -> Option<&'a str> {
        let Some(group) = self.groups.get(target) else {
            return Some(target);
        };
        match group.kind {
            Kind::Select => self.resolve(
                selections.get(target).or_else(|| group.members.first())?,
                selections,
                health,
                previous,
            ),
            Kind::LoadBalance(_) => {
                self.select_load_balance(target, "", selections, health, previous)
            }
            Kind::Fallback | Kind::UrlTest => {
                let mut candidates = group.members.iter().filter_map(|member| {
                    let node = self.resolve(member, selections, health, previous)?;
                    health.get(target)?.get(node).map(|&delay| (node, delay))
                });
                if group.kind == Kind::Fallback {
                    return candidates.next().map(|(node, _)| node);
                }
                let (best, delay) = candidates.min_by_key(|&(_, delay)| delay)?;
                let current = previous.get(target);
                if let Some(node) = current.and_then(|selected| {
                    group
                        .members
                        .iter()
                        .filter_map(|member| self.resolve(member, selections, health, previous))
                        .find(|node| *node == selected)
                }) && health
                    .get(target)
                    .and_then(|sample| sample.get(node))
                    .is_some_and(|value| *value <= delay.saturating_add(group.tolerance))
                {
                    return Some(node);
                }
                Some(best)
            }
        }
    }

    pub fn checks(&self, nodes: &BTreeMap<String, Value>) -> Vec<HealthCheck> {
        let names: BTreeSet<String> = nodes.keys().cloned().collect();
        self.checks_for(&names)
    }

    pub fn checks_for(&self, nodes: &BTreeSet<String>) -> Vec<HealthCheck> {
        self.order
            .iter()
            .filter_map(|name| {
                let group = self.groups.get(name)?;
                let url = group.url.clone().filter(|_| group.kind != Kind::Select)?;
                let mut candidates = BTreeSet::new();
                let mut visited = BTreeSet::new();
                self.collect(name, &mut candidates, &mut visited);
                Some(HealthCheck {
                    group: name.clone(),
                    url,
                    interval_secs: group.interval,
                    timeout_ms: group.timeout_ms,
                    expected_status: group.expected_status.clone(),
                    nodes: candidates
                        .into_iter()
                        .filter(|name| nodes.contains(*name))
                        .map(str::to_owned)
                        .collect(),
                })
            })
            .collect()
    }

    fn collect<'a>(
        &'a self,
        name: &'a str,
        leaves: &mut BTreeSet<&'a str>,
        visited: &mut BTreeSet<&'a str>,
    ) {
        if !visited.insert(name) {
            return;
        }
        if let Some(group) = self.groups.get(name) {
            for member in &group.members {
                self.collect(member, leaves, visited);
            }
        } else {
            leaves.insert(name);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_balance_supports_consistent_hashing_round_robin_and_sticky_sessions() {
        let yaml = br#"
proxies:
  - {name: hk-1, type: socks5, server: hk1.example, port: 1080}
  - {name: hk-2, type: socks5, server: hk2.example, port: 1080}
  - {name: hk-3, type: socks5, server: hk3.example, port: 1080}
  - {name: us-1, type: socks5, server: us1.example, port: 1080}
proxy-groups:
  - name: LB-Hash
    type: load-balance
    strategy: consistent-hashing
    url: https://cp.cloudflare.com/generate_204
    interval: 120
    lazy: false
    proxies: [hk-1, hk-2, hk-3, us-1]
    filter: "^hk-"
  - name: LB-RR
    type: load-balance
    strategy: round-robin
    proxies: [hk-1, hk-2, hk-3]
  - name: LB-Sticky
    type: load-balance
    strategy: sticky-sessions
    proxies: [hk-1, hk-2, hk-3]
    exclude-filter: "hk-3"
rules:
  - MATCH,LB-Hash
"#;
        let source = RoutingSource::from_bytes(yaml).unwrap();
        source.require_supported_transports().unwrap();
        let compiled = source.compiled_outbounds().unwrap();
        let groups = &compiled.groups;

        assert!(groups.is_load_balance("LB-Hash"));
        assert!(!groups.is_lazy("LB-Hash"));
        assert!(groups.is_lazy("LB-RR"));
        assert_eq!(
            groups.load_balance_strategy("LB-Hash"),
            Some(LoadBalanceStrategy::ConsistentHashing)
        );
        assert_eq!(
            groups.load_balance_strategy("LB-RR"),
            Some(LoadBalanceStrategy::RoundRobin)
        );
        assert_eq!(
            groups.load_balance_strategy("LB-Sticky"),
            Some(LoadBalanceStrategy::StickySessions)
        );

        let sel = Selections::new();
        let prev = Selections::new();
        let empty_health = Health::new();

        // Round-robin cycles through filtered members [hk-1, hk-2, hk-3].
        let rr_seq: Vec<_> = (0..6)
            .map(|_| {
                groups
                    .select_load_balance("LB-RR", "any", &sel, &empty_health, &prev)
                    .unwrap()
            })
            .collect();
        assert_eq!(rr_seq, ["hk-1", "hk-2", "hk-3", "hk-1", "hk-2", "hk-3"]);

        // Consistent hashing is deterministic per key and excludes filtered-out us-1.
        let mut initial_picks = BTreeMap::new();
        for key in [
            "alpha.org",
            "beta.org",
            "gamma.org",
            "delta.org",
            "epsilon.org",
        ] {
            let first = groups
                .select_load_balance("LB-Hash", key, &sel, &empty_health, &prev)
                .unwrap();
            assert_ne!(first, "us-1");
            let second = groups
                .select_load_balance("LB-Hash", key, &sel, &empty_health, &prev)
                .unwrap();
            assert_eq!(first, second);
            initial_picks.insert(key, first.to_owned());
        }
        // If hk-2 goes down in Health, keys mapped to hk-1 and hk-3 stay on the exact same node.
        let mut partial_health = Health::new();
        partial_health.insert(
            "LB-Hash".into(),
            BTreeMap::from([("hk-1".into(), 25), ("hk-3".into(), 30)]),
        );
        for (key, orig) in &initial_picks {
            let after = groups
                .select_load_balance("LB-Hash", key, &sel, &partial_health, &prev)
                .unwrap();
            assert_ne!(after, "hk-2");
            if orig != "hk-2" {
                assert_eq!(after, orig);
            }
        }

        // Sticky sessions keep a session pinned across health recovery of other nodes.
        let s1 = groups
            .select_load_balance("LB-Sticky", "session-42", &sel, &empty_health, &prev)
            .unwrap()
            .to_owned();
        assert!(matches!(s1.as_str(), "hk-1" | "hk-2"));
        let survivor = if s1 == "hk-1" { "hk-2" } else { "hk-1" };
        let mut failover_health = Health::new();
        failover_health.insert("LB-Sticky".into(), BTreeMap::from([(survivor.into(), 40)]));
        let failed_over = groups
            .select_load_balance("LB-Sticky", "session-42", &sel, &failover_health, &prev)
            .unwrap();
        assert_eq!(failed_over, survivor);
        // Even after full health returns, sticky-sessions remains pinned to survivor.
        let after_recovery = groups
            .select_load_balance("LB-Sticky", "session-42", &sel, &empty_health, &prev)
            .unwrap();
        assert_eq!(after_recovery, survivor);
    }

    #[test]
    fn expands_inline_and_local_cached_proxy_providers_with_use_and_filters() {
        let inline_yaml = br#"
proxies:
  - {name: entry-hop, type: socks5, server: entry.example, port: 1080}
proxy-providers:
  eu-pool:
    type: inline
    filter: "(?i)DE|NL"
    exclude-filter: "maint"
    override:
      dialer-proxy: entry-hop
    payload:
      - {name: DE-1, type: vless, server: de1.example, port: 443, uuid: 11111111-2222-3333-4444-555555555555, tls: true, servername: de1.example}
      - {name: NL-1, type: trojan, server: nl1.example, port: 443, password: secret-nl-password, sni: nl1.example}
      - {name: DE-maint, type: socks5, server: maint.example, port: 1080}
      - {name: US-1, type: socks5, server: us.example, port: 1080}
proxy-groups:
  - name: EU-Select
    type: select
    use: [eu-pool]
    filter: "^(DE|NL)-"
rules:
  - MATCH,EU-Select
"#;
        let preview = crate::preview(inline_yaml).unwrap();
        assert_eq!(preview.proxies, 3); // entry-hop + DE-1 + NL-1
        assert_eq!(preview.vless, 1);
        assert_eq!(preview.trojan, 1);

        let source = RoutingSource::from_bytes(inline_yaml).unwrap();
        source.require_supported_transports().unwrap();
        let compiled = source.compiled_outbounds().unwrap();
        let members: Vec<_> = compiled
            .groups
            .members()
            .filter(|(g, _, _, _)| *g == "EU-Select")
            .map(|(_, _, m, _)| m)
            .collect();
        assert_eq!(members, ["DE-1", "NL-1"]);
        assert_eq!(
            compiled.dialer_proxies.get("DE-1").map(String::as_str),
            Some("entry-hop")
        );
        assert_eq!(
            compiled.xray_nodes["NL-1"]["streamSettings"]["sockopt"]["dialerProxy"],
            "entry-hop"
        );

        // Local cached provider file resolved relative to profile directory.
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("yokaze-prov-test-{unique}"));
        std::fs::create_dir_all(dir.join("providers")).unwrap();
        let provider_file = dir.join("providers").join("cached.yaml");
        std::fs::write(
            &provider_file,
            br#"
proxies:
  - {name: SG-Fast, type: socks5, server: sg1.example, port: 1080}
  - {name: SG-Slow, type: socks5, server: sg2.example, port: 1080}
"#,
        )
        .unwrap();
        let profile_file = dir.join("profile.yaml");
        std::fs::write(
            &profile_file,
            br#"
proxy-providers:
  remote-cached:
    type: http
    url: https://sub.example.org/providers/sg
    path: ./providers/cached.yaml
proxy-groups:
  - name: SG-Auto
    type: load-balance
    strategy: round-robin
    use: [remote-cached]
    exclude-filter: "Slow"
rules:
  - MATCH,SG-Auto
"#,
        )
        .unwrap();

        let file_preview = crate::preview_file(&profile_file).unwrap();
        assert_eq!(file_preview.proxies, 2);
        let opened = RoutingSource::open(&profile_file).unwrap();
        opened.require_supported_transports().unwrap();
        let out = opened.compiled_outbounds().unwrap();
        assert!(out.xray_nodes.contains_key("SG-Fast"));
        let sg_members: Vec<_> = out
            .groups
            .members()
            .filter(|(g, _, _, _)| *g == "SG-Auto")
            .map(|(_, _, m, _)| m)
            .collect();
        assert_eq!(sg_members, ["SG-Fast"]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dependent_groups_tracks_active_delegations_without_touching_unrelated_groups() {
        let yaml = br#"
proxies:
  - {name: nl, type: socks5, server: 1.1.1.1, port: 1080}
  - {name: ru, type: socks5, server: 2.2.2.2, port: 1080}
proxy-groups:
  - {name: Blocked, type: select, proxies: [nl, ru]}
  - {name: Discord, type: select, proxies: [Blocked, ru]}
  - {name: YouTube, type: select, proxies: [ru, Blocked]}
  - {name: Games, type: select, proxies: [ru]}
rules:
  - MATCH,Blocked
"#;
        let source = RoutingSource::from_bytes(yaml).unwrap();
        let compiled = source.compiled_outbounds().unwrap();
        let selections = Selections::new();
        let affected = compiled.groups.dependent_groups("Blocked", &selections);
        assert!(affected.contains("Blocked"));
        assert!(affected.contains("Discord"));
        assert!(!affected.contains("YouTube"));
        assert!(!affected.contains("Games"));
    }

    #[test]
    fn retain_valid_selections_drops_disappeared_nodes_while_keeping_surviving_choices() {
        let yaml = br#"
proxies:
  - {name: nl, type: socks5, server: 1.1.1.1, port: 1080}
  - {name: de, type: socks5, server: 2.2.2.2, port: 1080}
proxy-groups:
  - {name: Blocked, type: select, proxies: [nl, de]}
  - {name: YouTube, type: select, proxies: [nl, DIRECT]}
  - {name: Auto, type: url-test, url: http://127.0.0.1/check, interval: 60, proxies: [nl, de]}
rules:
  - MATCH,Blocked
"#;
        let source = RoutingSource::from_bytes(yaml).unwrap();
        let compiled = source.compiled_outbounds().unwrap();
        let saved = Selections::from([
            ("Blocked".into(), "de".into()),
            ("YouTube".into(), "removed-node".into()),
            ("RemovedGroup".into(), "nl".into()),
            ("Auto".into(), "de".into()),
        ]);
        assert!(compiled.groups.validate_selections(&saved).is_err());
        let retained = compiled.groups.retain_valid_selections(&saved);
        assert_eq!(
            retained,
            Selections::from([("Blocked".into(), "de".into())])
        );
        compiled.groups.validate_selections(&retained).unwrap();
    }
}
