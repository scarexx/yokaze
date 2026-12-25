use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fs::File,
    io::{self, Read},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};

use crate::{http, network::awg::AwgNetstackOutbound};
use tokio::{
    sync::{Semaphore, watch},
    task::JoinSet,
};
use url::Url;
use vpn_ipc::RouteDecision;
use vpn_subscription::{
    groups::{CompiledOutbounds, Health, HealthCheck, ProxyGroups, RoutingSource, Selections},
    rules::{Decision, RouteInput, RoutePolicy},
};
use vpn_vless::{SocketProtector, TcpRelay};

pub enum Egress {
    Direct,
    Vless(Arc<TcpRelay>),
    Dns(String),
    Reject(&'static str),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ResolvedTarget {
    Direct,
    Node(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FailoverCandidate {
    pub member: String,
    pub node: String,
    pub delay_ms: Option<u64>,
}

pub struct Plan {
    pub decision: RouteDecision,
    pub egress: Egress,
    pub pure_ip_rule: bool,
}

pub enum FlowPolicy {
    Fixed(String, Arc<TcpRelay>),
    Live(Arc<LivePolicy>),
}

pub struct LivePolicy {
    pub(crate) bootstrap_resolver: Option<Arc<dyn xray_transport::DnsResolver>>,
    pub(crate) filter: vpn_subscription::dns::Filter,
    pub(crate) resolvers: Vec<xray_config::DnsConfig>,
    pub(crate) bootstrap: Vec<xray_config::DnsConfig>,
    pub(crate) fake_ip_ipv4_pool: Option<ipnet::Ipv4Net>,
    pub(crate) fake_ip_ipv6_pool: Option<(std::net::Ipv6Addr, u8)>,
    rules: RwLock<Option<(u64, RoutePolicy)>>,
    groups: ProxyGroups,
    selections: RwLock<Selections>,
    selection_file: Option<PathBuf>,
    health: RwLock<(Health, Selections)>,
    relays: BTreeMap<String, Arc<TcpRelay>>,
    awg_outbounds: BTreeMap<String, Arc<AwgNetstackOutbound>>,
    direct_nodes: BTreeSet<String>,
    reject_nodes: BTreeSet<String>,
    dns_nodes: BTreeSet<String>,
    checks: Vec<(HealthCheck, Url)>,
    udp_disabled: BTreeSet<String>,
    pub(crate) server_ips: std::collections::HashSet<IpAddr>,
    pub(crate) protection: Option<Arc<dyn SocketProtector>>,
}

impl LivePolicy {
    pub fn load(
        path: &Path,
        mrs: &BTreeMap<String, PathBuf>,
        selections: Option<&Path>,
        revision: u64,
    ) -> io::Result<Self> {
        let source = RoutingSource::open(path)?;
        let policy = Self::bootstrap(&source, selections)?;
        policy.publish(source.rules(mrs)?, revision);
        Ok(policy)
    }

    pub(crate) fn bootstrap(source: &RoutingSource, selections: Option<&Path>) -> io::Result<Self> {
        Self::from_compiled(
            source.compiled_outbounds()?,
            selections,
            true,
            None,
            source.udp_disabled_nodes(),
            Default::default(),
        )
    }

    pub(crate) fn from_compiled(
        compiled: CompiledOutbounds,
        selections: Option<&Path>,
        redirect: bool,
        protection: Option<Arc<dyn SocketProtector>>,
        udp_disabled: BTreeSet<String>,
        experiments: vpn_ipc::AwgExperiments,
    ) -> io::Result<Self> {
        let selection_file = selections.map(Path::to_owned);
        let raw_selections = selections
            .map(|path| {
                if path.try_exists()? {
                    read_selections(path)
                } else {
                    Ok(Selections::new())
                }
            })
            .transpose()?
            .unwrap_or_default();
        let selections = compiled.groups.retain_valid_selections(&raw_selections);
        let dialable = compiled.dialable_node_names();
        let checks = compiled
            .groups
            .checks_for(&dialable)
            .into_iter()
            .map(|check| {
                let url = http::parse_url(&check.url)?;
                Ok((check, url))
            })
            .collect::<io::Result<_>>()?;
        let mut server_ips = HashSet::new();
        let mut relays = BTreeMap::new();
        for (name, config) in &compiled.xray_nodes {
            for ptr in [
                "/settings/vnext/0/address",
                "/settings/servers/0/address",
                "/settings/address",
            ] {
                if let Some(ip) = config
                    .pointer(ptr)
                    .and_then(serde_json::Value::as_str)
                    .and_then(|s| s.parse::<IpAddr>().ok())
                {
                    server_ips.insert(ip);
                }
            }
            let relay = if outbound_dialer_proxy(config).is_some() {
                let chain = collect_dialer_chain(name, &compiled, &selections)?;
                TcpRelay::from_outbounds(name, &chain).map_err(io::Error::other)?
            } else {
                TcpRelay::from_outbound(config).map_err(io::Error::other)?
            };
            if redirect && !relay.supports_redirect() {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "proxy node requires an unsupported redirected carrier",
                ));
            }
            relays.insert(name.clone(), Arc::new(relay));
        }
        let mut awg_outbounds = BTreeMap::new();
        for (name, standalone) in compiled.awg_nodes {
            if let Ok(sock) = standalone.endpoint.parse::<SocketAddr>() {
                server_ips.insert(sock.ip());
            }
            if redirect {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "AWG node requires an unsupported redirected carrier",
                ));
            }
            let outbound = Arc::new(AwgNetstackOutbound::with_experiments(
                standalone,
                protection.clone(),
                experiments,
            )?);
            let relay =
                TcpRelay::from_external(outbound.clone(), "AmneziaWG").map_err(io::Error::other)?;
            awg_outbounds.insert(name.clone(), outbound);
            relays.insert(name, Arc::new(relay));
        }
        Ok(Self {
            rules: RwLock::new(None),
            filter: Default::default(),
            bootstrap_resolver: None,
            resolvers: vec![],
            bootstrap: vec![],
            fake_ip_ipv4_pool: None,
            fake_ip_ipv6_pool: None,
            groups: compiled.groups,
            selections: RwLock::new(selections),
            selection_file,
            health: RwLock::new((Health::new(), Selections::new())),
            relays,
            awg_outbounds,
            direct_nodes: compiled.direct_nodes,
            reject_nodes: compiled.reject_nodes,
            dns_nodes: compiled.dns_nodes,
            checks,
            udp_disabled,
            server_ips,
            protection,
        })
    }

    pub(crate) fn awg_outbounds(&self) -> &BTreeMap<String, Arc<AwgNetstackOutbound>> {
        &self.awg_outbounds
    }

    pub(crate) fn has_automatic_groups(&self) -> bool {
        !self.checks.is_empty()
    }

    pub(crate) fn has_unresolved_automatic_group(&self) -> bool {
        let health = self.health.read().expect("group health lock");
        let selections = self.selections.read().expect("group selection lock");
        self.checks.iter().any(|(check, _)| {
            self.groups
                .resolve(&check.group, &selections, &health.0, &health.1)
                .is_none()
        })
    }

    pub(crate) fn is_direct_node(&self, node: &str) -> bool {
        node == "DIRECT" || self.direct_nodes.contains(node)
    }

    pub(crate) fn is_reject_node(&self, node: &str) -> bool {
        matches!(node, "REJECT" | "REJECT-DROP") || self.reject_nodes.contains(node)
    }

    pub(crate) fn is_dns_node(&self, node: &str) -> bool {
        self.dns_nodes.contains(node)
    }

    pub(crate) fn udp_disabled(&self, node: &str) -> bool {
        self.udp_disabled.contains(node)
    }

    pub(crate) fn select(&self, group: &str, member: &str) -> io::Result<()> {
        let mut selections = self.selections.write().expect("group selection lock");
        let next = [(group.to_owned(), member.to_owned())]
            .into_iter()
            .collect();
        self.groups.validate_selections(&next)?;
        let mut saved = selections.clone();
        saved.extend(next);
        if let Some(path) = &self.selection_file {
            let bytes = serde_json::to_vec(&saved)?;
            if bytes.len() > 65536 {
                return Err(io::Error::other("selection file too large"));
            }
            crate::providers::write_atomic(path, &bytes)?;
        }
        *selections = saved;
        Ok(())
    }

    pub(crate) fn dependent_groups(&self, changed: &str) -> BTreeSet<String> {
        let selections = self.selections.read().expect("group selection lock");
        self.groups.dependent_groups(changed, &selections)
    }

    pub(crate) fn real_dns(&self, domain: &str) -> bool {
        self.rules
            .read()
            .expect("route lock")
            .as_ref()
            .is_some_and(|(_, rules)| self.filter.real(domain, rules))
    }

    pub(crate) fn dns_rcode(&self, domain: &str) -> Option<u8> {
        let rules = self.rules.read().ok()?;
        self.filter.rcode(domain, &rules.as_ref()?.1)
    }

    pub(crate) fn dns_policy(&self, domain: &str) -> Option<usize> {
        let rules = self.rules.read().ok()?;
        self.filter.policy(domain, &rules.as_ref()?.1)
    }

    pub(crate) fn revision(&self) -> Option<u64> {
        self.rules.read().ok()?.as_ref().map(|(rev, _)| *rev)
    }

    pub(crate) fn resolve_dns_target(&self, target: &str) -> Option<ResolvedTarget> {
        if self.is_direct_node(target) {
            return Some(ResolvedTarget::Direct);
        }
        let health = self.health.read().ok()?;
        let current = self.selections.read().ok()?;
        let node = self
            .groups
            .resolve(target, &current, &health.0, &health.1)?;
        if self.is_direct_node(node) {
            Some(ResolvedTarget::Direct)
        } else if self.relays.contains_key(node) {
            Some(ResolvedTarget::Node(node.to_owned()))
        } else {
            None
        }
    }

    pub(crate) fn primary_node(&self, udp: bool) -> Option<String> {
        // Prefer standard top-level proxy groups first, then the first select group that
        // resolves to a dialable proxy relay (ignoring direct-only groups like RU).
        // Do not silently switch away from a user's selected node when UDP is disabled on it.
        for preferred in ["PROXY", "GLOBAL"] {
            if self.groups.contains(preferred) {
                return self.resolve_target(preferred, udp);
            }
        }
        let mut first_group = None;
        let mut first_select = None;
        let mut seen = BTreeSet::new();
        for (group, kind, _, _) in self.groups.members() {
            if !seen.insert(group) {
                continue;
            }
            if first_group.is_none() {
                first_group = Some(group);
            }
            if kind == "select" {
                if first_select.is_none() {
                    first_select = Some(group);
                }
                if self.resolve_target(group, false).is_some() {
                    return self.resolve_target(group, udp);
                }
            }
        }
        let target = first_select.or(first_group)?;
        self.resolve_target(target, udp)
    }

    fn is_select_group(&self, name: &str) -> bool {
        self.groups
            .members()
            .any(|(group, kind, _, _)| group == name && kind == "select")
    }

    fn ordered_select_groups(&self, preferred_selector: Option<&str>) -> Vec<String> {
        let mut ordered = Vec::new();
        let mut seen = BTreeSet::new();
        for name in preferred_selector.into_iter().chain(["PROXY", "GLOBAL"]) {
            if self.is_select_group(name) && seen.insert(name.to_owned()) {
                ordered.push(name.to_owned());
            }
        }
        for (group, kind, _, _) in self.groups.members() {
            if kind == "select" && seen.insert(group.to_owned()) {
                ordered.push(group.to_owned());
            }
        }
        ordered
    }

    fn current_selected_member(&self, group: &str) -> Option<String> {
        let selections = self.selections.read().ok()?;
        if let Some(chosen) = selections.get(group) {
            return Some(chosen.clone());
        }
        self.groups
            .members()
            .find(|(g, kind, _, default_selected)| {
                *g == group && *kind == "select" && *default_selected
            })
            .map(|(_, _, m, _)| m.to_owned())
    }

    /// Resolves the primary user-selectable (`select`) proxy group and its currently active
    /// dialable proxy node. Returns `None` when the primary group is automatic (`url-test` /
    /// `fallback`) or currently resolves to `DIRECT` / `REJECT` / non-dialable.
    #[cfg(test)]
    pub(crate) fn primary_select_node(
        &self,
        preferred_selector: Option<&str>,
    ) -> Option<(String, String)> {
        if let Some(selector) = preferred_selector
            && self.groups.contains(selector)
        {
            if !self.is_select_group(selector) {
                return None;
            }
            return self
                .resolve_target(selector, false)
                .map(|node| (selector.to_owned(), node));
        }
        for preferred in ["PROXY", "GLOBAL"] {
            if self.groups.contains(preferred) {
                if !self.is_select_group(preferred) {
                    return None;
                }
                return self
                    .resolve_target(preferred, false)
                    .map(|node| (preferred.to_owned(), node));
            }
        }
        let mut seen = BTreeSet::new();
        for (group, kind, _, _) in self.groups.members() {
            if !seen.insert(group) || kind != "select" {
                continue;
            }
            if let Some(node) = self.resolve_target(group, false) {
                return Some((group.to_owned(), node));
            }
        }
        None
    }

    /// Returns all unique dialable proxy exit nodes currently active across all
    /// user-selectable (`select`) groups, ordered with the primary selector first.
    pub(crate) fn active_select_nodes(&self, preferred_selector: Option<&str>) -> Vec<String> {
        let mut nodes = Vec::new();
        let mut seen = BTreeSet::new();
        for group in self.ordered_select_groups(preferred_selector) {
            if let Some(node) = self.resolve_target(&group, false)
                && !self.is_direct_node(&node)
                && !self.is_reject_node(&node)
                && !self.is_dns_node(&node)
                && seen.insert(node.clone())
            {
                nodes.push(node);
            }
        }
        nodes
    }

    /// Returns the root `select` groups currently resolving to `node`, excluding
    /// child `select` groups that merely delegate to another `select` group
    /// resolving to the same `node` (so switching root groups migrates nested
    /// groups cleanly without breaking subscription hierarchy).
    pub(crate) fn select_groups_for_node(
        &self,
        node: &str,
        preferred_selector: Option<&str>,
    ) -> Vec<String> {
        let resolving: Vec<String> = self
            .ordered_select_groups(preferred_selector)
            .into_iter()
            .filter(|group| self.resolve_target(group, false).as_deref() == Some(node))
            .collect();
        let roots: Vec<String> = resolving
            .iter()
            .filter(|group| {
                let delegates_to_same_select =
                    self.current_selected_member(group).is_some_and(|member| {
                        self.is_select_group(&member)
                            && self.resolve_target(&member, false).as_deref() == Some(node)
                    });
                !delegates_to_same_select
            })
            .cloned()
            .collect();
        if roots.is_empty() { resolving } else { roots }
    }

    /// Finds a valid member of `select` group `group` that resolves to `target_node`
    /// (preferring a direct leaf member over a nested group reference).
    pub(crate) fn select_member_for_node(&self, group: &str, target_node: &str) -> Option<String> {
        if !self.is_select_group(group) {
            return None;
        }
        let health = self.health.read().expect("group health lock");
        let current = self.selections.read().expect("group selection lock");
        let mut indirect: Option<String> = None;
        for (grp, kind, member, _) in self.groups.members() {
            if grp != group || kind != "select" {
                continue;
            }
            if self.is_direct_node(member)
                || self.is_reject_node(member)
                || self.is_dns_node(member)
            {
                continue;
            }
            let Some(resolved) = self.groups.resolve(member, &current, &health.0, &health.1) else {
                continue;
            };
            if resolved != target_node || !self.relays.contains_key(resolved) {
                continue;
            }
            if !self.groups.contains(member) {
                return Some(member.to_owned());
            }
            if indirect.is_none() {
                indirect = Some(member.to_owned());
            }
        }
        indirect
    }

    /// Collects up to `limit` alternative dialable proxy candidates from `group`,
    /// excluding `active_node`, `DIRECT`, `REJECT`, DNS, and non-dialable entries.
    /// Ordered by lowest measured `delay_ms` first, then original group order.
    pub(crate) fn failover_candidates(
        &self,
        group: &str,
        active_node: &str,
        limit: usize,
    ) -> Vec<FailoverCandidate> {
        if limit == 0 || !self.is_select_group(group) {
            return Vec::new();
        }
        let health = self.health.read().expect("group health lock");
        let current = self.selections.read().expect("group selection lock");
        struct Entry {
            member: String,
            node: String,
            delay_ms: Option<u64>,
            order: usize,
            direct_member: bool,
        }
        let mut by_node: BTreeMap<String, Entry> = BTreeMap::new();
        let mut order = 0usize;
        for (grp, kind, member, _) in self.groups.members() {
            if grp != group || kind != "select" {
                continue;
            }
            let idx = order;
            order += 1;
            if member == active_node
                || self.is_direct_node(member)
                || self.is_reject_node(member)
                || self.is_dns_node(member)
            {
                continue;
            }
            let Some(node) = self.groups.resolve(member, &current, &health.0, &health.1) else {
                continue;
            };
            if node == active_node
                || self.is_direct_node(node)
                || self.is_reject_node(node)
                || self.is_dns_node(node)
                || !self.relays.contains_key(node)
            {
                continue;
            }
            let delay_ms = health
                .0
                .get(group)
                .and_then(|sample| sample.get(node).copied())
                .or_else(|| {
                    health
                        .0
                        .values()
                        .filter_map(|sample| sample.get(node).copied())
                        .min()
                });
            let direct_member = !self.groups.contains(member);
            match by_node.get_mut(node) {
                Some(existing) => {
                    if !existing.direct_member && direct_member {
                        existing.member = member.to_owned();
                        existing.direct_member = true;
                    }
                    if let Some(d) = delay_ms {
                        existing.delay_ms = Some(existing.delay_ms.map_or(d, |cur| cur.min(d)));
                    }
                }
                None => {
                    by_node.insert(
                        node.to_owned(),
                        Entry {
                            member: member.to_owned(),
                            node: node.to_owned(),
                            delay_ms,
                            order: idx,
                            direct_member,
                        },
                    );
                }
            }
        }
        let mut ranked: Vec<Entry> = by_node.into_values().collect();
        ranked.sort_by_key(|entry| {
            (
                entry.delay_ms.is_none(),
                entry.delay_ms.unwrap_or(u64::MAX),
                entry.order,
            )
        });
        ranked
            .into_iter()
            .take(limit)
            .map(|entry| FailoverCandidate {
                member: entry.member,
                node: entry.node,
                delay_ms: entry.delay_ms,
            })
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn set_group_health_for_test(&self, group: &str, sample: BTreeMap<String, u64>) {
        self.health
            .write()
            .expect("group health lock")
            .0
            .insert(group.to_owned(), sample);
    }

    pub(crate) fn resolve_target(&self, target: &str, udp: bool) -> Option<String> {
        let health = self.health.read().ok()?;
        let current = self.selections.read().ok()?;
        self.groups
            .resolve(target, &current, &health.0, &health.1)
            .filter(|n| self.relays.contains_key(*n) && !(udp && self.udp_disabled(n)))
            .map(str::to_owned)
    }

    pub(crate) fn resolve_member(&self, group: &str, member: &str) -> io::Result<ResolvedTarget> {
        let selections = [(group.to_owned(), member.to_owned())]
            .into_iter()
            .collect();
        self.groups.validate_selections(&selections)?;
        let health = self.health.read().expect("group health lock");
        let current = self.selections.read().expect("selection lock");
        let node = self
            .groups
            .resolve(member, &current, &health.0, &health.1)
            .ok_or_else(|| io::Error::other("no eligible member"))?;
        if self.is_direct_node(node) {
            Ok(ResolvedTarget::Direct)
        } else if self.relays.contains_key(node) {
            Ok(ResolvedTarget::Node(node.to_owned()))
        } else {
            Err(io::Error::other("no eligible member"))
        }
    }

    pub(crate) fn members(&self, offset: usize) -> Vec<vpn_ipc::GroupMember> {
        let health = self.health.read().expect("group health lock");
        let current = self.selections.read().expect("selection lock");
        self.groups
            .members()
            .skip(offset)
            .take(17)
            .map(|(group, kind, member, first)| {
                let resolved = self.groups.resolve(group, &current, &health.0, &health.1);
                let node = self.groups.resolve(member, &current, &health.0, &health.1);
                vpn_ipc::GroupMember {
                    group: group.into(),
                    kind: kind.into(),
                    member: member.into(),
                    selected: if kind == "select" {
                        current.get(group).map_or(first, |value| value == member)
                    } else {
                        resolved.is_some() && node == resolved
                    },
                    resolved: resolved.map(str::to_owned),
                    delay_ms: node.and_then(|n| health.0.get(group)?.get(n).copied()),
                    hidden: self.groups.is_hidden(group),
                }
            })
            .collect()
    }

    pub(crate) fn publish(&self, rules: RoutePolicy, revision: u64) {
        *self.rules.write().expect("route lock") = Some((revision, rules));
    }

    /// Returns `Ok(None)` when the provider proxy target resolves to DIRECT or a direct node.
    pub(crate) fn provider_route(&self, target: &str) -> io::Result<Option<&TcpRelay>> {
        if self.is_direct_node(target) {
            return Ok(None);
        }
        let health = self.health.read().expect("group health lock");
        let selections = self.selections.read().expect("group selection lock");
        let node = self
            .groups
            .resolve(target, &selections, &health.0, &health.1)
            .ok_or_else(|| io::Error::other("provider proxy has no healthy bootstrap member"))?;
        if self.is_direct_node(node) {
            return Ok(None);
        }
        self.relays
            .get(node)
            .map(|r| Some(r.as_ref()))
            .ok_or_else(|| io::Error::other("provider proxy does not resolve to a proxy node"))
    }

    /// Returns up to 3 distinct dialable proxy relays (starting with the active
    /// primary exit node) so remote `rule-providers` blocked on the direct ISP
    /// uplink can automatically fall back through a working VPN relay.
    pub(crate) fn fallback_proxy_relays(&self) -> Vec<&TcpRelay> {
        let mut out: Vec<&TcpRelay> = Vec::new();
        if let Some(primary) = self.primary_node(false)
            && let Some(relay) = self.relays.get(&primary)
        {
            out.push(relay.as_ref());
        }
        for relay in self.relays.values() {
            let ptr = relay.as_ref();
            if !out.iter().any(|existing| std::ptr::eq(*existing, ptr)) {
                out.push(ptr);
                if out.len() >= 3 {
                    break;
                }
            }
        }
        out
    }

    pub(crate) fn transport_of(&self, node: &str) -> Option<&'static str> {
        if self.is_direct_node(node) {
            Some("DIRECT")
        } else if self.is_dns_node(node) {
            Some("DNS")
        } else {
            self.relays.get(node).map(|r| r.transport())
        }
    }

    /// Runs one deduplicated parallel probe pass for all automatic (`fallback`/`url-test`)
    /// groups so they have live health measurements immediately on connect or cold provider fetch.
    pub async fn prime_automatic_groups(self: Arc<Self>) {
        if self.checks.is_empty() {
            return;
        }
        let mut unique: BTreeMap<(String, String), (Url, Duration, Option<String>)> =
            BTreeMap::new();
        for (check, url) in &self.checks {
            let timeout = Duration::from_millis(check.timeout_ms.unwrap_or(5000).clamp(1000, 8000));
            for node in &check.nodes {
                unique
                    .entry((check.url.clone(), node.clone()))
                    .or_insert_with(|| (url.clone(), timeout, check.expected_status.clone()));
            }
        }
        let budget = Arc::new(Semaphore::new(16));
        let mut probes = JoinSet::new();
        for ((url_key, node), (url, timeout_dur, expected)) in unique {
            let Some(relay) = self.relays.get(&node).cloned() else {
                continue;
            };
            let budget = budget.clone();
            let protection = self.protection.clone();
            let resolver = self.bootstrap_resolver.clone();
            probes.spawn(async move {
                let _permit = budget.acquire().await.ok()?;
                let start = Instant::now();
                let response = tokio::time::timeout(
                    timeout_dur,
                    http::fetch(
                        &url,
                        Some(&relay),
                        protection.as_ref(),
                        resolver.as_deref(),
                        None,
                        None,
                        64 * 1024,
                    ),
                )
                .await
                .ok()?
                .ok()?;
                status_matches(response.status, expected.as_deref())
                    .then(|| (url_key, node, start.elapsed().as_millis() as u64))
            });
        }
        let mut measured: BTreeMap<(String, String), u64> = BTreeMap::new();
        while let Some(res) = probes.join_next().await {
            if let Ok(Some((url_key, node, delay))) = res {
                measured.insert((url_key, node), delay);
            }
        }
        let mut health = self.health.write().expect("group health lock");
        let selections = self.selections.read().expect("group selection lock");
        for (check, _) in &self.checks {
            let mut sample = BTreeMap::new();
            for node in &check.nodes {
                if let Some(&delay) = measured.get(&(check.url.clone(), node.clone())) {
                    sample.insert(node.clone(), delay);
                }
            }
            health.0.insert(check.group.clone(), sample);
        }
        for _ in 0..64 {
            let mut changed = false;
            for (check, _) in &self.checks {
                let selected = self
                    .groups
                    .resolve(&check.group, &selections, &health.0, &health.1)
                    .map(str::to_owned);
                if health.1.get(&check.group) != selected.as_ref() {
                    changed = true;
                    if let Some(selected) = selected {
                        health.1.insert(check.group.clone(), selected);
                    } else {
                        health.1.remove(&check.group);
                    }
                }
            }
            if !changed {
                break;
            }
        }
    }

    pub async fn check_groups(self: Arc<Self>, stop: watch::Receiver<bool>) {
        let mut jobs = JoinSet::new();
        let budget = Arc::new(Semaphore::new(16));
        for (check, url) in &self.checks {
            let (group, interval, nodes, url, timeout_dur, expected) = (
                check.group.clone(),
                check.interval_secs,
                check.nodes.clone(),
                url.clone(),
                Duration::from_millis(check.timeout_ms.unwrap_or(8000).clamp(1000, 15000)),
                check.expected_status.clone(),
            );
            let mut stop = stop.clone();
            let policy = self.clone();
            let budget = budget.clone();
            jobs.spawn(async move {
                loop {
                    if *stop.borrow() {
                        break;
                    }
                    let mut sample = BTreeMap::new();
                    let mut probes = JoinSet::new();
                    for node in &nodes {
                        let budget = budget.clone();
                        let Some(relay) = policy.relays.get(node).cloned() else {
                            continue;
                        };
                        let (url, node, expected) = (url.clone(), node.clone(), expected.clone());
                        let protection = policy.protection.clone();
                        let resolver = policy.bootstrap_resolver.clone();
                        probes.spawn(async move {
                            let _permit = budget.acquire().await.ok()?;
                            let start = Instant::now();
                            let response = tokio::time::timeout(
                                timeout_dur,
                                http::fetch(
                                    &url,
                                    Some(&relay),
                                    protection.as_ref(),
                                    resolver.as_deref(),
                                    None,
                                    None,
                                    64 * 1024,
                                ),
                            )
                            .await
                            .ok()?
                            .ok()?;
                            status_matches(response.status, expected.as_deref())
                                .then(|| (node, start.elapsed().as_millis() as u64))
                        });
                    }
                    loop {
                        tokio::select! {
                            biased;
                            _ = stop.wait_for(|requested| *requested) => return,
                            next = probes.join_next() => match next {
                                Some(Ok(Some((node, delay)))) => { sample.insert(node, delay); },
                                Some(_) => {},
                                None => break,
                            },
                        }
                    }
                    {
                        let mut health = policy.health.write().expect("group health lock");
                        let selections = policy.selections.read().expect("group selection lock");
                        health.0.insert(group.clone(), sample);
                        let selected = policy
                            .groups
                            .resolve(&group, &selections, &health.0, &health.1)
                            .map(str::to_owned);
                        if let Some(selected) = selected {
                            health.1.insert(group.clone(), selected);
                        } else {
                            health.1.remove(&group);
                        }
                    }
                    tokio::select! {
                        _ = stop.wait_for(|requested| *requested) => break,
                        _ = tokio::time::sleep(Duration::from_secs(interval)) => {},
                    }
                }
            });
        }
        while jobs.join_next().await.is_some() {}
    }

    /// Probes a single dialable proxy relay with a bounded timeout.
    /// Never probes or falls back to `DIRECT`, `REJECT`, or `DNS`.
    pub(crate) async fn probe_node(&self, node: &str, url: &Url, timeout: Duration) -> Option<u64> {
        if self.is_direct_node(node) || self.is_reject_node(node) || self.is_dns_node(node) {
            return None;
        }
        let relay = self.relays.get(node)?;
        let start = Instant::now();
        let response = tokio::time::timeout(
            timeout,
            http::fetch(
                url,
                Some(relay),
                self.protection.as_ref(),
                self.bootstrap_resolver.as_deref(),
                None,
                None,
                64 * 1024,
            ),
        )
        .await
        .ok()?
        .ok()?;
        response
            .status
            .is_success()
            .then(|| start.elapsed().as_millis() as u64)
    }

    /// Test only the resolved proxy relay. Never retry through a direct connection.
    pub(crate) async fn check_primary(&self, node: &str, url: Url) -> vpn_ipc::PrimaryCheck {
        let Some(relay) = self.relays.get(node) else {
            return vpn_ipc::PrimaryCheck::Interrupted;
        };
        let mut elapsed_ms = [None; 3];
        for elapsed in &mut elapsed_ms {
            if self.primary_node(false).as_deref() != Some(node) {
                return vpn_ipc::PrimaryCheck::Interrupted;
            }
            let start = Instant::now();
            let reply = tokio::time::timeout(
                Duration::from_secs(4),
                http::fetch(
                    &url,
                    Some(relay),
                    self.protection.as_ref(),
                    self.bootstrap_resolver.as_deref(),
                    None,
                    None,
                    64 * 1024,
                ),
            )
            .await;
            if matches!(reply, Ok(Ok(response)) if response.status.is_success()) {
                *elapsed = Some(start.elapsed().as_millis() as u64);
            }
        }
        let unix_seconds = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        vpn_ipc::PrimaryCheck::Complete {
            elapsed_ms,
            unix_seconds,
        }
    }

    pub async fn probe_all(self: Arc<Self>, url: Url) {
        let budget = Arc::new(Semaphore::new(16));
        let mut probes = JoinSet::new();
        for (node, relay) in &self.relays {
            let budget = budget.clone();
            let (node, relay, url) = (node.clone(), relay.clone(), url.clone());
            let protection = self.protection.clone();
            let resolver = self.bootstrap_resolver.clone();
            probes.spawn(async move {
                let _permit = budget.acquire().await.ok()?;
                let start = Instant::now();
                let response = tokio::time::timeout(
                    Duration::from_secs(8),
                    http::fetch(
                        &url,
                        Some(&relay),
                        protection.as_ref(),
                        resolver.as_deref(),
                        None,
                        None,
                        64 * 1024,
                    ),
                )
                .await
                .ok()?
                .ok()?;
                response
                    .status
                    .is_success()
                    .then(|| (node, start.elapsed().as_millis() as u64))
            });
        }
        let mut measured = BTreeMap::new();
        while let Some(result) = probes.join_next().await {
            if let Ok(Some((node, delay))) = result {
                measured.insert(node, delay);
            }
        }
        let mut groups_meta: BTreeMap<&str, (&str, Vec<&str>)> = BTreeMap::new();
        for (group, kind, member, _) in self.groups.members() {
            groups_meta
                .entry(group)
                .or_insert_with(|| (kind, Vec::new()))
                .1
                .push(member);
        }
        let mut health = self.health.write().expect("group health lock");
        let selections = self.selections.read().expect("group selection lock");
        for pass in 0..64 {
            let mut changed = pass == 0;
            for (&group, &(kind, ref members)) in &groups_meta {
                let mut sample = BTreeMap::new();
                for &member in members {
                    if let Some(node) =
                        self.groups
                            .resolve(member, &selections, &health.0, &health.1)
                        && let Some(&delay) = measured.get(node)
                    {
                        sample.insert(node.to_owned(), delay);
                    }
                }
                if health.0.get(group) != Some(&sample) {
                    health.0.insert(group.to_owned(), sample);
                    changed = true;
                }
                if kind != "select" {
                    let selected = self
                        .groups
                        .resolve(group, &selections, &health.0, &health.1)
                        .map(str::to_owned);
                    if health.1.get(group) != selected.as_ref() {
                        changed = true;
                    }
                    if let Some(selected) = selected {
                        health.1.insert(group.to_owned(), selected);
                    } else {
                        health.1.remove(group);
                    }
                }
            }
            if !changed {
                break;
            }
        }
    }
}

const CHAIN_DIRECT_TAG: &str = "__yokaze_direct__";

fn outbound_dialer_proxy(config: &serde_json::Value) -> Option<&str> {
    config
        .pointer("/streamSettings/sockopt/dialerProxy")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            config
                .pointer("/proxySettings/tag")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
        })
}

fn rewrite_dialer_proxy(outbound: &mut serde_json::Value, new_tag: &str) {
    if let Some(slot) = outbound.pointer_mut("/streamSettings/sockopt/dialerProxy")
        && slot.as_str().is_some_and(|s| !s.is_empty())
    {
        *slot = serde_json::Value::String(new_tag.to_owned());
    } else if let Some(slot) = outbound.pointer_mut("/proxySettings/tag")
        && slot.as_str().is_some_and(|s| !s.is_empty())
    {
        *slot = serde_json::Value::String(new_tag.to_owned());
    }
}

fn collect_dialer_chain(
    start_name: &str,
    compiled: &CompiledOutbounds,
    selections: &Selections,
) -> io::Result<Vec<serde_json::Value>> {
    let empty_health = Health::new();
    let empty_auto = Selections::new();
    let mut visited = HashSet::new();
    let mut chain = Vec::new();
    let mut needs_direct = false;
    let mut current_name = start_name.to_owned();

    loop {
        if !visited.insert(current_name.clone()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "dialer-proxy chain contains a cycle",
            ));
        }
        let Some(raw) = compiled.xray_nodes.get(&current_name) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "dialer-proxy references an unavailable or unsupported outbound",
            ));
        };
        let mut outbound = raw.clone();
        let Some(obj) = outbound.as_object_mut() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "compiled outbound must be a JSON object",
            ));
        };
        obj.insert(
            "tag".to_owned(),
            serde_json::Value::String(current_name.clone()),
        );

        let next_hop = outbound_dialer_proxy(&outbound).map(str::to_owned);
        match next_hop {
            None => {
                chain.push(outbound);
                break;
            }
            Some(detour) => {
                if detour == "DIRECT"
                    || compiled.direct_nodes.contains(&detour)
                    || (detour.eq_ignore_ascii_case("DIRECT")
                        && !compiled.xray_nodes.contains_key(&detour))
                {
                    rewrite_dialer_proxy(&mut outbound, CHAIN_DIRECT_TAG);
                    chain.push(outbound);
                    needs_direct = true;
                    break;
                } else if compiled.xray_nodes.contains_key(&detour) {
                    chain.push(outbound);
                    current_name = detour;
                } else if let Some(member) =
                    compiled
                        .groups
                        .resolve(&detour, selections, &empty_health, &empty_auto)
                {
                    if member == "DIRECT" || compiled.direct_nodes.contains(member) {
                        rewrite_dialer_proxy(&mut outbound, CHAIN_DIRECT_TAG);
                        chain.push(outbound);
                        needs_direct = true;
                        break;
                    } else if compiled.xray_nodes.contains_key(member) {
                        rewrite_dialer_proxy(&mut outbound, member);
                        chain.push(outbound);
                        current_name = member.to_owned();
                    } else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "dialer-proxy references an unavailable or unsupported outbound",
                        ));
                    }
                } else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "dialer-proxy references an unavailable or unsupported outbound",
                    ));
                }
            }
        }
    }

    if needs_direct {
        if visited.contains(CHAIN_DIRECT_TAG) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "dialer-proxy chain conflicts with reserved direct outbound tag",
            ));
        }
        chain.push(serde_json::json!({
            "tag": CHAIN_DIRECT_TAG,
            "protocol": "freedom"
        }));
    }
    Ok(chain)
}

fn status_matches(status: hyper::StatusCode, expected: Option<&str>) -> bool {
    let Some(spec) = expected.map(str::trim).filter(|s| !s.is_empty()) else {
        return status.is_success();
    };
    if spec == "*" {
        return true;
    }
    let code = status.as_u16();
    spec.split('/').any(|part| {
        let part = part.trim();
        if let Some((start, end)) = part.split_once('-') {
            start
                .trim()
                .parse::<u16>()
                .ok()
                .zip(end.trim().parse::<u16>().ok())
                .is_some_and(|(a, b)| (a..=b).contains(&code))
        } else {
            part.parse::<u16>().ok() == Some(code)
        }
    })
}

pub fn read_selections(path: &Path) -> io::Result<Selections> {
    let mut bytes = Vec::new();
    File::open(path)?.take(65_537).read_to_end(&mut bytes)?;
    if bytes.len() > 65_536 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "group selection file is too large",
        ));
    }
    serde_json::from_slice(&bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid group selection file"))
}

impl FlowPolicy {
    /// Returns `true` when the active subscription policy routes `domain` to `DIRECT`
    /// (without matching a proxy/reject rule on domain or default fallback).
    pub(crate) fn is_direct_for_bulk_cdn(&self, domain: &str) -> bool {
        let Self::Live(_) = self else {
            return false;
        };
        let probe_dst = SocketAddr::from(([0, 0, 0, 0], 443));
        let first = self.plan_resolved(
            probe_dst,
            vpn_subscription::rules::Network::Tcp,
            Some(domain),
            None,
            None,
            None,
            true,
        );
        match first.egress {
            Egress::Direct => true,
            Egress::Reject("rule_needs_ip") => {
                // Evaluate with a neutral dedicated game-CDN IP (Valve AS32590) to confirm
                // that neither IP proxy rules nor `MATCH` route this CDN through a proxy.
                let neutral_ip = IpAddr::V4(std::net::Ipv4Addr::new(155, 133, 248, 34));
                matches!(
                    self.plan_resolved(
                        SocketAddr::new(neutral_ip, 443),
                        vpn_subscription::rules::Network::Tcp,
                        Some(domain),
                        Some(neutral_ip),
                        None,
                        None,
                        true,
                    )
                    .egress,
                    Egress::Direct
                )
            }
            _ => false,
        }
    }

    /// Returns `true` when a non-`MATCH` rule explicitly routes `domain` to a proxy or reject.
    pub(crate) fn explicitly_non_direct_domain(&self, domain: &str) -> bool {
        let Self::Live(_) = self else {
            return false;
        };
        let probe_dst = SocketAddr::from(([0, 0, 0, 0], 443));
        let plan = self.plan_resolved(
            probe_dst,
            vpn_subscription::rules::Network::Tcp,
            Some(domain),
            None,
            None,
            None,
            true,
        );
        matches!(plan.egress, Egress::Vless(_) | Egress::Reject(_))
            && plan
                .decision
                .rule
                .as_deref()
                .is_some_and(|rule| !rule.eq_ignore_ascii_case("MATCH"))
    }

    pub fn plan(
        &self,
        destination: SocketAddr,
        network: vpn_subscription::rules::Network,
        domain: Option<&str>,
        resolved_ip: Option<IpAddr>,
        name: Option<&str>,
        path: Option<&str>,
    ) -> Plan {
        self.plan_resolved(destination, network, domain, resolved_ip, name, path, false)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn plan_resolved(
        &self,
        destination: SocketAddr,
        network: vpn_subscription::rules::Network,
        domain: Option<&str>,
        resolved_ip: Option<IpAddr>,
        name: Option<&str>,
        path: Option<&str>,
        process_resolved: bool,
    ) -> Plan {
        let Self::Live(policy) = self else {
            let Self::Fixed(name, relay) = self else {
                unreachable!()
            };
            return Plan {
                decision: RouteDecision {
                    revision: 1,
                    node: Some(name.clone()),
                    transport: Some(relay.transport().into()),
                    ..RouteDecision::default()
                },
                egress: Egress::Vless(relay.clone()),
                pure_ip_rule: false,
            };
        };
        let rules = policy.rules.read().expect("route lock");
        let Some((revision, rules)) = rules.as_ref() else {
            return Plan {
                decision: RouteDecision::default(),
                egress: Egress::Reject("rules_unavailable"),
                pure_ip_rule: false,
            };
        };
        let mut decision = RouteDecision {
            revision: *revision,
            ..RouteDecision::default()
        };
        let result = rules.decide(RouteInput {
            host: domain,
            ip: resolved_ip.or_else(|| domain.is_none().then_some(destination.ip())),
            process_name: name,
            process_path: path,
            network: Some(network),
            destination_port: Some(destination.port()),
            process_resolved,
        });
        let mut pure_ip_rule = false;
        let egress = match result {
            Decision::Matched {
                line,
                rule,
                target,
                provider,
            } => {
                pure_ip_rule = matches!(rule, "IP-CIDR" | "IP-CIDR6" | "GEOIP" | "IP-ASN")
                    || (rule == "RULE-SET"
                        && provider.is_some_and(|p| rules.is_ipcidr_provider(p)));
                decision.rule_line = Some(line);
                decision.rule = Some(rule.into());
                decision.target = Some(target.into());
                decision.provider = provider.map(str::to_owned);
                if target == "DIRECT" {
                    decision.transport = Some("DIRECT".into());
                    Egress::Direct
                } else {
                    if policy.groups.contains(target) {
                        decision.group = Some(target.into());
                    }
                    let health = policy.health.read().expect("group health lock");
                    let selections = policy.selections.read().expect("group selection lock");
                    let ip_key;
                    let lb_key = match domain {
                        Some(host) => host,
                        None => {
                            ip_key = resolved_ip.unwrap_or_else(|| destination.ip()).to_string();
                            &ip_key
                        }
                    };
                    match policy.groups.select_load_balance(
                        target,
                        lb_key,
                        &selections,
                        &health.0,
                        &health.1,
                    ) {
                        Some(node) if policy.is_direct_node(node) => {
                            if node != "DIRECT" {
                                decision.node = Some(node.into());
                            }
                            decision.transport = Some("DIRECT".into());
                            Egress::Direct
                        }
                        Some(node) if policy.is_reject_node(node) => {
                            Egress::Reject("rejected_by_policy")
                        }
                        Some(node) if policy.is_dns_node(node) => {
                            decision.node = Some(node.into());
                            decision.transport = Some("DNS".into());
                            Egress::Dns(node.into())
                        }
                        Some(node) => match policy.relays.get(node) {
                            Some(relay) => {
                                decision.node = Some(node.into());
                                decision.transport = Some(relay.transport().into());
                                Egress::Vless(relay.clone())
                            }
                            None => Egress::Reject("unsupported_or_missing_node"),
                        },
                        None => Egress::Reject("no_eligible_group_member"),
                    }
                }
            }
            Decision::NeedsIp { line } => {
                decision.rule_line = Some(line);
                Egress::Reject("rule_needs_ip")
            }
            Decision::NeedsFlow { line } => {
                decision.rule_line = Some(line);
                Egress::Reject("rule_needs_flow")
            }
            Decision::NeedsProcess { line } => {
                decision.rule_line = Some(line);
                Egress::Reject("rule_needs_process")
            }
            Decision::NoMatch => Egress::Reject("no_matching_rule"),
        };
        Plan {
            decision,
            egress,
            pure_ip_rule,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    #[tokio::test]
    async fn probe_all_measures_select_group_latency_and_primary_node() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_port = dead.local_addr().unwrap().port();
        drop(dead);

        let id = uuid::Uuid::new_v4();
        let server = tokio::spawn(async move {
            for _ in 0..4 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut header = [0u8; 26];
                socket.read_exact(&mut header).await.unwrap();
                assert_eq!(header[0], 0);
                assert_eq!(&header[1..17], id.as_bytes());
                assert_eq!(&header[17..22], &[0, 1, 0, 80, 1]);
                let mut buf = Vec::new();
                let mut chunk = [0u8; 256];
                loop {
                    let n = socket.read(&mut chunk).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                socket
                .write_all(b"\x00\x00HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            }
        });

        let yaml = format!(
            r#"
proxies:
  - {{name: fast, type: vless, server: 127.0.0.1, port: {port}, uuid: {id}, udp: true}}
  - {{name: down, type: vless, server: 127.0.0.1, port: {dead_port}, uuid: {id}, udp: true}}
proxy-groups:
  - {{name: Proxy, type: select, proxies: [fast, down]}}
rules:
  - MATCH,Proxy
"#
        );
        let source = RoutingSource::from_bytes(yaml.as_bytes()).unwrap();
        let live = Arc::new(LivePolicy::bootstrap(&source, None).unwrap());
        assert_eq!(live.primary_node(false), Some("fast".into()));

        live.clone()
            .probe_all(http::parse_url("http://127.0.0.1:80/generate_204").unwrap())
            .await;

        let url = http::parse_url("http://127.0.0.1:80/generate_204").unwrap();
        assert_eq!(
            live.check_primary("down", url.clone()).await,
            vpn_ipc::PrimaryCheck::Interrupted
        );
        assert!(matches!(
            live.check_primary("fast", url).await,
            vpn_ipc::PrimaryCheck::Complete {
                elapsed_ms: [Some(_), Some(_), Some(_)],
                ..
            }
        ));
        let members = live.members(0);
        let fast = members.iter().find(|m| m.member == "fast").unwrap();
        let down = members.iter().find(|m| m.member == "down").unwrap();
        assert!(fast.delay_ms.is_some());
        assert!(down.delay_ms.is_none());
        server.await.unwrap();
    }

    #[test]
    fn url_test_keeps_close_node_but_honors_zero_and_failure() {
        for (extra, expected) in [("", "first"), ("tolerance: 0,", "second")] {
            let id = uuid::Uuid::new_v4();
            let src = format!(
                r#"
proxies:
  - {{name: first, type: vless, server: 127.0.0.1, port: 18881, uuid: {id}}}
  - {{name: second, type: vless, server: 127.0.0.1, port: 18882, uuid: {id}}}
proxy-groups:
  - {{name: PROXY, type: url-test, {extra} url: http://127.0.0.1/check, interval: 60, proxies: [first, second]}}
rules:
  - MATCH,PROXY
"#
            );
            let source = RoutingSource::from_bytes(src.as_bytes()).unwrap();
            let live = LivePolicy::bootstrap(&source, None).unwrap();
            {
                let mut h = live.health.write().unwrap();
                h.1.insert("PROXY".into(), "first".into());
                h.0.insert(
                    "PROXY".into(),
                    [("first".into(), 60), ("second".into(), 50)]
                        .into_iter()
                        .collect(),
                );
            }
            assert_eq!(live.primary_node(false).as_deref(), Some(expected));
            live.health
                .write()
                .unwrap()
                .0
                .get_mut("PROXY")
                .unwrap()
                .remove("first");
            assert_eq!(live.primary_node(false).as_deref(), Some("second"));
            live.health.write().unwrap().0.clear();
            assert!(live.primary_node(false).is_none());
        }
    }

    #[test]
    fn from_compiled_loads_reality_dialer_proxy_chains() {
        let id = uuid::Uuid::new_v4();
        let pbk = "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let yaml = format!(
            r#"
proxies:
  - name: base
    type: direct
  - name: entry
    type: vless
    server: 198.51.100.10
    port: 443
    uuid: {id}
    tls: true
    servername: entry.example
    client-fingerprint: chrome
    reality-opts: {{public-key: {pbk}, short-id: "01020304"}}
  - name: mid-direct
    type: vless
    server: 198.51.100.15
    port: 443
    uuid: {id}
    tls: true
    servername: mid.example
    client-fingerprint: chrome
    reality-opts: {{public-key: {pbk}, short-id: "01020304"}}
    dialer-proxy: base
  - name: via-direct
    type: vless
    server: 198.51.100.18
    port: 443
    uuid: {id}
    tls: true
    servername: direct-hop.example
    client-fingerprint: chrome
    reality-opts: {{public-key: {pbk}, short-id: "01020304"}}
    dialer-proxy: DIRECT
  - name: exit-reality
    type: vless
    server: 198.51.100.20
    port: 443
    uuid: {id}
    flow: xtls-rprx-vision
    tls: true
    servername: exit.example
    client-fingerprint: chrome
    reality-opts: {{public-key: {pbk}, short-id: "01020304"}}
    dialer-proxy: entry
  - name: exit-via-direct-chain
    type: vless
    server: 198.51.100.25
    port: 443
    uuid: {id}
    tls: true
    servername: exit2.example
    client-fingerprint: chrome
    reality-opts: {{public-key: {pbk}, short-id: "01020304"}}
    dialer-proxy: mid-direct
proxy-groups:
  - name: PROXY
    type: select
    proxies: [exit-reality, exit-via-direct-chain, via-direct, entry]
rules:
  - MATCH,PROXY
"#
        );
        let source = RoutingSource::from_bytes(yaml.as_bytes()).unwrap();
        let live = LivePolicy::from_compiled(
            source.compiled_outbounds().unwrap(),
            None,
            false,
            None,
            source.udp_disabled_nodes(),
            Default::default(),
        )
        .unwrap();

        let entry = live.relays.get("entry").expect("entry relay must exist");
        let exit = live
            .relays
            .get("exit-reality")
            .expect("chained exit relay must exist");
        let mid_direct = live
            .relays
            .get("mid-direct")
            .expect("direct-hop relay must exist");
        let via_direct = live
            .relays
            .get("via-direct")
            .expect("DIRECT-hop relay must exist");
        let exit_via_direct = live
            .relays
            .get("exit-via-direct-chain")
            .expect("multi-hop direct-terminated relay must exist");

        assert!(entry.supports_redirect());
        assert!(!exit.supports_redirect());
        assert!(!mid_direct.supports_redirect());
        assert!(!via_direct.supports_redirect());
        assert!(!exit_via_direct.supports_redirect());
        assert_eq!(live.transport_of("entry"), Some("VLESS REALITY"));
        assert_eq!(live.transport_of("exit-reality"), Some("VLESS REALITY"));
        assert_eq!(live.primary_node(false).as_deref(), Some("exit-reality"));
        assert!(live.server_ips.contains(&"198.51.100.10".parse().unwrap()));
        assert!(live.server_ips.contains(&"198.51.100.20".parse().unwrap()));

        // Redirect mode must reject profiles containing chained nodes.
        let redirect_err = LivePolicy::from_compiled(
            source.compiled_outbounds().unwrap(),
            None,
            true,
            None,
            source.udp_disabled_nodes(),
            Default::default(),
        )
        .err()
        .expect("redirect mode should reject chained outbounds");
        assert_eq!(redirect_err.kind(), io::ErrorKind::Unsupported);
    }
}
