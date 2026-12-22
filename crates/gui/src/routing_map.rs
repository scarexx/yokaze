use super::*;
use std::{
    collections::{BTreeMap, HashSet},
    net::IpAddr,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RouteOutcome {
    Proxy,
    Direct,
    Reject,
    Dns,
    None,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ParsedRule {
    pub kind: String,
    pub pattern: String,
    pub target: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct MemberView {
    pub group: String,
    pub kind: String,
    pub member: String,
    pub selected: bool,
    pub resolved: Option<String>,
    pub delay_ms: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct TraceQuery {
    pub host: Option<String>,
    pub process: Option<String>,
    pub port: Option<u16>,
}

pub(super) struct LocalTraceInput<'a> {
    pub query: &'a str,
    pub tcp: bool,
    pub awg_profile: bool,
    pub route_mode: RouteMode,
    pub rules: &'a [String],
    pub draft_groups: &'a [(String, String, String, bool)],
    pub choices: &'a BTreeMap<String, String>,
    pub live_members: &'a [MemberView],
    pub game_override: Option<&'a str>,
    pub service_override: Option<&'a str>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct RouteStats {
    pub online_nodes: usize,
    pub offline_nodes: usize,
    pub proxy_rules: usize,
    pub direct_rules: usize,
    pub reject_rules: usize,
}

pub(super) fn parse_rule_line(line: &str) -> Option<ParsedRule> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let (raw_kind, rest) = trimmed.split_once(',')?;
    let kind = raw_kind.trim().to_ascii_uppercase();
    let rest = rest.trim();
    if kind == "MATCH" {
        let target = rest.split(',').next()?.trim();
        return (!target.is_empty()).then(|| ParsedRule {
            kind,
            pattern: String::new(),
            target: target.to_owned(),
        });
    }
    if matches!(kind.as_str(), "AND" | "OR" | "NOT") {
        let (pattern, target) = rest.rsplit_once(',')?;
        let pattern = pattern.trim();
        let target = target.trim();
        return (!pattern.is_empty() && !target.is_empty()).then(|| ParsedRule {
            kind,
            pattern: pattern.to_owned(),
            target: target.to_owned(),
        });
    }
    let parts: Vec<&str> = rest.split(',').map(str::trim).collect();
    if parts.len() < 2 || parts[0].is_empty() || parts[1].is_empty() {
        return None;
    }
    Some(ParsedRule {
        kind,
        pattern: parts[0].to_owned(),
        target: parts[1].to_owned(),
    })
}

pub(super) fn parse_trace_query(raw: &str) -> TraceQuery {
    let mut s = raw.trim();
    if s.is_empty() {
        return TraceQuery::default();
    }
    if let Some((_, after)) = s.split_once("://") {
        s = after;
    }
    if !s.contains('\\')
        && let Some((head, _)) = s.split_once('/')
    {
        s = head;
    }
    let s = s.trim();
    if s.is_empty() {
        return TraceQuery::default();
    }
    if s.to_ascii_lowercase().ends_with(".exe") {
        let base = s.rsplit(['\\', '/']).next().unwrap_or(s).trim();
        return TraceQuery {
            host: None,
            process: (!base.is_empty()).then(|| base.to_owned()),
            port: None,
        };
    }
    if let Some(rest) = s.strip_prefix('[')
        && let Some((addr, tail)) = rest.split_once(']')
    {
        let port = tail.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
        return TraceQuery {
            host: Some(addr.trim_end_matches('.').to_owned()),
            process: None,
            port,
        };
    }
    if s.matches(':').count() == 1
        && let Some((host, port_s)) = s.split_once(':')
        && let Ok(port) = port_s.parse::<u16>()
        && !host.is_empty()
    {
        return TraceQuery {
            host: Some(host.trim_end_matches('.').to_owned()),
            process: None,
            port: Some(port),
        };
    }
    TraceQuery {
        host: Some(s.trim_end_matches('.').to_owned()),
        process: None,
        port: None,
    }
}

fn ip_in_cidr(ip: IpAddr, cidr: &str) -> bool {
    let Some((net_s, prefix_s)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(net_ip) = net_s.trim().parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix_s.trim().parse::<u32>() else {
        return false;
    };
    match (ip, net_ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

fn wildcard_matches(pattern: &str, host: &str) -> bool {
    let pat = pattern.to_ascii_lowercase();
    let h = host.to_ascii_lowercase();
    let parts: Vec<&str> = pat.split('*').collect();
    if parts.len() == 1 {
        return h == pat;
    }
    let mut pos = 0usize;
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx == 0 {
            if !h.starts_with(part) {
                return false;
            }
            pos = part.len();
        } else if idx == parts.len() - 1 {
            if !h[pos..].ends_with(part) {
                return false;
            }
            pos = h.len();
        } else if let Some(found) = h[pos..].find(part) {
            pos += found + part.len();
        } else {
            return false;
        }
    }
    true
}

fn port_matches(pattern: &str, port: Option<u16>) -> bool {
    let Some(p) = port else {
        return false;
    };
    for part in pattern.split('/') {
        let part = part.trim();
        if let Some((a, b)) = part.split_once('-') {
            if let (Ok(lo), Ok(hi)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>())
                && p >= lo
                && p <= hi
            {
                return true;
            }
        } else if let Ok(exact) = part.parse::<u16>()
            && p == exact
        {
            return true;
        }
    }
    false
}

fn active_members(
    live_members: &[MemberView],
    draft_groups: &[(String, String, String, bool)],
    choices: &BTreeMap<String, String>,
) -> Vec<MemberView> {
    if !live_members.is_empty() {
        return live_members.to_vec();
    }
    draft_groups
        .iter()
        .map(|(g, k, m, default_sel)| MemberView {
            group: g.clone(),
            kind: k.clone(),
            member: m.clone(),
            selected: choices.get(g).map_or(*default_sel, |x| x == m),
            resolved: None,
            delay_ms: None,
        })
        .collect()
}

fn resolve_target(target: &str, members: &[MemberView]) -> (Option<String>, Option<String>) {
    let upper = target.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "DIRECT" | "REJECT" | "REJECT-DROP" | "DNS-OUT"
    ) {
        return (None, Some(upper));
    }
    let mut current = target.to_owned();
    let mut first_group: Option<String> = None;
    let mut visited = HashSet::new();
    for _ in 0..8 {
        if !visited.insert(current.to_ascii_lowercase()) {
            break;
        }
        let matching: Vec<&MemberView> = members
            .iter()
            .filter(|m| m.group.eq_ignore_ascii_case(&current))
            .collect();
        if matching.is_empty() {
            return (first_group, Some(current));
        }
        if first_group.is_none() {
            first_group = Some(matching[0].group.clone());
        }
        let chosen = matching
            .iter()
            .copied()
            .find(|m| m.selected)
            .unwrap_or(matching[0]);
        if let Some(resolved) = &chosen.resolved {
            return (first_group, Some(resolved.clone()));
        }
        current = chosen.member.clone();
        let next_upper = current.to_ascii_uppercase();
        if matches!(
            next_upper.as_str(),
            "DIRECT" | "REJECT" | "REJECT-DROP" | "DNS-OUT"
        ) {
            return (first_group, Some(next_upper));
        }
    }
    (first_group, Some(current))
}

fn primary_proxy(members: &[MemberView]) -> (Option<String>, Option<String>) {
    if let Some(m) = members
        .iter()
        .find(|m| {
            m.kind == "select"
                && !m.member.eq_ignore_ascii_case("DIRECT")
                && !m.member.eq_ignore_ascii_case("REJECT")
        })
        .or_else(|| {
            members.iter().find(|m| {
                !m.member.eq_ignore_ascii_case("DIRECT") && !m.member.eq_ignore_ascii_case("REJECT")
            })
        })
    {
        return resolve_target(&m.group, members);
    }
    (None, None)
}

fn split_logic_clauses(expr: &str) -> Vec<&str> {
    let s = expr.trim();
    let inner = s
        .strip_prefix('(')
        .and_then(|r| r.strip_suffix(')'))
        .unwrap_or(s);
    let mut clauses = Vec::new();
    let mut depth = 0usize;
    let mut start = None;
    for (idx, ch) in inner.char_indices() {
        match ch {
            '(' => {
                if depth == 0 {
                    start = Some(idx + 1);
                }
                depth += 1;
            }
            ')' if depth > 0 => {
                depth -= 1;
                if depth == 0
                    && let Some(st) = start.take()
                {
                    let item = inner[st..idx].trim();
                    if !item.is_empty() {
                        clauses.push(item);
                    }
                }
            }
            _ => {}
        }
    }
    clauses
}

#[allow(clippy::too_many_arguments)]
fn eval_clause(
    kind: &str,
    pattern: &str,
    host_lc: Option<&str>,
    host_ip: Option<IpAddr>,
    proc_lc: Option<&str>,
    port: Option<u16>,
    tcp: bool,
    depth: usize,
) -> Option<bool> {
    if depth > 8 {
        return None;
    }
    let pat_lc = pattern
        .trim_start_matches("*.")
        .trim_start_matches('.')
        .to_ascii_lowercase();
    match kind {
        "DOMAIN" => Some(host_lc == Some(pat_lc.as_str())),
        "DOMAIN-SUFFIX" => {
            Some(host_lc.is_some_and(|h| h == pat_lc || h.ends_with(&format!(".{pat_lc}"))))
        }
        "DOMAIN-KEYWORD" => {
            Some(!pat_lc.is_empty() && host_lc.is_some_and(|h| h.contains(&pat_lc)))
        }
        "DOMAIN-WILDCARD" => Some(host_lc.is_some_and(|h| wildcard_matches(pattern, h))),
        "PROCESS-NAME" => Some(proc_lc == Some(pat_lc.as_str())),
        "IP-CIDR" | "IP-CIDR6" => Some(host_ip.is_some_and(|ip| ip_in_cidr(ip, pattern))),
        "DST-PORT" => Some(port_matches(pattern, port)),
        "NETWORK" => Some((pat_lc == "tcp" && tcp) || (pat_lc == "udp" && !tcp)),
        "MATCH" => Some(true),
        "AND" => {
            let clauses = split_logic_clauses(pattern);
            if clauses.is_empty() {
                return None;
            }
            let mut all_known = true;
            for c in clauses {
                let (ck, cp) = c.split_once(',')?;
                match eval_clause(
                    &ck.trim().to_ascii_uppercase(),
                    cp.trim(),
                    host_lc,
                    host_ip,
                    proc_lc,
                    port,
                    tcp,
                    depth + 1,
                ) {
                    Some(false) => return Some(false),
                    Some(true) => {}
                    None => all_known = false,
                }
            }
            all_known.then_some(true)
        }
        "OR" => {
            let clauses = split_logic_clauses(pattern);
            if clauses.is_empty() {
                return None;
            }
            let mut any_unknown = false;
            for c in clauses {
                let (ck, cp) = c.split_once(',')?;
                match eval_clause(
                    &ck.trim().to_ascii_uppercase(),
                    cp.trim(),
                    host_lc,
                    host_ip,
                    proc_lc,
                    port,
                    tcp,
                    depth + 1,
                ) {
                    Some(true) => return Some(true),
                    Some(false) => {}
                    None => any_unknown = true,
                }
            }
            (!any_unknown).then_some(false)
        }
        "NOT" => {
            let clauses = split_logic_clauses(pattern);
            if clauses.len() != 1 {
                return None;
            }
            let (ck, cp) = clauses[0].split_once(',')?;
            eval_clause(
                &ck.trim().to_ascii_uppercase(),
                cp.trim(),
                host_lc,
                host_ip,
                proc_lc,
                port,
                tcp,
                depth + 1,
            )
            .map(|v| !v)
        }
        _ => None,
    }
}

pub(super) fn evaluate_local_trace(input: &LocalTraceInput<'_>) -> RouteDecision {
    let query = parse_trace_query(input.query);
    if query.host.is_none() && query.process.is_none() {
        return RouteDecision::default();
    }
    let members = active_members(input.live_members, input.draft_groups, input.choices);

    if let Some(game) = input.game_override
        && query
            .process
            .as_deref()
            .is_some_and(|p| p.eq_ignore_ascii_case(game))
    {
        return RouteDecision {
            rule: Some(format!("Gaming Mode ({game})")),
            target: Some("DIRECT".into()),
            node: Some("DIRECT".into()),
            ..RouteDecision::default()
        };
    }

    if let Some(svc) = input.service_override
        && (query
            .process
            .as_deref()
            .is_some_and(|p| p.eq_ignore_ascii_case(svc))
            || query
                .host
                .as_deref()
                .is_some_and(|h| h.eq_ignore_ascii_case(svc)))
    {
        return RouteDecision {
            rule: Some(format!("Windows Service ({svc})")),
            target: Some("DIRECT".into()),
            node: Some("DIRECT".into()),
            ..RouteDecision::default()
        };
    }

    if input.awg_profile {
        return RouteDecision {
            rule: Some("AllowedIPs".into()),
            target: Some("AmneziaWG".into()),
            node: Some("AmneziaWG".into()),
            transport: Some("AmneziaWG".into()),
            ..RouteDecision::default()
        };
    }

    if input.route_mode == RouteMode::Direct {
        return RouteDecision {
            rule: Some("MODE:DIRECT".into()),
            target: Some("DIRECT".into()),
            node: Some("DIRECT".into()),
            ..RouteDecision::default()
        };
    }

    if input.route_mode == RouteMode::Global {
        let (group, node) = primary_proxy(&members);
        return RouteDecision {
            rule: Some("MODE:GLOBAL".into()),
            target: group.clone().or_else(|| Some("GLOBAL".into())),
            group,
            node,
            ..RouteDecision::default()
        };
    }

    let host_lc = query.host.as_deref().map(str::to_ascii_lowercase);
    let host_ip = query.host.as_deref().and_then(|h| h.parse::<IpAddr>().ok());
    let proc_lc = query.process.as_deref().map(str::to_ascii_lowercase);

    for (idx, raw) in input.rules.iter().enumerate() {
        let Some(rule) = parse_rule_line(raw) else {
            continue;
        };
        if rule.target.eq_ignore_ascii_case("PASS") {
            continue;
        }
        let hit = eval_clause(
            rule.kind.as_str(),
            &rule.pattern,
            host_lc.as_deref(),
            host_ip,
            proc_lc.as_deref(),
            query.port,
            input.tcp,
            0,
        )
        .unwrap_or(false);
        if hit {
            let (group, node) = resolve_target(&rule.target, &members);
            let rule_label = if rule.pattern.is_empty() {
                rule.kind
            } else {
                format!("{},{}", rule.kind, rule.pattern)
            };
            return RouteDecision {
                revision: 0,
                rule_line: Some(idx + 1),
                rule: Some(rule_label),
                provider: None,
                target: Some(rule.target),
                group,
                node,
                transport: None,
            };
        }
    }

    RouteDecision::default()
}

pub(super) fn route_outcome(decision: &RouteDecision) -> RouteOutcome {
    let check = decision
        .node
        .as_deref()
        .or(decision.target.as_deref())
        .unwrap_or_default();
    if check.is_empty() {
        RouteOutcome::None
    } else if check.eq_ignore_ascii_case("DIRECT") {
        RouteOutcome::Direct
    } else if check.eq_ignore_ascii_case("REJECT") || check.eq_ignore_ascii_case("REJECT-DROP") {
        RouteOutcome::Reject
    } else if check.eq_ignore_ascii_case("DNS-OUT") {
        RouteOutcome::Dns
    } else {
        RouteOutcome::Proxy
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn compute_route_stats(
    online: bool,
    awg_profile: bool,
    rules: &[String],
    draft_groups: &[(String, String, String, bool)],
    choices: &BTreeMap<String, String>,
    live_members: &[MemberView],
    has_game: bool,
    has_service: bool,
) -> RouteStats {
    let mut proxy_rules = 0usize;
    let mut direct_rules = 0usize;
    let mut reject_rules = 0usize;
    for raw in rules {
        let Some(rule) = parse_rule_line(raw) else {
            continue;
        };
        let target_upper = rule.target.to_ascii_uppercase();
        if target_upper == "DIRECT" {
            direct_rules += 1;
        } else if target_upper == "REJECT" || target_upper == "REJECT-DROP" {
            reject_rules += 1;
        } else if !matches!(target_upper.as_str(), "PASS" | "DNS-OUT") {
            proxy_rules += 1;
        }
    }
    if has_game {
        direct_rules += 1;
    }
    if has_service {
        direct_rules += 1;
    }
    if awg_profile {
        return RouteStats {
            online_nodes: usize::from(online),
            offline_nodes: usize::from(!online),
            proxy_rules: proxy_rules.max(usize::from(online)),
            direct_rules,
            reject_rules,
        };
    }

    let members = active_members(live_members, draft_groups, choices);
    let group_names: HashSet<String> = members
        .iter()
        .map(|m| m.group.to_ascii_lowercase())
        .collect();
    let has_probe = members.iter().any(|m| m.delay_ms.is_some());
    let mut unique = HashSet::new();
    let mut probed = HashSet::new();
    for m in &members {
        let member_upper = m.member.to_ascii_uppercase();
        if matches!(
            member_upper.as_str(),
            "DIRECT" | "REJECT" | "REJECT-DROP" | "DNS-OUT" | "PASS"
        ) || group_names.contains(&m.member.to_ascii_lowercase())
        {
            continue;
        }
        unique.insert(m.member.clone());
        if m.delay_ms.is_some() {
            probed.insert(m.member.clone());
        }
    }
    let total = unique.len();
    let online_nodes = if has_probe {
        probed.len()
    } else if online {
        members
            .iter()
            .filter(|m| {
                m.selected
                    && !m.member.eq_ignore_ascii_case("DIRECT")
                    && !m.member.eq_ignore_ascii_case("REJECT")
            })
            .map(|m| m.member.as_str())
            .collect::<HashSet<_>>()
            .len()
            .max(usize::from(total > 0))
    } else {
        0
    };
    let offline_nodes = total.saturating_sub(online_nodes);
    RouteStats {
        online_nodes,
        offline_nodes,
        proxy_rules,
        direct_rules,
        reject_rules,
    }
}

impl Ui {
    pub(super) fn live_member_views(&self) -> Vec<MemberView> {
        self.details()
            .map(|d| {
                d.members
                    .iter()
                    .map(|m| MemberView {
                        group: m.group.clone(),
                        kind: m.kind.clone(),
                        member: m.member.clone(),
                        selected: m.selected,
                        resolved: m.resolved.clone(),
                        delay_ms: m.delay_ms,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    pub(super) fn panel_rule_outcome_for_domains(
        &self,
        domains: &[String],
    ) -> Option<RouteOutcome> {
        if self.rules.is_empty() {
            return None;
        }
        let live_members = self.live_member_views();
        for domain in domains {
            let decision = evaluate_local_trace(&LocalTraceInput {
                query: domain,
                tcp: true,
                awg_profile: self.awg_profile,
                route_mode: RouteMode::Rule,
                rules: &self.rules,
                draft_groups: &self.groups,
                choices: &self.plan.choices,
                live_members: &live_members,
                game_override: None,
                service_override: None,
            });
            let out = route_outcome(&decision);
            if out != RouteOutcome::None {
                return Some(out);
            }
        }
        None
    }

    pub(super) fn effective_trace(&self) -> (RouteDecision, bool) {
        let trimmed = self.trace_input.text.trim();
        if let Some((q, tcp, decision)) = &self.trace_live
            && q == trimmed
            && *tcp == self.trace_tcp
        {
            return (decision.clone(), true);
        }
        let route_mode = self
            .details()
            .map_or(self.active_route_mode(), |d| d.route_mode);
        let live_members = self.live_member_views();
        let parsed = parse_trace_query(trimmed);

        if route_mode == RouteMode::Rule && !self.awg_profile {
            // Priority 01: Local user AppRules.
            if let Some(proc_q) = parsed.process.as_deref()
                && let Some(app_rule) = self.plan.app_rules.iter().find(|r| {
                    let base = r.app.rsplit(['\\', '/']).next().unwrap_or(&r.app);
                    base.eq_ignore_ascii_case(proc_q) || r.app.eq_ignore_ascii_case(proc_q)
                })
            {
                let members = active_members(&live_members, &self.groups, &self.plan.choices);
                let short = app_rule
                    .app
                    .rsplit(['\\', '/'])
                    .next()
                    .unwrap_or(&app_rule.app);
                let (group, node) = if app_rule.target.eq_ignore_ascii_case("DIRECT") {
                    (None, Some("DIRECT".into()))
                } else if app_rule.target.eq_ignore_ascii_case("REJECT") {
                    (None, Some("REJECT".into()))
                } else if app_rule.target.eq_ignore_ascii_case("AUTO")
                    || app_rule.target.eq_ignore_ascii_case("PROXY")
                {
                    primary_proxy(&members)
                } else {
                    resolve_target(&app_rule.target, &members)
                };
                return (
                    RouteDecision {
                        rule: Some(format!("App: {short}")),
                        target: Some(app_rule.target.clone()),
                        group,
                        node,
                        ..RouteDecision::default()
                    },
                    false,
                );
            }

            // Priority 02: Local user Service / DomainRules.
            if let Some(host_q) = parsed.host.as_deref() {
                let host_lc = host_q.trim_end_matches('.').to_ascii_lowercase();
                let domain_rules = services::build_domain_rules(&self.plan);
                if let Some(dr) = domain_rules.iter().find(|r| {
                    let suf = r.suffix.trim_start_matches('.').to_ascii_lowercase();
                    host_lc == suf || host_lc.ends_with(&format!(".{suf}"))
                }) {
                    let members = active_members(&live_members, &self.groups, &self.plan.choices);
                    let (group, node) = if dr.target.eq_ignore_ascii_case("DIRECT") {
                        (None, Some("DIRECT".into()))
                    } else if dr.target.eq_ignore_ascii_case("REJECT") {
                        (None, Some("REJECT".into()))
                    } else if dr.target.eq_ignore_ascii_case("AUTO")
                        || dr.target.eq_ignore_ascii_case("PROXY")
                    {
                        primary_proxy(&members)
                    } else {
                        resolve_target(&dr.target, &members)
                    };
                    return (
                        RouteDecision {
                            rule: Some(format!("Service: {}", dr.service)),
                            target: Some(dr.target.clone()),
                            group,
                            node,
                            ..RouteDecision::default()
                        },
                        false,
                    );
                }
            }
        }

        let game_name = self
            .plan
            .game
            .as_ref()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str());
        let decision = evaluate_local_trace(&LocalTraceInput {
            query: trimmed,
            tcp: self.trace_tcp,
            awg_profile: self.awg_profile,
            route_mode,
            rules: &self.rules,
            draft_groups: &self.groups,
            choices: &self.plan.choices,
            live_members: &live_members,
            game_override: game_name,
            service_override: self.plan.service.as_deref(),
        });
        (decision, false)
    }

    #[allow(dead_code)]
    pub(super) fn inline_trace_strip(&self) -> Option<Div> {
        let raw = self.trace_input.text.trim();
        if raw.is_empty() {
            return None;
        }
        let (decision, is_live) = self.effective_trace();
        let outcome = route_outcome(&decision);
        let (exit_bg, exit_border, exit_color, exit_icon) = match outcome {
            RouteOutcome::Proxy => (SUCCESS_BG, SUCCESS_BORDER, GREEN, 8usize),
            RouteOutcome::Direct => (WARN_BG, WARN_BORDER, WARM, 4),
            RouteOutcome::Reject => (DANGER_BG, DANGER_BORDER, CORAL, 32),
            RouteOutcome::Dns => (PANEL_HI, CYAN, CYAN, 29),
            RouteOutcome::None => (PANEL_HI, BORDER_CTRL, MUTED, 31),
        };
        let rule_chip = match (decision.rule_line, decision.rule.as_deref()) {
            (Some(line), Some(rule)) => format!("#{line} {rule}"),
            (None, Some(rule)) => rule.to_owned(),
            (Some(line), None) => format!("#{line}"),
            (None, None) => self.t("Нет совпадения", "No match").to_owned(),
        };
        let group_text = decision
            .group
            .as_deref()
            .or(decision.target.as_deref())
            .unwrap_or("—");
        let exit_raw = decision
            .node
            .as_deref()
            .or(decision.target.as_deref())
            .unwrap_or(self.t("Не определён", "Unmatched"));
        let region = crate::dashboard::region_info(exit_raw, self.en);
        let exit_display = region.as_ref().map_or_else(
            || crate::dashboard::display_node_name(exit_raw),
            |(l, _, _)| *l,
        );
        let source_tag = if is_live {
            self.t("Служба", "Live")
        } else {
            self.t("Черновик", "Local")
        };

        Some(
            row()
                .flex_wrap()
                .gap_2()
                .w_full()
                .px_3()
                .py_2()
                .rounded(px(8.))
                .bg(rgb(BG))
                .border_1()
                .border_color(rgb(LINE))
                .child(
                    tip_text("overview-trace-q", raw, 12., FG)
                        .font_family("Consolas")
                        .max_w(px(160.)),
                )
                .child(art::icon(30, 12., BORDER_CTRL))
                .child(
                    div()
                        .px_2()
                        .py(px(2.))
                        .rounded(px(6.))
                        .bg(rgb(PANEL_HI))
                        .border_1()
                        .border_color(rgb(LINE))
                        .child(
                            tip_text("overview-trace-rule", rule_chip, 12., PEARL)
                                .font_family("Consolas")
                                .max_w(px(180.)),
                        ),
                )
                .child(art::icon(30, 12., BORDER_CTRL))
                .child(tip_text("overview-trace-group", group_text, 12., MUTED).max_w(px(110.)))
                .child(art::icon(30, 12., BORDER_CTRL))
                .child(
                    row()
                        .gap_1()
                        .px_2()
                        .py(px(2.))
                        .rounded(px(6.))
                        .bg(rgb(exit_bg))
                        .border_1()
                        .border_color(rgb(exit_border))
                        .child(art::icon(exit_icon, 12., exit_color))
                        .when_some(region.map(|(_, _, iso)| iso), |r, iso| {
                            r.child(text(iso, 12., exit_color).font_family("Consolas"))
                        })
                        .child(
                            tip_text("overview-trace-exit", exit_display, 12., exit_color)
                                .font_weight(FontWeight::SEMIBOLD)
                                .max_w(px(140.)),
                        ),
                )
                .child(div().flex_1())
                .child(
                    text(source_tag, 12., if is_live { GREEN } else { MUTED })
                        .font_family("Consolas"),
                ),
        )
    }

    pub(super) fn trace_workbench(&self, w: &Window, narrow: bool, cx: &Context<Self>) -> Div {
        let live_members = self.live_member_views();
        let stats = compute_route_stats(
            self.online(),
            self.awg_profile,
            &self.rules,
            &self.groups,
            &self.plan.choices,
            &live_members,
            self.plan.game.is_some(),
            self.plan.service.is_some(),
        );
        let raw = self.trace_input.text.trim();
        let has_query = !raw.is_empty();
        let (decision, is_live) = self.effective_trace();
        let outcome = if has_query {
            route_outcome(&decision)
        } else {
            RouteOutcome::None
        };

        let proto_btn = |id: &'static str, label: &'static str, tcp: bool| {
            let active = self.trace_tcp == tcp;
            interactive(
                row()
                    .justify_center()
                    .h(px(30.))
                    .px_2()
                    .rounded(px(6.))
                    .bg(rgb(if active { FG } else { PANEL_HI }))
                    .border_1()
                    .border_color(rgb(if active { FG } else { BORDER_CTRL })),
                id,
                label,
                Role::RadioButton,
                active,
            )
            .aria_selected(active)
            .when(!active, |s| s.hover(|h| h.bg(rgb(PANEL_ACTIVE))))
            .child(
                text(label, 12., if active { BG } else { PEARL })
                    .font_family("Consolas")
                    .font_weight(FontWeight::SEMIBOLD),
            )
            .on_click(cx.listener(move |ui, _, _, cx| {
                if ui.trace_tcp != tcp {
                    ui.trace_tcp = tcp;
                    ui.trace_live = None;
                    ui.run_trace();
                    cx.notify();
                }
            }))
        };

        let parsed = parse_trace_query(raw);
        let stage1_value = if !has_query {
            self.t("Не задан", "Not set").to_owned()
        } else if let Some(proc_name) = parsed.process {
            format!(
                "{proc_name} · {}",
                if self.trace_tcp { "TCP" } else { "UDP" }
            )
        } else if let Some(host) = parsed.host {
            match parsed.port {
                Some(p) => format!(
                    "{host}:{p} · {}",
                    if self.trace_tcp { "TCP" } else { "UDP" }
                ),
                None => format!("{host} · {}", if self.trace_tcp { "TCP" } else { "UDP" }),
            }
        } else {
            raw.to_owned()
        };

        let stage2_line = decision
            .rule_line
            .map_or_else(String::new, |l| format!("#{l} "));
        let stage2_value = if !has_query {
            "—".to_owned()
        } else if let Some(rule) = decision.rule.as_deref() {
            format!("{stage2_line}{rule}")
        } else {
            self.t("Совпадений нет", "No rule matched").to_owned()
        };
        let stage2_sub = if !has_query {
            None
        } else if let Some(p) = decision.provider.as_deref() {
            Some(format!(
                "{} · {p}",
                self.t("03 Подписка", "03 Subscription")
            ))
        } else if let Some(rule) = decision.rule.as_deref() {
            if rule.starts_with("App:") || rule.starts_with("Gaming Mode") {
                Some(self.t("01 Приложение", "01 Application").to_owned())
            } else if rule.starts_with("Service:") {
                Some(
                    self.t("02 Своё правило сервиса", "02 Service override")
                        .to_owned(),
                )
            } else if rule.starts_with("RouteMode::") || rule.starts_with("MODE:") {
                Some(self.t("Глобальный режим", "Global route mode").to_owned())
            } else {
                Some(
                    self.t("03 Правило подписки", "03 Subscription rule")
                        .to_owned(),
                )
            }
        } else {
            None
        };

        let stage3_value = if !has_query {
            "—".to_owned()
        } else {
            decision
                .group
                .as_deref()
                .or(decision.target.as_deref())
                .unwrap_or("—")
                .to_owned()
        };
        let stage3_sub = if !has_query {
            None
        } else if is_live {
            Some(self.t("Подтверждено службой", "Confirmed by service"))
        } else {
            Some(self.t("Локальный черновик", "Local draft rules"))
        };

        let (stage4_bg, stage4_border, stage4_color, stage4_icon) = match outcome {
            RouteOutcome::Proxy => (SUCCESS_BG, SUCCESS_BORDER, GREEN, 8usize),
            RouteOutcome::Direct => (WARN_BG, WARN_BORDER, WARM, 4),
            RouteOutcome::Reject => (DANGER_BG, DANGER_BORDER, CORAL, 32),
            RouteOutcome::Dns => (PANEL_HI, CYAN, CYAN, 29),
            RouteOutcome::None => (PANEL, LINE, MUTED, 19),
        };
        let exit_raw = decision
            .node
            .as_deref()
            .or(decision.target.as_deref())
            .unwrap_or("—");
        let region = if has_query {
            crate::dashboard::region_info(exit_raw, self.en)
        } else {
            None
        };
        let stage4_value = if !has_query {
            "—".to_owned()
        } else if outcome == RouteOutcome::None {
            self.t("Не определён", "Unmatched").to_owned()
        } else {
            match region {
                Some((city, _, _)) => match crate::dashboard::distinct_node_label(city, exit_raw) {
                    Some(extra) => format!("{city} · {extra}"),
                    None => city.to_owned(),
                },
                None => crate::dashboard::display_node_name(exit_raw).to_owned(),
            }
        };
        let stage4_sub = if !has_query {
            None
        } else {
            match outcome {
                RouteOutcome::Proxy => decision
                    .transport
                    .as_deref()
                    .or(region.map(|(_, country, _)| country))
                    .map(str::to_owned)
                    .or_else(|| Some(self.t("Через прокси", "Via proxy").to_owned())),
                RouteOutcome::Direct => {
                    Some(self.t("Напрямую без прокси", "Direct bypass").to_owned())
                }
                RouteOutcome::Reject => Some(
                    self.t("Заблокировано правилом", "Blocked by rule")
                        .to_owned(),
                ),
                RouteOutcome::Dns => Some(
                    self.t("Внутренний DNS-перехват", "Internal DNS handler")
                        .to_owned(),
                ),
                RouteOutcome::None => None,
            }
        };

        let stage_box = |step: &'static str,
                         title: &'static str,
                         id: &'static str,
                         value: String,
                         sub: Option<String>,
                         bg: u32,
                         border: u32,
                         val_color: u32,
                         leading_icon: Option<usize>,
                         iso: Option<&'static str>| {
            col()
                .flex_1()
                .min_w_0()
                .gap_1()
                .p_3()
                .rounded(px(8.))
                .bg(rgb(bg))
                .border_1()
                .border_color(rgb(border))
                .child(
                    row()
                        .gap_1()
                        .min_w_0()
                        .child(
                            text(step, 12.5, MUTED)
                                .font_family("Consolas")
                                .flex_shrink_0(),
                        )
                        .child(text(title, 12.5, MUTED).min_w_0()),
                )
                .child(
                    row()
                        .gap_2()
                        .min_w_0()
                        .when_some(leading_icon, |r, ic| r.child(art::icon(ic, 14., val_color)))
                        .when_some(iso, |r, code| r.child(art::region_badge(code, true)))
                        .child(if has_query {
                            text(value, 13.5, val_color)
                                .id(id)
                                .min_w_0()
                                .flex_1()
                                .font_family("Consolas")
                                .font_weight(FontWeight::SEMIBOLD)
                        } else {
                            text(value, 13.5, val_color).id(id).min_w_0().flex_1()
                        }),
                )
                .when_some(sub, |c, s| {
                    c.child(text(s, 12.5, MUTED).id((id, 2usize)).min_w_0())
                })
        };

        let s1 = stage_box(
            "01",
            self.t("Запрос", "Request"),
            "trace-stage-1",
            stage1_value,
            None,
            PANEL,
            LINE,
            if has_query { FG } else { MUTED },
            None,
            None,
        );
        let s2 = stage_box(
            "02",
            self.t("Первое правило", "First rule"),
            "trace-stage-2",
            stage2_value,
            stage2_sub,
            PANEL,
            LINE,
            if has_query && decision.rule.is_some() {
                PEARL
            } else {
                MUTED
            },
            None,
            None,
        );
        let s3 = stage_box(
            "03",
            self.t("Группа / Политика", "Group / Policy"),
            "trace-stage-3",
            stage3_value,
            stage3_sub.map(str::to_owned),
            PANEL,
            LINE,
            if has_query { FG } else { MUTED },
            None,
            None,
        );
        let s4 = stage_box(
            "04",
            self.t("Итоговый выход", "Final exit"),
            "trace-stage-4",
            stage4_value,
            stage4_sub,
            stage4_bg,
            stage4_border,
            stage4_color,
            Some(stage4_icon),
            region.map(|(_, _, iso)| iso),
        );

        let pipeline = if narrow {
            col()
                .gap_2()
                .w_full()
                .child(
                    row()
                        .gap_2()
                        .items_stretch()
                        .child(s1)
                        .child(art::icon(30, 14., BORDER_CTRL))
                        .child(s2),
                )
                .child(
                    row()
                        .gap_2()
                        .items_stretch()
                        .child(s3)
                        .child(art::icon(30, 14., BORDER_CTRL))
                        .child(s4),
                )
        } else {
            row()
                .gap_2()
                .items_stretch()
                .w_full()
                .child(s1)
                .child(art::icon(30, 14., BORDER_CTRL))
                .child(s2)
                .child(art::icon(30, 14., BORDER_CTRL))
                .child(s3)
                .child(art::icon(30, 14., BORDER_CTRL))
                .child(s4)
        };

        let nodes_summary = if self.en {
            format!(
                "Nodes: {} online · {} offline",
                stats.online_nodes, stats.offline_nodes
            )
        } else {
            format!(
                "Узлы: {} онлайн · {} офлайн",
                stats.online_nodes, stats.offline_nodes
            )
        };
        let rules_summary = if self.en {
            format!(
                "Rules: {} proxy · {} direct · {} reject",
                stats.proxy_rules, stats.direct_rules, stats.reject_rules
            )
        } else {
            format!(
                "Правила: {} прокси · {} напрямую · {} блок",
                stats.proxy_rules, stats.direct_rules, stats.reject_rules
            )
        };

        let show_route_modes = self.status.is_some() && !self.awg_profile && !self.readonly;
        surface()
            .p_4()
            .gap_3()
            .child(
                split()
                    .flex_wrap()
                    .gap_2()
                    .child(
                        col()
                            .gap_1()
                            .child(
section_title(self.t("Проверка маршрута","Route check"))
                                    .font_weight(FontWeight::SEMIBOLD),
                            )
                            .child(caption(self.t(
                                "Проверьте, какое правило сработает первым для домена, IP или процесса.",
                                "Inspect which rule fires first for a domain, IP, or executable.",
                            ))),
                    )
                    .when(show_route_modes, |s| s.child(self.route_mode_bar(cx))),
            )
            .child(
                row()
                    .gap_2()
                    .w_full()
                    .child(input::render_input(
                        &self.trace_input,
                        "routing-trace-input",
                        self.t(
                            "Домен, IP или .exe (напр., discord.com)",
                            "Domain, IP, or .exe (e.g. discord.com)",
                        ),
                        self.t("Поле трассировки маршрута", "Route trace input"),
                        self.t("Очистить запрос", "Clear trace query"),
                        |ui, _| {
                            ui.trace_input.clear();
                            ui.trace_live = None;
                        },
                        w,
                        cx,
                    ))
                    .child(
                        row()
                            .gap_1()
                            .flex_shrink_0()
                            .child(proto_btn("trace-proto-tcp", "TCP", true))
                            .child(proto_btn("trace-proto-udp", "UDP", false)),
                    )
                    .child(button(
                        cx,
                        "routing-trace-run",
                        self.t("Проверить", "Trace"),
                        false,
                        |ui, _| ui.run_trace(),
                    )),
            )
 .when(has_query,|c|c.child(text(if is_live{self.t("Результат проверки службы","Service result")}else{self.t("Расчёт по правилам · без проверки соединения","Rule simulation · connection not tested")},13.,LAVENDER)))             .child(pipeline)
            .child(
                row()
                    .flex_wrap()
                    .gap_4()
                    .child(text(nodes_summary, 12., MUTED).font_family("Consolas"))
                    .child(text("·", 12., BORDER_CTRL))
                    .child(text(rules_summary, 12., MUTED).font_family("Consolas")),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::{
        LocalTraceInput, MemberView, RouteOutcome, TraceQuery, compute_route_stats,
        evaluate_local_trace, parse_trace_query, route_outcome,
    };
    use std::collections::BTreeMap;
    use vpn_ipc::RouteMode;

    #[test]
    fn parses_trace_queries_urls_ports_ipv6_and_executables() {
        assert_eq!(
            parse_trace_query("https://cdn.discord.com/channels"),
            TraceQuery {
                host: Some("cdn.discord.com".into()),
                process: None,
                port: None,
            }
        );
        assert_eq!(
            parse_trace_query("discord.com:443"),
            TraceQuery {
                host: Some("discord.com".into()),
                process: None,
                port: Some(443),
            }
        );
        assert_eq!(
            parse_trace_query(r"C:\Games\cs2.exe"),
            TraceQuery {
                host: None,
                process: Some("cs2.exe".into()),
                port: None,
            }
        );
        assert_eq!(
            parse_trace_query("[2001:db8::1]:8443"),
            TraceQuery {
                host: Some("2001:db8::1".into()),
                process: None,
                port: Some(8443),
            }
        );
    }

    #[test]
    fn evaluates_rules_modes_overrides_and_group_resolution() {
        let rules = vec![
            "# comment".into(),
            "DOMAIN-SUFFIX,discord.com,Proxy".into(),
            "DOMAIN,blocked.example,REJECT".into(),
            "DOMAIN-KEYWORD,internal,DIRECT".into(),
            "PROCESS-NAME,steam.exe,DIRECT".into(),
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve".into(),
            "MATCH,Proxy".into(),
        ];
        let members = vec![
            MemberView {
                group: "Proxy".into(),
                kind: "select".into(),
                member: "🇳🇱 Amsterdam".into(),
                selected: true,
                resolved: None,
                delay_ms: Some(29),
            },
            MemberView {
                group: "Proxy".into(),
                kind: "select".into(),
                member: "🇩🇪 Frankfurt".into(),
                selected: false,
                resolved: None,
                delay_ms: Some(44),
            },
        ];
        let choices = BTreeMap::new();
        let eval = |q: &str, mode: RouteMode| {
            evaluate_local_trace(&LocalTraceInput {
                query: q,
                tcp: true,
                awg_profile: false,
                route_mode: mode,
                rules: &rules,
                draft_groups: &[],
                choices: &choices,
                live_members: &members,
                game_override: Some("cs2.exe"),
                service_override: Some("wuauserv"),
            })
        };

        let d1 = eval("gateway.discord.com:443", RouteMode::Rule);
        assert_eq!(d1.rule_line, Some(2));
        assert_eq!(d1.target.as_deref(), Some("Proxy"));
        assert_eq!(d1.node.as_deref(), Some("🇳🇱 Amsterdam"));
        assert_eq!(route_outcome(&d1), RouteOutcome::Proxy);

        let d2 = eval("blocked.example", RouteMode::Rule);
        assert_eq!(d2.rule_line, Some(3));
        assert_eq!(route_outcome(&d2), RouteOutcome::Reject);

        let d3 = eval("10.12.0.5", RouteMode::Rule);
        assert_eq!(d3.rule_line, Some(6));
        assert_eq!(route_outcome(&d3), RouteOutcome::Direct);

        let d4 = eval("cs2.exe", RouteMode::Rule);
        assert_eq!(route_outcome(&d4), RouteOutcome::Direct);
        assert!(d4.rule.as_deref().unwrap().contains("Gaming Mode"));

        let d5 = eval("gateway.discord.com", RouteMode::Direct);
        assert_eq!(d5.rule.as_deref(), Some("MODE:DIRECT"));
        assert_eq!(route_outcome(&d5), RouteOutcome::Direct);

        let d6 = eval("unknown.org", RouteMode::Global);
        assert_eq!(d6.rule.as_deref(), Some("MODE:GLOBAL"));
        assert_eq!(d6.node.as_deref(), Some("🇳🇱 Amsterdam"));
    }

    #[test]
    fn computes_honest_route_stats() {
        let rules = vec![
            "DOMAIN-SUFFIX,discord.com,Proxy".into(),
            "DOMAIN,ads.example,REJECT".into(),
            "PROCESS-NAME,steam.exe,DIRECT".into(),
            "MATCH,Proxy".into(),
        ];
        let stats = compute_route_stats(
            false,
            false,
            &rules,
            &[("Proxy".into(), "select".into(), "🇫🇮 Helsinki".into(), true)],
            &BTreeMap::new(),
            &[],
            true,
            false,
        );
        assert_eq!(stats.online_nodes, 0);
        assert_eq!(stats.offline_nodes, 1);
        assert_eq!(stats.proxy_rules, 2);
        assert_eq!(stats.direct_rules, 2);
        assert_eq!(stats.reject_rules, 1);
    }

    #[test]
    fn parses_and_evaluates_and_or_not_and_dns_out_rules() {
        let rules = vec![
            "AND,((NETWORK,udp),(DST-PORT,53)),DNS-OUT".into(),
            "OR,((DOMAIN,alpha.example),(DOMAIN-SUFFIX,beta.example)),Proxy".into(),
            "NOT,((DOMAIN-SUFFIX,local.lan)),Proxy".into(),
            "MATCH,DIRECT".into(),
        ];
        let members = vec![
            MemberView {
                group: "Proxy".into(),
                kind: "select".into(),
                member: "Auto".into(),
                selected: true,
                resolved: Some("🇳🇱 NL-1".into()),
                delay_ms: Some(30),
            },
            MemberView {
                group: "Auto".into(),
                kind: "url-test".into(),
                member: "🇳🇱 NL-1".into(),
                selected: true,
                resolved: None,
                delay_ms: Some(30),
            },
        ];
        let choices = BTreeMap::new();
        let eval = |q: &str, tcp: bool| {
            evaluate_local_trace(&LocalTraceInput {
                query: q,
                tcp,
                awg_profile: false,
                route_mode: RouteMode::Rule,
                rules: &rules,
                draft_groups: &[],
                choices: &choices,
                live_members: &members,
                game_override: None,
                service_override: None,
            })
        };

        let dns = eval("1.1.1.1:53", false);
        assert_eq!(dns.rule_line, Some(1));
        assert_eq!(dns.target.as_deref(), Some("DNS-OUT"));
        assert_eq!(route_outcome(&dns), RouteOutcome::Dns);

        let or_hit = eval("sub.beta.example:443", true);
        assert_eq!(or_hit.rule_line, Some(2));
        assert_eq!(or_hit.node.as_deref(), Some("🇳🇱 NL-1"));
        assert_eq!(route_outcome(&or_hit), RouteOutcome::Proxy);

        let not_hit = eval("other.org:443", true);
        assert_eq!(not_hit.rule_line, Some(3));
        assert_eq!(route_outcome(&not_hit), RouteOutcome::Proxy);

        let not_miss = eval("printer.local.lan", true);
        assert_eq!(not_miss.rule_line, Some(4));
        assert_eq!(route_outcome(&not_miss), RouteOutcome::Direct);

        // Stats exclude nested group name `Auto` and `DNS-OUT` from node/proxy counts.
        let stats =
            compute_route_stats(false, false, &rules, &[], &choices, &members, false, false);
        assert_eq!(stats.online_nodes, 1);
        assert_eq!(stats.offline_nodes, 0);
        assert_eq!(stats.proxy_rules, 2);
        assert_eq!(stats.direct_rules, 1);
    }
}
