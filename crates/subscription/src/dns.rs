use crate::{invalid, rules::RoutePolicy};
use serde_json::{Map, Value};
use std::{
    io,
    net::{IpAddr, Ipv6Addr},
};
use url::Url;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IpCidr {
    V4 { net: u32, mask: u32 },
    V6 { net: u128, mask: u128 },
}

impl IpCidr {
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        let raw = raw.trim();
        if raw.is_empty() {
            return None;
        }
        let (addr_str, prefix_opt) = match raw.split_once('/') {
            Some((a, p)) => (a.trim(), Some(p.trim())),
            None => (raw, None),
        };
        match addr_str.parse::<IpAddr>().ok()? {
            IpAddr::V4(v4) => {
                let prefix: u8 = match prefix_opt {
                    Some(p) => p.parse().ok()?,
                    None => 32,
                };
                if prefix > 32 {
                    return None;
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                Some(Self::V4 {
                    net: u32::from(v4) & mask,
                    mask,
                })
            }
            IpAddr::V6(v6) => {
                let prefix: u8 = match prefix_opt {
                    Some(p) => p.parse().ok()?,
                    None => 128,
                };
                if prefix > 128 {
                    return None;
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix)
                };
                Some(Self::V6 {
                    net: u128::from(v6) & mask,
                    mask,
                })
            }
        }
    }

    pub(crate) fn contains(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { net, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == net,
            (Self::V6 { net, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == net,
            (Self::V4 { net, mask }, IpAddr::V6(v6)) => v6
                .to_ipv4_mapped()
                .is_some_and(|v4| (u32::from(v4) & mask) == net),
            (Self::V6 { .. }, IpAddr::V4(_)) => false,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DnsTransport {
    #[default]
    Udp,
    Tcp,
    Tls,
    Https,
    H3,
    Quic,
    System,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedUpstream {
    pub address: String,
    pub proxy: Option<String>,
    pub is_system: bool,
    pub transport: DnsTransport,
    pub disable_ipv6: bool,
    pub ecs: Option<String>,
    pub ecs_override: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FallbackFilter {
    pub geoip: bool,
    pub geoip_code: String,
    pub ipcidr: Vec<String>,
    pub domain: Vec<String>,
    pub geosite: Vec<String>,
    ip_nets: Vec<IpCidr>,
    domain_matchers: Vec<Matcher>,
}

impl Default for FallbackFilter {
    fn default() -> Self {
        Self {
            geoip: true,
            geoip_code: "CN".into(),
            ipcidr: Vec::new(),
            domain: Vec::new(),
            geosite: Vec::new(),
            ip_nets: Vec::new(),
            domain_matchers: Vec::new(),
        }
    }
}

impl FallbackFilter {
    pub fn matches_domain(&self, domain: &str, rules: &RoutePolicy) -> bool {
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        self.domain_matchers
            .iter()
            .any(|m| m.matches(&domain, rules))
    }

    pub fn matches_ip(&self, ip: IpAddr) -> bool {
        self.ip_nets.iter().any(|net| net.contains(ip))
    }
}

pub struct Filter {
    entries: Vec<(Matcher, bool)>,
    default_real: bool,
    pub policies: Vec<(Matcher, Vec<String>)>,
    rcodes: Vec<(Matcher, u8)>,
    pub ipv6_enabled: bool,
    pub nameservers: Vec<ParsedUpstream>,
    pub default_nameservers: Vec<ParsedUpstream>,
    pub proxy_server_nameservers: Vec<ParsedUpstream>,
    pub direct_nameservers: Vec<ParsedUpstream>,
    pub fallback: Vec<ParsedUpstream>,
    pub fallback_filter: FallbackFilter,
}

impl Default for Filter {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            default_real: false,
            policies: Vec::new(),
            rcodes: Vec::new(),
            ipv6_enabled: true,
            nameservers: Vec::new(),
            default_nameservers: Vec::new(),
            proxy_server_nameservers: Vec::new(),
            direct_nameservers: Vec::new(),
            fallback: Vec::new(),
            fallback_filter: FallbackFilter::default(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Matcher {
    Exact(String),
    Suffix(String),
    Glob(Vec<String>),
    Keyword(String),
    Provider(String),
    Any(Vec<Matcher>),
    All,
}

pub fn parse_rcode(server: &str) -> Option<u8> {
    let code = server.trim().strip_prefix("rcode://")?;
    match code.to_ascii_lowercase().as_str() {
        "success" | "noerror" => Some(0),
        "format_error" | "formerr" => Some(1),
        "server_failure" | "servfail" => Some(2),
        "name_error" | "nxdomain" => Some(3),
        "not_implemented" | "notimp" => Some(4),
        "refused" => Some(5),
        _ => None,
    }
}

fn parse_fragment_bool(value: &str) -> io::Result<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(invalid("invalid DNS upstream fragment parameter")),
    }
}

fn is_valid_dns_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 255
        && !host.chars().any(|c| {
            c.is_control() || c.is_whitespace() || matches!(c, '/' | '@' | '?' | '[' | ']' | '#')
        })
}

fn validate_host_optional_port(authority: &str) -> io::Result<()> {
    let bad = || invalid("invalid DNS upstream server");
    if authority.is_empty() {
        return Err(bad());
    }
    if authority.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some(ip6) = rest.strip_suffix(']') {
            return ip6.parse::<Ipv6Addr>().map(|_| ()).map_err(|_| bad());
        }
        if let Some((ip6, port)) = rest.split_once("]:")
            && ip6.parse::<Ipv6Addr>().is_ok()
            && port.parse::<u16>().is_ok_and(|p| p != 0)
        {
            return Ok(());
        }
        return Err(bad());
    }
    if let Some((host, port)) = authority.rsplit_once(':') {
        if host.contains(':')
            || !is_valid_dns_host(host)
            || !port.parse::<u16>().is_ok_and(|p| p != 0)
        {
            return Err(bad());
        }
        return Ok(());
    }
    if !is_valid_dns_host(authority) {
        return Err(bad());
    }
    Ok(())
}

pub fn parse_upstream(raw: &str) -> io::Result<ParsedUpstream> {
    let bad = || invalid("invalid DNS upstream server");
    let raw = raw.trim();
    if raw.is_empty() || raw.chars().any(char::is_control) {
        return Err(bad());
    }
    if raw.to_ascii_lowercase().starts_with("rcode://") {
        return Err(bad());
    }
    let (base, fragment) = match raw.split_once('#') {
        Some((left, right)) => (left.trim(), Some(right.trim())),
        None => (raw, None),
    };
    if base.is_empty() || base.chars().any(char::is_whitespace) {
        return Err(bad());
    }

    let mut proxy = None;
    let mut disable_ipv6 = false;
    let mut force_h3 = false;
    let mut ecs = None;
    let mut ecs_override = false;
    if let Some(frag) = fragment
        && !frag.is_empty()
    {
        for (idx, seg) in frag.split('&').enumerate() {
            let seg = seg.trim();
            if seg.is_empty() {
                continue;
            }
            if let Some((key, val)) = seg.split_once('=') {
                let key = key.trim().to_ascii_lowercase();
                let val = val.trim();
                match key.as_str() {
                    "disable-ipv6" => disable_ipv6 = parse_fragment_bool(val)?,
                    "h3" | "prefer-h3" => force_h3 = parse_fragment_bool(val)?,
                    "disable-qtype-65" => {
                        let _ = parse_fragment_bool(val)?;
                    }
                    "ecs" => {
                        if IpCidr::parse(val).is_none() {
                            return Err(invalid("invalid DNS upstream ECS address"));
                        }
                        ecs = Some(val.to_owned());
                    }
                    "ecs-override" => ecs_override = parse_fragment_bool(val)?,
                    "skip-cert-verify" => {
                        if parse_fragment_bool(val)? {
                            return Err(invalid("DNS upstream disables certificate verification"));
                        }
                    }
                    _ => return Err(invalid("unsupported DNS upstream fragment parameter")),
                }
            } else if idx == 0 && proxy.is_none() {
                proxy = Some(seg.to_owned());
            } else {
                return Err(invalid("invalid DNS upstream fragment parameter"));
            }
        }
    }

    if base.eq_ignore_ascii_case("system") || base.eq_ignore_ascii_case("localhost") {
        return Ok(ParsedUpstream {
            address: "localhost".into(),
            proxy: None,
            is_system: true,
            transport: DnsTransport::System,
            disable_ipv6,
            ecs,
            ecs_override,
        });
    }

    if let Some((scheme, rest)) = base.split_once("://") {
        let scheme_lower = scheme.to_ascii_lowercase();
        return match scheme_lower.as_str() {
            "dhcp" => {
                let iface = rest.trim_end_matches('/');
                if iface.is_empty() || iface.chars().any(|c| matches!(c, '/' | '@' | '?' | '#')) {
                    return Err(bad());
                }
                Ok(ParsedUpstream {
                    address: "localhost".into(),
                    proxy: None,
                    is_system: true,
                    transport: DnsTransport::System,
                    disable_ipv6,
                    ecs,
                    ecs_override,
                })
            }
            "https" => {
                let normalized = format!("https://{rest}");
                let parsed = Url::parse(&normalized).map_err(|_| bad())?;
                if !parsed.username().is_empty()
                    || parsed.password().is_some()
                    || parsed.host_str().is_none_or(str::is_empty)
                {
                    return Err(bad());
                }
                Ok(ParsedUpstream {
                    address: normalized,
                    proxy,
                    is_system: false,
                    transport: if force_h3 {
                        DnsTransport::H3
                    } else {
                        DnsTransport::Https
                    },
                    disable_ipv6,
                    ecs,
                    ecs_override,
                })
            }
            "h3" | "doh3" => {
                let check_url = format!("https://{rest}");
                let parsed = Url::parse(&check_url).map_err(|_| bad())?;
                if !parsed.username().is_empty()
                    || parsed.password().is_some()
                    || parsed.host_str().is_none_or(str::is_empty)
                {
                    return Err(bad());
                }
                Ok(ParsedUpstream {
                    address: format!("h3://{rest}"),
                    proxy,
                    is_system: false,
                    transport: DnsTransport::H3,
                    disable_ipv6,
                    ecs,
                    ecs_override,
                })
            }
            "tls" => {
                let authority = rest.strip_suffix('/').unwrap_or(rest);
                validate_host_optional_port(authority)?;
                Ok(ParsedUpstream {
                    address: format!("tls://{authority}"),
                    proxy,
                    is_system: false,
                    transport: DnsTransport::Tls,
                    disable_ipv6,
                    ecs,
                    ecs_override,
                })
            }
            "quic" | "doq" => {
                let authority = rest.strip_suffix('/').unwrap_or(rest);
                validate_host_optional_port(authority)?;
                Ok(ParsedUpstream {
                    address: format!("quic://{authority}"),
                    proxy,
                    is_system: false,
                    transport: DnsTransport::Quic,
                    disable_ipv6,
                    ecs,
                    ecs_override,
                })
            }
            "tcp" => {
                let authority = rest.strip_suffix('/').unwrap_or(rest);
                validate_host_optional_port(authority)?;
                Ok(ParsedUpstream {
                    address: format!("tcp://{authority}"),
                    proxy,
                    is_system: false,
                    transport: DnsTransport::Tcp,
                    disable_ipv6,
                    ecs,
                    ecs_override,
                })
            }
            "udp" => {
                let authority = rest.strip_suffix('/').unwrap_or(rest);
                validate_host_optional_port(authority)?;
                Ok(ParsedUpstream {
                    address: authority.to_owned(),
                    proxy,
                    is_system: false,
                    transport: DnsTransport::Udp,
                    disable_ipv6,
                    ecs,
                    ecs_override,
                })
            }
            _ => Err(bad()),
        };
    }

    validate_host_optional_port(base)?;
    Ok(ParsedUpstream {
        address: base.to_owned(),
        proxy,
        is_system: false,
        transport: DnsTransport::Udp,
        disable_ipv6,
        ecs,
        ecs_override,
    })
}

impl Matcher {
    fn parse(value: &str) -> io::Result<Self> {
        let value = value.trim();
        if let Some(name) = value.strip_prefix("rule-set:").filter(|s| !s.is_empty()) {
            let names: Vec<_> = name
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if names.is_empty() {
                return Err(invalid("invalid DNS rule-set matcher"));
            }
            return Ok(if names.len() == 1 {
                Self::Provider(names[0].to_owned())
            } else {
                Self::Any(
                    names
                        .into_iter()
                        .map(|n| Self::Provider(n.to_owned()))
                        .collect(),
                )
            });
        }
        let value = value.to_ascii_lowercase();
        if value.is_empty() || value.contains([':', ',', ' ']) {
            return Err(invalid("invalid DNS domain matcher"));
        }
        if let Some(domain) = value.strip_prefix("+.") {
            if domain.is_empty() || domain.contains('*') {
                return Err(invalid("invalid DNS suffix"));
            }
            return Ok(Self::Suffix(domain.into()));
        }
        if value == "*" {
            return Ok(Self::All);
        }
        if value.contains('*') || value.starts_with('.') {
            let pattern = if value.starts_with('.') {
                format!("**{value}")
            } else {
                value
            };
            let labels = pattern.split('.').map(str::to_owned).collect::<Vec<_>>();
            if labels
                .iter()
                .any(|label| label.contains('*') && label != "*" && label != "**")
            {
                return Err(invalid("unsupported DNS wildcard"));
            }
            return Ok(Self::Glob(labels));
        }
        Ok(Self::Exact(value))
    }

    fn parse_policy_key(pattern: &str) -> io::Result<Self> {
        let pattern = pattern.trim();
        if pattern.starts_with("rule-set:") {
            return Self::parse(pattern);
        }
        if !pattern.contains(',') {
            return Self::parse(pattern);
        }
        let mut items = Vec::new();
        for part in pattern.split(',') {
            let part = part.trim();
            if part.is_empty() {
                return Err(invalid("invalid DNS domain matcher"));
            }
            items.push(Self::parse(part)?);
        }
        if items.is_empty() {
            return Err(invalid("invalid DNS domain matcher"));
        }
        Ok(if items.len() == 1 {
            items.pop().unwrap()
        } else {
            Self::Any(items)
        })
    }

    fn precedence(&self) -> (u8, usize) {
        match self {
            Self::Exact(_) => (0, 0),
            Self::Suffix(s) => (1, usize::MAX - s.len()),
            Self::All => (3, 0),
            Self::Any(list) => list.iter().map(Self::precedence).min().unwrap_or((3, 0)),
            _ => (2, 0),
        }
    }

    fn collect_providers<'a>(&'a self, out: &mut Vec<&'a str>) {
        match self {
            Self::Provider(name) => out.push(name.as_str()),
            Self::Any(list) => {
                for item in list {
                    item.collect_providers(out);
                }
            }
            _ => {}
        }
    }

    fn matches(&self, domain: &str, rules: &RoutePolicy) -> bool {
        match self {
            Self::All => true,
            Self::Exact(d) => domain == d,
            Self::Keyword(k) => domain.contains(k),
            Self::Suffix(d) => {
                domain == d || domain.strip_suffix(d).is_some_and(|s| s.ends_with('.'))
            }
            Self::Provider(name) => rules.provider_matches_domain(name, domain) == Some(true),
            Self::Any(list) => list.iter().any(|m| m.matches(domain, rules)),
            Self::Glob(labels) => {
                let mut parts = domain.rsplit('.');
                for label in labels.iter().rev() {
                    if label == "**" {
                        return parts.next().is_some();
                    }
                    if !parts
                        .next()
                        .is_some_and(|part| label == "*" || part == label)
                    {
                        return false;
                    }
                }
                parts.next().is_none()
            }
        }
    }
}

fn parse_upstream_list(dns: &Map<String, Value>, key: &str) -> io::Result<Vec<ParsedUpstream>> {
    let Some(value) = dns.get(key) else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let items = value
        .as_array()
        .ok_or_else(|| invalid("invalid Fake-IP filter or DNS policy"))?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let raw = item
            .as_str()
            .ok_or_else(|| invalid("invalid Fake-IP filter or DNS policy"))?;
        out.push(parse_upstream(raw)?);
    }
    Ok(out)
}

fn parse_fallback_filter(dns: &Map<String, Value>) -> io::Result<FallbackFilter> {
    let bad = || invalid("invalid DNS fallback-filter");
    let Some(raw) = dns.get("fallback-filter") else {
        return Ok(FallbackFilter::default());
    };
    if raw.is_null() {
        return Ok(FallbackFilter::default());
    }
    let obj = raw.as_object().ok_or_else(bad)?;
    let mut ff = FallbackFilter::default();
    for (key, value) in obj {
        match key.as_str() {
            "geoip" => {
                ff.geoip = value.as_bool().ok_or_else(bad)?;
            }
            "geoip-code" => {
                let code = value.as_str().map(str::trim).ok_or_else(bad)?;
                if code.is_empty() || code.len() > 32 || code.chars().any(char::is_control) {
                    return Err(bad());
                }
                ff.geoip_code = code.to_ascii_uppercase();
            }
            "ipcidr" => {
                for entry in value.as_array().ok_or_else(bad)? {
                    let s = entry.as_str().map(str::trim).ok_or_else(bad)?;
                    let cidr = IpCidr::parse(s).ok_or_else(bad)?;
                    ff.ipcidr.push(s.to_owned());
                    ff.ip_nets.push(cidr);
                }
            }
            "domain" => {
                for entry in value.as_array().ok_or_else(bad)? {
                    let s = entry.as_str().map(str::trim).ok_or_else(bad)?;
                    let matcher = Matcher::parse(s)?;
                    ff.domain.push(s.to_owned());
                    ff.domain_matchers.push(matcher);
                }
            }
            "geosite" => {
                for entry in value.as_array().ok_or_else(bad)? {
                    let s = entry.as_str().map(str::trim).ok_or_else(bad)?;
                    if s.is_empty() || s.len() > 128 || s.chars().any(char::is_control) {
                        return Err(bad());
                    }
                    ff.geosite.push(s.to_owned());
                }
            }
            _ => return Err(bad()),
        }
    }
    Ok(ff)
}

impl Filter {
    pub fn compile(dns: &Map<String, Value>) -> io::Result<Self> {
        let bad = || invalid("invalid Fake-IP filter or DNS policy");
        let ipv6_enabled = match dns.get("ipv6") {
            None | Some(Value::Null) => true,
            Some(v) => v.as_bool().ok_or_else(bad)?,
        };
        let mode = dns
            .get("fake-ip-filter-mode")
            .map(|v| v.as_str().ok_or_else(bad))
            .transpose()?
            .unwrap_or("blacklist");
        if !matches!(mode, "blacklist" | "whitelist" | "rule") {
            return Err(bad());
        }
        let mut filter = Self {
            default_real: mode == "whitelist",
            ipv6_enabled,
            nameservers: parse_upstream_list(dns, "nameserver")?,
            default_nameservers: parse_upstream_list(dns, "default-nameserver")?,
            proxy_server_nameservers: parse_upstream_list(dns, "proxy-server-nameserver")?,
            direct_nameservers: parse_upstream_list(dns, "direct-nameserver")?,
            fallback: parse_upstream_list(dns, "fallback")?,
            fallback_filter: parse_fallback_filter(dns)?,
            ..Default::default()
        };
        if let Some(entries) = dns.get("fake-ip-filter") {
            for entry in entries.as_array().ok_or_else(bad)? {
                let line = entry.as_str().ok_or_else(bad)?;
                if mode == "rule" {
                    let (rule, target) = line.rsplit_once(',').ok_or_else(bad)?;
                    let real = match target.trim() {
                        "real-ip" => true,
                        "fake-ip" => false,
                        _ => return Err(bad()),
                    };
                    let matcher = if rule == "MATCH" {
                        Matcher::All
                    } else {
                        let (kind, key) = rule.split_once(',').ok_or_else(bad)?;
                        let key = key.trim();
                        if key.is_empty() {
                            return Err(bad());
                        }
                        match kind.trim() {
                            "DOMAIN" => Matcher::Exact(key.to_ascii_lowercase()),
                            "DOMAIN-SUFFIX" => {
                                Matcher::Suffix(key.trim_start_matches('.').to_ascii_lowercase())
                            }
                            "DOMAIN-KEYWORD" => Matcher::Keyword(key.to_ascii_lowercase()),
                            "RULE-SET" => Matcher::Provider(key.into()),
                            _ => return Err(bad()),
                        }
                    };
                    filter.entries.push((matcher, real));
                } else {
                    filter
                        .entries
                        .push((Matcher::parse(line)?, mode == "blacklist"));
                }
            }
        }
        if let Some(policy) = dns.get("nameserver-policy") {
            for (pattern, addresses) in policy.as_object().ok_or_else(bad)? {
                let values = addresses
                    .as_array()
                    .map(Vec::as_slice)
                    .unwrap_or_else(|| std::slice::from_ref(addresses));
                let servers = values
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .ok_or_else(bad)
                    })
                    .collect::<io::Result<Vec<_>>>()?;
                if servers.is_empty() {
                    return Err(bad());
                }
                let matcher = Matcher::parse_policy_key(pattern)?;
                let rcodes: Vec<Option<u8>> = servers.iter().map(|s| parse_rcode(s)).collect();
                if rcodes.iter().all(Option::is_some) {
                    filter.rcodes.push((matcher, rcodes[0].unwrap()));
                } else if rcodes.iter().any(Option::is_some) {
                    return Err(bad());
                } else {
                    for server in &servers {
                        parse_upstream(server)?;
                    }
                    filter.policies.push((matcher, servers));
                }
            }
        }
        // serde_json maps are sorted. Give specific hosts precedence over broader suffixes.
        filter.policies.sort_by_key(|(key, _)| key.precedence());
        filter.rcodes.sort_by_key(|(key, _)| key.precedence());
        Ok(filter)
    }

    pub fn providers(&self) -> impl Iterator<Item = &str> {
        let mut names = Vec::new();
        for (m, _) in &self.entries {
            m.collect_providers(&mut names);
        }
        for (m, _) in &self.policies {
            m.collect_providers(&mut names);
        }
        for (m, _) in &self.rcodes {
            m.collect_providers(&mut names);
        }
        for m in &self.fallback_filter.domain_matchers {
            m.collect_providers(&mut names);
        }
        names.into_iter()
    }

    pub fn should_use_fallback_domain(&self, domain: &str, rules: &RoutePolicy) -> bool {
        !self.fallback.is_empty() && self.fallback_filter.matches_domain(domain, rules)
    }

    pub fn should_use_fallback_ip(&self, ip: IpAddr) -> bool {
        !self.fallback.is_empty() && self.fallback_filter.matches_ip(ip)
    }

    pub fn rcode(&self, domain: &str, rules: &RoutePolicy) -> Option<u8> {
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        self.rcodes
            .iter()
            .find(|(m, _)| m.matches(&domain, rules))
            .map(|(_, code)| *code)
    }

    pub fn real(&self, domain: &str, rules: &RoutePolicy) -> bool {
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        if self.rcodes.iter().any(|(m, _)| m.matches(&domain, rules)) {
            return true;
        }
        self.entries
            .iter()
            .find(|(m, _)| m.matches(&domain, rules))
            .map_or(self.default_real, |(_, real)| *real)
    }

    pub fn policy(&self, domain: &str, rules: &RoutePolicy) -> Option<usize> {
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        self.policies
            .iter()
            .position(|(m, _)| m.matches(&domain, rules))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::groups::RoutingSource;

    #[test]
    fn dns_only_provider_and_whitelist_are_evaluated_on_live_rules() {
        let mut source = RoutingSource::from_bytes(
            br#"
dns:
  fake-ip-filter: ['rule-set:private','*.lan','+.test']
  nameserver-policy:
    'rule-set:private': ['192.0.2.53']
    '+.test': 192.0.2.54
rule-providers:
  private: {type: inline, behavior: domain, payload: ['+.example.org']}
rules: ['MATCH,DIRECT']
"#,
        )
        .unwrap();
        let filter = source.import_dns().unwrap();
        let rules = source.rules(&Default::default()).unwrap();
        for host in ["EXAMPLE.org.", "one.lan", "internal.test", "test"] {
            assert!(filter.real(host, &rules));
        }
        for host in ["notexample.org", "nested.one.lan", "lan"] {
            assert!(!filter.real(host, &rules));
        }
        assert!(filter.policy("example.org", &rules).is_some());
        assert_ne!(
            filter.policy("example.org", &rules),
            filter.policy("test", &rules)
        );
        let dns =
            serde_json::json!({"fake-ip-filter-mode":"whitelist","fake-ip-filter":["+.test"]});
        let filter = Filter::compile(dns.as_object().unwrap()).unwrap();
        assert!(!filter.real("lab.test", &rules) && filter.real("other.tld", &rules));
        let dns = serde_json::json!({"fake-ip-filter-mode":"rule","fake-ip-filter":["DOMAIN,one.test,fake-ip","DOMAIN-SUFFIX,test,real-ip","MATCH,fake-ip"]});
        let filter = Filter::compile(dns.as_object().unwrap()).unwrap();
        assert!(!filter.real("one.test", &rules) && filter.real("two.test", &rules));
    }

    #[test]
    fn supports_comma_separated_policies_rcode_and_proxy_fragments() {
        let mut source = RoutingSource::from_bytes(
            br#"
dns:
  nameserver-policy:
    'rule-set:ads': ['rcode://success']
    'rule-set:a,b': ['https://1.1.1.1/dns-query#Proxy']
    'one.example,two.example': ['https://8.8.8.8/dns-query#DIRECT']
    'rule-set:priv': ['system']
rule-providers:
  ads: {type: inline, behavior: domain, payload: ['+.ad.example']}
  a: {type: inline, behavior: domain, payload: ['+.alpha.example']}
  b: {type: inline, behavior: domain, payload: ['+.beta.example']}
  priv: {type: inline, behavior: domain, payload: ['+.local.example']}
rules: ['MATCH,DIRECT']
"#,
        )
        .unwrap();
        let filter = source.import_dns().unwrap();
        let rules = source.rules(&Default::default()).unwrap();
        assert_eq!(filter.rcode("track.ad.example", &rules), Some(0));
        assert!(filter.real("track.ad.example", &rules));
        assert_eq!(filter.rcode("alpha.example", &rules), None);
        assert_eq!(
            filter.policy("alpha.example", &rules),
            filter.policy("beta.example", &rules)
        );
        assert_eq!(
            filter.policy("one.example", &rules),
            filter.policy("two.example", &rules)
        );
        let parsed = parse_upstream("https://8.8.8.8/dns-query#🌍 Остальные сайты").unwrap();
        assert_eq!(parsed.address, "https://8.8.8.8/dns-query");
        assert_eq!(parsed.proxy.as_deref(), Some("🌍 Остальные сайты"));
        assert_eq!(parsed.transport, DnsTransport::Https);
        let sys = parse_upstream("system").unwrap();
        assert!(
            sys.is_system && sys.address == "localhost" && sys.transport == DnsTransport::System
        );
    }

    #[test]
    fn parses_all_dns_transports_fragments_ipv6_policy_and_fallback_filter() {
        let doh = parse_upstream(
            "https://1.1.1.1/dns-query#Proxy&disable-ipv6=true&ecs=198.51.100.0/24&ecs-override=true",
        )
        .unwrap();
        assert_eq!(doh.transport, DnsTransport::Https);
        assert_eq!(doh.address, "https://1.1.1.1/dns-query");
        assert_eq!(doh.proxy.as_deref(), Some("Proxy"));
        assert!(doh.disable_ipv6);
        assert_eq!(doh.ecs.as_deref(), Some("198.51.100.0/24"));
        assert!(doh.ecs_override);

        let doh_h3 =
            parse_upstream("https://cloudflare-dns.com/dns-query#h3=true&disable-ipv6=1").unwrap();
        assert_eq!(doh_h3.transport, DnsTransport::H3);
        assert!(doh_h3.proxy.is_none());
        assert!(doh_h3.disable_ipv6);

        let h3 = parse_upstream("h3://dns.quad9.net/dns-query#Fast").unwrap();
        assert_eq!(h3.transport, DnsTransport::H3);
        assert_eq!(h3.address, "h3://dns.quad9.net/dns-query");
        assert_eq!(h3.proxy.as_deref(), Some("Fast"));

        let dot = parse_upstream("tls://dns.google:853#Proxy").unwrap();
        assert_eq!(dot.transport, DnsTransport::Tls);
        assert_eq!(dot.address, "tls://dns.google:853");
        assert_eq!(dot.proxy.as_deref(), Some("Proxy"));

        let doq = parse_upstream("quic://dns.adguard-dns.com:853#DIRECT").unwrap();
        assert_eq!(doq.transport, DnsTransport::Quic);
        assert_eq!(doq.address, "quic://dns.adguard-dns.com:853");
        assert_eq!(doq.proxy.as_deref(), Some("DIRECT"));

        let tcp = parse_upstream("tcp://9.9.9.9:53").unwrap();
        assert_eq!(tcp.transport, DnsTransport::Tcp);
        assert_eq!(tcp.address, "tcp://9.9.9.9:53");

        let udp = parse_upstream("udp://[2606:4700:4700::1111]:53").unwrap();
        assert_eq!(udp.transport, DnsTransport::Udp);
        assert_eq!(udp.address, "[2606:4700:4700::1111]:53");

        let dhcp = parse_upstream("dhcp://eth0").unwrap();
        assert!(dhcp.is_system);
        assert_eq!(dhcp.transport, DnsTransport::System);
        assert_eq!(dhcp.address, "localhost");

        for invalid_upstream in [
            "http://1.1.1.1/dns-query",
            "https://1.1.1.1/dns-query#skip-cert-verify=true",
            "tls://1.1.1.1:0",
            "udp://1.1.1.1:70000",
            "https://1.1.1.1/dns-query#ecs=not-an-ip",
            "dhcp://",
        ] {
            assert!(
                parse_upstream(invalid_upstream).is_err(),
                "expected failure for {invalid_upstream}"
            );
        }

        assert!(Filter::default().ipv6_enabled);

        let mut source = RoutingSource::from_bytes(
            br#"
dns:
  ipv6: false
  default-nameserver:
    - 1.1.1.1
    - tls://8.8.8.8:853
  nameserver:
    - https://dns.quad9.net/dns-query#DIRECT&disable-ipv6=true
  proxy-server-nameserver:
    - https://223.5.5.5/dns-query
  direct-nameserver:
    - system
  fallback:
    - quic://dns.adguard-dns.com:853#Proxy
    - h3://1.1.1.1/dns-query#Proxy
  fallback-filter:
    geoip: true
    geoip-code: ru
    ipcidr:
      - 240.0.0.0/4
      - 127.0.0.0/8
      - fc00::/7
    domain:
      - '+.google.com'
      - 'rule-set:gfw'
    geosite:
      - geolocation-!cn
rule-providers:
  gfw:
    type: inline
    behavior: domain
    payload: ['+.blocked.example']
rules:
  - MATCH,DIRECT
"#,
        )
        .unwrap();
        let filter = source.import_dns().unwrap();
        let rules = source.rules(&Default::default()).unwrap();

        assert!(!filter.ipv6_enabled);
        assert_eq!(filter.default_nameservers.len(), 2);
        assert_eq!(filter.default_nameservers[1].transport, DnsTransport::Tls);
        assert_eq!(filter.nameservers.len(), 1);
        assert!(filter.nameservers[0].disable_ipv6);
        assert_eq!(filter.proxy_server_nameservers.len(), 1);
        assert_eq!(
            filter.proxy_server_nameservers[0].transport,
            DnsTransport::Https
        );
        assert_eq!(filter.direct_nameservers.len(), 1);
        assert!(filter.direct_nameservers[0].is_system);
        assert_eq!(filter.fallback.len(), 2);
        assert_eq!(filter.fallback[0].transport, DnsTransport::Quic);
        assert_eq!(filter.fallback[1].transport, DnsTransport::H3);

        assert!(filter.fallback_filter.geoip);
        assert_eq!(filter.fallback_filter.geoip_code, "RU");
        assert_eq!(filter.fallback_filter.geosite, ["geolocation-!cn"]);
        assert!(filter.should_use_fallback_domain("mail.google.com", &rules));
        assert!(filter.should_use_fallback_domain("api.blocked.example", &rules));
        assert!(!filter.should_use_fallback_domain("clean.org", &rules));
        assert!(filter.should_use_fallback_ip("240.0.0.1".parse().unwrap()));
        assert!(filter.should_use_fallback_ip("fd00::1".parse().unwrap()));
        assert!(!filter.should_use_fallback_ip("93.184.216.34".parse().unwrap()));
    }
}
