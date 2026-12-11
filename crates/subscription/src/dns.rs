use crate::{invalid, rules::RoutePolicy};
use serde_json::{Map, Value};
use std::io;

#[derive(Default)]
pub struct Filter {
    entries: Vec<(Matcher, bool)>,
    default_real: bool,
    pub policies: Vec<(Matcher, Vec<String>)>,
}

pub enum Matcher {
    Exact(String),
    Suffix(String),
    Glob(Vec<String>),
    Keyword(String),
    Provider(String),
    All,
}

impl Matcher {
    fn parse(value: &str) -> io::Result<Self> {
        if let Some(name) = value.strip_prefix("rule-set:").filter(|s| !s.is_empty()) {
            return Ok(Self::Provider(name.to_owned()));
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
    fn matches(&self, domain: &str, rules: &RoutePolicy) -> bool {
        match self {
            Self::All => true,
            Self::Exact(d) => domain == d,
            Self::Keyword(k) => domain.contains(k),
            Self::Suffix(d) => {
                domain == d || domain.strip_suffix(d).is_some_and(|s| s.ends_with('.'))
            }
            Self::Provider(name) => rules.provider_matches_domain(name, domain) == Some(true),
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

impl Filter {
    pub fn compile(dns: &Map<String, Value>) -> io::Result<Self> {
        let bad = || invalid("invalid Fake-IP filter or DNS policy");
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
                            "DOMAIN-SUFFIX" => Matcher::Suffix(key.to_ascii_lowercase()),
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
                filter.policies.push((Matcher::parse(pattern)?, servers));
            }
        }
        // serde_json maps are sorted. Give specific hosts precedence over broader suffixes.
        filter.policies.sort_by_key(|(key, _)| match key {
            Matcher::Exact(_) => (0, 0),
            Matcher::Suffix(s) => (1, usize::MAX - s.len()),
            Matcher::All => (3, 0),
            _ => (2, 0),
        });
        Ok(filter)
    }
    pub fn providers(&self) -> impl Iterator<Item = &str> {
        self.entries
            .iter()
            .map(|(m, _)| m)
            .chain(self.policies.iter().map(|(m, _)| m))
            .filter_map(|m| match m {
                Matcher::Provider(s) => Some(s.as_str()),
                _ => None,
            })
    }
    pub fn real(&self, domain: &str, rules: &RoutePolicy) -> bool {
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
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
}
