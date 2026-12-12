use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::{Path, PathBuf},
};

use serde_json::Value;

use crate::{
    Group, invalid, parse, read_file,
    rules::{ProviderFormat, RoutePolicy},
    vless::outbound_from_proxy,
};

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
        self.0
            .proxies
            .iter()
            .flatten()
            .filter(|proxy| {
                proxy.kind == "vless"
                    && (proxy.config.get("udp").and_then(Value::as_bool) == Some(false)
                        || proxy
                            .config
                            .get("packet-encoding")
                            .and_then(Value::as_str)
                            .is_some_and(|encoding| encoding != "xudp"))
            })
            .map(|proxy| proxy.name.clone())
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
    pub fn open(path: &Path) -> io::Result<Self> {
        Self::from_bytes(&read_file(path)?)
    }

    pub fn rule_lines(&self) -> &[String] {
        &self.0.rules
    }

    pub fn from_bytes(bytes: &[u8]) -> io::Result<Self> {
        Ok(Self(parse(bytes)?))
    }

    pub fn require_supported_transports(&self) -> io::Result<()> {
        if self
            .0
            .proxies
            .iter()
            .flatten()
            .any(|proxy| proxy.kind != "vless")
            || !self.0.proxy_providers.is_empty()
        {
            return Err(invalid(
                "profile includes unsupported proxy transports or providers",
            ));
        }
        Ok(())
    }

    pub fn rules(&self, mrs: &BTreeMap<String, PathBuf>) -> io::Result<RoutePolicy> {
        RoutePolicy::compile_document(&self.0, mrs)
    }

    pub fn outbounds(&self) -> io::Result<(ProxyGroups, BTreeMap<String, Value>)> {
        let groups = ProxyGroups::new(self.0.proxy_groups.clone())?;
        let vless_nodes = self
            .0
            .proxies
            .clone()
            .unwrap_or_default()
            .into_iter()
            .filter(|proxy| proxy.kind == "vless")
            .map(|proxy| Ok((proxy.name.clone(), outbound_from_proxy(proxy)?)))
            .collect::<io::Result<_>>()?;
        Ok((groups, vless_nodes))
    }

    pub fn remote_providers(&self) -> io::Result<Vec<ProviderSpec>> {
        let names: BTreeSet<_> = self
            .0
            .rules
            .iter()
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
}

struct ProxyGroup {
    kind: Kind,
    members: Vec<String>,
    url: Option<String>,
    interval: u64,
    tolerance: u64,
}

pub struct ProxyGroups(BTreeMap<String, ProxyGroup>);

pub struct HealthCheck {
    pub group: String,
    pub url: String,
    pub interval_secs: u64,
    pub nodes: Vec<String>,
}

pub type Health = BTreeMap<String, BTreeMap<String, u64>>;
pub type Selections = BTreeMap<String, String>;

impl ProxyGroups {
    fn new(groups: Vec<Group>) -> io::Result<Self> {
        let mut compiled = BTreeMap::new();
        for group in groups {
            let kind = match group.kind.as_str() {
                "select" => Kind::Select,
                "fallback" => Kind::Fallback,
                "url-test" => Kind::UrlTest,
                _ => return Err(invalid("unsupported proxy group type")),
            };
            if !group.providers.is_empty() {
                return Err(invalid(
                    "dynamic proxy providers are unsupported by the live route",
                ));
            }
            if kind != Kind::Select
                && (group.url.as_deref().is_none_or(str::is_empty) || group.interval == Some(0))
            {
                return Err(invalid(
                    "automatic proxy group requires a health URL and positive interval",
                ));
            }
            compiled.insert(
                group.name,
                ProxyGroup {
                    kind,
                    members: group.proxies.unwrap_or_default(),
                    url: group.url,
                    interval: group.interval.unwrap_or(300),
                    tolerance: group.tolerance.unwrap_or(0),
                },
            );
        }
        let tree = Self(compiled);
        let mut checked = BTreeSet::new();
        for name in tree.0.keys() {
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
        let Some(group) = self.0.get(name) else {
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
        self.0.iter().flat_map(|(name, group)| {
            let kind = match group.kind {
                Kind::Select => "select",
                Kind::Fallback => "fallback",
                Kind::UrlTest => "url-test",
            };
            group
                .members
                .iter()
                .enumerate()
                .map(move |(i, member)| (name.as_str(), kind, member.as_str(), i == 0))
        })
    }

    pub fn contains(&self, name: &str) -> bool {
        self.0.contains_key(name)
    }

    pub fn validate_selections(&self, selections: &Selections) -> io::Result<()> {
        for (name, member) in selections {
            if !self.0.get(name).is_some_and(|group| {
                group.kind == Kind::Select && group.members.contains(member) && member != "DIRECT"
            }) {
                return Err(invalid(
                    "saved selection must be a non-DIRECT member of a select group",
                ));
            }
        }
        Ok(())
    }

    /// Resolve a group using measurements for its own test URL. DIRECT requires a matched rule.
    pub fn resolve<'a>(
        &'a self,
        target: &'a str,
        selections: &'a Selections,
        health: &Health,
        previous: &Selections,
    ) -> Option<&'a str> {
        let Some(group) = self.0.get(target) else {
            return (target != "DIRECT").then_some(target);
        };
        match group.kind {
            Kind::Select => self.resolve(
                selections.get(target).or_else(|| group.members.first())?,
                selections,
                health,
                previous,
            ),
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
        self.0
            .iter()
            .filter_map(|(name, group)| {
                let url = group.url.clone().filter(|_| group.kind != Kind::Select)?;
                let mut candidates = BTreeSet::new();
                let mut visited = BTreeSet::new();
                self.collect(name, &mut candidates, &mut visited);
                Some(HealthCheck {
                    group: name.clone(),
                    url,
                    interval_secs: group.interval,
                    nodes: candidates
                        .into_iter()
                        .filter(|name| nodes.contains_key(*name))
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
        if let Some(group) = self.0.get(name) {
            for member in &group.members {
                self.collect(member, leaves, visited);
            }
        } else {
            leaves.insert(name);
        }
    }
}
