use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{self, Read},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};

use crate::http;
use tokio::{
    sync::{Semaphore, watch},
    task::JoinSet,
};
use url::Url;
use vpn_ipc::RouteDecision;
use vpn_subscription::{
    groups::{Health, HealthCheck, ProxyGroups, RoutingSource, Selections},
    rules::{Decision, RouteInput, RoutePolicy},
};
use vpn_vless::{SocketProtector, TcpRelay};

pub enum Egress {
    Direct,
    Vless(Arc<TcpRelay>),
    Reject(&'static str),
}

pub struct Plan {
    pub decision: RouteDecision,
    pub egress: Egress,
}

pub enum FlowPolicy {
    Fixed(String, Arc<TcpRelay>),
    Live(Arc<LivePolicy>),
}

pub struct LivePolicy {
    rules: RwLock<Option<(u64, RoutePolicy)>>,
    groups: ProxyGroups,
    selections: RwLock<Selections>,
    health: RwLock<(Health, Selections)>,
    relays: BTreeMap<String, Arc<TcpRelay>>,
    checks: Vec<(HealthCheck, Url)>,
    udp_disabled: BTreeSet<String>,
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
        Self::from_nodes(
            source.outbounds()?,
            selections,
            true,
            None,
            source.udp_disabled_nodes(),
        )
    }

    pub(crate) fn from_nodes(
        (groups, nodes): (ProxyGroups, BTreeMap<String, serde_json::Value>),
        selections: Option<&Path>,
        redirect: bool,
        protection: Option<Arc<dyn SocketProtector>>,
        udp_disabled: BTreeSet<String>,
    ) -> io::Result<Self> {
        let selections = selections
            .map(read_selections)
            .transpose()?
            .unwrap_or_default();
        groups.validate_selections(&selections)?;
        let checks = groups
            .checks(&nodes)
            .into_iter()
            .map(|check| {
                let url = http::parse_url(&check.url)?;
                Ok((check, url))
            })
            .collect::<io::Result<_>>()?;
        let mut relays = BTreeMap::new();
        for (name, config) in nodes {
            let relay = TcpRelay::from_outbound(&config).map_err(io::Error::other)?;
            if redirect && !relay.supports_redirect() {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "VLESS node requires an unsupported redirected carrier",
                ));
            }
            relays.insert(name, Arc::new(relay));
        }
        Ok(Self {
            rules: RwLock::new(None),
            groups,
            selections: RwLock::new(selections),
            health: RwLock::new((Health::new(), Selections::new())),
            relays,
            checks,
            udp_disabled,
            protection,
        })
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
        selections.extend(next);
        Ok(())
    }

    pub(crate) fn publish(&self, rules: RoutePolicy, revision: u64) {
        *self.rules.write().expect("route lock") = Some((revision, rules));
    }

    pub(crate) fn provider_route(&self, target: &str) -> io::Result<&TcpRelay> {
        let health = self.health.read().expect("group health lock");
        let selections = self.selections.read().expect("group selection lock");
        let node = self
            .groups
            .resolve(target, &selections, &health.0, &health.1)
            .ok_or_else(|| io::Error::other("provider proxy has no healthy bootstrap member"))?;
        self.relays
            .get(node)
            .map(Arc::as_ref)
            .ok_or_else(|| io::Error::other("provider proxy does not resolve to a VLESS node"))
    }

    pub async fn check_groups(self: Arc<Self>, stop: watch::Receiver<bool>) {
        let mut jobs = JoinSet::new();
        let budget = Arc::new(Semaphore::new(16));
        for (check, url) in &self.checks {
            let (group, interval, nodes, url) = (
                check.group.clone(),
                check.interval_secs,
                check.nodes.clone(),
                url.clone(),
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
                        let (url, node) = (url.clone(), node.clone());
                        let protection = policy.protection.clone();
                        probes.spawn(async move {
                            let _permit = budget.acquire().await.ok()?;
                            let start = Instant::now();
                            let response = http::fetch(
                                &url,
                                Some(&relay),
                                protection.as_ref(),
                                None,
                                None,
                                64 * 1024,
                            )
                            .await
                            .ok()?;
                            response
                                .status
                                .is_success()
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
    pub fn plan(
        &self,
        destination: SocketAddr,
        network: vpn_subscription::rules::Network,
        domain: Option<&str>,
        resolved_ip: Option<IpAddr>,
        name: Option<&str>,
        path: Option<&str>,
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
            };
        };
        let rules = policy.rules.read().expect("route lock");
        let Some((revision, rules)) = rules.as_ref() else {
            return Plan {
                decision: RouteDecision::default(),
                egress: Egress::Reject("rules_unavailable"),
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
        });
        let egress = match result {
            Decision::Matched {
                line,
                rule,
                target,
                provider,
            } => {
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
                    match policy
                        .groups
                        .resolve(target, &selections, &health.0, &health.1)
                    {
                        Some("REJECT" | "REJECT-DROP") => Egress::Reject("rejected_by_policy"),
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
        Plan { decision, egress }
    }
}
