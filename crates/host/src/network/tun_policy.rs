use std::{collections::BTreeMap, io, path::PathBuf, sync::Arc};

use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio::sync::Semaphore;
use vpn_subscription::groups::RoutingSource;
use vpn_vless::SocketProtector;
use xray_config::CoreConfig;
use xray_core_rs::{TunFlowRouter, TunRouteAction, TunRouteInput};
use xray_routing::Network;

use super::owners::{Attribution, lookup_tcp, lookup_udp};
use crate::{
    identity::ProcessIdentity,
    policy::{Egress, FlowPolicy, LivePolicy},
    providers::ProviderManager,
};

const DIRECT: &str = "yokaze-direct";
const NODE_PREFIX: &str = "yokaze-node:";

#[derive(Deserialize)]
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
}

pub(crate) struct TunPolicy {
    policy: FlowPolicy,
    owner_lookups: Arc<Semaphore>,
}

impl TunPolicy {
    pub(crate) fn new(live: Arc<LivePolicy>) -> Self {
        Self {
            policy: FlowPolicy::Live(live),
            owner_lookups: Arc::new(Semaphore::new(8)),
        }
    }
}

#[async_trait::async_trait]
impl TunFlowRouter for TunPolicy {
    async fn route(&self, flow: TunRouteInput<'_>) -> TunRouteAction {
        let rule_network = match flow.network {
            Network::Tcp => vpn_subscription::rules::Network::Tcp,
            Network::Udp => vpn_subscription::rules::Network::Udp,
        };
        let mut plan = self.policy.plan(
            flow.destination,
            rule_network,
            flow.domain,
            flow.ip,
            None,
            None,
        );
        if matches!(plan.egress, Egress::Reject("rule_needs_process")) {
            let Some(source) = flow.source else {
                return TunRouteAction::Reject;
            };
            let Ok(permit) = self.owner_lookups.clone().try_acquire_owned() else {
                return TunRouteAction::Reject;
            };
            let destination = flow.destination;
            let network = flow.network;
            let identity = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let owner = match network {
                    Network::Tcp => lookup_tcp(source, destination),
                    Network::Udp => lookup_udp(source),
                };
                match owner {
                    Ok(Attribution::Known { pid }) => ProcessIdentity::from_pid(pid.into()),
                    _ => ProcessIdentity::default(),
                }
            })
            .await
            .unwrap_or_default();
            plan = self.policy.plan(
                flow.destination,
                rule_network,
                flow.domain,
                flow.ip,
                identity.name(),
                identity.image.as_deref(),
            );
        }
        match plan.egress {
            Egress::Direct => TunRouteAction::Outbound(DIRECT.into()),
            Egress::Vless(_) => plan
                .decision
                .node
                .as_deref()
                .filter(|node| flow.network != Network::Udp || !matches!(&self.policy, FlowPolicy::Live(live) if live.udp_disabled(node)))
                .map_or(TunRouteAction::Reject, |node| {
                    TunRouteAction::Outbound(node_tag(node))
                }),
            Egress::Reject("rule_needs_ip") => TunRouteAction::Resolve,
            Egress::Reject(_) => TunRouteAction::Reject,
        }
    }
}

pub(crate) async fn prepare(
    options: &TunPolicyConfig,
    selected_profile: &str,
    core: &mut CoreConfig,
    protection: Option<Arc<dyn SocketProtector>>,
) -> io::Result<(Arc<LivePolicy>, Option<ProviderManager>)> {
    let profile = if selected_profile == "default" {
        &options.profile
    } else {
        options
            .profiles
            .get(selected_profile)
            .ok_or_else(|| io::Error::other("unknown Remnawave profile"))?
    };
    prepare_source(options, RoutingSource::open(profile)?, core, protection).await
}

pub(super) async fn prepare_source(
    options: &TunPolicyConfig,
    source: RoutingSource,
    core: &mut CoreConfig,
    protection: Option<Arc<dyn SocketProtector>>,
) -> io::Result<(Arc<LivePolicy>, Option<ProviderManager>)> {
    let outbounds = source.outbounds()?;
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
    for (name, value) in &outbounds.1 {
        let mut outbound = value.clone();
        outbound["tag"] = json!(node_tag(name));
        generated.push(outbound);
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
    }
    let live = Arc::new(LivePolicy::from_nodes(
        outbounds,
        options.selections.as_deref(),
        false,
        protection,
        source.udp_disabled_nodes(),
    )?);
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
                | "fake-ip-ttl"
                | "nameserver"
                | "nameserver-policy"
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
            .get("fake-ip-ttl")
            .is_some_and(|value| value.as_u64().is_none())
    {
        return Err(invalid());
    }
    let mut config = json!({"queryStrategy": if dns.get("ipv6").and_then(Value::as_bool) == Some(false) { "UseIPv4" } else { "UseIP" }});
    match dns.get("enhanced-mode").and_then(Value::as_str) {
        Some("fake-ip") => {
            config["fakeIp"] = json!({"enabled": true, "ipv4Pool": dns.get("fake-ip-range").and_then(Value::as_str).unwrap_or("198.18.0.0/16"), "ttl": dns.get("fake-ip-ttl").and_then(Value::as_u64).unwrap_or(60)});
        }
        None | Some("redir-host") => {}
        _ => return Err(invalid()),
    }
    let mut servers = Vec::new();
    if let Some(policy) = dns.get("nameserver-policy") {
        for (domain, addresses) in policy.as_object().ok_or_else(invalid)? {
            let (kind, domain) = domain
                .strip_prefix("+.")
                .map_or(("full", domain.as_str()), |name| ("domain", name));
            if domain.is_empty()
                || !domain
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-'))
            {
                return Err(invalid());
            }
            let addresses = if let Some(addresses) = addresses.as_array() {
                addresses.clone()
            } else {
                vec![addresses.clone()]
            };
            if addresses.is_empty() || addresses.iter().any(|value| !value.is_string()) {
                return Err(invalid());
            }
            for address in addresses {
                servers.push(json!({"address": address, "domains": [format!("{kind}:{domain}")], "skipFallback": true}));
            }
        }
        config["disableFallbackIfMatch"] = json!(true);
    }
    let default = dns
        .get("nameserver")
        .and_then(Value::as_array)
        .ok_or_else(invalid)?;
    if default.is_empty() || default.iter().any(|value| !value.is_string()) {
        return Err(invalid());
    }
    servers.extend(default.iter().cloned());
    config["servers"] = json!(servers);
    Ok(config)
}
