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
}

pub(crate) struct TunPolicy {
    policy: FlowPolicy,
    gaming: Arc<std::sync::atomic::AtomicBool>,
    apps: Vec<PathBuf>,
    services: Arc<BTreeMap<String, String>>,
    owner_lookups: Arc<Semaphore>,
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

    pub(crate) fn new(live: Arc<LivePolicy>) -> Self {
        Self {
            policy: FlowPolicy::Live(live),
            gaming: Arc::default(),
            apps: vec![],
            services: Arc::default(),
            owner_lookups: Arc::new(Semaphore::new(8)),
        }
    }
}

#[async_trait::async_trait]
impl TunFlowRouter for TunPolicy {
    fn real_dns(&self, domain: &str) -> bool {
        matches!(&self.policy,FlowPolicy::Live(p) if p.real_dns(domain))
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
        let gaming =
            self.gaming.load(std::sync::atomic::Ordering::Acquire) && !self.apps.is_empty();
        if gaming
            || !self.services.is_empty()
            || matches!(plan.egress, Egress::Reject("rule_needs_process"))
        {
            let Some(source) = flow.source else {
                return TunRouteAction::Reject;
            };
            let Ok(permit) = self.owner_lookups.clone().try_acquire_owned() else {
                return TunRouteAction::Reject;
            };
            let destination = flow.listener.unwrap_or(flow.destination);
            let network = flow.network;
            let services = self.services.clone();
            let (identity, service) = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let owner = match network {
                    Network::Tcp => lookup_tcp(source, destination),
                    Network::Udp => lookup_udp(source),
                };
                match owner {
                    Ok(Attribution::Known { pid }) => (
                        ProcessIdentity::from_pid(pid.into()),
                        service_target(pid, &services),
                    ),
                    _ => Default::default(),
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
            // An explicit rejection always wins, including over a gaming exception.
            if !matches!(plan.egress, Egress::Reject(_)) {
                if let Some(target) = service {
                    if target == "DIRECT" {
                        return TunRouteAction::Outbound(DIRECT.into());
                    }
                    if let FlowPolicy::Live(live) = &self.policy
                        && let Some(node) =
                            live.resolve_target(&target, flow.network == Network::Udp)
                    {
                        return TunRouteAction::Outbound(node_tag(&node));
                    }
                    return TunRouteAction::Reject;
                }
                if gaming
                    && identity.image.as_ref().is_some_and(|image| {
                        self.apps.iter().any(|app| {
                            app.to_str()
                                .is_some_and(|path| path.eq_ignore_ascii_case(image))
                        })
                    })
                {
                    return TunRouteAction::Outbound(DIRECT.into());
                }
            }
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
    mut source: RoutingSource,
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
    let mut live = LivePolicy::from_nodes(
        outbounds,
        options.selections.as_deref(),
        false,
        protection,
        source.udp_disabled_nodes(),
    )?;
    if options.import_dns {
        live.filter = source.import_dns()?;
        let dns = source.dns().unwrap();
        let stage = |servers: &Value| -> io::Result<xray_config::DnsConfig> {
            let invalid = || io::Error::other("invalid DNS resolver stage");
            if servers
                .as_array()
                .is_none_or(|v| v.is_empty() || v.iter().any(|s| !s.is_string()))
            {
                return Err(invalid());
            }
            let raw = json!({"dns":{"servers":servers,"queryStrategy":if dns.get("ipv6")==Some(&Value::Bool(false)){"UseIPv4"}else{"UseIP"}},"outbounds":[{"protocol":"freedom"}]});
            let parsed = xray_config::parse_xray_json(&raw.to_string()).map_err(|_| invalid())?;
            if !parsed.diagnostics.is_empty() {
                return Err(invalid());
            }
            Ok(parsed.config.dns)
        };
        for key in ["default-nameserver", "proxy-server-nameserver"] {
            if let Some(servers) = dns.get(key) {
                live.bootstrap.push(stage(servers)?);
            }
        }
        if live.filter.policies.len() > 128 {
            return Err(io::Error::other("too many DNS policies"));
        }
        for (_, addresses) in &live.filter.policies {
            live.resolvers.push(stage(&json!(addresses))?);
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
                | "fake-ip-filter"
                | "fake-ip-filter-mode"
                | "default-nameserver"
                | "proxy-server-nameserver"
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
    let default = dns
        .get("nameserver")
        .and_then(Value::as_array)
        .ok_or_else(invalid)?;
    if default.is_empty() || default.iter().any(|value| !value.is_string()) {
        return Err(invalid());
    }
    config["servers"] = json!(default);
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
