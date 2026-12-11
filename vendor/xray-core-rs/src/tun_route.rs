//! Embedding hook for selecting a configured outbound once per TUN flow.
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use async_trait::async_trait;
use xray_routing::{Network, Target, TargetAddr};
use xray_transport::DnsResolver;

#[derive(Clone, Copy, Debug)]
pub struct TunRouteInput<'a> {
    pub network: Network,
    pub source: Option<SocketAddr>,
    pub listener: Option<SocketAddr>,
    pub destination: SocketAddr,
    pub domain: Option<&'a str>,
    pub ip: Option<IpAddr>,
}

pub enum TunRouteAction {
    Outbound(String),
    Resolve,
    Reject,
}

#[async_trait]
pub trait TunFlowRouter: Send + Sync + 'static {
    /// Apply the host's live Fake-IP exclusions before allocating a synthetic A record.
    fn real_dns(&self, _domain: &str) -> bool { false }
    fn dns_policy(&self, _domain: &str) -> Option<usize> { None }
    fn dns_upstreams(&self) -> &[xray_config::DnsConfig] { &[] }

    async fn route(&self, input: TunRouteInput<'_>) -> TunRouteAction;
}

pub(crate) async fn select(
    router: &dyn TunFlowRouter,
    source: Option<SocketAddr>,
    destination: SocketAddr,
    target: &Target,
    dial: &mut Target,
    resolver: &dyn DnsResolver,
) -> Option<String> {
    select_flow(router, source, None, destination, target, dial, resolver).await
}

async fn select_flow(
    router: &dyn TunFlowRouter,
    source: Option<SocketAddr>,
    listener: Option<SocketAddr>,
    destination: SocketAddr,
    target: &Target,
    dial: &mut Target,
    resolver: &dyn DnsResolver,
) -> Option<String> {
    let domain = match &target.addr {
        TargetAddr::Domain(domain) => Some(domain.as_str()),
        TargetAddr::Ip(_) => None,
    };
    let ip = match dial.addr {
        TargetAddr::Ip(ip) => Some(ip),
        TargetAddr::Domain(_) => None,
    };
    let mut input = TunRouteInput {
        network: target.network,
        source,
        listener,
        destination,
        domain,
        ip,
    };
    tokio::time::timeout(Duration::from_secs(3), async {
        match router.route(input).await {
            TunRouteAction::Outbound(tag) => Some(tag),
            TunRouteAction::Resolve if input.ip.is_none() => {
                let ip = resolver
                    .resolve(input.domain?, target.port)
                    .await
                    .ok()?
                    .ip();
                input.ip = Some(ip);
                match router.route(input).await {
                    TunRouteAction::Outbound(tag) => {
                        dial.addr = TargetAddr::Ip(ip);
                        Some(tag)
                    }
                    TunRouteAction::Resolve | TunRouteAction::Reject => None,
                }
            }
            TunRouteAction::Resolve | TunRouteAction::Reject => None,
        }
    })
    .await
    .ok()
    .flatten()
}

/// Match the TCP owner by the loopback socket pair while evaluating policy on the requested target.
pub(crate) async fn select_listener(
    router: &crate::OutboundRouter,
    route: &xray_config::RouteContext<'_>,
    target: &Target,
    dial: &mut Target,
    dns: &crate::dns::RuntimeDnsResolvers,
) -> Result<crate::outbound::SelectedTcpSessionOutbound, crate::CoreError> {
    let Some(policy) = &dns.listener_policy else {
        return router.select_tcp_session_outbound_with_tag_and_resolver(
            route, target, dial, true, dns.destination.as_ref(),
        ).await;
    };
    let address = match target.addr {
        TargetAddr::Ip(ip) => ip,
        TargetAddr::Domain(_) => std::net::Ipv4Addr::UNSPECIFIED.into(),
    };
    let tag = select_flow(
        policy.as_ref(), route.source, route.local, SocketAddr::new(address, target.port),
        target, dial, dns.destination.as_ref(),
    ).await.ok_or(crate::CoreError::UnsupportedOutboundNetwork)?;
    router.tun_tcp_outbound(&tag)
}
