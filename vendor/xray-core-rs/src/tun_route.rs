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
    fn real_dns(&self, _domain: &str) -> bool {
        false
    }
    fn dns_policy(&self, _domain: &str) -> Option<usize> {
        None
    }
    fn dns_upstreams(&self) -> &[xray_config::DnsConfig] {
        &[]
    }
    /// Return a synthetic DNS RCODE (e.g. `0` for `rcode://success`, `3` for NXDOMAIN) when a DNS policy short-circuits the query.
    fn dns_rcode(&self, _domain: &str) -> Option<u8> {
        None
    }
    /// Resolve a managed DNS client tag (e.g. `yokaze-dns:<group>`) to a live outbound tag.
    fn dns_outbound_tag(&self, _dns_tag: &str) -> Option<String> {
        None
    }
    /// Optional IPv6 Fake-IP pool `(network, prefix)` (`prefix <= 96`) for dual-stack AAAA synthesis.
    fn fake_ip_ipv6_pool(&self) -> Option<(std::net::Ipv6Addr, u8)> {
        None
    }
    /// When true, synthesize immediate RFC 4074 NOERROR empty responses for AAAA queries.
    fn disable_ipv6_dns(&self) -> bool {
        false
    }

    async fn route(&self, input: TunRouteInput<'_>) -> TunRouteAction;

    /// Optional hook receiving the sniffed application protocol (e.g. `"http"`, `"tls"`, `"bittorrent"`).
    async fn route_with_protocol(
        &self,
        input: TunRouteInput<'_>,
        _protocol: Option<&str>,
    ) -> TunRouteAction {
        self.route(input).await
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "flow routing preserves source, original destination, sniffed protocol, and resolved targets"
)]
pub(crate) async fn select(
    router: &dyn TunFlowRouter,
    source: Option<SocketAddr>,
    destination: SocketAddr,
    target: &Target,
    dial: &mut Target,
    real_ip: Option<IpAddr>,
    protocol: Option<&str>,
    resolver: &dyn DnsResolver,
) -> Option<String> {
    select_flow(
        router,
        source,
        None,
        destination,
        target,
        dial,
        real_ip,
        protocol,
        resolver,
    )
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "flow routing preserves source, listener, original destination, sniffed protocol, and targets"
)]
async fn select_flow(
    router: &dyn TunFlowRouter,
    source: Option<SocketAddr>,
    listener: Option<SocketAddr>,
    destination: SocketAddr,
    target: &Target,
    dial: &mut Target,
    real_ip: Option<IpAddr>,
    protocol: Option<&str>,
    resolver: &dyn DnsResolver,
) -> Option<String> {
    let domain = match &target.addr {
        TargetAddr::Domain(domain) => Some(domain.as_str()),
        TargetAddr::Ip(_) => None,
    };
    let ip = match dial.addr {
        TargetAddr::Ip(ip) => Some(ip),
        TargetAddr::Domain(_) => real_ip,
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
        match router.route_with_protocol(input, protocol).await {
            TunRouteAction::Outbound(tag) => Some(tag),
            TunRouteAction::Resolve if input.ip.is_none() => {
                let ip = resolver
                    .resolve(input.domain?, target.port)
                    .await
                    .ok()?
                    .ip();
                input.ip = Some(ip);
                match router.route_with_protocol(input, protocol).await {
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

fn listener_destination_addr(
    target: &Target,
    dial: &Target,
    real_ip: Option<IpAddr>,
) -> SocketAddr {
    let address = real_ip
        .or_else(|| match dial.addr {
            TargetAddr::Ip(ip) => Some(ip),
            TargetAddr::Domain(_) => None,
        })
        .or_else(|| match target.addr {
            TargetAddr::Ip(ip) => Some(ip),
            TargetAddr::Domain(_) => None,
        })
        .unwrap_or_else(|| std::net::Ipv4Addr::UNSPECIFIED.into());
    SocketAddr::new(address, target.port)
}

/// Match the TCP owner by the loopback socket pair while evaluating policy on the requested target.
pub(crate) async fn select_listener(
    router: &crate::OutboundRouter,
    route: &xray_config::RouteContext<'_>,
    target: &Target,
    dial: &mut Target,
    real_ip: Option<IpAddr>,
    dns: &crate::dns::RuntimeDnsResolvers,
) -> Result<crate::outbound::SelectedTcpSessionOutbound, crate::CoreError> {
    let Some(policy) = &dns.listener_policy else {
        return router
            .select_tcp_session_outbound_with_tag_and_resolver(
                route,
                target,
                dial,
                true,
                dns.destination.as_ref(),
            )
            .await;
    };
    let destination = listener_destination_addr(target, dial, real_ip);
    let tag = select_flow(
        policy.as_ref(),
        route.source,
        route.local,
        destination,
        target,
        dial,
        real_ip,
        route.protocol,
        dns.destination.as_ref(),
    )
    .await
    .ok_or(crate::CoreError::UnsupportedOutboundNetwork)?;
    router.tun_tcp_outbound(&tag)
}

/// Evaluate listener policy for UDP sessions (such as SOCKS5 UDP ASSOCIATE) when attached.
pub(crate) async fn select_udp_listener(
    router: &crate::OutboundRouter,
    route: &xray_config::RouteContext<'_>,
    target: &Target,
    dial: &mut Target,
    real_ip: Option<IpAddr>,
    dns: &crate::dns::RuntimeDnsResolvers,
) -> Result<crate::outbound::SelectedUdpSessionOutbound, crate::CoreError> {
    let Some(policy) = &dns.listener_policy else {
        return router
            .select_udp_session_outbound_with_tag_and_resolver(
                route,
                target,
                dial,
                true,
                dns.destination.as_ref(),
            )
            .await;
    };
    let destination = listener_destination_addr(target, dial, real_ip);
    let tag = select_flow(
        policy.as_ref(),
        route.source,
        route.local,
        destination,
        target,
        dial,
        real_ip,
        route.protocol,
        dns.destination.as_ref(),
    )
    .await
    .ok_or(crate::CoreError::UnsupportedOutboundNetwork)?;
    router.tun_udp_outbound(&tag)
}
