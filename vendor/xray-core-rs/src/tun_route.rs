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
