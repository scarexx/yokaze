use std::{io, path::Path, time::Duration};

use serde_json::{Value, json};
use xray_core_rs::{Core, OutboundProbeOutcome, StartupProbeOptions};

const INBOUND: &str = "yokaze-browser";

fn build(outbound: &Value) -> io::Result<Core> {
    let parsed = xray_config::parse_xray_json(
        &json!({"inbounds": [{"tag": INBOUND, "protocol": "http", "listen": "127.0.0.1", "port": 0}], "outbounds": [outbound]}).to_string(),
    )
    .map_err(|_| io::Error::other("browser transport settings were rejected"))?;
    if !parsed.diagnostics.is_empty() {
        return Err(io::Error::other(
            "browser transport settings are unsupported",
        ));
    }
    Core::new(parsed.config).map_err(|_| io::Error::other("could not configure browser transport"))
}

pub async fn run(profile: &Path) -> io::Result<()> {
    let (candidates, skipped) = vpn_subscription::browser_vless_candidates(profile)?;
    println!("BROWSER_CANDIDATES {}", candidates.len());
    println!("BROWSER_NODES_SKIPPED {skipped}");
    let mut selected = None;
    for (index, outbound) in candidates.iter().enumerate() {
        let Ok(mut probe) = build(outbound) else {
            println!("BROWSER_NODE {} unsupported", index + 1);
            continue;
        };
        if probe.start().await.is_err() {
            println!("BROWSER_NODE {} configuration_error", index + 1);
            continue;
        }
        let result = probe
            .probe_outbound_url(StartupProbeOptions {
                url: "https://example.com/".into(),
                timeout: Duration::from_secs(8),
                outbound_tag: None,
            })
            .await;
        match result {
            Ok(OutboundProbeOutcome::Reachable { delay }) => {
                println!(
                    "BROWSER_NODE {} reachable {}ms",
                    index + 1,
                    delay.as_millis()
                );
                selected = Some(probe);
                break;
            }
            Ok(OutboundProbeOutcome::Failed(kind)) => {
                println!("BROWSER_NODE {} {kind:?}", index + 1)
            }
            Err(_) => println!("BROWSER_NODE {} probe_error", index + 1),
        }
        probe
            .stop()
            .await
            .map_err(|_| io::Error::other("could not stop transport probe"))?;
    }
    let mut core =
        selected.ok_or_else(|| io::Error::other("no VLESS node passed the HTTPS check"))?;
    let addr = core
        .inbound_addr(Some(INBOUND))
        .ok_or_else(|| io::Error::other("missing browser proxy address"))?;
    println!("BROWSER_PROXY_READY {addr}");
    tokio::task::spawn_blocking(|| std::io::stdin().read_line(&mut String::new()))
        .await
        .map_err(io::Error::other)??;
    core.stop()
        .await
        .map_err(|_| io::Error::other("could not stop browser proxy"))
}
