use std::{io, path::Path};

use serde_json::Value;

use crate::{
    Proxy, invalid,
    outbound::{ProxyTarget, compile_proxy},
    parse, read_file,
};

/// Transport candidates in subscription order, independent of tunnel policy.
pub fn browser_vless_candidates(path: &Path) -> io::Result<(Vec<Value>, usize)> {
    let profile = parse(&read_file(path)?)?;
    let mut candidates = Vec::new();
    let mut skipped = 0;
    for proxy in profile.proxies.into_iter().flatten() {
        if candidates.len() < 32
            && let Ok(ProxyTarget::Xray(outbound)) = compile_proxy(proxy)
        {
            candidates.push(outbound);
        } else {
            skipped += 1;
        }
    }
    Ok((candidates, skipped))
}

/// Translates one inline Mihomo proxy node for an explicit TCP diagnostic.
/// The returned JSON contains credentials and is for the in-process transport.
pub fn vless_tcp_outbound_file(path: &Path, name: &str) -> io::Result<Value> {
    vless_tcp_outbound(&read_file(path)?, name)
}

fn vless_tcp_outbound(bytes: &[u8], name: &str) -> io::Result<Value> {
    let mut matching = parse(bytes)?
        .proxies
        .unwrap_or_default()
        .into_iter()
        .filter(|proxy| proxy.name == name);
    let proxy = matching
        .next()
        .ok_or_else(|| invalid("selected inline VLESS node was not found"))?;
    if matching.next().is_some() {
        return Err(invalid("selected node name is ambiguous"));
    }
    outbound_from_proxy(proxy)
}

pub(super) fn outbound_from_proxy(proxy: Proxy) -> io::Result<Value> {
    match compile_proxy(proxy)? {
        ProxyTarget::Xray(outbound) => Ok(outbound),
        _ => Err(invalid("selected inline VLESS node was not found")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROFILE: &[u8] = br#"
proxies:
  - name: node
    type: vless
    server: node.example
    port: 443
    uuid: fixture-user
    network: xhttp
    tls: true
    servername: cover.example
    client-fingerprint: chrome
    reality-opts: {public-key: fixture-key, short-id: "0123"}
    xhttp-opts:
      path: /data
      host: cover.example
      mode: packet-up
      no-grpc-header: true
      x-padding-bytes: '100-1000'
      reuse-settings: {max-concurrency: '8-16', h-max-request-times: 512}
    udp: true
    packet-encoding: xudp
"#;

    #[test]
    fn preserves_selected_tcp_carrier_and_reality_fields() {
        let outbound = vless_tcp_outbound(PROFILE, "node").unwrap();
        let stream = &outbound["streamSettings"];
        assert_eq!(stream["security"], "reality");
        assert_eq!(stream["realitySettings"]["shortId"], "0123");
        assert_eq!(stream["realitySettings"]["serverName"], "cover.example");
        assert_eq!(stream["xhttpSettings"]["path"], "/data");
        assert_eq!(stream["xhttpSettings"]["mode"], "packet-up");
        assert_eq!(stream["xhttpSettings"]["noGRPCHeader"], true);
        assert_eq!(stream["xhttpSettings"]["xPaddingBytes"], "100-1000");
        assert_eq!(stream["xhttpSettings"]["xmux"]["maxConcurrency"], "8-16");
        assert_eq!(stream["xhttpSettings"]["xmux"]["hMaxRequestTimes"], 512);
        assert_eq!(stream["xhttpSettings"]["xmux"]["hKeepAlivePeriod"], 25);
    }

    #[test]
    fn refuses_unsupported_options_without_echoing_credentials() {
        let source = [PROFILE, b"    unknown-secret-opt: private-value\n"].concat();
        let error = vless_tcp_outbound(&source, "node").unwrap_err().to_string();
        assert_eq!(
            error,
            "selected VLESS node has invalid or unsupported fields"
        );
        assert!(!error.contains("private-value"));
        assert!(!error.contains("fixture-user"));
    }

    #[test]
    fn compiles_dialer_proxy_to_stream_sockopt_and_rejects_cycles() {
        // REALITY outbounds support transport-layer chaining through dialer-proxy alongside finalmask.
        let chained_reality = [
            PROFILE,
            b"    dialer-proxy: entry-hop\n    finalmask:\n      tcp:\n        - type: sudoku\n          settings:\n            password: fixture-sudoku\n",
        ]
        .concat();
        let reality_out = vless_tcp_outbound(&chained_reality, "node").unwrap();
        assert_eq!(reality_out["streamSettings"]["security"], "reality");
        assert_eq!(
            reality_out["streamSettings"]["sockopt"]["dialerProxy"],
            "entry-hop"
        );
        assert_eq!(
            reality_out["streamSettings"]["finalmask"]["tcp"][0]["type"],
            "sudoku"
        );

        let self_ref = [PROFILE, b"    dialer-proxy: node\n"].concat();
        assert_eq!(
            vless_tcp_outbound(&self_ref, "node")
                .unwrap_err()
                .to_string(),
            "dialer-proxy cannot reference itself"
        );

        let valid_chain = br#"
proxies:
  - name: entry
    type: socks5
    server: entry.example
    port: 1080
    udp: true
  - name: exit
    type: vless
    server: exit.example
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: exit.example
    dialer-proxy: entry
  - name: reality-exit
    type: vless
    server: reality.example
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: cover.example
    client-fingerprint: chrome
    reality-opts: {public-key: fixture-key, short-id: "0123"}
    udp: true
    packet-encoding: xudp
    dialer-proxy: entry
proxy-groups:
  - name: Auto
    type: select
    proxies: [reality-exit, exit, entry]
rules:
  - MATCH,Auto
"#;
        let compiled = crate::groups::RoutingSource::from_bytes(valid_chain)
            .unwrap()
            .compiled_outbounds()
            .unwrap();
        assert_eq!(
            compiled.dialer_proxies.get("exit").map(String::as_str),
            Some("entry")
        );
        assert_eq!(
            compiled.xray_nodes["exit"]["streamSettings"]["sockopt"]["dialerProxy"],
            "entry"
        );
        assert_eq!(
            compiled
                .dialer_proxies
                .get("reality-exit")
                .map(String::as_str),
            Some("entry")
        );
        assert_eq!(
            compiled.xray_nodes["reality-exit"]["streamSettings"]["security"],
            "reality"
        );
        assert_eq!(
            compiled.xray_nodes["reality-exit"]["streamSettings"]["sockopt"]["dialerProxy"],
            "entry"
        );

        let cyclic_chain = br#"
proxies:
  - name: hop-a
    type: socks5
    server: a.example
    port: 1080
    dialer-proxy: hop-b
  - name: hop-b
    type: vless
    server: b.example
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: cover.example
    client-fingerprint: chrome
    reality-opts: {public-key: fixture-key, short-id: "0123"}
    dialer-proxy: hop-a
rules:
  - MATCH,hop-b
"#;
        let err = crate::groups::RoutingSource::from_bytes(cyclic_chain)
            .unwrap()
            .compiled_outbounds()
            .err()
            .expect("expected cycle error")
            .to_string();
        assert!(err.contains("cycle"), "unexpected error: {err}");
    }

    #[test]
    fn compiles_trojan_ws_hoisting_host_header_and_xhttp_get_header_mode() {
        let yaml = br#"
proxies:
  - name: backup
    type: trojan
    server: node.example
    port: 8443
    password: fixture-password
    network: ws
    tls: true
    sni: node.example
    alpn: [http/1.1]
    client-fingerprint: firefox
    ws-opts:
      path: /api/live
      headers:
        Host: node.example
        X-Custom: val
  - name: cdn
    type: vless
    server: cdn.example
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    encryption: mlkem768x25519plus.random.0rtt.fixture
    network: xhttp
    tls: true
    servername: cover.example
    alpn: [h2]
    client-fingerprint: chrome
    xhttp-opts:
      path: /chunk
      host: cdn.example
      mode: packet-up
      no-grpc-header: true
      x-padding-bytes: '100-300'
      uplink-http-method: GET
      uplink-data-placement: header
      uplink-chunk-size: 8000
      sc-max-each-post-bytes: 8000
      sc-min-posts-interval-ms: 20
"#;
        let trojan = vless_tcp_outbound(yaml, "backup").unwrap();
        assert_eq!(trojan["protocol"], "trojan");
        assert_eq!(trojan["streamSettings"]["network"], "ws");
        assert_eq!(
            trojan["streamSettings"]["wsSettings"]["host"],
            "node.example"
        );
        assert_eq!(trojan["streamSettings"]["wsSettings"]["path"], "/api/live");
        assert!(
            trojan["streamSettings"]["wsSettings"]["headers"]
                .get("Host")
                .is_none()
        );
        assert_eq!(
            trojan["streamSettings"]["wsSettings"]["headers"]["X-Custom"],
            "val"
        );
        assert_eq!(
            trojan["streamSettings"]["tlsSettings"]["serverName"],
            "node.example"
        );

        let cdn = vless_tcp_outbound(yaml, "cdn").unwrap();
        assert_eq!(cdn["protocol"], "vless");
        assert_eq!(
            cdn["settings"]["encryption"],
            "mlkem768x25519plus.random.0rtt.fixture"
        );
        assert_eq!(
            cdn["streamSettings"]["xhttpSettings"]["uplinkHTTPMethod"],
            "GET"
        );
        assert_eq!(
            cdn["streamSettings"]["xhttpSettings"]["uplinkDataPlacement"],
            "header"
        );
        assert_eq!(
            cdn["streamSettings"]["xhttpSettings"]["uplinkChunkSize"],
            8000
        );
        assert_eq!(
            cdn["streamSettings"]["xhttpSettings"]["scMaxEachPostBytes"],
            8000
        );
        assert_eq!(
            cdn["streamSettings"]["xhttpSettings"]["scMinPostsIntervalMs"],
            20
        );
    }
}
