use std::{io, path::Path};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{Proxy, invalid, parse, read_file};

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct Node {
    server: String,
    port: u16,
    uuid: String,
    network: Option<String>,
    flow: Option<String>,
    encryption: Option<String>,
    tls: Option<bool>,
    servername: Option<String>,
    alpn: Option<Vec<String>>,
    client_fingerprint: Option<String>,
    reality_opts: Option<Reality>,
    xhttp_opts: Option<Xhttp>,
    skip_cert_verify: Option<bool>,
    #[serde(rename = "udp")]
    _udp: Option<bool>,
    #[serde(rename = "packet-encoding")]
    _packet_encoding: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct Reality {
    public_key: String,
    short_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct Xhttp {
    path: String,
    host: Option<String>,
    mode: Option<String>,
    headers: Option<std::collections::BTreeMap<String, String>>,
    no_grpc_header: Option<bool>,
    x_padding_bytes: Option<IntegerRange>,
    reuse_settings: Option<XhttpReuse>,
}

#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum IntegerRange {
    Number(i32),
    Text(String),
}

#[derive(Deserialize, Serialize)]
#[serde(
    deny_unknown_fields,
    rename_all(serialize = "camelCase", deserialize = "kebab-case")
)]
struct XhttpReuse {
    #[serde(skip_serializing_if = "Option::is_none")]
    max_concurrency: Option<IntegerRange>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_connections: Option<IntegerRange>,
    #[serde(skip_serializing_if = "Option::is_none")]
    c_max_reuse_times: Option<IntegerRange>,
    #[serde(skip_serializing_if = "Option::is_none")]
    h_max_request_times: Option<IntegerRange>,
    #[serde(skip_serializing_if = "Option::is_none")]
    h_max_reusable_secs: Option<IntegerRange>,
    #[serde(skip_serializing_if = "Option::is_none")]
    h_keep_alive_period: Option<i64>,
}

/// Transport candidates in subscription order, independent of tunnel policy.
pub fn browser_vless_candidates(path: &Path) -> io::Result<(Vec<Value>, usize)> {
    let profile = parse(&read_file(path)?)?;
    let mut candidates = Vec::new();
    let mut skipped = 0;
    for proxy in profile.proxies.into_iter().flatten() {
        match (proxy.kind == "vless" && candidates.len() < 12)
            .then(|| outbound_from_proxy(proxy).ok())
            .flatten()
        {
            Some(outbound) => candidates.push(outbound),
            None => skipped += 1,
        }
    }
    Ok((candidates, skipped))
}

/// Translates one inline Mihomo VLESS node for an explicit TCP diagnostic.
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
        .filter(|proxy| proxy.kind == "vless")
        .ok_or_else(|| invalid("selected inline VLESS node was not found"))?;
    if matching.next().is_some() {
        return Err(invalid("selected node name is ambiguous"));
    }
    outbound_from_proxy(proxy)
}

pub(super) fn outbound_from_proxy(proxy: Proxy) -> io::Result<Value> {
    let node: Node = serde_json::from_value(Value::Object(proxy.config))
        .map_err(|_| invalid("selected VLESS node has invalid or unsupported fields"))?;
    if node.server.is_empty() || node.port == 0 || node.uuid.is_empty() {
        return Err(invalid("selected VLESS node has incomplete settings"));
    }
    if node.skip_cert_verify == Some(true) {
        return Err(invalid(
            "selected VLESS node disables certificate verification",
        ));
    }

    let mut stream = match (node.network.as_deref().unwrap_or("tcp"), node.xhttp_opts) {
        ("tcp", None) => json!({"network": "raw"}),
        ("xhttp", Some(xhttp)) if xhttp.path.starts_with('/') => {
            let mut options = json!({"path": xhttp.path});
            if let Some(mode) = xhttp.mode {
                options["mode"] = json!(mode);
            }
            if let Some(host) = xhttp.host {
                options["host"] = json!(host);
            }
            if let Some(headers) = xhttp.headers {
                options["headers"] = json!(headers);
            }
            if let Some(no_grpc_header) = xhttp.no_grpc_header {
                options["noGRPCHeader"] = json!(no_grpc_header);
            }
            if let Some(padding) = xhttp.x_padding_bytes {
                options["xPaddingBytes"] = json!(padding);
            }
            if let Some(reuse) = xhttp.reuse_settings {
                options["xmux"] = json!(reuse);
            }
            json!({"network": "xhttp", "xhttpSettings": options})
        }
        _ => {
            return Err(invalid(
                "unsupported VLESS carrier or missing XHTTP settings",
            ));
        }
    };
    if let Some(reality) = node.reality_opts {
        // Xray's client REALITY settings have no ALPN override.
        if node.alpn.is_some() {
            return Err(invalid("REALITY with an explicit ALPN is unsupported"));
        }
        let server_name = node
            .servername
            .filter(|value| !value.is_empty())
            .ok_or_else(|| invalid("REALITY requires a server name"))?;
        let fingerprint = node
            .client_fingerprint
            .filter(|value| !value.is_empty())
            .ok_or_else(|| invalid("REALITY requires a client fingerprint"))?;
        stream["security"] = json!("reality");
        stream["realitySettings"] = json!({
            "publicKey": reality.public_key,
            "shortId": reality.short_id.unwrap_or_default(),
            "serverName": server_name,
            "fingerprint": fingerprint,
        });
    } else if node.tls.unwrap_or_default() {
        let mut tls = json!({"serverName": node.servername.unwrap_or_else(|| node.server.clone())});
        if let Some(alpn) = node.alpn {
            tls["alpn"] = json!(alpn);
        }
        if let Some(fingerprint) = node.client_fingerprint {
            tls["fingerprint"] = json!(fingerprint);
        }
        stream["security"] = json!("tls");
        stream["tlsSettings"] = tls;
    } else {
        if node.client_fingerprint.is_some() || node.servername.is_some() || node.alpn.is_some() {
            return Err(invalid("VLESS node specifies TLS options without TLS"));
        }
        stream["security"] = json!("none");
    }

    Ok(json!({
        "protocol": "vless",
        "settings": {
            "address": node.server,
            "port": node.port,
            "id": node.uuid,
            "flow": node.flow.unwrap_or_default(),
            "encryption": node.encryption.filter(|value| !value.is_empty()).unwrap_or_else(|| "none".into()),
        },
        "streamSettings": stream
    }))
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
    }

    #[test]
    fn refuses_unsupported_options_without_echoing_credentials() {
        let source = [PROFILE, b"    dialer-proxy: private-value\n"].concat();
        let error = vless_tcp_outbound(&source, "node").unwrap_err().to_string();
        assert_eq!(
            error,
            "selected VLESS node has invalid or unsupported fields"
        );
    }
}
