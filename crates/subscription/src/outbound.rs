use std::{collections::BTreeMap, io};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::{Proxy, awg, invalid};

pub enum ProxyTarget {
    Xray(Value),
    Awg(awg::Standalone),
    Direct,
    Reject,
    Dns,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub(crate) enum IntegerRange {
    Number(i32),
    Text(String),
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct Reality {
    public_key: String,
    short_id: Option<String>,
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

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct XhttpOpts {
    path: Option<String>,
    host: Option<String>,
    mode: Option<String>,
    headers: Option<BTreeMap<String, String>>,
    no_grpc_header: Option<bool>,
    no_sse_header: Option<bool>,
    x_padding_bytes: Option<IntegerRange>,
    x_padding_obfs_mode: Option<bool>,
    x_padding_key: Option<String>,
    x_padding_header: Option<String>,
    x_padding_placement: Option<String>,
    x_padding_method: Option<String>,
    uplink_http_method: Option<String>,
    uplink_data_placement: Option<String>,
    uplink_data_key: Option<String>,
    uplink_chunk_size: Option<IntegerRange>,
    session_id_placement: Option<String>,
    session_id_key: Option<String>,
    session_id_table: Option<String>,
    session_id_length: Option<IntegerRange>,
    seq_placement: Option<String>,
    seq_key: Option<String>,
    sc_max_each_post_bytes: Option<IntegerRange>,
    sc_min_posts_interval_ms: Option<IntegerRange>,
    sc_max_buffered_posts: Option<i64>,
    sc_stream_up_server_secs: Option<IntegerRange>,
    server_max_header_bytes: Option<i32>,
    reuse_settings: Option<XhttpReuse>,
    xmux: Option<XhttpReuse>,
    download_settings: Option<Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct WsOpts {
    path: Option<String>,
    host: Option<String>,
    headers: Option<BTreeMap<String, String>>,
    max_early_data: Option<u32>,
    #[serde(rename = "early-data-header-name")]
    _early_data_header_name: Option<String>,
    v2ray_http_upgrade: Option<bool>,
    #[serde(rename = "v2ray-http-upgrade-fast-open")]
    _v2ray_http_upgrade_fast_open: Option<bool>,
    heartbeat_period: Option<u32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct GrpcOpts {
    grpc_service_name: Option<String>,
    service_name: Option<String>,
    authority: Option<String>,
    multi_mode: Option<bool>,
    user_agent: Option<String>,
    idle_timeout: Option<i32>,
    health_check_timeout: Option<i32>,
    permit_without_stream: Option<bool>,
    initial_windows_size: Option<i32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct HttpUpgradeOpts {
    path: Option<String>,
    host: Option<String>,
    headers: Option<BTreeMap<String, String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct BrutalOpts {
    #[serde(rename = "enabled")]
    _enabled: Option<bool>,
    #[serde(rename = "up")]
    _up: Option<Value>,
    #[serde(rename = "down")]
    _down: Option<Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct SmuxOpts {
    enabled: Option<bool>,
    protocol: Option<String>,
    max_connections: Option<u16>,
    min_streams: Option<u16>,
    max_streams: Option<u16>,
    #[serde(rename = "padding")]
    _padding: Option<bool>,
    #[serde(rename = "statistic")]
    _statistic: Option<bool>,
    #[serde(rename = "only-tcp")]
    _only_tcp: Option<bool>,
    #[serde(rename = "brutal-opts")]
    _brutal_opts: Option<BrutalOpts>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct TlsFragmentOpts {
    enabled: Option<bool>,
    packets: Option<String>,
    length: Option<IntegerRange>,
    #[serde(alias = "delay")]
    interval: Option<IntegerRange>,
    max_split: Option<IntegerRange>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct MihomoXhttpDownloadOpts {
    #[serde(alias = "address")]
    server: String,
    port: u16,
    tls: Option<bool>,
    servername: Option<String>,
    sni: Option<String>,
    alpn: Option<Vec<String>>,
    client_fingerprint: Option<String>,
    reality_opts: Option<Reality>,
    skip_cert_verify: Option<bool>,
    xhttp_opts: Option<Box<XhttpOpts>>,
    path: Option<String>,
    host: Option<String>,
    mode: Option<String>,
    headers: Option<BTreeMap<String, String>>,
    no_grpc_header: Option<bool>,
    no_sse_header: Option<bool>,
    x_padding_bytes: Option<IntegerRange>,
    x_padding_obfs_mode: Option<bool>,
    x_padding_key: Option<String>,
    x_padding_header: Option<String>,
    x_padding_placement: Option<String>,
    x_padding_method: Option<String>,
    uplink_http_method: Option<String>,
    uplink_data_placement: Option<String>,
    uplink_data_key: Option<String>,
    uplink_chunk_size: Option<IntegerRange>,
    session_id_placement: Option<String>,
    session_id_key: Option<String>,
    session_id_table: Option<String>,
    session_id_length: Option<IntegerRange>,
    seq_placement: Option<String>,
    seq_key: Option<String>,
    sc_max_each_post_bytes: Option<IntegerRange>,
    sc_min_posts_interval_ms: Option<IntegerRange>,
    sc_max_buffered_posts: Option<i64>,
    sc_stream_up_server_secs: Option<IntegerRange>,
    server_max_header_bytes: Option<i32>,
    reuse_settings: Option<XhttpReuse>,
    xmux: Option<XhttpReuse>,
    download_settings: Option<Value>,
    finalmask: Option<Value>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct VlessNode {
    server: String,
    port: u16,
    uuid: String,
    network: Option<String>,
    flow: Option<String>,
    encryption: Option<String>,
    tls: Option<bool>,
    servername: Option<String>,
    sni: Option<String>,
    alpn: Option<Vec<String>>,
    client_fingerprint: Option<String>,
    reality_opts: Option<Reality>,
    xhttp_opts: Option<XhttpOpts>,
    ws_opts: Option<WsOpts>,
    grpc_opts: Option<GrpcOpts>,
    httpupgrade_opts: Option<HttpUpgradeOpts>,
    skip_cert_verify: Option<bool>,
    #[serde(alias = "detour")]
    dialer_proxy: Option<String>,
    smux: Option<SmuxOpts>,
    #[serde(alias = "fragment")]
    tls_fragment: Option<TlsFragmentOpts>,
    finalmask: Option<Value>,
    #[serde(rename = "udp")]
    _udp: Option<bool>,
    #[serde(rename = "packet-encoding")]
    _packet_encoding: Option<String>,
    #[serde(rename = "tfo")]
    _tfo: Option<bool>,
    #[serde(rename = "mptcp")]
    _mptcp: Option<bool>,
    #[serde(rename = "ip-version")]
    _ip_version: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct TrojanNode {
    server: String,
    port: u16,
    password: String,
    network: Option<String>,
    tls: Option<bool>,
    servername: Option<String>,
    sni: Option<String>,
    alpn: Option<Vec<String>>,
    client_fingerprint: Option<String>,
    reality_opts: Option<Reality>,
    xhttp_opts: Option<XhttpOpts>,
    ws_opts: Option<WsOpts>,
    grpc_opts: Option<GrpcOpts>,
    httpupgrade_opts: Option<HttpUpgradeOpts>,
    skip_cert_verify: Option<bool>,
    #[serde(alias = "detour")]
    dialer_proxy: Option<String>,
    smux: Option<SmuxOpts>,
    #[serde(alias = "fragment")]
    tls_fragment: Option<TlsFragmentOpts>,
    finalmask: Option<Value>,
    #[serde(rename = "udp")]
    _udp: Option<bool>,
    #[serde(rename = "tfo")]
    _tfo: Option<bool>,
    #[serde(rename = "mptcp")]
    _mptcp: Option<bool>,
    #[serde(rename = "ip-version")]
    _ip_version: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct VmessNode {
    server: String,
    port: u16,
    uuid: String,
    #[serde(alias = "alterId")]
    alter_id: Option<u32>,
    cipher: Option<String>,
    network: Option<String>,
    tls: Option<bool>,
    servername: Option<String>,
    sni: Option<String>,
    alpn: Option<Vec<String>>,
    client_fingerprint: Option<String>,
    xhttp_opts: Option<XhttpOpts>,
    ws_opts: Option<WsOpts>,
    grpc_opts: Option<GrpcOpts>,
    httpupgrade_opts: Option<HttpUpgradeOpts>,
    skip_cert_verify: Option<bool>,
    authenticated_length: Option<bool>,
    #[serde(alias = "detour")]
    dialer_proxy: Option<String>,
    smux: Option<SmuxOpts>,
    #[serde(alias = "fragment")]
    tls_fragment: Option<TlsFragmentOpts>,
    finalmask: Option<Value>,
    #[serde(rename = "global-padding")]
    _global_padding: Option<bool>,
    #[serde(rename = "udp")]
    _udp: Option<bool>,
    #[serde(rename = "packet-encoding")]
    _packet_encoding: Option<String>,
    #[serde(rename = "tfo")]
    _tfo: Option<bool>,
    #[serde(rename = "mptcp")]
    _mptcp: Option<bool>,
    #[serde(rename = "ip-version")]
    _ip_version: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct ShadowsocksNode {
    server: String,
    port: u16,
    cipher: String,
    password: String,
    plugin: Option<String>,
    #[serde(alias = "detour")]
    dialer_proxy: Option<String>,
    smux: Option<SmuxOpts>,
    #[serde(alias = "fragment")]
    tls_fragment: Option<TlsFragmentOpts>,
    finalmask: Option<Value>,
    #[serde(rename = "udp")]
    _udp: Option<bool>,
    #[serde(rename = "udp-over-tcp")]
    _udp_over_tcp: Option<bool>,
    #[serde(rename = "udp-over-tcp-version")]
    _udp_over_tcp_version: Option<u8>,
    #[serde(rename = "tfo")]
    _tfo: Option<bool>,
    #[serde(rename = "mptcp")]
    _mptcp: Option<bool>,
    #[serde(rename = "ip-version")]
    _ip_version: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct Hysteria2Node {
    server: String,
    port: Option<u16>,
    ports: Option<String>,
    hop_interval: Option<u64>,
    password: String,
    sni: Option<String>,
    servername: Option<String>,
    alpn: Option<Vec<String>>,
    obfs: Option<String>,
    obfs_password: Option<String>,
    skip_cert_verify: Option<bool>,
    #[serde(alias = "detour")]
    dialer_proxy: Option<String>,
    finalmask: Option<Value>,
    #[serde(rename = "up")]
    _up: Option<Value>,
    #[serde(rename = "down")]
    _down: Option<Value>,
    #[serde(rename = "fingerprint")]
    _fingerprint: Option<String>,
    #[serde(rename = "udp")]
    _udp: Option<bool>,
    #[serde(rename = "tfo")]
    _tfo: Option<bool>,
    #[serde(rename = "mptcp")]
    _mptcp: Option<bool>,
    #[serde(rename = "ip-version")]
    _ip_version: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct WireguardNode {
    server: String,
    port: Option<u16>,
    ports: Option<String>,
    hop_interval: Option<u64>,
    private_key: String,
    public_key: String,
    pre_shared_key: Option<String>,
    ip: Option<String>,
    ipv6: Option<String>,
    allowed_ips: Option<Vec<String>>,
    persistent_keepalive: Option<u16>,
    mtu: Option<u16>,
    dns: Option<Vec<String>>,
    #[serde(alias = "detour")]
    dialer_proxy: Option<String>,
    finalmask: Option<Value>,
    #[serde(rename = "remote-dns-resolve")]
    _remote_dns_resolve: Option<bool>,
    #[serde(rename = "udp")]
    _udp: Option<bool>,
    #[serde(rename = "tfo")]
    _tfo: Option<bool>,
    #[serde(rename = "mptcp")]
    _mptcp: Option<bool>,
    #[serde(rename = "ip-version")]
    _ip_version: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct Socks5Node {
    server: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
    tls: Option<bool>,
    servername: Option<String>,
    sni: Option<String>,
    alpn: Option<Vec<String>>,
    client_fingerprint: Option<String>,
    skip_cert_verify: Option<bool>,
    #[serde(alias = "detour")]
    dialer_proxy: Option<String>,
    smux: Option<SmuxOpts>,
    #[serde(alias = "fragment")]
    tls_fragment: Option<TlsFragmentOpts>,
    finalmask: Option<Value>,
    #[serde(rename = "udp")]
    _udp: Option<bool>,
    #[serde(rename = "tfo")]
    _tfo: Option<bool>,
    #[serde(rename = "mptcp")]
    _mptcp: Option<bool>,
    #[serde(rename = "ip-version")]
    _ip_version: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct HttpNode {
    server: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
    tls: Option<bool>,
    servername: Option<String>,
    sni: Option<String>,
    alpn: Option<Vec<String>>,
    client_fingerprint: Option<String>,
    headers: Option<BTreeMap<String, String>>,
    skip_cert_verify: Option<bool>,
    #[serde(alias = "detour")]
    dialer_proxy: Option<String>,
    smux: Option<SmuxOpts>,
    #[serde(alias = "fragment")]
    tls_fragment: Option<TlsFragmentOpts>,
    finalmask: Option<Value>,
    #[serde(rename = "tfo")]
    _tfo: Option<bool>,
    #[serde(rename = "mptcp")]
    _mptcp: Option<bool>,
    #[serde(rename = "ip-version")]
    _ip_version: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct DirectNode {
    #[serde(rename = "udp")]
    _udp: Option<bool>,
    #[serde(rename = "tfo")]
    _tfo: Option<bool>,
    #[serde(rename = "mptcp")]
    _mptcp: Option<bool>,
    #[serde(rename = "ip-version")]
    _ip_version: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct EmptyNode {}

pub(crate) fn is_supported_kind(kind: &str) -> bool {
    matches!(
        kind,
        "vless"
            | "trojan"
            | "vmess"
            | "ss"
            | "hysteria2"
            | "wireguard"
            | "socks5"
            | "http"
            | "direct"
            | "reject"
            | "reject-drop"
            | "dns"
    )
}

pub(crate) fn validate_dialer_proxy(
    node_name: &str,
    raw: Option<String>,
) -> io::Result<Option<String>> {
    let Some(target) = raw else {
        return Ok(None);
    };
    if target.trim().is_empty() || target.len() > 256 || target.chars().any(char::is_control) {
        return Err(invalid("invalid dialer-proxy target"));
    }
    if target == node_name || target.trim() == node_name {
        return Err(invalid("dialer-proxy cannot reference itself"));
    }
    Ok(Some(target))
}

pub(crate) fn extract_raw_dialer_proxy(proxy: &Proxy) -> io::Result<Option<String>> {
    let value = proxy
        .config
        .get("dialer-proxy")
        .or_else(|| proxy.config.get("detour"));
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => validate_dialer_proxy(&proxy.name, Some(s.clone())),
        Some(_) => Err(invalid("invalid dialer-proxy target")),
    }
}

fn apply_dialer_proxy(outbound: &mut Value, dialer_proxy: Option<String>) -> io::Result<()> {
    let Some(target) = dialer_proxy else {
        return Ok(());
    };
    let protocol = outbound
        .get("protocol")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if matches!(protocol, "hysteria" | "wireguard") {
        return Err(invalid(
            "dialer-proxy chaining is unsupported for Hysteria2 and WireGuard outbounds",
        ));
    }
    let obj = outbound.as_object_mut().expect("outbound JSON object");
    let stream = obj
        .entry("streamSettings")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .expect("streamSettings JSON object");
    let sockopt = stream
        .entry("sockopt")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .expect("sockopt JSON object");
    sockopt.insert("dialerProxy".into(), json!(target));
    Ok(())
}

pub(crate) fn parse_port_ranges(spec: &str) -> io::Result<(String, u16)> {
    let bad = || invalid("invalid port-hopping range");
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 || trimmed.chars().any(char::is_control) {
        return Err(bad());
    }
    let mut parts = Vec::new();
    let mut first_port = None;
    let mut total_ports = 0u64;
    for seg in trimmed.split(',') {
        let seg = seg.trim();
        if seg.is_empty() {
            return Err(bad());
        }
        if let Some((left, right)) = seg.split_once('-').or_else(|| seg.split_once(':')) {
            let start: u16 = left.trim().parse().map_err(|_| bad())?;
            let end: u16 = right.trim().parse().map_err(|_| bad())?;
            if start == 0 || end == 0 || start > end {
                return Err(bad());
            }
            if first_port.is_none() {
                first_port = Some(start);
            }
            total_ports = total_ports.saturating_add(u64::from(end - start) + 1);
            if start == end {
                parts.push(start.to_string());
            } else {
                parts.push(format!("{start}-{end}"));
            }
        } else {
            let port: u16 = seg.parse().map_err(|_| bad())?;
            if port == 0 {
                return Err(bad());
            }
            if first_port.is_none() {
                first_port = Some(port);
            }
            total_ports = total_ports.saturating_add(1);
            parts.push(port.to_string());
        }
    }
    let Some(first) = first_port else {
        return Err(bad());
    };
    if total_ports == 0 || total_ports > 65_535 {
        return Err(bad());
    }
    Ok((parts.join(","), first))
}

fn parse_nonnegative_range_bounds(range: &IntegerRange) -> io::Result<(u32, u32)> {
    let bad = || invalid("invalid TLS fragment range");
    match range {
        IntegerRange::Number(n) => {
            let val = u32::try_from(*n).map_err(|_| bad())?;
            Ok((val, val))
        }
        IntegerRange::Text(text) => {
            let trimmed = text.trim();
            if let Some((left, right)) = trimmed.split_once('-') {
                let a: u32 = left.trim().parse().map_err(|_| bad())?;
                let b: u32 = right.trim().parse().map_err(|_| bad())?;
                if a > b {
                    return Err(bad());
                }
                Ok((a, b))
            } else {
                let v: u32 = trimmed.parse().map_err(|_| bad())?;
                Ok((v, v))
            }
        }
    }
}

fn apply_tls_fragment(outbound: &mut Value, fragment: Option<TlsFragmentOpts>) -> io::Result<()> {
    let Some(opts) = fragment else {
        return Ok(());
    };
    if opts.enabled == Some(false) {
        return Ok(());
    }
    let bad = || invalid("invalid or incompatible TLS fragment settings");
    let stream = outbound
        .as_object_mut()
        .expect("outbound JSON object")
        .entry("streamSettings")
        .or_insert_with(|| json!({"network": "raw", "security": "none"}));
    let security = stream
        .get("security")
        .and_then(Value::as_str)
        .unwrap_or("none")
        .to_owned();
    let is_xhttp = stream
        .get("network")
        .and_then(Value::as_str)
        .is_some_and(|n| matches!(n, "xhttp" | "splithttp"));
    if is_xhttp {
        let h3 = stream
            .pointer("/tlsSettings/alpn")
            .and_then(Value::as_array)
            .is_some_and(|alpn| alpn.len() == 1 && alpn[0].as_str() == Some("h3"));
        let split_download = stream
            .pointer("/xhttpSettings/downloadSettings")
            .is_some_and(|v| !v.is_null());
        if h3 || split_download {
            return Err(bad());
        }
    }
    let packets = match opts.packets {
        None => {
            if security == "none" {
                String::new()
            } else {
                "tlshello".to_owned()
            }
        }
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.eq_ignore_ascii_case("tlshello") {
                if security == "none" {
                    return Err(bad());
                }
                "tlshello".to_owned()
            } else if trimmed.is_empty() {
                String::new()
            } else {
                let (from, to) =
                    parse_nonnegative_range_bounds(&IntegerRange::Text(trimmed.into()))?;
                if from == 0 || from > to {
                    return Err(bad());
                }
                trimmed.to_owned()
            }
        }
    };
    let length = opts
        .length
        .unwrap_or_else(|| IntegerRange::Text("10-100".into()));
    let (len_from, len_to) = parse_nonnegative_range_bounds(&length)?;
    if len_from == 0 || len_to > 16_384 {
        return Err(bad());
    }
    let mut settings = json!({
        "packets": packets,
        "length": length,
    });
    if let Some(delay) = opts.interval {
        let (_, delay_to) = parse_nonnegative_range_bounds(&delay)?;
        if delay_to > 1000 {
            return Err(bad());
        }
        settings["delay"] = json!(delay);
    }
    if let Some(max_split) = opts.max_split {
        let (_, max_to) = parse_nonnegative_range_bounds(&max_split)?;
        if max_to > 4096 {
            return Err(bad());
        }
        settings["maxSplit"] = json!(max_split);
    }
    let stream_obj = stream.as_object_mut().expect("streamSettings object");
    let finalmask = stream_obj
        .entry("finalmask")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .expect("finalmask object");
    let fragment_mask = json!({
        "type": "fragment",
        "settings": settings,
    });
    match finalmask.get_mut("tcp").and_then(Value::as_array_mut) {
        Some(existing) => {
            if !existing.iter().any(|mask| mask_type_eq(mask, "fragment")) {
                if existing.len() >= MAX_FINALMASK_ENTRIES {
                    return Err(invalid("finalmask mask list exceeds limit"));
                }
                existing.insert(0, fragment_mask);
            }
        }
        None => {
            finalmask.insert("tcp".into(), Value::Array(vec![fragment_mask]));
        }
    }
    Ok(())
}

const MAX_FINALMASK_ENTRIES: usize = 16;

fn mask_type_eq(entry: &Value, expected: &str) -> bool {
    entry
        .get("type")
        .and_then(Value::as_str)
        .is_some_and(|kind| kind.eq_ignore_ascii_case(expected))
}

fn validate_mask_list(raw: Value) -> io::Result<Option<Vec<Value>>> {
    if raw.is_null() {
        return Ok(None);
    }
    let Value::Array(items) = raw else {
        return Err(invalid("invalid finalmask mask list"));
    };
    if items.len() > MAX_FINALMASK_ENTRIES {
        return Err(invalid("finalmask mask list exceeds limit"));
    }
    for item in &items {
        let Some(entry) = item.as_object() else {
            return Err(invalid("invalid finalmask mask entry"));
        };
        if entry
            .keys()
            .any(|key| !matches!(key.as_str(), "type" | "settings"))
        {
            return Err(invalid("unsupported finalmask mask entry field"));
        }
        if entry
            .get("type")
            .and_then(Value::as_str)
            .is_none_or(|kind| kind.trim().is_empty())
        {
            return Err(invalid("finalmask mask entry requires a type"));
        }
        if let Some(settings) = entry.get("settings")
            && !settings.is_null()
            && !settings.is_object()
        {
            return Err(invalid("invalid finalmask mask settings"));
        }
    }
    Ok(Some(items))
}

pub(crate) fn validate_finalmask(raw: Value) -> io::Result<Map<String, Value>> {
    let Value::Object(mut obj) = raw else {
        return Err(invalid("invalid finalmask settings"));
    };
    for key in obj.keys() {
        if !matches!(key.as_str(), "tcp" | "udp" | "quicParams") {
            return Err(invalid("unsupported finalmask field"));
        }
    }
    let tcp = obj
        .remove("tcp")
        .map(validate_mask_list)
        .transpose()?
        .flatten()
        .filter(|items| !items.is_empty());
    let udp = obj
        .remove("udp")
        .map(validate_mask_list)
        .transpose()?
        .flatten()
        .filter(|items| !items.is_empty());
    let quic_params = match obj.remove("quicParams") {
        None | Some(Value::Null) => None,
        Some(Value::Object(qp)) => Some(qp),
        Some(_) => return Err(invalid("invalid finalmask quicParams")),
    };
    let mut normalized = Map::new();
    if let Some(items) = tcp {
        normalized.insert("tcp".into(), Value::Array(items));
    }
    if let Some(items) = udp {
        normalized.insert("udp".into(), Value::Array(items));
    }
    if let Some(qp) = quic_params {
        normalized.insert("quicParams".into(), Value::Object(qp));
    }
    Ok(normalized)
}

fn merge_tcp_masks(existing: Vec<Value>, incoming: Vec<Value>) -> io::Result<Vec<Value>> {
    let incoming_has_fragment = incoming.iter().any(|mask| mask_type_eq(mask, "fragment"));
    let mut merged = Vec::with_capacity(existing.len() + incoming.len());
    for mask in existing {
        if incoming_has_fragment && mask_type_eq(&mask, "fragment") {
            continue;
        }
        merged.push(mask);
    }
    if merged.len() + incoming.len() > MAX_FINALMASK_ENTRIES {
        return Err(invalid("finalmask mask list exceeds limit"));
    }
    merged.extend(incoming);
    Ok(merged)
}

fn merge_udp_masks(existing: Vec<Value>, incoming: Vec<Value>) -> io::Result<Vec<Value>> {
    let incoming_has_salamander = incoming.iter().any(|mask| mask_type_eq(mask, "salamander"));
    let incoming_has_udphop = incoming.iter().any(|mask| mask_type_eq(mask, "udphop"));
    let mut head = Vec::new();
    let mut tail = Vec::new();
    for mask in existing {
        if mask_type_eq(&mask, "udphop") {
            if !incoming_has_udphop {
                tail.push(mask);
            }
        } else if mask_type_eq(&mask, "salamander") {
            if !incoming_has_salamander {
                head.push(mask);
            }
        } else {
            head.push(mask);
        }
    }
    if head.len() + incoming.len() + tail.len() > MAX_FINALMASK_ENTRIES {
        return Err(invalid("finalmask mask list exceeds limit"));
    }
    let mut merged = Vec::with_capacity(head.len() + incoming.len() + tail.len());
    merged.extend(head);
    merged.extend(incoming);
    merged.extend(tail);
    Ok(merged)
}

fn apply_normalized_finalmask_to_stream(
    stream: &mut Value,
    mut normalized: Map<String, Value>,
) -> io::Result<()> {
    let stream_obj = stream.as_object_mut().expect("streamSettings JSON object");
    let target = stream_obj
        .entry("finalmask")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .expect("finalmask JSON object");
    if let Some(Value::Array(incoming_tcp)) = normalized.remove("tcp") {
        let existing_tcp = target
            .remove("tcp")
            .and_then(|v| match v {
                Value::Array(items) => Some(items),
                _ => None,
            })
            .unwrap_or_default();
        let merged = merge_tcp_masks(existing_tcp, incoming_tcp)?;
        target.insert("tcp".into(), Value::Array(merged));
    }
    if let Some(Value::Array(incoming_udp)) = normalized.remove("udp") {
        let existing_udp = target
            .remove("udp")
            .and_then(|v| match v {
                Value::Array(items) => Some(items),
                _ => None,
            })
            .unwrap_or_default();
        let merged = merge_udp_masks(existing_udp, incoming_udp)?;
        target.insert("udp".into(), Value::Array(merged));
    }
    if let Some(Value::Object(incoming_quic)) = normalized.remove("quicParams") {
        match target.get_mut("quicParams").and_then(Value::as_object_mut) {
            Some(existing_quic) => {
                for (key, value) in incoming_quic {
                    existing_quic.insert(key, value);
                }
            }
            None => {
                target.insert("quicParams".into(), Value::Object(incoming_quic));
            }
        }
    }
    Ok(())
}

fn apply_finalmask_to_stream(stream: &mut Value, finalmask: Option<Value>) -> io::Result<()> {
    let Some(raw) = finalmask else {
        return Ok(());
    };
    if raw.is_null() {
        return Ok(());
    }
    let normalized = validate_finalmask(raw)?;
    if normalized.is_empty() {
        return Ok(());
    }
    apply_normalized_finalmask_to_stream(stream, normalized)
}

fn apply_finalmask(outbound: &mut Value, finalmask: Option<Value>) -> io::Result<()> {
    let Some(raw) = finalmask else {
        return Ok(());
    };
    if raw.is_null() {
        return Ok(());
    }
    let normalized = validate_finalmask(raw)?;
    if normalized.is_empty() {
        return Ok(());
    }
    let stream = outbound
        .as_object_mut()
        .expect("outbound JSON object")
        .entry("streamSettings")
        .or_insert_with(|| json!({}));
    apply_normalized_finalmask_to_stream(stream, normalized)
}

fn apply_smux(
    outbound: &mut Value,
    smux: Option<SmuxOpts>,
    flow_active: bool,
    xray_mux_supported: bool,
) -> io::Result<()> {
    let Some(opts) = smux else {
        return Ok(());
    };
    let protocol = opts
        .protocol
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);
    if let Some(proto) = protocol.as_deref()
        && !matches!(proto, "smux" | "yamux" | "h2mux" | "mux")
    {
        return Err(invalid("unsupported smux protocol"));
    }
    if opts.enabled != Some(true) || flow_active || !xray_mux_supported {
        return Ok(());
    }
    // Mihomo's `smux` defaults to `h2mux` (sing-mux) when `protocol` is omitted, and
    // `smux`/`yamux`/`h2mux` are wire-incompatible with Xray's `Mux.Cool`. Only emit Xray
    // `outbound["mux"]` when `protocol` explicitly selects Xray-native `"mux"`.
    if protocol.as_deref() != Some("mux") {
        return Ok(());
    }
    let raw_concurrency = opts
        .max_streams
        .filter(|&n| n > 0)
        .or_else(|| opts.min_streams.filter(|&n| n > 0))
        .or_else(|| opts.max_connections.filter(|&n| n > 0))
        .unwrap_or(8)
        .min(1024) as i16;
    let is_xhttp = outbound
        .pointer("/streamSettings/network")
        .and_then(Value::as_str)
        .is_some_and(|n| matches!(n, "xhttp" | "splithttp"));
    outbound["mux"] = if is_xhttp {
        json!({
            "enabled": true,
            "concurrency": -1,
            "xudpConcurrency": raw_concurrency,
            "xudpProxyUDP443": "allow",
        })
    } else {
        json!({
            "enabled": true,
            "concurrency": raw_concurrency,
            "xudpProxyUDP443": "allow",
        })
    };
    Ok(())
}

pub(crate) fn compile_proxy(proxy: Proxy) -> io::Result<ProxyTarget> {
    let name = proxy.name.clone();
    match proxy.kind.as_str() {
        "vless" => compile_vless(&name, proxy.config).map(ProxyTarget::Xray),
        "trojan" => compile_trojan(&name, proxy.config).map(ProxyTarget::Xray),
        "vmess" => compile_vmess(&name, proxy.config).map(ProxyTarget::Xray),
        "ss" => compile_shadowsocks(&name, proxy.config).map(ProxyTarget::Xray),
        "hysteria2" => compile_hysteria2(&name, proxy.config).map(ProxyTarget::Xray),
        "wireguard" => {
            if proxy.config.contains_key("amnezia-wg-option") {
                let _ = extract_raw_dialer_proxy(&proxy)?;
                awg::from_mihomo_proxy(&proxy).map(ProxyTarget::Awg)
            } else {
                compile_wireguard(&name, proxy.config).map(ProxyTarget::Xray)
            }
        }
        "socks5" => compile_socks5(&name, proxy.config).map(ProxyTarget::Xray),
        "http" => compile_http(&name, proxy.config).map(ProxyTarget::Xray),
        "direct" => {
            let _: DirectNode = serde_json::from_value(Value::Object(proxy.config))
                .map_err(|_| invalid("direct proxy node has unsupported fields"))?;
            Ok(ProxyTarget::Direct)
        }
        "reject" | "reject-drop" => {
            let _: EmptyNode = serde_json::from_value(Value::Object(proxy.config))
                .map_err(|_| invalid("reject proxy node has unsupported fields"))?;
            Ok(ProxyTarget::Reject)
        }
        "dns" => {
            let _: EmptyNode = serde_json::from_value(Value::Object(proxy.config))
                .map_err(|_| invalid("dns proxy node has unsupported fields"))?;
            Ok(ProxyTarget::Dns)
        }
        _ => Err(invalid("unsupported proxy protocol")),
    }
}

struct StreamSpec {
    server: String,
    network: Option<String>,
    tls: bool,
    servername: Option<String>,
    alpn: Option<Vec<String>>,
    client_fingerprint: Option<String>,
    reality_opts: Option<Reality>,
    xhttp_opts: Option<XhttpOpts>,
    ws_opts: Option<WsOpts>,
    grpc_opts: Option<GrpcOpts>,
    httpupgrade_opts: Option<HttpUpgradeOpts>,
}

fn hoist_host_header(
    explicit_host: Option<String>,
    headers: Option<BTreeMap<String, String>>,
) -> (Option<String>, BTreeMap<String, String>) {
    let mut host = explicit_host.filter(|h| !h.is_empty());
    let mut clean = BTreeMap::new();
    for (k, v) in headers.unwrap_or_default() {
        if k.eq_ignore_ascii_case("host") {
            if host.is_none() && !v.is_empty() {
                host = Some(v);
            }
        } else {
            clean.insert(k, v);
        }
    }
    (host, clean)
}

fn build_xhttp_options(xhttp: XhttpOpts) -> io::Result<Value> {
    let path = xhttp
        .path
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| "/".into());
    if !path.starts_with('/') {
        return Err(invalid("unsupported XHTTP path"));
    }
    let (host, headers) = hoist_host_header(xhttp.host, xhttp.headers);
    let mut options = json!({"path": path});
    if let Some(mode) = xhttp.mode.filter(|s| !s.is_empty()) {
        options["mode"] = json!(mode);
    }
    if let Some(host) = host {
        options["host"] = json!(host);
    }
    if !headers.is_empty() {
        options["headers"] = json!(headers);
    }
    if let Some(v) = xhttp.no_grpc_header {
        options["noGRPCHeader"] = json!(v);
    }
    if let Some(v) = xhttp.no_sse_header {
        options["noSSEHeader"] = json!(v);
    }
    if let Some(v) = xhttp.x_padding_bytes {
        options["xPaddingBytes"] = json!(v);
    }
    if let Some(v) = xhttp.x_padding_obfs_mode {
        options["xPaddingObfsMode"] = json!(v);
    }
    if let Some(v) = xhttp.x_padding_key.filter(|s| !s.is_empty()) {
        options["xPaddingKey"] = json!(v);
    }
    if let Some(v) = xhttp.x_padding_header.filter(|s| !s.is_empty()) {
        options["xPaddingHeader"] = json!(v);
    }
    if let Some(v) = xhttp.x_padding_placement.filter(|s| !s.is_empty()) {
        options["xPaddingPlacement"] = json!(v);
    }
    if let Some(v) = xhttp.x_padding_method.filter(|s| !s.is_empty()) {
        options["xPaddingMethod"] = json!(v);
    }
    if let Some(v) = xhttp.uplink_http_method.filter(|s| !s.is_empty()) {
        options["uplinkHTTPMethod"] = json!(v);
    }
    if let Some(v) = xhttp.uplink_data_placement.filter(|s| !s.is_empty()) {
        options["uplinkDataPlacement"] = json!(v);
    }
    if let Some(v) = xhttp.uplink_data_key.filter(|s| !s.is_empty()) {
        options["uplinkDataKey"] = json!(v);
    }
    if let Some(v) = xhttp.uplink_chunk_size {
        options["uplinkChunkSize"] = json!(v);
    }
    if let Some(v) = xhttp.session_id_placement.filter(|s| !s.is_empty()) {
        options["sessionIDPlacement"] = json!(v);
    }
    if let Some(v) = xhttp.session_id_key.filter(|s| !s.is_empty()) {
        options["sessionIDKey"] = json!(v);
    }
    if let Some(v) = xhttp.session_id_table.filter(|s| !s.is_empty()) {
        options["sessionIDTable"] = json!(v);
    }
    if let Some(v) = xhttp.session_id_length {
        options["sessionIDLength"] = json!(v);
    }
    if let Some(v) = xhttp.seq_placement.filter(|s| !s.is_empty()) {
        options["seqPlacement"] = json!(v);
    }
    if let Some(v) = xhttp.seq_key.filter(|s| !s.is_empty()) {
        options["seqKey"] = json!(v);
    }
    if let Some(v) = xhttp.sc_max_each_post_bytes {
        options["scMaxEachPostBytes"] = json!(v);
    }
    if let Some(v) = xhttp.sc_min_posts_interval_ms {
        options["scMinPostsIntervalMs"] = json!(v);
    }
    if let Some(v) = xhttp.sc_max_buffered_posts {
        options["scMaxBufferedPosts"] = json!(v);
    }
    if let Some(v) = xhttp.sc_stream_up_server_secs {
        options["scStreamUpServerSecs"] = json!(v);
    }
    if let Some(v) = xhttp.server_max_header_bytes {
        options["serverMaxHeaderBytes"] = json!(v);
    }
    if let Some(mut reuse) = xhttp.reuse_settings.or(xhttp.xmux) {
        if reuse.h_keep_alive_period.is_none() {
            reuse.h_keep_alive_period = Some(25);
        }
        options["xmux"] = json!(reuse);
    } else {
        // Default H2 PING keep-alive (25s) prevents silent NAT/DPI idle resets on
        // pooled XHTTP connections while preserving Xray's standard xmux bounds.
        options["xmux"] = json!({
            "maxConnections": 3,
            "hMaxRequestTimes": "600-900",
            "hMaxReusableSecs": "1800-3000",
            "hKeepAlivePeriod": 25,
        });
    }
    if let Some(download) = xhttp.download_settings {
        if options.get("mode").and_then(Value::as_str) == Some("stream-one") {
            return Err(invalid("XHTTP stream-one cannot use downloadSettings"));
        }
        options["downloadSettings"] = compile_xhttp_download_settings(download)?;
    }
    Ok(options)
}

fn compile_xhttp_download_settings(raw: Value) -> io::Result<Value> {
    let bad = || invalid("invalid XHTTP downloadSettings");
    let Some(obj) = raw.as_object() else {
        return Err(bad());
    };
    let looks_like_xray = obj
        .get("network")
        .and_then(Value::as_str)
        .is_some_and(|n| matches!(n.to_ascii_lowercase().as_str(), "xhttp" | "splithttp"))
        && obj.contains_key("address")
        && !obj.keys().any(|k| {
            matches!(
                k.as_str(),
                "server"
                    | "tls"
                    | "servername"
                    | "sni"
                    | "client-fingerprint"
                    | "reality-opts"
                    | "xhttp-opts"
                    | "skip-cert-verify"
            )
        });
    if looks_like_xray {
        let address = obj
            .get("address")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && !s.chars().any(|c| c.is_whitespace() || c.is_control()))
            .ok_or_else(bad)?;
        let port = obj
            .get("port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .filter(|&p| p != 0)
            .ok_or_else(bad)?;
        if raw
            .pointer("/tlsSettings/allowInsecure")
            .and_then(Value::as_bool)
            == Some(true)
            || raw
                .pointer("/xhttpSettings/downloadSettings")
                .is_some_and(|v| !v.is_null())
            || raw
                .pointer("/xhttpSettings/extra/downloadSettings")
                .is_some_and(|v| !v.is_null())
            || raw
                .pointer("/sockopt/dialerProxy")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
        {
            return Err(bad());
        }
        if let Some(fm) = raw.get("finalmask").filter(|v| !v.is_null()) {
            validate_finalmask(fm.clone())?;
        }
        let _ = (address, port);
        return Ok(raw);
    }

    let dl: MihomoXhttpDownloadOpts = serde_json::from_value(raw).map_err(|_| bad())?;
    if dl.server.is_empty()
        || dl
            .server
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
        || dl.port == 0
        || dl.skip_cert_verify == Some(true)
        || dl.download_settings.is_some()
    {
        return Err(bad());
    }
    let inner_xhttp = match dl.xhttp_opts {
        Some(inner) => {
            if inner.download_settings.is_some() {
                return Err(bad());
            }
            *inner
        }
        None => XhttpOpts {
            path: dl.path,
            host: dl.host,
            mode: dl.mode,
            headers: dl.headers,
            no_grpc_header: dl.no_grpc_header,
            no_sse_header: dl.no_sse_header,
            x_padding_bytes: dl.x_padding_bytes,
            x_padding_obfs_mode: dl.x_padding_obfs_mode,
            x_padding_key: dl.x_padding_key,
            x_padding_header: dl.x_padding_header,
            x_padding_placement: dl.x_padding_placement,
            x_padding_method: dl.x_padding_method,
            uplink_http_method: dl.uplink_http_method,
            uplink_data_placement: dl.uplink_data_placement,
            uplink_data_key: dl.uplink_data_key,
            uplink_chunk_size: dl.uplink_chunk_size,
            session_id_placement: dl.session_id_placement,
            session_id_key: dl.session_id_key,
            session_id_table: dl.session_id_table,
            session_id_length: dl.session_id_length,
            seq_placement: dl.seq_placement,
            seq_key: dl.seq_key,
            sc_max_each_post_bytes: dl.sc_max_each_post_bytes,
            sc_min_posts_interval_ms: dl.sc_min_posts_interval_ms,
            sc_max_buffered_posts: dl.sc_max_buffered_posts,
            sc_stream_up_server_secs: dl.sc_stream_up_server_secs,
            server_max_header_bytes: dl.server_max_header_bytes,
            reuse_settings: dl.reuse_settings,
            xmux: dl.xmux,
            download_settings: None,
        },
    };
    let tls = dl.tls.unwrap_or(dl.reality_opts.is_some());
    let mut stream = build_stream(
        StreamSpec {
            server: dl.server.clone(),
            network: Some("xhttp".into()),
            tls,
            servername: dl.servername.or(dl.sni),
            alpn: dl.alpn,
            client_fingerprint: dl.client_fingerprint,
            reality_opts: dl.reality_opts,
            xhttp_opts: Some(inner_xhttp),
            ws_opts: None,
            grpc_opts: None,
            httpupgrade_opts: None,
        },
        "xhttp-download",
    )?;
    apply_finalmask_to_stream(&mut stream, dl.finalmask)?;
    let map = stream.as_object_mut().expect("stream object");
    map.insert("address".into(), json!(dl.server));
    map.insert("port".into(), json!(dl.port));
    Ok(stream)
}

fn build_stream(spec: StreamSpec, protocol_label: &'static str) -> io::Result<Value> {
    let network = spec.network.as_deref().unwrap_or("tcp");
    let mut stream = match network {
        "tcp" | "raw" => {
            if spec.xhttp_opts.is_some()
                || spec.ws_opts.is_some()
                || spec.grpc_opts.is_some()
                || spec.httpupgrade_opts.is_some()
            {
                return Err(invalid("unexpected carrier options for raw TCP node"));
            }
            json!({"network": "raw"})
        }
        "xhttp" | "splithttp" => {
            let xhttp = spec
                .xhttp_opts
                .ok_or_else(|| invalid("missing XHTTP settings"))?;
            json!({"network": "xhttp", "xhttpSettings": build_xhttp_options(xhttp)?})
        }
        "ws" => {
            let ws = spec.ws_opts.unwrap_or(WsOpts {
                path: None,
                host: None,
                headers: None,
                max_early_data: None,
                _early_data_header_name: None,
                v2ray_http_upgrade: None,
                _v2ray_http_upgrade_fast_open: None,
                heartbeat_period: None,
            });
            let (host, headers) = hoist_host_header(ws.host, ws.headers);
            let mut path = ws
                .path
                .filter(|p| !p.is_empty())
                .unwrap_or_else(|| "/".into());
            if ws.v2ray_http_upgrade == Some(true) {
                let mut opts = json!({"path": path});
                if let Some(host) = host {
                    opts["host"] = json!(host);
                }
                if !headers.is_empty() {
                    opts["headers"] = json!(headers);
                }
                json!({"network": "httpupgrade", "httpupgradeSettings": opts})
            } else {
                if let Some(ed) = ws.max_early_data.filter(|&n| n > 0)
                    && !path.contains("ed=")
                {
                    let sep = if path.contains('?') { '&' } else { '?' };
                    path.push_str(&format!("{sep}ed={ed}"));
                }
                let mut opts = json!({"path": path});
                if let Some(host) = host {
                    opts["host"] = json!(host);
                }
                if !headers.is_empty() {
                    opts["headers"] = json!(headers);
                }
                if let Some(hb) = ws.heartbeat_period.filter(|&n| n > 0) {
                    opts["heartbeatPeriod"] = json!(hb);
                }
                json!({"network": "ws", "wsSettings": opts})
            }
        }
        "httpupgrade" => {
            let hu = spec.httpupgrade_opts.unwrap_or(HttpUpgradeOpts {
                path: None,
                host: None,
                headers: None,
            });
            let (host, headers) = hoist_host_header(hu.host, hu.headers);
            let path = hu
                .path
                .filter(|p| !p.is_empty())
                .unwrap_or_else(|| "/".into());
            let mut opts = json!({"path": path});
            if let Some(host) = host {
                opts["host"] = json!(host);
            }
            if !headers.is_empty() {
                opts["headers"] = json!(headers);
            }
            json!({"network": "httpupgrade", "httpupgradeSettings": opts})
        }
        "grpc" => {
            let grpc = spec.grpc_opts.unwrap_or(GrpcOpts {
                grpc_service_name: None,
                service_name: None,
                authority: None,
                multi_mode: None,
                user_agent: None,
                idle_timeout: None,
                health_check_timeout: None,
                permit_without_stream: None,
                initial_windows_size: None,
            });
            let mut opts = Map::new();
            if let Some(name) = grpc
                .grpc_service_name
                .or(grpc.service_name)
                .filter(|s| !s.is_empty())
            {
                opts.insert("serviceName".into(), json!(name));
            }
            if let Some(authority) = grpc.authority.filter(|s| !s.is_empty()) {
                opts.insert("authority".into(), json!(authority));
            }
            if let Some(multi) = grpc.multi_mode {
                opts.insert("multiMode".into(), json!(multi));
            }
            if let Some(ua) = grpc.user_agent.filter(|s| !s.is_empty()) {
                opts.insert("user_agent".into(), json!(ua));
            }
            if let Some(v) = grpc.idle_timeout {
                opts.insert("idle_timeout".into(), json!(v));
            }
            if let Some(v) = grpc.health_check_timeout {
                opts.insert("health_check_timeout".into(), json!(v));
            }
            if let Some(v) = grpc.permit_without_stream {
                opts.insert("permit_without_stream".into(), json!(v));
            }
            if let Some(v) = grpc.initial_windows_size {
                opts.insert("initial_windows_size".into(), json!(v));
            }
            json!({"network": "grpc", "grpcSettings": Value::Object(opts)})
        }
        _ => return Err(invalid("unsupported proxy carrier")),
    };

    if let Some(reality) = spec.reality_opts {
        if spec.alpn.is_some() {
            return Err(invalid("REALITY with an explicit ALPN is unsupported"));
        }
        let server_name = spec
            .servername
            .filter(|value| !value.is_empty())
            .ok_or_else(|| invalid("REALITY requires a server name"))?;
        let fingerprint = spec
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
    } else if spec.tls {
        let server_name = spec
            .servername
            .filter(|s| !s.is_empty())
            .unwrap_or(spec.server);
        let mut tls = json!({"serverName": server_name});
        if let Some(alpn) = spec.alpn.filter(|v| !v.is_empty()) {
            tls["alpn"] = json!(alpn);
        }
        if let Some(fingerprint) = spec.client_fingerprint.filter(|s| !s.is_empty()) {
            tls["fingerprint"] = json!(fingerprint);
        }
        stream["security"] = json!("tls");
        stream["tlsSettings"] = tls;
    } else {
        if spec.client_fingerprint.is_some() || spec.servername.is_some() || spec.alpn.is_some() {
            return Err(invalid(match protocol_label {
                "vless" => "VLESS node specifies TLS options without TLS",
                _ => "proxy node specifies TLS options without TLS",
            }));
        }
        stream["security"] = json!("none");
    }

    if stream
        .pointer("/xhttpSettings/downloadSettings")
        .is_some_and(|v| !v.is_null())
        && stream["security"] != "none"
        && stream
            .pointer("/xhttpSettings/downloadSettings/security")
            .and_then(Value::as_str)
            .unwrap_or("none")
            == "none"
    {
        return Err(invalid(
            "protected XHTTP upload cannot use plaintext downloadSettings",
        ));
    }

    Ok(stream)
}

fn compile_vless(node_name: &str, config: Map<String, Value>) -> io::Result<Value> {
    let node: VlessNode = serde_json::from_value(Value::Object(config))
        .map_err(|_| invalid("selected VLESS node has invalid or unsupported fields"))?;
    if node.server.is_empty() || node.port == 0 || node.uuid.is_empty() {
        return Err(invalid("selected VLESS node has incomplete settings"));
    }
    if node.skip_cert_verify == Some(true) {
        return Err(invalid(
            "selected VLESS node disables certificate verification",
        ));
    }
    let dialer_proxy = validate_dialer_proxy(node_name, node.dialer_proxy)?;
    let flow = node.flow.unwrap_or_default();
    let flow_active = !flow.trim().is_empty();
    let stream = build_stream(
        StreamSpec {
            server: node.server.clone(),
            network: node.network,
            tls: node.tls.unwrap_or(false),
            servername: node.servername.or(node.sni),
            alpn: node.alpn,
            client_fingerprint: node.client_fingerprint,
            reality_opts: node.reality_opts,
            xhttp_opts: node.xhttp_opts,
            ws_opts: node.ws_opts,
            grpc_opts: node.grpc_opts,
            httpupgrade_opts: node.httpupgrade_opts,
        },
        "vless",
    )?;
    let mut outbound = json!({
        "protocol": "vless",
        "settings": {
            "address": node.server,
            "port": node.port,
            "id": node.uuid,
            "flow": flow,
            "encryption": node.encryption.filter(|v| !v.is_empty()).unwrap_or_else(|| "none".into()),
        },
        "streamSettings": stream,
    });
    apply_tls_fragment(&mut outbound, node.tls_fragment)?;
    apply_finalmask(&mut outbound, node.finalmask)?;
    apply_dialer_proxy(&mut outbound, dialer_proxy)?;
    apply_smux(&mut outbound, node.smux, flow_active, true)?;
    Ok(outbound)
}

fn compile_trojan(node_name: &str, config: Map<String, Value>) -> io::Result<Value> {
    let node: TrojanNode = serde_json::from_value(Value::Object(config))
        .map_err(|_| invalid("Trojan node has invalid or unsupported fields"))?;
    if node.server.is_empty() || node.port == 0 || node.password.is_empty() {
        return Err(invalid("Trojan node has incomplete settings"));
    }
    if node.skip_cert_verify == Some(true) {
        return Err(invalid("Trojan node disables certificate verification"));
    }
    let dialer_proxy = validate_dialer_proxy(node_name, node.dialer_proxy)?;
    let stream = build_stream(
        StreamSpec {
            server: node.server.clone(),
            network: node.network,
            // Trojan uses TLS by default unless explicitly disabled.
            tls: node.tls.unwrap_or(true),
            servername: node.servername.or(node.sni),
            alpn: node.alpn,
            client_fingerprint: node.client_fingerprint,
            reality_opts: node.reality_opts,
            xhttp_opts: node.xhttp_opts,
            ws_opts: node.ws_opts,
            grpc_opts: node.grpc_opts,
            httpupgrade_opts: node.httpupgrade_opts,
        },
        "trojan",
    )?;
    let mut outbound = json!({
        "protocol": "trojan",
        "settings": {
            "address": node.server,
            "port": node.port,
            "password": node.password,
        },
        "streamSettings": stream,
    });
    apply_tls_fragment(&mut outbound, node.tls_fragment)?;
    apply_finalmask(&mut outbound, node.finalmask)?;
    apply_dialer_proxy(&mut outbound, dialer_proxy)?;
    apply_smux(&mut outbound, node.smux, false, true)?;
    Ok(outbound)
}

fn compile_vmess(node_name: &str, config: Map<String, Value>) -> io::Result<Value> {
    let node: VmessNode = serde_json::from_value(Value::Object(config))
        .map_err(|_| invalid("VMess node has invalid or unsupported fields"))?;
    if node.server.is_empty() || node.port == 0 || node.uuid.is_empty() {
        return Err(invalid("VMess node has incomplete settings"));
    }
    if node.alter_id.unwrap_or(0) != 0 {
        return Err(invalid("legacy VMess alterId is unsupported"));
    }
    if node.skip_cert_verify == Some(true) {
        return Err(invalid("VMess node disables certificate verification"));
    }
    let dialer_proxy = validate_dialer_proxy(node_name, node.dialer_proxy)?;
    let stream = build_stream(
        StreamSpec {
            server: node.server.clone(),
            network: node.network,
            tls: node.tls.unwrap_or(false),
            servername: node.servername.or(node.sni),
            alpn: node.alpn,
            client_fingerprint: node.client_fingerprint,
            reality_opts: None,
            xhttp_opts: node.xhttp_opts,
            ws_opts: node.ws_opts,
            grpc_opts: node.grpc_opts,
            httpupgrade_opts: node.httpupgrade_opts,
        },
        "vmess",
    )?;
    let mut settings = json!({
        "address": node.server,
        "port": node.port,
        "id": node.uuid,
        "security": node.cipher.filter(|v| !v.is_empty()).unwrap_or_else(|| "auto".into()),
    });
    if node.authenticated_length == Some(true) {
        settings["experiments"] = json!("AuthenticatedLength");
    }
    let mut outbound = json!({
        "protocol": "vmess",
        "settings": settings,
        "streamSettings": stream,
    });
    apply_tls_fragment(&mut outbound, node.tls_fragment)?;
    apply_finalmask(&mut outbound, node.finalmask)?;
    apply_dialer_proxy(&mut outbound, dialer_proxy)?;
    apply_smux(&mut outbound, node.smux, false, true)?;
    Ok(outbound)
}

fn compile_shadowsocks(node_name: &str, config: Map<String, Value>) -> io::Result<Value> {
    let node: ShadowsocksNode = serde_json::from_value(Value::Object(config))
        .map_err(|_| invalid("Shadowsocks node has invalid or unsupported fields"))?;
    if node.server.is_empty()
        || node.port == 0
        || node.cipher.is_empty()
        || node.password.is_empty()
    {
        return Err(invalid("Shadowsocks node has incomplete settings"));
    }
    if node.plugin.as_deref().is_some_and(|p| !p.is_empty()) {
        return Err(invalid("Shadowsocks plugins are unsupported"));
    }
    let dialer_proxy = validate_dialer_proxy(node_name, node.dialer_proxy)?;
    let mut outbound = json!({
        "protocol": "shadowsocks",
        "settings": {
            "address": node.server,
            "port": node.port,
            "method": node.cipher,
            "password": node.password,
        },
    });
    apply_tls_fragment(&mut outbound, node.tls_fragment)?;
    apply_finalmask(&mut outbound, node.finalmask)?;
    apply_dialer_proxy(&mut outbound, dialer_proxy)?;
    apply_smux(&mut outbound, node.smux, false, true)?;
    Ok(outbound)
}

fn compile_hysteria2(node_name: &str, config: Map<String, Value>) -> io::Result<Value> {
    let node: Hysteria2Node = serde_json::from_value(Value::Object(config))
        .map_err(|_| invalid("Hysteria2 node has invalid or unsupported fields"))?;
    let parsed_ports = node.ports.as_deref().map(parse_port_ranges).transpose()?;
    if let Some(interval) = node.hop_interval
        && !(5..=86_400).contains(&interval)
    {
        return Err(invalid(
            "Hysteria2 hop-interval must be between 5 and 86400 seconds",
        ));
    }
    let port = match (node.port, parsed_ports.as_ref()) {
        (Some(0), _) => return Err(invalid("Hysteria2 node has incomplete settings")),
        (Some(p), _) => p,
        (None, Some((_, first))) => *first,
        (None, None) => return Err(invalid("Hysteria2 node has incomplete settings")),
    };
    if node.server.is_empty() || node.password.is_empty() {
        return Err(invalid("Hysteria2 node has incomplete settings"));
    }
    if node.skip_cert_verify == Some(true) {
        return Err(invalid("Hysteria2 node disables certificate verification"));
    }
    let dialer_proxy = validate_dialer_proxy(node_name, node.dialer_proxy)?;
    let server_name = node
        .sni
        .or(node.servername)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| node.server.clone());
    let alpn = node
        .alpn
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| vec!["h3".into()]);
    let mut stream = json!({
        "network": "hysteria",
        "security": "tls",
        "tlsSettings": {
            "serverName": server_name,
            "alpn": alpn,
        },
        "hysteriaSettings": {
            "version": 2,
            "auth": node.password,
        },
    });
    let mut udp_masks = Vec::new();
    if let Some(obfs) = node.obfs.filter(|s| !s.is_empty()) {
        if !obfs.eq_ignore_ascii_case("salamander") {
            return Err(invalid("unsupported Hysteria2 obfuscator"));
        }
        let password = node
            .obfs_password
            .filter(|s| !s.is_empty())
            .ok_or_else(|| invalid("Hysteria2 Salamander requires a password"))?;
        udp_masks.push(json!({
            "type": "salamander",
            "settings": {"password": password},
        }));
    }
    if let Some((canonical_ports, _)) = parsed_ports {
        let mut hop_settings = json!({
            "mode": "intervalLocal,intervalRemote",
            "remotePorts": canonical_ports,
        });
        if let Some(interval) = node.hop_interval {
            hop_settings["interval"] = json!(interval);
        }
        // Xray requires udphop to be the outermost (last) UDP mask.
        udp_masks.push(json!({
            "type": "udphop",
            "settings": hop_settings,
        }));
    }
    if !udp_masks.is_empty() {
        stream["finalmask"] = json!({"udp": udp_masks});
    }
    let mut outbound = json!({
        "protocol": "hysteria",
        "settings": {
            "version": 2,
            "address": node.server,
            "port": port,
        },
        "streamSettings": stream,
    });
    apply_finalmask(&mut outbound, node.finalmask)?;
    apply_dialer_proxy(&mut outbound, dialer_proxy)?;
    Ok(outbound)
}

fn compile_wireguard(node_name: &str, config: Map<String, Value>) -> io::Result<Value> {
    let node: WireguardNode = serde_json::from_value(Value::Object(config))
        .map_err(|_| invalid("WireGuard node has invalid or unsupported fields"))?;
    let parsed_ports = node.ports.as_deref().map(parse_port_ranges).transpose()?;
    if let Some(interval) = node.hop_interval
        && (interval == 0 || interval > 86_400)
    {
        return Err(invalid("invalid WireGuard hop-interval"));
    }
    let port = match (node.port, parsed_ports) {
        (Some(0), _) => return Err(invalid("WireGuard node has incomplete settings")),
        (Some(p), _) => p,
        (None, Some((_, first))) => first,
        (None, None) => return Err(invalid("WireGuard node has incomplete settings")),
    };
    if node.server.is_empty() || node.private_key.is_empty() || node.public_key.is_empty() {
        return Err(invalid("WireGuard node has incomplete settings"));
    }
    let dialer_proxy = validate_dialer_proxy(node_name, node.dialer_proxy)?;
    let endpoint = if node.server.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{}]:{}", node.server, port)
    } else {
        format!("{}:{}", node.server, port)
    };
    let mut peer = json!({
        "publicKey": node.public_key,
        "endpoint": endpoint,
    });
    if let Some(psk) = node.pre_shared_key.filter(|s| !s.is_empty()) {
        peer["preSharedKey"] = json!(psk);
    }
    if let Some(allowed) = node.allowed_ips.filter(|v| !v.is_empty()) {
        peer["allowedIPs"] = json!(allowed);
    }
    if let Some(ka) = node.persistent_keepalive.filter(|&n| n > 0) {
        peer["keepAlive"] = json!(ka);
    }
    let mut addresses = Vec::new();
    if let Some(ip) = node.ip.filter(|s| !s.is_empty()) {
        addresses.push(ip);
    }
    if let Some(ipv6) = node.ipv6.filter(|s| !s.is_empty()) {
        addresses.push(ipv6);
    }
    let mut settings = json!({
        "secretKey": node.private_key,
        "peers": [peer],
    });
    if !addresses.is_empty() {
        settings["address"] = json!(addresses);
    }
    if let Some(mtu) = node.mtu {
        settings["mtu"] = json!(mtu);
    }
    if let Some(dns) = node.dns.filter(|v| !v.is_empty()) {
        let ips: Vec<_> = dns
            .into_iter()
            .filter(|s| s.parse::<std::net::IpAddr>().is_ok())
            .collect();
        if !ips.is_empty() {
            settings["remoteDNS"] = json!(ips);
        }
    }
    let mut outbound = json!({
        "protocol": "wireguard",
        "settings": settings,
    });
    apply_finalmask(&mut outbound, node.finalmask)?;
    apply_dialer_proxy(&mut outbound, dialer_proxy)?;
    Ok(outbound)
}

fn compile_socks5(node_name: &str, config: Map<String, Value>) -> io::Result<Value> {
    let node: Socks5Node = serde_json::from_value(Value::Object(config))
        .map_err(|_| invalid("SOCKS5 node has invalid or unsupported fields"))?;
    if node.server.is_empty() || node.port == 0 {
        return Err(invalid("SOCKS5 node has incomplete settings"));
    }
    if node.skip_cert_verify == Some(true) {
        return Err(invalid("SOCKS5 node disables certificate verification"));
    }
    let dialer_proxy = validate_dialer_proxy(node_name, node.dialer_proxy)?;
    let mut settings = json!({
        "address": node.server,
        "port": node.port,
    });
    match (
        node.username.filter(|s| !s.is_empty()),
        node.password.filter(|s| !s.is_empty()),
    ) {
        (Some(user), Some(pass)) => {
            settings["user"] = json!(user);
            settings["pass"] = json!(pass);
        }
        (None, None) => {}
        _ => {
            return Err(invalid(
                "SOCKS5 credentials require both username and password",
            ));
        }
    }
    let stream = build_stream(
        StreamSpec {
            server: node.server,
            network: Some("raw".into()),
            tls: node.tls.unwrap_or(false),
            servername: node.servername.or(node.sni),
            alpn: node.alpn,
            client_fingerprint: node.client_fingerprint,
            reality_opts: None,
            xhttp_opts: None,
            ws_opts: None,
            grpc_opts: None,
            httpupgrade_opts: None,
        },
        "socks5",
    )?;
    let mut outbound = json!({
        "protocol": "socks",
        "settings": settings,
        "streamSettings": stream,
    });
    apply_tls_fragment(&mut outbound, node.tls_fragment)?;
    apply_finalmask(&mut outbound, node.finalmask)?;
    apply_dialer_proxy(&mut outbound, dialer_proxy)?;
    apply_smux(&mut outbound, node.smux, false, false)?;
    Ok(outbound)
}

fn compile_http(node_name: &str, config: Map<String, Value>) -> io::Result<Value> {
    let node: HttpNode = serde_json::from_value(Value::Object(config))
        .map_err(|_| invalid("HTTP proxy node has invalid or unsupported fields"))?;
    if node.server.is_empty() || node.port == 0 {
        return Err(invalid("HTTP proxy node has incomplete settings"));
    }
    if node.skip_cert_verify == Some(true) {
        return Err(invalid("HTTP proxy node disables certificate verification"));
    }
    let dialer_proxy = validate_dialer_proxy(node_name, node.dialer_proxy)?;
    let mut settings = json!({
        "address": node.server,
        "port": node.port,
    });
    if let Some(user) = node.username.filter(|s| !s.is_empty()) {
        settings["user"] = json!(user);
        settings["pass"] = json!(node.password.unwrap_or_default());
    } else if node.password.as_deref().is_some_and(|s| !s.is_empty()) {
        return Err(invalid("HTTP proxy password requires username"));
    }
    if let Some(headers) = node.headers.filter(|m| !m.is_empty()) {
        settings["headers"] = json!(headers);
    }
    let stream = build_stream(
        StreamSpec {
            server: node.server,
            network: Some("raw".into()),
            tls: node.tls.unwrap_or(false),
            servername: node.servername.or(node.sni),
            alpn: node.alpn,
            client_fingerprint: node.client_fingerprint,
            reality_opts: None,
            xhttp_opts: None,
            ws_opts: None,
            grpc_opts: None,
            httpupgrade_opts: None,
        },
        "http",
    )?;
    let mut outbound = json!({
        "protocol": "http",
        "settings": settings,
        "streamSettings": stream,
    });
    apply_tls_fragment(&mut outbound, node.tls_fragment)?;
    apply_finalmask(&mut outbound, node.finalmask)?;
    apply_dialer_proxy(&mut outbound, dialer_proxy)?;
    apply_smux(&mut outbound, node.smux, false, false)?;
    Ok(outbound)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::groups::RoutingSource;

    fn compile_one(yaml: &[u8], name: &str) -> io::Result<Value> {
        let compiled = RoutingSource::from_bytes(yaml)?.compiled_outbounds()?;
        compiled
            .xray_nodes
            .get(name)
            .cloned()
            .ok_or_else(|| invalid("node missing"))
    }

    #[test]
    fn compiles_hysteria2_port_hopping_with_salamander_and_rejects_dialer_proxy() {
        let yaml = br#"
proxies:
  - name: entry
    type: socks5
    server: entry.example
    port: 1080
  - name: hy-hop
    type: hysteria2
    server: hy.example
    ports: "443,8443,20000-30000"
    hop-interval: 30
    password: secret-hy-password
    sni: hy.example
    obfs: salamander
    obfs-password: secret-obfs-password
rules:
  - MATCH,hy-hop
"#;
        let out = compile_one(yaml, "hy-hop").unwrap();
        assert_eq!(out["protocol"], "hysteria");
        assert_eq!(out["settings"]["port"], 443);
        assert!(out.pointer("/streamSettings/sockopt/dialerProxy").is_none());
        let masks = out["streamSettings"]["finalmask"]["udp"]
            .as_array()
            .unwrap();
        assert_eq!(masks.len(), 2);
        assert_eq!(masks[0]["type"], "salamander");
        assert_eq!(masks[1]["type"], "udphop");
        assert_eq!(masks[1]["settings"]["mode"], "intervalLocal,intervalRemote");
        assert_eq!(masks[1]["settings"]["remotePorts"], "443,8443,20000-30000");
        assert_eq!(masks[1]["settings"]["interval"], 30);

        for field in ["dialer-proxy: entry", "detour: entry"] {
            let chained = String::from_utf8_lossy(yaml).replace(
                "    obfs-password: secret-obfs-password\n",
                &format!("    obfs-password: secret-obfs-password\n    {field}\n"),
            );
            let err = compile_one(chained.as_bytes(), "hy-hop")
                .unwrap_err()
                .to_string();
            assert!(err.contains("dialer-proxy"), "unexpected error: {err}");
            assert!(!err.contains("secret-hy-password"));
            assert!(!err.contains("secret-obfs-password"));
        }

        for bad in [
            r#"ports: "30000-20000""#,
            r#"ports: "0-100""#,
            r#"ports: "70000""#,
            r#"hop-interval: 2"#,
        ] {
            let broken = String::from_utf8_lossy(yaml)
                .replace(r#"ports: "443,8443,20000-30000""#, bad)
                .replace(
                    "hop-interval: 30",
                    if bad.starts_with("hop") {
                        bad
                    } else {
                        "hop-interval: 30"
                    },
                );
            let err = compile_one(broken.as_bytes(), "hy-hop")
                .unwrap_err()
                .to_string();
            assert!(!err.contains("secret-hy-password"));
            assert!(!err.contains("secret-obfs-password"));
        }
    }

    #[test]
    fn compiles_smux_tls_fragment_and_xhttp_download_settings() {
        let yaml = br#"
proxies:
  - name: entry
    type: http
    server: entry.example
    port: 8080
  - name: sing-mux-trojan
    type: trojan
    server: trojan.example
    port: 443
    password: secret-trojan-password
    network: ws
    tls: true
    sni: trojan.example
    ws-opts:
      path: /ws
    smux:
      enabled: true
      protocol: h2mux
      max-connections: 4
      min-streams: 4
      max-streams: 16
      padding: true
      brutal-opts:
        enabled: false
    tls-fragment:
      packets: tlshello
      length: "10-50"
      interval: "5-20"
    detour: entry
  - name: xray-mux-trojan
    type: trojan
    server: trojan2.example
    port: 443
    password: secret-trojan-password
    tls: true
    sni: trojan2.example
    smux:
      enabled: true
      protocol: mux
      max-streams: 16
  - name: default-smux-ss
    type: ss
    server: ss.example
    port: 8388
    cipher: 2022-blake3-aes-128-gcm
    password: fixture-ss-password
    smux:
      enabled: true
      max-streams: 8
  - name: vision-vless
    type: vless
    server: vision.example
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    flow: xtls-rprx-vision
    tls: true
    servername: vision.example
    smux:
      enabled: true
      protocol: mux
      max-streams: 8
  - name: split-xhttp
    type: vless
    server: up.example
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    network: xhttp
    tls: true
    servername: up.example
    client-fingerprint: chrome
    smux:
      enabled: true
      protocol: mux
      max-streams: 12
    xhttp-opts:
      path: /up
      host: up.example
      mode: packet-up
      download-settings:
        server: down.example
        port: 8443
        tls: true
        servername: down.example
        client-fingerprint: chrome
        path: /down
        host: down.example
        x-padding-bytes: "100-400"
        xmux:
          max-concurrency: "4-8"
rules:
  - MATCH,sing-mux-trojan
"#;
        let compiled = RoutingSource::from_bytes(yaml)
            .unwrap()
            .compiled_outbounds()
            .unwrap();

        // Mihomo sing-mux (`h2mux` / `smux` / `yamux` / omitted default) must NOT be rewritten
        // into wire-incompatible Xray `Mux.Cool`.
        let trojan = &compiled.xray_nodes["sing-mux-trojan"];
        assert!(trojan.get("mux").is_none());
        assert_eq!(trojan["streamSettings"]["sockopt"]["dialerProxy"], "entry");
        let frag = &trojan["streamSettings"]["finalmask"]["tcp"][0];
        assert_eq!(frag["type"], "fragment");
        assert_eq!(frag["settings"]["packets"], "tlshello");
        assert_eq!(frag["settings"]["length"], "10-50");
        assert_eq!(frag["settings"]["delay"], "5-20");
        assert!(compiled.xray_nodes["default-smux-ss"].get("mux").is_none());

        // Explicit Xray-native `protocol: mux` emits Xray mux with `xudpProxyUDP443: "allow"`.
        let xray_mux = &compiled.xray_nodes["xray-mux-trojan"];
        assert_eq!(xray_mux["mux"]["enabled"], true);
        assert_eq!(xray_mux["mux"]["concurrency"], 16);
        assert_eq!(xray_mux["mux"]["xudpProxyUDP443"], "allow");

        // XTLS Vision forbids mux; even explicit `protocol: mux` must be suppressed cleanly.
        let vision = &compiled.xray_nodes["vision-vless"];
        assert!(vision.get("mux").is_none());

        // XHTTP with explicit `protocol: mux` uses XUDP mux + allows UDP/443 QUIC.
        let xhttp = &compiled.xray_nodes["split-xhttp"];
        assert_eq!(xhttp["mux"]["enabled"], true);
        assert_eq!(xhttp["mux"]["concurrency"], -1);
        assert_eq!(xhttp["mux"]["xudpConcurrency"], 12);
        assert_eq!(xhttp["mux"]["xudpProxyUDP443"], "allow");
        let dl = &xhttp["streamSettings"]["xhttpSettings"]["downloadSettings"];
        assert_eq!(dl["address"], "down.example");
        assert_eq!(dl["port"], 8443);
        assert_eq!(dl["network"], "xhttp");
        assert_eq!(dl["security"], "tls");
        assert_eq!(dl["tlsSettings"]["serverName"], "down.example");
        assert_eq!(dl["xhttpSettings"]["path"], "/down");
        assert_eq!(dl["xhttpSettings"]["xPaddingBytes"], "100-400");
        assert_eq!(dl["xhttpSettings"]["xmux"]["maxConcurrency"], "4-8");
    }

    #[test]
    fn supports_dialer_proxy_for_supported_protocols_and_rejects_unsupported() {
        let yaml = br#"
proxies:
  - name: base
    type: direct
  - name: n-vmess
    type: vmess
    server: vm.example
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: vm.example
    dialer-proxy: base
  - name: n-ss
    type: ss
    server: ss.example
    port: 8388
    cipher: 2022-blake3-aes-128-gcm
    password: fixture-ss-password
    dialer-proxy: n-vmess
  - name: n-socks
    type: socks5
    server: socks.example
    port: 1080
    dialer-proxy: n-ss
  - name: n-http
    type: http
    server: http.example
    port: 8080
    dialer-proxy: n-socks
  - name: n-vless-reality
    type: vless
    server: reality.example
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: cover.example
    client-fingerprint: chrome
    reality-opts: {public-key: fixture-key, short-id: "0123"}
    udp: true
    dialer-proxy: n-socks
  - name: n-trojan-reality
    type: trojan
    server: trojan-reality.example
    port: 443
    password: secret-trojan-password
    tls: true
    servername: cover.example
    client-fingerprint: chrome
    reality-opts: {public-key: fixture-key, short-id: "0123"}
    udp: true
    detour: n-vless-reality
rules:
  - MATCH,n-trojan-reality
"#;
        let compiled = RoutingSource::from_bytes(yaml)
            .unwrap()
            .compiled_outbounds()
            .unwrap();
        assert_eq!(compiled.dialer_proxies.len(), 6);
        for (node, target) in [
            ("n-vmess", "base"),
            ("n-ss", "n-vmess"),
            ("n-socks", "n-ss"),
            ("n-http", "n-socks"),
            ("n-vless-reality", "n-socks"),
            ("n-trojan-reality", "n-vless-reality"),
        ] {
            assert_eq!(
                compiled.xray_nodes[node]["streamSettings"]["sockopt"]["dialerProxy"],
                target
            );
        }
        assert_eq!(
            compiled.xray_nodes["n-vless-reality"]["streamSettings"]["security"],
            "reality"
        );
        assert_eq!(
            compiled.xray_nodes["n-trojan-reality"]["streamSettings"]["security"],
            "reality"
        );

        // WireGuard and Hysteria2 still fail closed on dialer-proxy/detour.
        let unsupported_cases: &[(&str, &[u8])] = &[
            (
                "wireguard",
                br#"
proxies:
  - name: entry
    type: socks5
    server: entry.example
    port: 1080
  - name: n-wg
    type: wireguard
    server: wg.example
    ports: "51820-51830"
    private-key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
    public-key: AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=
    ip: 10.0.0.2/32
    dialer-proxy: entry
rules:
  - MATCH,n-wg
"#,
            ),
            (
                "hysteria2",
                br#"
proxies:
  - name: entry
    type: socks5
    server: entry.example
    port: 1080
  - name: n-hy
    type: hysteria2
    server: hy.example
    port: 443
    password: secret-hy-password
    detour: entry
rules:
  - MATCH,n-hy
"#,
            ),
        ];
        for (label, case_yaml) in unsupported_cases {
            let err = RoutingSource::from_bytes(case_yaml)
                .unwrap()
                .compiled_outbounds()
                .err()
                .unwrap_or_else(|| panic!("expected {label} dialer-proxy to fail closed"))
                .to_string();
            assert!(
                err.contains("dialer-proxy"),
                "unexpected error for {label}: {err}"
            );
        }
    }

    #[test]
    fn compiles_tcp_finalmask_and_merges_with_tls_fragment() {
        let yaml = br#"
proxies:
  - name: vless-merged
    type: vless
    server: v.example
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: v.example
    tls-fragment:
      packets: tlshello
      length: "10-50"
      interval: "5-15"
    finalmask:
      tcp:
        - type: header-custom
          settings:
            clients:
              - - type: str
                  packet: "GET / HTTP/1.1\r\n\r\n"
        - type: sudoku
          settings:
            password: sudoku-fixture-password
            ascii: entropy
            paddingMin: 5
            paddingMax: 15
  - name: vless-dedup-frag
    type: vless
    server: v2.example
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: v2.example
    tls-fragment:
      packets: tlshello
      length: "10-20"
    finalmask:
      tcp:
        - type: fragment
          settings:
            packets: tlshello
            length: "30-60"
            delay: "1-5"
        - type: sudoku
          settings:
            password: sudoku-fixture-password
  - name: trojan-xmc
    type: trojan
    server: t.example
    port: 443
    password: fixture-trojan-password
    tls: true
    sni: t.example
    finalmask:
      tcp:
        - type: xmc
          settings:
            hostname: mc.example
            password: xmc-fixture-password
            profiles:
              - username: player_one
                uuid: 11111111-2222-3333-4444-555555555555
                texturesValue: dGVzdA==
                texturesSignature: c2ln
  - name: ss-sudoku
    type: ss
    server: ss.example
    port: 8388
    cipher: 2022-blake3-aes-128-gcm
    password: fixture-ss-password
    finalmask:
      tcp:
        - type: sudoku
          settings:
            password: sudoku-fixture-password
  - name: vmess-sudoku
    type: vmess
    server: vm.example
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: vm.example
    finalmask:
      tcp:
        - type: sudoku
          settings:
            password: sudoku-fixture-password
  - name: socks-sudoku
    type: socks5
    server: s5.example
    port: 1080
    finalmask:
      tcp:
        - type: sudoku
          settings:
            password: sudoku-fixture-password
  - name: http-sudoku
    type: http
    server: hp.example
    port: 8080
    finalmask:
      tcp:
        - type: sudoku
          settings:
            password: sudoku-fixture-password
rules:
  - MATCH,vless-merged
"#;
        let compiled = RoutingSource::from_bytes(yaml)
            .unwrap()
            .compiled_outbounds()
            .unwrap();

        let merged_tcp = compiled.xray_nodes["vless-merged"]["streamSettings"]["finalmask"]["tcp"]
            .as_array()
            .unwrap();
        assert_eq!(merged_tcp.len(), 3);
        assert_eq!(merged_tcp[0]["type"], "fragment");
        assert_eq!(merged_tcp[0]["settings"]["packets"], "tlshello");
        assert_eq!(merged_tcp[0]["settings"]["length"], "10-50");
        assert_eq!(merged_tcp[1]["type"], "header-custom");
        assert_eq!(merged_tcp[2]["type"], "sudoku");
        assert_eq!(
            merged_tcp[2]["settings"]["password"],
            "sudoku-fixture-password"
        );

        let dedup_tcp =
            compiled.xray_nodes["vless-dedup-frag"]["streamSettings"]["finalmask"]["tcp"]
                .as_array()
                .unwrap();
        assert_eq!(dedup_tcp.len(), 2);
        assert_eq!(dedup_tcp[0]["type"], "fragment");
        assert_eq!(dedup_tcp[0]["settings"]["length"], "30-60");
        assert_eq!(dedup_tcp[1]["type"], "sudoku");

        let xmc_tcp = compiled.xray_nodes["trojan-xmc"]["streamSettings"]["finalmask"]["tcp"]
            .as_array()
            .unwrap();
        assert_eq!(xmc_tcp.len(), 1);
        assert_eq!(xmc_tcp[0]["type"], "xmc");
        assert_eq!(xmc_tcp[0]["settings"]["hostname"], "mc.example");

        for name in ["ss-sudoku", "vmess-sudoku", "socks-sudoku", "http-sudoku"] {
            let tcp = compiled.xray_nodes[name]["streamSettings"]["finalmask"]["tcp"]
                .as_array()
                .unwrap();
            assert_eq!(tcp.len(), 1, "unexpected tcp masks on {name}");
            assert_eq!(tcp[0]["type"], "sudoku");
        }
    }

    #[test]
    fn compiles_udp_finalmask_and_quic_params_merging_hysteria2_xhttp_h3_and_wireguard() {
        let yaml = br#"
proxies:
  - name: hy-merged
    type: hysteria2
    server: hy.example
    ports: "20000-30000"
    hop-interval: 30
    password: secret-hy-password
    sni: hy.example
    obfs: salamander
    obfs-password: secret-obfs-password
    finalmask:
      udp:
        - type: noise
          settings:
            reset: 0
            noise:
              - type: rand
                packet: "16-32"
                delay: "0"
      quicParams:
        congestion: brutal
        bbrProfile: aggressive
        brutalUp: "100 mbps"
        brutalDown: "200 mbps"
        disableChromeParrot: true
  - name: hy-gecko-xicmp
    type: hysteria2
    server: hy2.example
    port: 443
    password: secret-hy-password
    sni: hy2.example
    obfs: salamander
    obfs-password: secret-obfs-password
    finalmask:
      udp:
        - type: salamander
          settings:
            password: secret-obfs-password
            packetSize: "100-200"
        - type: xicmp
          settings:
            dgram: true
            ips: ["198.51.100.1"]
      quicParams:
        bbrProfile: conservative
        disableChromeParrot: false
  - name: xhttp-h3
    type: vless
    server: h3.example
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    network: xhttp
    tls: true
    servername: h3.example
    alpn: [h3]
    xhttp-opts:
      path: /h3
      mode: stream-one
    finalmask:
      udp:
        - type: noise
          settings:
            reset: 0
            noise:
              - type: rand
                packet: "10-20"
                delay: "0"
        - type: xdns
          settings:
            domains:
              - names: ["t.example"]
            resolvers:
              - addrs: ["1.1.1.1:53"]
      quicParams:
        congestion: bbr
        bbrProfile: aggressive
        brutalUp: "50 mbps"
        brutalDown: "150 mbps"
        disableChromeParrot: true
  - name: wg-udp
    type: wireguard
    server: 198.51.100.2
    port: 51820
    private-key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
    public-key: AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=
    ip: 10.0.0.2/32
    finalmask:
      udp:
        - type: noise
          settings:
            reset: 0
            noise:
              - type: rand
                packet: "8-16"
                delay: "0"
        - type: xicmp
          settings:
            dgram: true
rules:
  - MATCH,hy-merged
"#;
        let compiled = RoutingSource::from_bytes(yaml)
            .unwrap()
            .compiled_outbounds()
            .unwrap();

        let hy_fm = &compiled.xray_nodes["hy-merged"]["streamSettings"]["finalmask"];
        let hy_udp = hy_fm["udp"].as_array().unwrap();
        assert_eq!(hy_udp.len(), 3);
        assert_eq!(hy_udp[0]["type"], "salamander");
        assert_eq!(hy_udp[1]["type"], "noise");
        assert_eq!(hy_udp[2]["type"], "udphop");
        assert_eq!(hy_udp[2]["settings"]["remotePorts"], "20000-30000");
        assert_eq!(hy_fm["quicParams"]["bbrProfile"], "aggressive");
        assert_eq!(hy_fm["quicParams"]["brutalUp"], "100 mbps");
        assert_eq!(hy_fm["quicParams"]["brutalDown"], "200 mbps");
        assert_eq!(hy_fm["quicParams"]["disableChromeParrot"], true);

        let gecko_fm = &compiled.xray_nodes["hy-gecko-xicmp"]["streamSettings"]["finalmask"];
        let gecko_udp = gecko_fm["udp"].as_array().unwrap();
        assert_eq!(gecko_udp.len(), 2);
        assert_eq!(gecko_udp[0]["type"], "salamander");
        assert_eq!(gecko_udp[0]["settings"]["packetSize"], "100-200");
        assert_eq!(gecko_udp[1]["type"], "xicmp");
        assert_eq!(gecko_fm["quicParams"]["bbrProfile"], "conservative");

        let h3_fm = &compiled.xray_nodes["xhttp-h3"]["streamSettings"]["finalmask"];
        let h3_udp = h3_fm["udp"].as_array().unwrap();
        assert_eq!(h3_udp.len(), 2);
        assert_eq!(h3_udp[0]["type"], "noise");
        assert_eq!(h3_udp[1]["type"], "xdns");
        assert_eq!(h3_fm["quicParams"]["congestion"], "bbr");
        assert_eq!(h3_fm["quicParams"]["bbrProfile"], "aggressive");
        assert_eq!(h3_fm["quicParams"]["brutalUp"], "50 mbps");
        assert_eq!(h3_fm["quicParams"]["brutalDown"], "150 mbps");
        assert_eq!(h3_fm["quicParams"]["disableChromeParrot"], true);

        let wg_stream = compiled.xray_nodes["wg-udp"]["streamSettings"]
            .as_object()
            .unwrap();
        assert_eq!(wg_stream.len(), 1);
        assert!(wg_stream.contains_key("finalmask"));
        let wg_udp = wg_stream["finalmask"]["udp"].as_array().unwrap();
        assert_eq!(wg_udp.len(), 2);
        assert_eq!(wg_udp[0]["type"], "noise");
        assert_eq!(wg_udp[1]["type"], "xicmp");
    }

    #[test]
    fn rejects_malformed_finalmask_without_leaking_credentials() {
        let too_many: Vec<Value> = (0..17)
            .map(|_| json!({"type": "filter", "settings": {}}))
            .collect();
        let cases = [
            json!("secret-fm-token"),
            json!(["secret-fm-token"]),
            json!(42),
            json!({"bogusKey": "secret-fm-token"}),
            json!({"tcp": "secret-fm-token"}),
            json!({"udp": "secret-fm-token"}),
            json!({"tcp": ["secret-fm-token"]}),
            json!({"tcp": [{"type": "sudoku", "secretExtra": "secret-fm-token"}]}),
            json!({"tcp": [{"settings": {"password": "secret-fm-token"}}]}),
            json!({"tcp": [{"type": "sudoku", "settings": "secret-fm-token"}]}),
            json!({"tcp": too_many}),
            json!({"quicParams": "secret-fm-token"}),
            json!({"quicParams": ["secret-fm-token"]}),
        ];
        for bad_fm in cases {
            let doc = json!({
                "proxies": [{
                    "name": "bad-node",
                    "type": "vless",
                    "server": "v.example",
                    "port": 443,
                    "uuid": "secret-vless-uuid",
                    "tls": true,
                    "servername": "v.example",
                    "finalmask": bad_fm,
                }],
                "rules": ["MATCH,bad-node"],
            });
            let bytes = serde_json::to_vec(&doc).unwrap();
            let err = compile_one(&bytes, "bad-node").unwrap_err().to_string();
            assert!(
                err.contains("finalmask"),
                "expected finalmask error, got: {err}"
            );
            assert!(!err.contains("secret-vless-uuid"), "leaked uuid: {err}");
            assert!(!err.contains("secret-fm-token"), "leaked secret: {err}");
            assert!(!err.contains("bogusKey"), "leaked key: {err}");
        }
    }
}
