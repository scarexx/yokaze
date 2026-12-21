//! Normalize supported subscriptions to one self-contained Mihomo document.
//! Neither URI strings nor node credentials belong in diagnostic messages.
use crate::{MAX_PROFILE_BYTES, invalid};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use percent_encoding::percent_decode_str;
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
};
use url::Url;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionUserInfo {
    pub upload: u64,
    pub download: u64,
    pub total: u64,
    pub expire: Option<u64>,
}

/// Complete metadata parsed from Remnawave / Mihomo subscription HTTP headers
/// and persisted alongside the profile in `userinfo.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SubscriptionMetadata {
    pub upload: u64,
    pub download: u64,
    pub total: u64,
    pub expire: Option<u64>,
    pub updated_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub update_interval_hours: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub web_page_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub support_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub announce: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub announce_url: Option<String>,
}

impl SubscriptionMetadata {
    pub fn has_any(&self) -> bool {
        self.upload > 0
            || self.download > 0
            || self.total > 0
            || self.expire.is_some()
            || self.title.is_some()
            || self.update_interval_hours.is_some()
            || self.web_page_url.is_some()
            || self.support_url.is_some()
            || self.announce.is_some()
            || self.announce_url.is_some()
    }

    /// Fills any missing fields from a secondary metadata response (for example,
    /// a `HEAD` probe with `User-Agent: Happ/2.0.0` when a Clash/Mihomo wrapper
    /// strips `Announce` or `Profile-Title`).
    pub fn merge_missing(&mut self, fallback: SubscriptionMetadata) {
        if self.upload == 0 && self.download == 0 && self.total == 0 {
            self.upload = fallback.upload;
            self.download = fallback.download;
            self.total = fallback.total;
        }
        if self.expire.is_none() {
            self.expire = fallback.expire;
        }
        if self.updated_at.is_none() {
            self.updated_at = fallback.updated_at;
        }
        if self.title.is_none() {
            self.title = fallback.title;
        }
        if self.update_interval_hours.is_none() {
            self.update_interval_hours = fallback.update_interval_hours;
        }
        if self.web_page_url.is_none() {
            self.web_page_url = fallback.web_page_url;
        }
        if self.support_url.is_none() {
            self.support_url = fallback.support_url;
        }
        if self.announce.is_none() {
            self.announce = fallback.announce;
        }
        if self.announce_url.is_none() {
            self.announce_url = fallback.announce_url;
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct RawSubscriptionHeaders<'a> {
    pub userinfo: Option<&'a str>,
    pub profile_title: Option<&'a str>,
    pub content_disposition: Option<&'a str>,
    pub update_interval: Option<&'a str>,
    pub web_page_url: Option<&'a str>,
    pub support_url: Option<&'a str>,
    pub announce: Option<&'a str>,
    pub announce_url: Option<&'a str>,
}

/// Decodes a subscription text header (`profile-title` or `announce`), supporting
/// plain UTF-8, `base64:`-prefixed UTF-8 (Remnawave/Happ convention), and
/// percent-encoded UTF-8. Control characters are normalized and length is capped.
pub fn decode_subscription_header_text(raw: &str, max_chars: usize) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 4096 || max_chars == 0 {
        return None;
    }
    let decoded = if trimmed
        .as_bytes()
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"base64:"))
    {
        decode_base64_str(&trimmed[7..])?
    } else if has_percent_escape(trimmed) {
        percent_decode_str(trimmed)
            .decode_utf8()
            .map(|s| s.into_owned())
            .unwrap_or_else(|_| trimmed.to_owned())
    } else {
        trimmed.to_owned()
    };
    let mut out = String::new();
    let mut prev_space = true;
    let mut count = 0usize;
    for ch in decoded.chars() {
        if matches!(ch, '\r' | '\n' | '\t') || ch.is_whitespace() {
            if !prev_space && count < max_chars {
                out.push(' ');
                count += 1;
                prev_space = true;
            }
            continue;
        }
        if ch.is_control() {
            continue;
        }
        if count >= max_chars {
            break;
        }
        out.push(ch);
        count += 1;
        prev_space = false;
    }
    let final_str = out.trim().to_owned();
    (!final_str.is_empty()).then_some(final_str)
}

fn has_percent_escape(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes
        .windows(3)
        .any(|w| w[0] == b'%' && w[1].is_ascii_hexdigit() && w[2].is_ascii_hexdigit())
}

/// Parses `profile-update-interval` (hours), clamping to a safe `1..=720` hour window.
pub fn parse_update_interval_hours(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 16 || trimmed.chars().any(char::is_control) {
        return None;
    }
    let hours = trimmed.parse::<u64>().ok()?;
    if hours == 0 {
        return None;
    }
    Some(hours.clamp(1, 720))
}

/// Validates a panel-supplied external link (`profile-web-page-url`, `support-url`,
/// `announce-url`), allowing only clean `https://` URLs without embedded credentials.
pub fn sanitize_subscription_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 || trimmed.chars().any(char::is_control) {
        return None;
    }
    let parsed = Url::parse(trimmed).ok()?;
    if parsed.scheme() != "https"
        || !parsed.has_host()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return None;
    }
    Some(parsed.into())
}

fn parse_content_disposition_filename(raw: &str) -> Option<String> {
    if raw.len() > 1024 || raw.chars().any(char::is_control) {
        return None;
    }
    let mut plain: Option<&str> = None;
    let mut ext: Option<&str> = None;
    for part in raw.split(';') {
        let part = part.trim();
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim().trim_matches('"');
        if key.eq_ignore_ascii_case("filename*") {
            ext = Some(val);
        } else if key.eq_ignore_ascii_case("filename") {
            plain = Some(val);
        }
    }
    if let Some(v) = ext {
        let encoded = v.split_once("''").map_or(v, |(_, tail)| tail);
        if let Some(decoded) = decode_subscription_header_text(encoded, 120) {
            return Some(decoded);
        }
    }
    plain.and_then(|v| decode_subscription_header_text(v, 120))
}

fn is_placeholder_support_url(url: &str) -> bool {
    Url::parse(url)
        .ok()
        .and_then(|u| {
            u.host_str()
                .map(|h| h.eq_ignore_ascii_case("dummy.docs.rw"))
        })
        .unwrap_or(false)
}

/// Parses all supported Remnawave / Mihomo subscription HTTP headers into a single
/// validated [`SubscriptionMetadata`] structure.
pub fn parse_subscription_headers(
    raw: RawSubscriptionHeaders<'_>,
    updated_at: Option<u64>,
) -> Option<SubscriptionMetadata> {
    let mut meta = SubscriptionMetadata {
        updated_at,
        ..SubscriptionMetadata::default()
    };
    if let Some(info) = raw.userinfo.and_then(parse_subscription_userinfo) {
        meta.upload = info.upload;
        meta.download = info.download;
        meta.total = info.total;
        meta.expire = info.expire;
    }
    meta.title = raw
        .profile_title
        .and_then(|v| decode_subscription_header_text(v, 120))
        .or_else(|| {
            raw.content_disposition
                .and_then(parse_content_disposition_filename)
        });
    meta.update_interval_hours = raw.update_interval.and_then(parse_update_interval_hours);
    meta.web_page_url = raw.web_page_url.and_then(sanitize_subscription_url);
    meta.support_url = raw
        .support_url
        .and_then(sanitize_subscription_url)
        .filter(|u| !is_placeholder_support_url(u));
    meta.announce = raw
        .announce
        .and_then(|v| decode_subscription_header_text(v, 280));
    meta.announce_url = raw.announce_url.and_then(sanitize_subscription_url);
    meta.has_any().then_some(meta)
}

/// Parses a `Subscription-Userinfo` HTTP header value such as
/// `upload=1234; download=5678; total=10737418240; expire=1893456000`.
pub fn parse_subscription_userinfo(header: &str) -> Option<SubscriptionUserInfo> {
    let trimmed = header.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    let body = match trimmed.split_once(':') {
        Some((name, rest)) if name.trim().eq_ignore_ascii_case("subscription-userinfo") => {
            rest.trim()
        }
        _ => trimmed,
    };
    if body.is_empty() {
        return None;
    }
    let mut info = SubscriptionUserInfo::default();
    let mut matched_any = false;
    for part in body.split([';', ',']) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (key, raw_val) = part.split_once('=')?;
        let key = key.trim().to_ascii_lowercase();
        let raw_num = raw_val.trim();
        let val = raw_num.split_once('.').map_or(raw_num, |(head, _)| head);
        match key.as_str() {
            "upload" => {
                info.upload = val.parse::<u64>().ok()?;
                matched_any = true;
            }
            "download" => {
                info.download = val.parse::<u64>().ok()?;
                matched_any = true;
            }
            "total" => {
                info.total = val.parse::<u64>().ok()?;
                matched_any = true;
            }
            "expire" => {
                if val.is_empty() || val.starts_with('-') {
                    info.expire = None;
                } else {
                    let ts = val.parse::<u64>().ok()?;
                    info.expire = (ts > 0).then_some(ts);
                }
                matched_any = true;
            }
            _ => {}
        }
    }
    matched_any.then_some(info)
}

fn decode_base64_str(input: &str) -> Option<String> {
    let compact: Vec<_> = input.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    if compact.is_empty() {
        return None;
    }
    let decoded = [STANDARD, URL_SAFE, STANDARD_NO_PAD, URL_SAFE_NO_PAD]
        .iter()
        .find_map(|e| e.decode(&compact).ok())?;
    String::from_utf8(decoded).ok()
}

fn decode_percent(input: &str) -> io::Result<String> {
    percent_decode_str(input)
        .decode_utf8()
        .map(|s| s.into_owned())
        .map_err(|_| invalid("invalid URI encoding"))
}

fn map_xhttp_xmux_json(xmux: &Map<String, Value>) -> io::Result<Value> {
    let mut out = Map::new();
    for (k, v) in xmux {
        let target = match k.as_str() {
            "maxConcurrency" | "max-concurrency" => "max-concurrency",
            "maxConnections" | "max-connections" => "max-connections",
            "cMaxReuseTimes" | "c-max-reuse-times" => "c-max-reuse-times",
            "hMaxRequestTimes" | "h-max-request-times" => "h-max-request-times",
            "hMaxReusableSecs" | "h-max-reusable-secs" => "h-max-reusable-secs",
            "hKeepAlivePeriod" | "h-keep-alive-period" => "h-keep-alive-period",
            _ => return Err(invalid("unsupported XHTTP xmux field")),
        };
        if !v.is_null() {
            out.insert(target.into(), v.clone());
        }
    }
    Ok(Value::Object(out))
}

fn merge_xhttp_extra_fields(
    opts: &mut Map<String, Value>,
    fields: &Map<String, Value>,
) -> io::Result<()> {
    for (field, value) in fields {
        if value.is_null() {
            continue;
        }
        match field.as_str() {
            "host" | "path" | "mode" => {
                // Outer host/path/mode take priority over extra, matching Xray.
                opts.entry(field.clone()).or_insert_with(|| value.clone());
            }
            "xmux" | "reuse-settings" => {
                let obj = value
                    .as_object()
                    .ok_or_else(|| invalid("invalid XHTTP xmux object"))?;
                opts.insert("reuse-settings".into(), map_xhttp_xmux_json(obj)?);
            }
            "downloadSettings" | "download-settings" => {
                opts.insert("download-settings".into(), value.clone());
            }
            "scMaxConcurrentPosts" => {
                // Removed in Xray v24.12.15; ignore cleanly.
            }
            _ => {
                let mapped = match field.as_str() {
                    "headers" => "headers",
                    "noGRPCHeader" | "no-grpc-header" => "no-grpc-header",
                    "noSSEHeader" | "no-sse-header" => "no-sse-header",
                    "xPaddingBytes" | "x-padding-bytes" => "x-padding-bytes",
                    "xPaddingObfsMode" | "x-padding-obfs-mode" => "x-padding-obfs-mode",
                    "xPaddingKey" | "x-padding-key" => "x-padding-key",
                    "xPaddingHeader" | "x-padding-header" => "x-padding-header",
                    "xPaddingPlacement" | "x-padding-placement" => "x-padding-placement",
                    "xPaddingMethod" | "x-padding-method" => "x-padding-method",
                    "uplinkHTTPMethod" | "uplink-http-method" => "uplink-http-method",
                    "uplinkDataPlacement" | "uplink-data-placement" => "uplink-data-placement",
                    "uplinkDataKey" | "uplink-data-key" => "uplink-data-key",
                    "uplinkChunkSize" | "uplink-chunk-size" => "uplink-chunk-size",
                    "sessionIDPlacement" | "session-id-placement" => "session-id-placement",
                    "sessionIDKey" | "session-id-key" => "session-id-key",
                    "sessionIDTable" | "session-id-table" => "session-id-table",
                    "sessionIDLength" | "session-id-length" => "session-id-length",
                    "seqPlacement" | "seq-placement" => "seq-placement",
                    "seqKey" | "seq-key" => "seq-key",
                    "scMaxEachPostBytes" | "sc-max-each-post-bytes" => "sc-max-each-post-bytes",
                    "scMinPostsIntervalMs" | "sc-min-posts-interval-ms" => {
                        "sc-min-posts-interval-ms"
                    }
                    "scMaxBufferedPosts" | "sc-max-buffered-posts" => "sc-max-buffered-posts",
                    "scStreamUpServerSecs" | "sc-stream-up-server-secs" => {
                        "sc-stream-up-server-secs"
                    }
                    "serverMaxHeaderBytes" | "server-max-header-bytes" => "server-max-header-bytes",
                    _ => return Err(invalid("unsupported XHTTP extra fields")),
                };
                opts.insert(mapped.into(), value.clone());
            }
        }
    }
    Ok(())
}

fn apply_uri_transport(
    node: &mut Value,
    args: &mut BTreeMap<String, String>,
    fail: impl Fn() -> io::Error,
) -> io::Result<()> {
    match args.remove("type").as_deref().unwrap_or("tcp") {
        "raw" | "tcp" => {
            if args
                .remove("headerType")
                .is_some_and(|s| s != "none" && !s.is_empty())
            {
                return Err(invalid("unsupported TCP header"));
            }
            node["network"] = "tcp".into();
        }
        "xhttp" | "splithttp" => {
            node["network"] = "xhttp".into();
            let mut opts = Map::new();
            opts.insert(
                "path".into(),
                json!(
                    args.remove("path")
                        .filter(|p| !p.is_empty())
                        .unwrap_or_else(|| "/".into())
                ),
            );
            for key in ["host", "mode"] {
                if let Some(value) = args.remove(key).filter(|v| !v.is_empty()) {
                    opts.insert(key.into(), value.into());
                }
            }
            if let Some(extra) = args.remove("extra").filter(|s| !s.is_empty()) {
                let fields =
                    serde_json::from_str::<Map<String, Value>>(&extra).map_err(|_| fail())?;
                merge_xhttp_extra_fields(&mut opts, &fields)?;
            }
            node["xhttp-opts"] = Value::Object(opts);
        }
        "ws" => {
            node["network"] = "ws".into();
            let mut opts = Map::new();
            opts.insert(
                "path".into(),
                json!(
                    args.remove("path")
                        .filter(|p| !p.is_empty())
                        .unwrap_or_else(|| "/".into())
                ),
            );
            if let Some(host) = args.remove("host").filter(|v| !v.is_empty()) {
                opts.insert("host".into(), host.into());
            }
            node["ws-opts"] = Value::Object(opts);
        }
        "httpupgrade" => {
            node["network"] = "httpupgrade".into();
            let mut opts = Map::new();
            opts.insert(
                "path".into(),
                json!(
                    args.remove("path")
                        .filter(|p| !p.is_empty())
                        .unwrap_or_else(|| "/".into())
                ),
            );
            if let Some(host) = args.remove("host").filter(|v| !v.is_empty()) {
                opts.insert("host".into(), host.into());
            }
            node["httpupgrade-opts"] = Value::Object(opts);
        }
        "grpc" => {
            node["network"] = "grpc".into();
            let mut opts = Map::new();
            if let Some(sn) = args
                .remove("serviceName")
                .or_else(|| args.remove("path"))
                .filter(|v| !v.is_empty())
            {
                opts.insert("grpc-service-name".into(), sn.into());
            }
            if let Some(auth) = args
                .remove("authority")
                .or_else(|| args.remove("host"))
                .filter(|v| !v.is_empty())
            {
                opts.insert("authority".into(), auth.into());
            }
            if let Some(mode) = args.remove("mode").filter(|v| !v.is_empty())
                && mode == "multi"
            {
                opts.insert("multi-mode".into(), true.into());
            }
            node["grpc-opts"] = Value::Object(opts);
        }
        _ => return Err(invalid("unsupported proxy carrier")),
    }
    Ok(())
}

fn apply_uri_security(
    node: &mut Value,
    args: &mut BTreeMap<String, String>,
    default_security: &str,
    fail: impl Fn() -> io::Error,
) -> io::Result<()> {
    if let Some(alpn) = args.remove("alpn").filter(|v| !v.is_empty()) {
        node["alpn"] = json!(
            alpn.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
        );
    }
    for (field, key) in [("sni", "servername"), ("fp", "client-fingerprint")] {
        if let Some(value) = args.remove(field).filter(|v| !v.is_empty()) {
            node[key] = value.into();
        }
    }
    match args
        .remove("security")
        .as_deref()
        .unwrap_or(default_security)
    {
        "none" => {
            if default_security == "tls" {
                node["tls"] = false.into();
            }
        }
        "tls" => node["tls"] = true.into(),
        "reality" => {
            let pk = args
                .remove("pbk")
                .filter(|v| !v.is_empty())
                .ok_or_else(&fail)?;
            node["tls"] = true.into();
            node["reality-opts"] = json!({
                "public-key": pk,
                "short-id": args.remove("sid").unwrap_or_default(),
            });
            if node.get("client-fingerprint").is_none() {
                node["client-fingerprint"] = "chrome".into();
            }
            if args.get("spx").is_some_and(|s| s == "/") {
                args.remove("spx");
            }
        }
        _ => return Err(invalid("unsupported proxy security")),
    }
    Ok(())
}

fn apply_uri_finalmask(node: &mut Value, args: &mut BTreeMap<String, String>) -> io::Result<()> {
    const MAX_URI_FINALMASK_BYTES: usize = 16_384;
    let fm = args.remove("fm").filter(|v| !v.is_empty());
    let finalmask = args.remove("finalmask").filter(|v| !v.is_empty());
    let raw = match (fm, finalmask) {
        (Some(_), Some(_)) => return Err(invalid("duplicate finalmask URI option")),
        (Some(v), None) | (None, Some(v)) => v,
        (None, None) => return Ok(()),
    };
    if raw.len() > MAX_URI_FINALMASK_BYTES {
        return Err(invalid("finalmask URI option exceeds size limit"));
    }
    // Some share-link generators percent-encode JSON query parameters twice.
    let parsed: Value = match serde_json::from_str(&raw) {
        Ok(value) => value,
        Err(_) => {
            let decoded = decode_percent(&raw)?;
            if decoded.len() > MAX_URI_FINALMASK_BYTES {
                return Err(invalid("finalmask URI option exceeds size limit"));
            }
            serde_json::from_str(&decoded).map_err(|_| invalid("invalid finalmask URI option"))?
        }
    };
    let validated = crate::outbound::validate_finalmask(parsed)?;
    if !validated.is_empty() {
        node["finalmask"] = Value::Object(validated);
    }
    Ok(())
}

fn reject_insecure_and_unknown_args(args: &mut BTreeMap<String, String>) -> io::Result<()> {
    for flag in ["allowInsecure", "insecure"] {
        if args
            .remove(flag)
            .is_some_and(|s| s != "0" && !s.eq_ignore_ascii_case("false"))
        {
            return Err(invalid("insecure TLS option is unsupported"));
        }
    }
    if args.values().any(|v| !v.is_empty()) {
        return Err(invalid("unsupported URI options"));
    }
    Ok(())
}

fn parse_vless_uri(line: &str, index: usize) -> io::Result<Value> {
    let fail = || invalid("invalid VLESS URI");
    let parsed = Url::parse(line).map_err(|_| fail())?;
    if parsed.scheme() != "vless"
        || parsed.password().is_some()
        || !matches!(parsed.path(), "" | "/")
    {
        return Err(fail());
    }
    let server = parsed.host_str().ok_or_else(fail)?.trim_matches(['[', ']']);
    let user = uuid::Uuid::parse_str(parsed.username()).map_err(|_| fail())?;
    let port = parsed.port().filter(|v| *v != 0).ok_or_else(fail)?;
    let name = if let Some(label) = parsed.fragment().filter(|n| !n.is_empty()) {
        decode_percent(label)?
    } else {
        format!("VLESS {index}")
    };
    let mut args = BTreeMap::new();
    for (k, v) in parsed.query_pairs() {
        if args.insert(k.into_owned(), v.into_owned()).is_some() {
            return Err(fail());
        }
    }
    let mut node = json!({
        "name": name,
        "type": "vless",
        "uuid": user.to_string(),
        "server": server,
        "port": port,
        "udp": true,
        "packet-encoding": "xudp",
    });
    for (field, key) in [
        ("encryption", "encryption"),
        ("flow", "flow"),
        ("packetEncoding", "packet-encoding"),
    ] {
        if let Some(value) = args.remove(field).filter(|v| !v.is_empty()) {
            node[key] = value.into();
        }
    }
    apply_uri_security(&mut node, &mut args, "none", fail)?;
    apply_uri_transport(&mut node, &mut args, fail)?;
    apply_uri_finalmask(&mut node, &mut args)?;
    reject_insecure_and_unknown_args(&mut args)?;
    Ok(node)
}

fn parse_trojan_uri(line: &str, index: usize) -> io::Result<Value> {
    let fail = || invalid("invalid Trojan URI");
    let parsed = Url::parse(line).map_err(|_| fail())?;
    if parsed.scheme() != "trojan" || !matches!(parsed.path(), "" | "/") {
        return Err(fail());
    }
    let server = parsed.host_str().ok_or_else(fail)?.trim_matches(['[', ']']);
    let raw_pass = match parsed.password() {
        Some(p) => format!("{}:{p}", parsed.username()),
        None => parsed.username().to_owned(),
    };
    let password = decode_percent(&raw_pass)?;
    if password.is_empty() {
        return Err(fail());
    }
    let port = parsed.port().filter(|v| *v != 0).ok_or_else(fail)?;
    let name = if let Some(label) = parsed.fragment().filter(|n| !n.is_empty()) {
        decode_percent(label)?
    } else {
        format!("Trojan {index}")
    };
    let mut args = BTreeMap::new();
    for (k, v) in parsed.query_pairs() {
        if args.insert(k.into_owned(), v.into_owned()).is_some() {
            return Err(fail());
        }
    }
    let mut node = json!({
        "name": name,
        "type": "trojan",
        "password": password,
        "server": server,
        "port": port,
        "udp": true,
    });
    apply_uri_security(&mut node, &mut args, "tls", fail)?;
    apply_uri_transport(&mut node, &mut args, fail)?;
    apply_uri_finalmask(&mut node, &mut args)?;
    reject_insecure_and_unknown_args(&mut args)?;
    Ok(node)
}

fn parse_vmess_uri(line: &str, index: usize) -> io::Result<Value> {
    let fail = || invalid("invalid VMess URI");
    let encoded = line.strip_prefix("vmess://").ok_or_else(fail)?;
    let decoded = decode_base64_str(encoded).ok_or_else(fail)?;
    let body: Map<String, Value> = serde_json::from_str(&decoded).map_err(|_| fail())?;
    let get_str = |k: &str| {
        body.get(k)
            .and_then(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .or_else(|| v.as_u64().map(|n| n.to_string()))
            })
            .filter(|s| !s.is_empty())
    };
    let server = get_str("add").ok_or_else(fail)?;
    let port: u16 = get_str("port")
        .and_then(|s| s.parse().ok())
        .filter(|&p| p != 0)
        .ok_or_else(fail)?;
    let uuid = get_str("id").ok_or_else(fail)?;
    if get_str("aid")
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0)
        != 0
    {
        return Err(invalid("legacy VMess alterId is unsupported"));
    }
    let name = get_str("ps").unwrap_or_else(|| format!("VMess {index}"));
    let mut node = json!({
        "name": name,
        "type": "vmess",
        "server": server,
        "port": port,
        "uuid": uuid,
        "cipher": get_str("scy").unwrap_or_else(|| "auto".into()),
        "udp": true,
    });
    let tls = get_str("tls").is_some_and(|v| v.eq_ignore_ascii_case("tls"));
    if tls {
        node["tls"] = true.into();
        if let Some(sni) = get_str("sni").or_else(|| get_str("host")) {
            node["servername"] = sni.into();
        }
        if let Some(alpn) = get_str("alpn") {
            node["alpn"] = json!(
                alpn.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
            );
        }
        if let Some(fp) = get_str("fp") {
            node["client-fingerprint"] = fp.into();
        }
    }
    match get_str("net").as_deref().unwrap_or("tcp") {
        "tcp" | "raw" => {
            if get_str("type").is_some_and(|t| t != "none") {
                return Err(invalid("unsupported VMess TCP header"));
            }
            node["network"] = "tcp".into();
        }
        "ws" => {
            node["network"] = "ws".into();
            let mut opts = json!({"path": get_str("path").unwrap_or_else(|| "/".into())});
            if let Some(host) = get_str("host") {
                opts["host"] = host.into();
            }
            node["ws-opts"] = opts;
        }
        "httpupgrade" => {
            node["network"] = "httpupgrade".into();
            let mut opts = json!({"path": get_str("path").unwrap_or_else(|| "/".into())});
            if let Some(host) = get_str("host") {
                opts["host"] = host.into();
            }
            node["httpupgrade-opts"] = opts;
        }
        "grpc" => {
            node["network"] = "grpc".into();
            let mut opts = Map::new();
            if let Some(path) = get_str("path") {
                opts.insert("grpc-service-name".into(), path.into());
            }
            if let Some(host) = get_str("host") {
                opts.insert("authority".into(), host.into());
            }
            node["grpc-opts"] = Value::Object(opts);
        }
        "xhttp" | "splithttp" => {
            node["network"] = "xhttp".into();
            let mut opts = json!({"path": get_str("path").unwrap_or_else(|| "/".into())});
            if let Some(host) = get_str("host") {
                opts["host"] = host.into();
            }
            node["xhttp-opts"] = opts;
        }
        _ => return Err(invalid("unsupported VMess carrier")),
    }
    Ok(node)
}

fn parse_ss_uri(line: &str, index: usize) -> io::Result<Value> {
    let fail = || invalid("invalid Shadowsocks URI");
    let rest = line.strip_prefix("ss://").ok_or_else(fail)?;
    let (main, fragment) = match rest.split_once('#') {
        Some((l, r)) => (l, Some(r)),
        None => (rest, None),
    };
    let (main, query) = match main.split_once('?') {
        Some((l, r)) => (l, Some(r)),
        None => (main, None),
    };
    if let Some(q) = query
        && !q.is_empty()
    {
        // Reject plugin query params which Xray does not execute.
        return Err(invalid("unsupported Shadowsocks URI options"));
    }
    let name = match fragment.filter(|s| !s.is_empty()) {
        Some(f) => decode_percent(f)?,
        None => format!("Shadowsocks {index}"),
    };
    let (method, password, server, port) = if let Some((userinfo, hostport)) = main.split_once('@')
    {
        let userinfo = decode_percent(userinfo)?;
        let (method, password) = if let Some(pair) = userinfo.split_once(':') {
            (pair.0.to_owned(), pair.1.to_owned())
        } else {
            let decoded = decode_base64_str(&userinfo).ok_or_else(fail)?;
            let (m, p) = decoded.split_once(':').ok_or_else(fail)?;
            (m.to_owned(), p.to_owned())
        };
        let parsed = Url::parse(&format!("http://{hostport}")).map_err(|_| fail())?;
        let host = parsed
            .host_str()
            .ok_or_else(fail)?
            .trim_matches(['[', ']'])
            .to_owned();
        let port = parsed.port().filter(|&p| p != 0).ok_or_else(fail)?;
        (method, password, host, port)
    } else {
        let decoded = decode_base64_str(main).ok_or_else(fail)?;
        let (creds, hostport) = decoded.rsplit_once('@').ok_or_else(fail)?;
        let (method, password) = creds.split_once(':').ok_or_else(fail)?;
        let parsed = Url::parse(&format!("http://{hostport}")).map_err(|_| fail())?;
        let host = parsed
            .host_str()
            .ok_or_else(fail)?
            .trim_matches(['[', ']'])
            .to_owned();
        let port = parsed.port().filter(|&p| p != 0).ok_or_else(fail)?;
        (method.to_owned(), password.to_owned(), host, port)
    };
    if method.is_empty() || password.is_empty() || server.is_empty() {
        return Err(fail());
    }
    Ok(json!({
        "name": name,
        "type": "ss",
        "server": server,
        "port": port,
        "cipher": method,
        "password": password,
        "udp": true,
    }))
}

fn parse_hysteria2_uri(line: &str, index: usize) -> io::Result<Value> {
    let fail = || invalid("invalid Hysteria2 URI");
    let parsed = Url::parse(line).map_err(|_| fail())?;
    if !matches!(parsed.scheme(), "hysteria2" | "hy2") || !matches!(parsed.path(), "" | "/") {
        return Err(fail());
    }
    let server = parsed.host_str().ok_or_else(fail)?.trim_matches(['[', ']']);
    let raw_pass = match parsed.password() {
        Some(p) => format!("{}:{p}", parsed.username()),
        None => parsed.username().to_owned(),
    };
    let password = decode_percent(&raw_pass)?;
    if password.is_empty() {
        return Err(fail());
    }
    let port = parsed.port().filter(|&p| p != 0).unwrap_or(443);
    let name = if let Some(label) = parsed.fragment().filter(|n| !n.is_empty()) {
        decode_percent(label)?
    } else {
        format!("Hysteria2 {index}")
    };
    let mut args = BTreeMap::new();
    for (k, v) in parsed.query_pairs() {
        args.insert(k.into_owned(), v.into_owned());
    }
    let mut node = json!({
        "name": name,
        "type": "hysteria2",
        "server": server,
        "port": port,
        "password": password,
        "udp": true,
    });
    if let Some(sni) = args.remove("sni").filter(|v| !v.is_empty()) {
        node["sni"] = sni.into();
    }
    if let Some(obfs) = args.remove("obfs").filter(|v| !v.is_empty()) {
        node["obfs"] = obfs.into();
    }
    if let Some(pw) = args.remove("obfs-password").filter(|v| !v.is_empty()) {
        node["obfs-password"] = pw.into();
    }
    if let Some(alpn) = args.remove("alpn").filter(|v| !v.is_empty()) {
        node["alpn"] = json!(
            alpn.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
        );
    }
    if let Some(mport) = args
        .remove("mport")
        .or_else(|| args.remove("ports"))
        .filter(|v| !v.is_empty())
    {
        let (canonical, _) = crate::outbound::parse_port_ranges(&mport)?;
        node["ports"] = canonical.into();
    }
    apply_uri_finalmask(&mut node, &mut args)?;
    // PinSHA256 not supported in Xray Hysteria2 yet; reject if unknown, accept empty.
    reject_insecure_and_unknown_args(&mut args)?;
    Ok(node)
}

fn parse_socks_or_http_uri(line: &str, index: usize) -> io::Result<Value> {
    let fail = || invalid("invalid proxy URI");
    let parsed = Url::parse(line).map_err(|_| fail())?;
    let (kind, default_tls, default_port) = match parsed.scheme() {
        "socks" | "socks5" => ("socks5", false, 1080u16),
        "http" => ("http", false, 80u16),
        "https" => ("http", true, 443u16),
        _ => return Err(fail()),
    };
    let server = parsed.host_str().ok_or_else(fail)?.trim_matches(['[', ']']);
    let port = parsed.port().unwrap_or(default_port);
    if port == 0 {
        return Err(fail());
    }
    let name = if let Some(label) = parsed.fragment().filter(|n| !n.is_empty()) {
        decode_percent(label)?
    } else {
        format!("{} {index}", kind.to_uppercase())
    };
    let mut node = json!({
        "name": name,
        "type": kind,
        "server": server,
        "port": port,
    });
    if default_tls {
        node["tls"] = true.into();
    }
    if !parsed.username().is_empty() {
        node["username"] = decode_percent(parsed.username())?.into();
        if let Some(pass) = parsed.password() {
            node["password"] = decode_percent(pass)?.into();
        }
    }
    Ok(node)
}

fn uri(line: &str, index: usize) -> io::Result<Value> {
    if line.starts_with("vless://") {
        parse_vless_uri(line, index)
    } else if line.starts_with("trojan://") {
        parse_trojan_uri(line, index)
    } else if line.starts_with("vmess://") {
        parse_vmess_uri(line, index)
    } else if line.starts_with("ss://") {
        parse_ss_uri(line, index)
    } else if line.starts_with("hysteria2://") || line.starts_with("hy2://") {
        parse_hysteria2_uri(line, index)
    } else if line.starts_with("socks://")
        || line.starts_with("socks5://")
        || line.starts_with("http://")
        || line.starts_with("https://")
    {
        parse_socks_or_http_uri(line, index)
    } else {
        Err(invalid("unsupported proxy URI scheme"))
    }
}

fn is_uri_line(line: &str) -> bool {
    [
        "vless://",
        "trojan://",
        "vmess://",
        "ss://",
        "hysteria2://",
        "hy2://",
        "socks://",
        "socks5://",
    ]
    .iter()
    .any(|prefix| line.starts_with(prefix))
}

fn uniquify_name(base: String, seen: &mut BTreeSet<String>) -> String {
    let clean = base.trim();
    let base = if clean.is_empty() {
        "Node".to_owned()
    } else {
        clean.to_owned()
    };
    if seen.insert(base.clone()) {
        return base;
    }
    let mut n = 2usize;
    loop {
        let candidate = format!("{base} ({n})");
        if seen.insert(candidate.clone()) {
            return candidate;
        }
        n += 1;
    }
}

fn apply_xray_stream_to_mihomo(node: &mut Value, stream: &Map<String, Value>) -> io::Result<()> {
    let security = stream
        .get("security")
        .and_then(Value::as_str)
        .unwrap_or("none");
    match security {
        "none" | "" => {}
        "tls" => {
            node["tls"] = true.into();
            if let Some(tls) = stream.get("tlsSettings").and_then(Value::as_object) {
                if tls.get("allowInsecure").and_then(Value::as_bool) == Some(true) {
                    return Err(invalid("Xray outbound disables certificate verification"));
                }
                if let Some(sni) = tls
                    .get("serverName")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    node["servername"] = sni.into();
                }
                if let Some(alpn) = tls.get("alpn").and_then(Value::as_array) {
                    let list: Vec<_> = alpn
                        .iter()
                        .filter_map(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .collect();
                    if !list.is_empty() {
                        node["alpn"] = json!(list);
                    }
                }
                if let Some(fp) = tls
                    .get("fingerprint")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    node["client-fingerprint"] = fp.into();
                }
            }
        }
        "reality" => {
            node["tls"] = true.into();
            let reality = stream
                .get("realitySettings")
                .and_then(Value::as_object)
                .ok_or_else(|| invalid("missing Xray realitySettings"))?;
            let pk = reality
                .get("publicKey")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| invalid("missing Xray REALITY publicKey"))?;
            node["reality-opts"] = json!({
                "public-key": pk,
                "short-id": reality.get("shortId").and_then(Value::as_str).unwrap_or_default(),
            });
            if let Some(sni) = reality
                .get("serverName")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                node["servername"] = sni.into();
            }
            if let Some(fp) = reality
                .get("fingerprint")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                node["client-fingerprint"] = fp.into();
            }
        }
        _ => return Err(invalid("unsupported Xray stream security")),
    }
    match stream
        .get("method")
        .or_else(|| stream.get("network"))
        .and_then(Value::as_str)
        .unwrap_or("raw")
    {
        "raw" | "tcp" => {
            if matches!(
                node.get("type").and_then(Value::as_str),
                Some("vless" | "trojan" | "vmess")
            ) {
                node["network"] = "tcp".into();
            }
        }
        "xhttp" | "splithttp" => {
            node["network"] = "xhttp".into();
            let xhttp = stream
                .get("xhttpSettings")
                .or_else(|| stream.get("splithttpSettings"))
                .and_then(Value::as_object);
            let mut opts = Map::new();
            opts.insert("path".into(), json!("/"));
            if let Some(xhttp) = xhttp {
                for key in ["path", "host", "mode"] {
                    if let Some(v) = xhttp
                        .get(key)
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        opts.insert(key.into(), v.into());
                    }
                }
                if let Some(extra) = xhttp.get("extra").and_then(Value::as_object) {
                    merge_xhttp_extra_fields(&mut opts, extra)?;
                } else {
                    let mut rest = xhttp.clone();
                    rest.remove("path");
                    rest.remove("host");
                    rest.remove("mode");
                    rest.remove("extra");
                    merge_xhttp_extra_fields(&mut opts, &rest)?;
                }
            }
            node["xhttp-opts"] = Value::Object(opts);
        }
        "ws" | "websocket" => {
            node["network"] = "ws".into();
            let mut opts = Map::new();
            opts.insert("path".into(), json!("/"));
            if let Some(ws) = stream.get("wsSettings").and_then(Value::as_object) {
                if let Some(path) = ws
                    .get("path")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    opts.insert("path".into(), path.into());
                }
                if let Some(host) = ws
                    .get("host")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    opts.insert("host".into(), host.into());
                }
                if let Some(headers) = ws.get("headers").and_then(Value::as_object) {
                    let mut clean = Map::new();
                    for (k, v) in headers {
                        if k.eq_ignore_ascii_case("host") {
                            if !opts.contains_key("host")
                                && let Some(s) = v.as_str().filter(|s| !s.is_empty())
                            {
                                opts.insert("host".into(), s.into());
                            }
                        } else if let Some(s) = v.as_str() {
                            clean.insert(k.clone(), s.into());
                        }
                    }
                    if !clean.is_empty() {
                        opts.insert("headers".into(), Value::Object(clean));
                    }
                }
                if let Some(hb) = ws.get("heartbeatPeriod").and_then(Value::as_u64) {
                    opts.insert("heartbeat-period".into(), json!(hb));
                }
            }
            node["ws-opts"] = Value::Object(opts);
        }
        "httpupgrade" => {
            node["network"] = "httpupgrade".into();
            let mut opts = Map::new();
            opts.insert("path".into(), json!("/"));
            if let Some(hu) = stream.get("httpupgradeSettings").and_then(Value::as_object) {
                if let Some(path) = hu
                    .get("path")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    opts.insert("path".into(), path.into());
                }
                if let Some(host) = hu
                    .get("host")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    opts.insert("host".into(), host.into());
                }
                if let Some(headers) = hu.get("headers").and_then(Value::as_object)
                    && !headers.is_empty()
                {
                    opts.insert("headers".into(), Value::Object(headers.clone()));
                }
            }
            node["httpupgrade-opts"] = Value::Object(opts);
        }
        "grpc" => {
            node["network"] = "grpc".into();
            let mut opts = Map::new();
            if let Some(grpc) = stream.get("grpcSettings").and_then(Value::as_object) {
                if let Some(sn) = grpc
                    .get("serviceName")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    opts.insert("grpc-service-name".into(), sn.into());
                }
                if let Some(auth) = grpc
                    .get("authority")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    opts.insert("authority".into(), auth.into());
                }
                if let Some(m) = grpc.get("multiMode").and_then(Value::as_bool) {
                    opts.insert("multi-mode".into(), m.into());
                }
            }
            node["grpc-opts"] = Value::Object(opts);
        }
        "hysteria" => {}
        _ => return Err(invalid("unsupported Xray stream network")),
    }
    if let Some(raw_fm) = stream.get("finalmask").filter(|v| !v.is_null()) {
        let normalized = crate::outbound::validate_finalmask(raw_fm.clone())?;
        if !normalized.is_empty() {
            node["finalmask"] = Value::Object(normalized);
        }
    }
    Ok(())
}

fn xray_outbound_to_mihomo(
    outbound: &Map<String, Value>,
    name: String,
) -> io::Result<Option<Value>> {
    let fail = || invalid("invalid Xray outbound settings");
    let protocol = outbound
        .get("protocol")
        .and_then(Value::as_str)
        .ok_or_else(fail)?;
    if matches!(protocol, "freedom" | "direct" | "blackhole" | "dns") {
        return Ok(None);
    }
    let settings = outbound
        .get("settings")
        .and_then(Value::as_object)
        .ok_or_else(fail)?;
    let stream = outbound.get("streamSettings").and_then(Value::as_object);
    let mut node = match protocol {
        "vless" => {
            let (server, user) =
                if let Some(vnext) = settings.get("vnext").and_then(Value::as_array) {
                    let first = vnext.first().and_then(Value::as_object).ok_or_else(fail)?;
                    let user = first
                        .get("users")
                        .and_then(Value::as_array)
                        .and_then(|u| u.first())
                        .and_then(Value::as_object)
                        .ok_or_else(fail)?;
                    (first, user)
                } else {
                    (settings, settings)
                };
            let address = server
                .get("address")
                .and_then(Value::as_str)
                .ok_or_else(fail)?;
            let port = server
                .get("port")
                .and_then(Value::as_u64)
                .ok_or_else(fail)?;
            let id = user.get("id").and_then(Value::as_str).ok_or_else(fail)?;
            let mut n = json!({
                "name": name,
                "type": "vless",
                "server": address,
                "port": port,
                "uuid": id,
                "udp": true,
                "packet-encoding": "xudp",
            });
            if let Some(enc) = user
                .get("encryption")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                n["encryption"] = enc.into();
            }
            if let Some(flow) = user
                .get("flow")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                n["flow"] = flow.into();
            }
            n
        }
        "trojan" => {
            let server = settings
                .get("servers")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_object)
                .unwrap_or(settings);
            let address = server
                .get("address")
                .and_then(Value::as_str)
                .ok_or_else(fail)?;
            let port = server
                .get("port")
                .and_then(Value::as_u64)
                .ok_or_else(fail)?;
            let password = server
                .get("password")
                .and_then(Value::as_str)
                .ok_or_else(fail)?;
            json!({
                "name": name,
                "type": "trojan",
                "server": address,
                "port": port,
                "password": password,
                "udp": true,
            })
        }
        "vmess" => {
            let (server, user) =
                if let Some(vnext) = settings.get("vnext").and_then(Value::as_array) {
                    let first = vnext.first().and_then(Value::as_object).ok_or_else(fail)?;
                    let user = first
                        .get("users")
                        .and_then(Value::as_array)
                        .and_then(|u| u.first())
                        .and_then(Value::as_object)
                        .ok_or_else(fail)?;
                    (first, user)
                } else {
                    (settings, settings)
                };
            let address = server
                .get("address")
                .and_then(Value::as_str)
                .ok_or_else(fail)?;
            let port = server
                .get("port")
                .and_then(Value::as_u64)
                .ok_or_else(fail)?;
            let id = user.get("id").and_then(Value::as_str).ok_or_else(fail)?;
            json!({
                "name": name,
                "type": "vmess",
                "server": address,
                "port": port,
                "uuid": id,
                "cipher": user.get("security").and_then(Value::as_str).unwrap_or("auto"),
                "udp": true,
            })
        }
        "shadowsocks" => {
            let server = settings
                .get("servers")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_object)
                .unwrap_or(settings);
            let address = server
                .get("address")
                .and_then(Value::as_str)
                .ok_or_else(fail)?;
            let port = server
                .get("port")
                .and_then(Value::as_u64)
                .ok_or_else(fail)?;
            let method = server
                .get("method")
                .and_then(Value::as_str)
                .ok_or_else(fail)?;
            let password = server
                .get("password")
                .and_then(Value::as_str)
                .ok_or_else(fail)?;
            json!({
                "name": name,
                "type": "ss",
                "server": address,
                "port": port,
                "cipher": method,
                "password": password,
                "udp": true,
            })
        }
        "hysteria" => {
            let address = settings
                .get("address")
                .and_then(Value::as_str)
                .ok_or_else(fail)?;
            let port = settings
                .get("port")
                .and_then(Value::as_u64)
                .ok_or_else(fail)?;
            let hy = stream
                .and_then(|s| s.get("hysteriaSettings"))
                .and_then(Value::as_object)
                .ok_or_else(fail)?;
            let auth = hy.get("auth").and_then(Value::as_str).ok_or_else(fail)?;
            let mut n = json!({
                "name": name,
                "type": "hysteria2",
                "server": address,
                "port": port,
                "password": auth,
                "udp": true,
            });
            if let Some(tls) = stream
                .and_then(|s| s.get("tlsSettings"))
                .and_then(Value::as_object)
            {
                if tls.get("allowInsecure").and_then(Value::as_bool) == Some(true) {
                    return Err(invalid("Xray outbound disables certificate verification"));
                }
                if let Some(sni) = tls
                    .get("serverName")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    n["sni"] = sni.into();
                }
                if let Some(alpn) = tls.get("alpn").and_then(Value::as_array) {
                    let list: Vec<_> = alpn
                        .iter()
                        .filter_map(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .collect();
                    if !list.is_empty() {
                        n["alpn"] = json!(list);
                    }
                }
            }
            if let Some(raw_fm) = stream
                .and_then(|s| s.get("finalmask"))
                .filter(|v| !v.is_null())
            {
                let mut fm = crate::outbound::validate_finalmask(raw_fm.clone())?;
                if let Some(Value::Array(udp)) = fm.get_mut("udp") {
                    let extracted_pw = udp.first().and_then(|first| {
                        let is_salamander = first
                            .get("type")
                            .and_then(Value::as_str)
                            .is_some_and(|t| t.eq_ignore_ascii_case("salamander"));
                        if !is_salamander {
                            return None;
                        }
                        let settings = first.get("settings")?.as_object()?;
                        if !settings.get("packetSize").is_none_or(Value::is_null)
                            || !settings
                                .keys()
                                .all(|k| matches!(k.as_str(), "password" | "packetSize"))
                        {
                            return None;
                        }
                        settings
                            .get("password")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                    });
                    if let Some(pw) = extracted_pw {
                        n["obfs"] = "salamander".into();
                        n["obfs-password"] = pw.into();
                        udp.remove(0);
                    }
                    if udp.is_empty() {
                        fm.remove("udp");
                    }
                }
                if !fm.is_empty() {
                    n["finalmask"] = Value::Object(fm);
                }
            }
            return Ok(Some(n));
        }
        "socks" | "http" => {
            let server = settings
                .get("servers")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_object)
                .unwrap_or(settings);
            let address = server
                .get("address")
                .and_then(Value::as_str)
                .ok_or_else(fail)?;
            let port = server
                .get("port")
                .and_then(Value::as_u64)
                .ok_or_else(fail)?;
            let mut n = json!({
                "name": name,
                "type": if protocol == "socks" { "socks5" } else { "http" },
                "server": address,
                "port": port,
            });
            let user = server
                .get("users")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_object)
                .unwrap_or(server);
            if let Some(u) = user.get("user").and_then(Value::as_str) {
                n["username"] = u.into();
            }
            if let Some(p) = user.get("pass").and_then(Value::as_str) {
                n["password"] = p.into();
            }
            n
        }
        _ => return Err(invalid("unsupported Xray outbound protocol")),
    };
    if let Some(stream) = stream {
        apply_xray_stream_to_mihomo(&mut node, stream)?;
    }
    Ok(Some(node))
}

fn import_xray_configs(configs: &[Value]) -> io::Result<Value> {
    let mut proxies = Vec::new();
    let mut seen_names = BTreeSet::new();
    for (cfg_idx, cfg) in configs.iter().enumerate() {
        let Some(obj) = cfg.as_object() else {
            return Err(invalid("invalid Xray subscription entry"));
        };
        let remarks = obj
            .get("remarks")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let outbounds = obj
            .get("outbounds")
            .and_then(Value::as_array)
            .ok_or_else(|| invalid("Xray subscription entry missing outbounds"))?;
        let proxy_outbounds: Vec<_> = outbounds
            .iter()
            .filter_map(Value::as_object)
            .filter(|o| {
                !matches!(
                    o.get("protocol").and_then(Value::as_str),
                    Some("freedom" | "direct" | "blackhole" | "dns")
                )
            })
            .collect();
        let multiple = proxy_outbounds.len() > 1;
        for (out_idx, outbound) in proxy_outbounds.into_iter().enumerate() {
            let tag = outbound
                .get("tag")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let raw_name = match (remarks, tag, multiple) {
                (Some(r), Some(t), true) => format!("{r} · {t}"),
                (Some(r), None, true) => format!("{r} · {}", out_idx + 1),
                (Some(r), _, false) => r.to_owned(),
                (None, Some(t), _) => t.to_owned(),
                (None, None, _) => format!("Xray {}-{}", cfg_idx + 1, out_idx + 1),
            };
            let name = uniquify_name(raw_name, &mut seen_names);
            if let Some(node) = xray_outbound_to_mihomo(outbound, name)? {
                proxies.push(node);
            }
        }
    }
    if proxies.is_empty() {
        return Err(invalid("no proxy outbounds found in Xray subscription"));
    }
    Ok(json!({"proxies": proxies}))
}

/// Explicit, standalone import. Never used by a subscription refresh.
pub fn vless_only(bytes: &[u8]) -> io::Result<Vec<u8>> {
    let source = document(bytes)?;
    let nodes: Vec<_> = source["proxies"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|node| node["type"] == "vless")
        .collect();
    if nodes.is_empty() {
        return Err(invalid("no inline VLESS nodes"));
    }
    let data = serde_json::to_vec(&json!({"proxies": nodes}))?;
    Import::parse(&data)?.finish()
}

fn document(bytes: &[u8]) -> io::Result<Value> {
    if bytes.len() > MAX_PROFILE_BYTES {
        return Err(invalid("subscription exceeds 1 MiB"));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| invalid("subscription encoding"))?
        .trim_start_matches('\u{feff}')
        .trim();
    let raw;
    let input = if !text.is_empty()
        && text
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"+/=_-".contains(&c) || c.is_ascii_whitespace())
    {
        let compact: Vec<_> = text.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
        raw = [STANDARD, URL_SAFE, STANDARD_NO_PAD, URL_SAFE_NO_PAD]
            .iter()
            .find_map(|e| e.decode(&compact).ok())
            .ok_or_else(|| invalid("invalid Base64 subscription"))?;
        std::str::from_utf8(&raw)
            .map_err(|_| invalid("invalid Base64 payload"))?
            .trim_start_matches('\u{feff}')
            .trim()
    } else {
        text
    };
    if let Some(first_line) = input.lines().map(str::trim).find(|s| !s.is_empty())
        && is_uri_line(first_line)
    {
        let mut nodes = Vec::new();
        let mut seen = BTreeSet::new();
        for line in input.lines().map(str::trim).filter(|s| !s.is_empty()) {
            if nodes.len() >= 2048 {
                return Err(invalid("too many proxy nodes"));
            }
            let mut node = uri(line, nodes.len() + 1)?;
            let name = node["name"].as_str().unwrap_or_default().to_owned();
            node["name"] = uniquify_name(name, &mut seen).into();
            nodes.push(node);
        }
        return Ok(json!({"proxies": nodes}));
    }
    if input.starts_with('[')
        && let Ok(Value::Array(items)) = serde_json::from_str::<Value>(input)
        && !items.is_empty()
        && items.iter().all(|v| v.get("outbounds").is_some())
    {
        return import_xray_configs(&items);
    }
    let parsed = serde_saphyr::from_str::<Value>(input)
        .ok()
        .filter(Value::is_object)
        .ok_or_else(|| invalid("invalid Mihomo subscription or unsupported URI list"))?;
    if parsed.get("outbounds").is_some()
        && parsed.get("proxies").is_none()
        && parsed.get("proxy-groups").is_none()
        && parsed.get("rules").is_none()
    {
        return import_xray_configs(&[parsed]);
    }
    Ok(parsed)
}

fn compile_regex_list(text: &str) -> io::Result<Vec<Regex>> {
    if text.len() > 1024 {
        return Err(invalid("invalid proxy filter"));
    }
    let mut list = Vec::new();
    for segment in text.split('`') {
        if segment.is_empty() {
            continue;
        }
        let compiled = RegexBuilder::new(segment)
            .size_limit(512 * 1024)
            .build()
            .map_err(|_| invalid("unsupported proxy filter"))?;
        list.push(compiled);
    }
    Ok(list)
}

pub(crate) fn compile_name_filter(
    filter: Option<&str>,
    exclude_filter: Option<&str>,
) -> io::Result<impl Fn(&str) -> bool + use<>> {
    let include = filter.map(compile_regex_list).transpose()?;
    let exclude = exclude_filter.map(compile_regex_list).transpose()?;
    Ok(move |name: &str| {
        include
            .as_ref()
            .is_none_or(|list| list.is_empty() || list.iter().any(|r| r.is_match(name)))
            && !exclude
                .as_ref()
                .is_some_and(|list| list.iter().any(|r| r.is_match(name)))
    })
}

fn pattern_str<'a>(v: &'a Value, key: &str) -> io::Result<Option<&'a str>> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.len() <= 1024 => Ok(Some(s.as_str())),
        Some(_) => Err(invalid("invalid proxy filter")),
    }
}

pub(crate) fn filtered(v: &Value) -> io::Result<impl Fn(&str) -> bool + use<>> {
    compile_name_filter(pattern_str(v, "filter")?, pattern_str(v, "exclude-filter")?)
}

pub(crate) fn parse_provider_items(items: &[Value]) -> io::Result<Vec<Value>> {
    let mut out = Vec::with_capacity(items.len());
    let mut seen = BTreeSet::new();
    for (idx, item) in items.iter().enumerate() {
        if out.len() >= 2048 {
            return Err(invalid("too many proxy nodes"));
        }
        match item {
            Value::Object(_) => out.push(item.clone()),
            Value::String(line) => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let mut node = uri(trimmed, idx + 1)?;
                let name = node["name"].as_str().unwrap_or_default().to_owned();
                node["name"] = uniquify_name(name, &mut seen).into();
                out.push(node);
            }
            _ => return Err(invalid("invalid proxy provider body")),
        }
    }
    Ok(out)
}

pub(crate) fn parse_provider_payload_bytes(bytes: &[u8]) -> io::Result<Vec<Value>> {
    let mut doc = document(bytes)?;
    if doc.get("proxy-providers").is_some() {
        return Err(invalid("nested proxy providers are unsupported"));
    }
    if let Some(proxies) = doc.get_mut("proxies").map(Value::take) {
        let Value::Array(items) = proxies else {
            return Err(invalid("invalid proxy provider body"));
        };
        return parse_provider_items(&items);
    }
    if let Some(payload) = doc.get_mut("payload").map(Value::take) {
        let Value::Array(items) = payload else {
            return Err(invalid("invalid proxy provider body"));
        };
        return parse_provider_items(&items);
    }
    Err(invalid("invalid proxy provider body"))
}

/// One import transaction. The caller downloads only the named HTTPS bodies.
pub struct Import {
    root: Value,
    providers: BTreeMap<String, Value>,
    loaded: BTreeMap<String, Vec<String>>,
    remaining: usize,
}
impl Import {
    pub fn parse(bytes: &[u8]) -> io::Result<Self> {
        let mut root = document(bytes)?;
        let providers: BTreeMap<String, Value> = root
            .as_object_mut()
            .and_then(|o| o.remove("proxy-providers"))
            .map(serde_json::from_value)
            .transpose()
            .map_err(|_| invalid("invalid proxy-providers"))?
            .unwrap_or_default();
        if providers.len() > 16 {
            return Err(invalid("too many proxy-providers"));
        }
        let mut import = Self {
            root,
            providers,
            loaded: BTreeMap::new(),
            remaining: MAX_PROFILE_BYTES * 4,
        };
        for name in import.providers.keys().cloned().collect::<Vec<_>>() {
            let spec = &import.providers[&name];
            if spec.get("override").is_some()
                || spec.get("header").is_some()
                || spec.get("proxy").is_some_and(|s| s != "DIRECT")
                || spec.get("age-secret-key").is_some()
            {
                return Err(invalid("unsupported proxy provider options"));
            }
            match spec["type"].as_str() {
                Some("inline") => import.append(&name, spec["payload"].clone())?,
                Some("file") => {
                    if let Some(payload) = spec.get("payload").filter(|v| v.is_array()) {
                        import.append(&name, payload.clone())?;
                    } else if spec
                        .get("path")
                        .and_then(Value::as_str)
                        .is_none_or(str::is_empty)
                    {
                        return Err(invalid("missing local proxy provider path"));
                    }
                }
                Some("http") => {
                    let url = spec["url"]
                        .as_str()
                        .ok_or_else(|| invalid("missing proxy provider URL"))?;
                    if !url.starts_with("https://") {
                        return Err(invalid("proxy providers require HTTPS"));
                    }
                }
                _ => return Err(invalid("unsupported proxy provider type")),
            }
        }
        Ok(import)
    }
    pub fn requests(&self) -> Vec<(String, String)> {
        self.providers
            .iter()
            .filter(|(_, spec)| spec["type"] == "http")
            .map(|(name, spec)| {
                (
                    name.clone(),
                    spec["url"].as_str().unwrap_or_default().to_owned(),
                )
            })
            .collect()
    }
    pub fn supply(&mut self, name: &str, bytes: &[u8]) -> io::Result<()> {
        self.remaining = self
            .remaining
            .checked_sub(bytes.len())
            .ok_or_else(|| invalid("proxy provider budget exceeded"))?;
        let mut payload = document(bytes)?;
        if payload.get("proxy-providers").is_some() {
            return Err(invalid("nested proxy providers are unsupported"));
        }
        self.append(name, payload["proxies"].take())
    }
    fn append(&mut self, name: &str, nodes: Value) -> io::Result<()> {
        let spec = self
            .providers
            .get(name)
            .ok_or_else(|| invalid("unknown proxy provider"))?;
        let keep = filtered(spec)?;
        let Value::Array(raw_nodes) = nodes else {
            return Err(invalid("invalid proxy provider body"));
        };
        let nodes = parse_provider_items(&raw_nodes)?;
        if self.root.get("proxies").is_none() {
            self.root["proxies"] = json!([])
        }
        let proxies = self.root["proxies"]
            .as_array_mut()
            .ok_or_else(|| invalid("invalid proxies"))?;
        let mut members = vec![];
        for node in nodes {
            let label = node["name"]
                .as_str()
                .ok_or_else(|| invalid("invalid provider node"))?;
            if keep(label) {
                members.push(label.to_owned());
                proxies.push(node);
            }
        }
        if members.is_empty() || self.loaded.insert(name.to_owned(), members).is_some() {
            return Err(invalid("empty or duplicate proxy provider"));
        }
        Ok(())
    }

    pub fn finish(mut self) -> io::Result<Vec<u8>> {
        if self.providers.len() != self.loaded.len() {
            return Err(invalid("incomplete proxy provider update"));
        }
        let mut budget = MAX_PROFILE_BYTES;
        let names: Vec<_> = self.root["proxies"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|n| n["name"].as_str().map(str::to_owned))
            .collect();
        if self.root.get("proxy-groups").is_none()
            && self.root.get("rules").is_none()
            && !names.is_empty()
        {
            let mut group = "yokaze".to_owned();
            while names.contains(&group) {
                group.push('-')
            }
            self.root["proxy-groups"] = json!([{"type":"select","name":group,"proxies":names}]);
            self.root["rules"] = json!([format!("MATCH,{group}")]);
        }
        for group in self.root["proxy-groups"]
            .as_array_mut()
            .into_iter()
            .flatten()
        {
            let keep = filtered(group)?;
            let entry = group
                .as_object_mut()
                .ok_or_else(|| invalid("invalid group"))?;
            let sources: Vec<String> = entry
                .remove("use")
                .map(serde_json::from_value)
                .transpose()
                .map_err(|_| invalid("invalid provider group"))?
                .unwrap_or_default();
            let all = entry.remove("include-all").is_some_and(|v| v == true);
            let all_proxies = entry
                .remove("include-all-proxies")
                .is_some_and(|v| v == true);
            let all_providers = entry
                .remove("include-all-providers")
                .is_some_and(|v| v == true);
            let had_filter =
                entry.remove("filter").is_some() | entry.remove("exclude-filter").is_some();
            if !all && !all_proxies && !all_providers && sources.is_empty() {
                if had_filter
                    && let Some(members) = entry.get_mut("proxies").and_then(Value::as_array_mut)
                {
                    members.retain(|v| v.as_str().is_some_and(&keep));
                    if members.is_empty() {
                        return Err(invalid("empty provider group"));
                    }
                }
                continue;
            }
            let members = entry
                .entry("proxies")
                .or_insert_with(|| json!([]))
                .as_array_mut()
                .ok_or_else(|| invalid("invalid proxy group"))?;
            let mut seen: BTreeSet<_> = members
                .iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect();
            let mut extend = |nodes: &[String]| -> io::Result<()> {
                for label in nodes {
                    if keep(label) && seen.insert(label.clone()) {
                        budget = budget
                            .checked_sub(label.len() + 3)
                            .ok_or_else(|| invalid("expanded group budget exceeded"))?;
                        members.push(json!(label));
                    }
                }
                Ok(())
            };
            if all || all_proxies {
                let inline_only: Vec<_> = names
                    .iter()
                    .filter(|n| !self.loaded.values().any(|p| p.contains(n)))
                    .cloned()
                    .collect();
                extend(&inline_only)?;
            }
            for provider in sources {
                extend(
                    self.loaded
                        .get(&provider)
                        .ok_or_else(|| invalid("unknown proxy provider"))?,
                )?;
            }
            if all || all_providers {
                for nodes in self.loaded.values() {
                    extend(nodes)?;
                }
            }
            if members.is_empty() {
                return Err(invalid("empty provider group"));
            }
        }
        let bytes = serde_json::to_vec(&self.root)?;
        crate::preview(&bytes)?;
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::groups::RoutingSource;
    const URI: &str = "vless://11111111-2222-3333-4444-555555555555@[2001:db8::1]:443?type=xhttp&path=%2Fa%3Fb%3D1&mode=packet-up&security=reality&sni=example.org&pbk=fixture&sid=0123&fp=chrome#Example%20One";

    #[test]
    fn standalone_import_replaces_mixed_policy_only_on_request() {
        let data = br#"{"proxies":[{"type":"direct","name":"local"},{"type":"vless","name":"test","server":"example.org","port":443,"uuid":"11111111-2222-3333-4444-555555555555"}],"rules":["MATCH,local"],"dns":{"enable":true}}"#;
        let result = vless_only(data).unwrap();
        let value: Value = serde_json::from_slice(&result).unwrap();
        assert_eq!(value["proxies"].as_array().unwrap().len(), 1);
        assert!(value.get("dns").is_none());
        assert_eq!(value["rules"][0], "MATCH,yokaze");
        assert!(vless_only(b"proxies: []").is_err());
    }

    #[test]
    fn raw_and_base64_round_trip_with_reality_and_xhttp() {
        let expected = Import::parse(URI.as_bytes()).unwrap().finish().unwrap();
        for codec in [STANDARD, URL_SAFE, STANDARD_NO_PAD, URL_SAFE_NO_PAD] {
            let encoded = codec.encode(format!("{URI}\r\n"));
            let actual = Import::parse(encoded.as_bytes()).unwrap().finish().unwrap();
            assert_eq!(actual, expected);
        }
        let source = RoutingSource::from_bytes(&expected).unwrap();
        let (groups, nodes) = source.outbounds().unwrap();
        let node = &nodes["Example One"];
        assert_eq!(node["settings"]["address"], "2001:db8::1");
        assert_eq!(node["streamSettings"]["realitySettings"]["shortId"], "0123");
        assert_eq!(node["streamSettings"]["xhttpSettings"]["path"], "/a?b=1");
        assert_eq!(groups.members().next().unwrap().2, "Example One");
        assert_eq!(source.rule_lines(), ["MATCH,yokaze"]);
        source.rules(&BTreeMap::new()).unwrap();
    }

    #[test]
    fn imports_multi_scheme_uri_list_and_happ_json_array() {
        let trojan = "trojan://pass123@node.example:8443?type=ws&path=%2Fws&host=node.example&security=tls&sni=node.example&fp=firefox&alpn=http%2F1.1#Backup";
        let cdn = "vless://11111111-2222-3333-4444-555555555555@cdn.example:443?encryption=mlkem768x25519plus.random.0rtt.fixture&type=xhttp&path=%2Fchunk&host=cdn.example&mode=packet-up&extra=%7B%22noGRPCHeader%22%3Atrue%2C%22xPaddingBytes%22%3A%22100-300%22%2C%22uplinkChunkSize%22%3A8000%2C%22uplinkHTTPMethod%22%3A%22GET%22%2C%22scMaxEachPostBytes%22%3A8000%2C%22uplinkDataPlacement%22%3A%22header%22%2C%22scMinPostsIntervalMs%22%3A20%7D&security=tls&sni=cover.example&fp=chrome&alpn=h2#CDN";
        let list = format!("{URI}\n{trojan}\n{cdn}\n");
        let normalized = Import::parse(list.as_bytes()).unwrap().finish().unwrap();
        let source = RoutingSource::from_bytes(&normalized).unwrap();
        source.require_supported_transports().unwrap();
        let compiled = source.compiled_outbounds().unwrap();
        assert_eq!(compiled.xray_nodes.len(), 3);
        assert_eq!(compiled.xray_nodes["Backup"]["protocol"], "trojan");
        assert_eq!(
            compiled.xray_nodes["Backup"]["streamSettings"]["wsSettings"]["host"],
            "node.example"
        );
        assert_eq!(
            compiled.xray_nodes["CDN"]["streamSettings"]["xhttpSettings"]["uplinkHTTPMethod"],
            "GET"
        );
        assert_eq!(
            compiled.xray_nodes["CDN"]["streamSettings"]["xhttpSettings"]["uplinkDataPlacement"],
            "header"
        );

        let happ = json!([
            {
                "remarks": "Node One",
                "outbounds": [
                    {
                        "tag": "proxy",
                        "protocol": "trojan",
                        "settings": {"servers": [{"address": "node.example", "port": 8443, "password": "pw"}]},
                        "streamSettings": {
                            "network": "ws",
                            "security": "tls",
                            "tlsSettings": {"serverName": "node.example", "enableSessionResumption": true, "fingerprint": "firefox"},
                            "wsSettings": {"path": "/live", "headers": {"Host": "node.example"}}
                        }
                    },
                    {"tag": "direct", "protocol": "freedom"}
                ]
            }
        ]);
        let happ_bytes = serde_json::to_vec(&happ).unwrap();
        let happ_norm = Import::parse(&happ_bytes).unwrap().finish().unwrap();
        let happ_src = RoutingSource::from_bytes(&happ_norm).unwrap();
        happ_src.require_supported_transports().unwrap();
        let happ_out = happ_src.compiled_outbounds().unwrap();
        assert_eq!(happ_out.xray_nodes["Node One"]["protocol"], "trojan");
    }

    #[test]
    fn provider_is_expanded_in_place_without_retaining_its_secret() {
        let source = b"
proxy-providers:
  external: {type: http, url: 'https://example.org/private-token', filter: 'Example'}
proxy-groups:
  - {name: Work, type: select, proxies: [DIRECT], use: [external]}
rules: ['DOMAIN,example.org,DIRECT','MATCH,Work']";
        let mut import = Import::parse(source).unwrap();
        assert_eq!(import.requests().len(), 1);
        assert!(Import::parse(source).unwrap().finish().is_err());
        import.supply("external", URI.as_bytes()).unwrap();
        let result = import.finish().unwrap();
        assert!(!String::from_utf8_lossy(&result).contains("private-token"));
        let source = RoutingSource::from_bytes(&result).unwrap();
        source.require_supported_transports().unwrap();
        let (groups, _) = source.outbounds().unwrap();
        assert_eq!(
            groups.members().map(|m| m.2).collect::<Vec<_>>(),
            ["DIRECT", "Example One"]
        );
        assert_eq!(
            source.rule_lines(),
            ["DOMAIN,example.org,DIRECT", "MATCH,Work"]
        );
    }

    #[test]
    fn rejects_downgrades_mixed_lists_and_nested_providers_without_leaking_input() {
        for value in [
            format!("{URI}\nss://secret"),
            URI.replace("fp=chrome", "allowInsecure=1&fp=secret"),
            "proxy-providers: {a: {type: http, url: 'http://example.org/secret'}}".into(),
        ] {
            let e = Import::parse(value.as_bytes()).err().unwrap();
            assert!(!e.to_string().contains("secret"));
        }
        let mut import =
            Import::parse(b"proxy-providers: {a: {type: http, url: 'https://example.org/'}}")
                .unwrap();
        assert!(import.supply("a", b"proxy-providers: {}").is_err());
    }

    #[test]
    fn parses_subscription_userinfo_headers_and_hysteria2_mport_uris() {
        let info = parse_subscription_userinfo(
            "upload=1048576; download=5242880; total=107374182400; expire=1893456000",
        )
        .unwrap();
        assert_eq!(
            info,
            SubscriptionUserInfo {
                upload: 1_048_576,
                download: 5_242_880,
                total: 107_374_182_400,
                expire: Some(1_893_456_000),
            }
        );

        let no_expire = parse_subscription_userinfo(
            "Subscription-Userinfo: upload=10; download=20; total=30; expire=0; plan=pro",
        )
        .unwrap();
        assert_eq!(no_expire.upload, 10);
        assert_eq!(no_expire.download, 20);
        assert_eq!(no_expire.total, 30);
        assert_eq!(no_expire.expire, None);

        let neg_expire =
            parse_subscription_userinfo("upload=1, download=2, total=3, expire=-1").unwrap();
        assert_eq!(neg_expire.expire, None);

        for invalid_hdr in [
            "",
            "content-type: application/yaml",
            "upload=abc; download=10",
            "upload=10; download=-5",
            "upload=10\n; download=20",
        ] {
            assert_eq!(parse_subscription_userinfo(invalid_hdr), None);
        }

        let hy_uri = "hy2://hy-secret@hy.example:443?mport=20000-30000%2C8443&sni=hy.example&obfs=salamander&obfs-password=obfs-secret#HyHop";
        let normalized = Import::parse(hy_uri.as_bytes()).unwrap().finish().unwrap();
        let compiled = RoutingSource::from_bytes(&normalized)
            .unwrap()
            .compiled_outbounds()
            .unwrap();
        let masks = compiled.xray_nodes["HyHop"]["streamSettings"]["finalmask"]["udp"]
            .as_array()
            .unwrap();
        assert_eq!(masks[0]["type"], "salamander");
        assert_eq!(masks[1]["type"], "udphop");
        assert_eq!(masks[1]["settings"]["remotePorts"], "20000-30000,8443");
    }

    #[test]
    fn parses_remnawave_panel_headers_and_sanitizes_urls() {
        let title_b64 = format!("base64:{}", STANDARD.encode("Yomodori · Pro\r\n"));
        let announce_b64 = format!(
            "base64:{}",
            STANDARD.encode("Плановое обновление узлов NL в 04:00 MSK")
        );
        let meta = parse_subscription_headers(
            RawSubscriptionHeaders {
                userinfo: Some("upload=100; download=200; total=1000; expire=1893456000"),
                profile_title: Some(&title_b64),
                content_disposition: Some("attachment; filename=ignored_fallback"),
                update_interval: Some("12"),
                web_page_url: Some("https://panel.example.test/dashboard"),
                support_url: Some("https://t.me/example_support"),
                announce: Some(&announce_b64),
                announce_url: Some("https://status.example.test/maintenance"),
            },
            Some(1_700_000_000),
        )
        .unwrap();
        assert_eq!(meta.upload, 100);
        assert_eq!(meta.download, 200);
        assert_eq!(meta.total, 1000);
        assert_eq!(meta.expire, Some(1_893_456_000));
        assert_eq!(meta.updated_at, Some(1_700_000_000));
        assert_eq!(meta.title.as_deref(), Some("Yomodori · Pro"));
        assert_eq!(meta.update_interval_hours, Some(12));
        assert_eq!(
            meta.web_page_url.as_deref(),
            Some("https://panel.example.test/dashboard")
        );
        assert_eq!(
            meta.support_url.as_deref(),
            Some("https://t.me/example_support")
        );
        assert_eq!(
            meta.announce.as_deref(),
            Some("Плановое обновление узлов NL в 04:00 MSK")
        );
        assert_eq!(
            meta.announce_url.as_deref(),
            Some("https://status.example.test/maintenance")
        );

        // Plain text with literal '%' is preserved while percent-encoded UTF-8 decodes.
        assert_eq!(
            decode_subscription_header_text("Скидка 50% сегодня", 120).as_deref(),
            Some("Скидка 50% сегодня")
        );
        assert_eq!(
            decode_subscription_header_text("%D0%9F%D1%80%D0%B8%D0%B2%D0%B5%D1%82", 120).as_deref(),
            Some("Привет")
        );

        // Interval clamping & invalid rejection.
        assert_eq!(parse_update_interval_hours("0"), None);
        assert_eq!(parse_update_interval_hours("9999"), Some(720));
        assert_eq!(parse_update_interval_hours("abc"), None);

        // Non-HTTPS or credential-bearing URLs are rejected.
        for bad in [
            "http://example.test",
            "file:///C:/Windows/win.ini",
            "javascript:alert(1)",
            "https://user:pass@example.test/",
            "https://example.test/\r\nx",
        ] {
            assert_eq!(sanitize_subscription_url(bad), None, "should reject {bad}");
        }

        // Content-Disposition filename fallback, placeholder support URL filtering, and merge_missing.
        let mut primary = parse_subscription_headers(
            RawSubscriptionHeaders {
                userinfo: Some("upload=1; download=2; total=0; expire=0"),
                content_disposition: Some("attachment; filename=user_sub"),
                update_interval: Some("12"),
                web_page_url: Some("https://panel.example.test/u"),
                support_url: Some("https://dummy.docs.rw"),
                ..Default::default()
            },
            Some(10),
        )
        .unwrap();
        assert_eq!(primary.title.as_deref(), Some("user_sub"));
        assert_eq!(primary.support_url, None);
        let fallback = parse_subscription_headers(
            RawSubscriptionHeaders {
                profile_title: Some("base64:8J+WpPCfkYA="),
                announce: Some("base64:KF9vXylfenpa"),
                support_url: Some("https://t.me/real_support"),
                ..Default::default()
            },
            Some(11),
        )
        .unwrap();
        primary.merge_missing(fallback);
        assert_eq!(primary.title.as_deref(), Some("user_sub"));
        assert_eq!(primary.announce.as_deref(), Some("(_o_)_zzZ"));
        assert_eq!(
            primary.support_url.as_deref(),
            Some("https://t.me/real_support")
        );
    }

    #[test]
    fn round_trips_xray_json_finalmask_across_protocols_and_hysteria2() {
        let xray = json!([
            {
                "remarks": "VLESS Sudoku",
                "outbounds": [
                    {
                        "tag": "proxy",
                        "protocol": "vless",
                        "settings": {
                            "vnext": [{
                                "address": "vless.example",
                                "port": 443,
                                "users": [{"id": "11111111-2222-3333-4444-555555555555", "encryption": "none"}]
                            }]
                        },
                        "streamSettings": {
                            "network": "raw",
                            "security": "reality",
                            "realitySettings": {
                                "publicKey": "fixture-key",
                                "shortId": "0123",
                                "serverName": "cover.example",
                                "fingerprint": "chrome"
                            },
                            "finalmask": {
                                "tcp": [
                                    {"type": "header-custom", "settings": {"clients": [[{"type": "str", "packet": "GET / HTTP/1.1\r\n\r\n"}]]}},
                                    {"type": "sudoku", "settings": {"password": "sudoku-secret", "ascii": "entropy"}}
                                ]
                            }
                        }
                    }
                ]
            },
            {
                "remarks": "Trojan XMC",
                "outbounds": [
                    {
                        "tag": "proxy",
                        "protocol": "trojan",
                        "settings": {
                            "servers": [{"address": "trojan.example", "port": 443, "password": "trojan-password"}]
                        },
                        "streamSettings": {
                            "network": "raw",
                            "security": "tls",
                            "tlsSettings": {"serverName": "trojan.example"},
                            "finalmask": {
                                "tcp": [
                                    {
                                        "type": "xmc",
                                        "settings": {
                                            "hostname": "mc.example",
                                            "password": "xmc-password",
                                            "profiles": [{
                                                "username": "player_one",
                                                "uuid": "11111111-2222-3333-4444-555555555555",
                                                "texturesValue": "dGVzdA==",
                                                "texturesSignature": "c2ln"
                                            }]
                                        }
                                    }
                                ]
                            }
                        }
                    }
                ]
            },
            {
                "remarks": "SS Sudoku",
                "outbounds": [
                    {
                        "tag": "proxy",
                        "protocol": "shadowsocks",
                        "settings": {
                            "servers": [{
                                "address": "ss.example",
                                "port": 8388,
                                "method": "2022-blake3-aes-128-gcm",
                                "password": "fixture-ss-password"
                            }]
                        },
                        "streamSettings": {
                            "finalmask": {
                                "tcp": [
                                    {"type": "sudoku", "settings": {"password": "ss-sudoku-secret"}}
                                ]
                            }
                        }
                    }
                ]
            },
            {
                "remarks": "XHTTP H3",
                "outbounds": [
                    {
                        "tag": "proxy",
                        "protocol": "vless",
                        "settings": {
                            "address": "h3.example",
                            "port": 443,
                            "id": "11111111-2222-3333-4444-555555555555",
                            "encryption": "none"
                        },
                        "streamSettings": {
                            "network": "xhttp",
                            "security": "tls",
                            "tlsSettings": {"serverName": "h3.example", "alpn": ["h3"]},
                            "xhttpSettings": {"path": "/h3", "mode": "stream-one"},
                            "finalmask": {
                                "udp": [
                                    {"type": "noise", "settings": {"reset": 0, "noise": [{"type": "rand", "packet": "10-20", "delay": "0"}]}},
                                    {"type": "xdns", "settings": {"domains": [{"names": ["t.example"]}], "resolvers": [{"addrs": ["1.1.1.1:53"]}]}}
                                ],
                                "quicParams": {
                                    "congestion": "bbr",
                                    "bbrProfile": "aggressive",
                                    "disableChromeParrot": true
                                }
                            }
                        }
                    }
                ]
            },
            {
                "remarks": "Hy2 Combined",
                "outbounds": [
                    {
                        "tag": "proxy",
                        "protocol": "hysteria",
                        "settings": {"version": 2, "address": "hy.example", "port": 443},
                        "streamSettings": {
                            "network": "hysteria",
                            "security": "tls",
                            "tlsSettings": {"serverName": "hy.example", "alpn": ["h3"]},
                            "hysteriaSettings": {"version": 2, "auth": "hy-secret"},
                            "finalmask": {
                                "udp": [
                                    {"type": "salamander", "settings": {"password": "obfs-secret"}},
                                    {"type": "noise", "settings": {"reset": 0, "noise": [{"type": "rand", "packet": "16-32", "delay": "0"}]}},
                                    {"type": "udphop", "settings": {"mode": "intervalLocal,intervalRemote", "remotePorts": "20000-30000", "interval": 30}}
                                ],
                                "quicParams": {
                                    "congestion": "brutal",
                                    "bbrProfile": "conservative",
                                    "brutalUp": "100 mbps",
                                    "brutalDown": "200 mbps",
                                    "disableChromeParrot": true
                                }
                            }
                        }
                    }
                ]
            },
            {
                "remarks": "Hy2 Plain Salamander",
                "outbounds": [
                    {
                        "tag": "proxy",
                        "protocol": "hysteria",
                        "settings": {"version": 2, "address": "hy2.example", "port": 443},
                        "streamSettings": {
                            "network": "hysteria",
                            "security": "tls",
                            "tlsSettings": {"serverName": "hy2.example"},
                            "hysteriaSettings": {"version": 2, "auth": "hy-secret-2"},
                            "finalmask": {
                                "udp": [
                                    {"type": "salamander", "settings": {"password": "plain-obfs-secret"}}
                                ]
                            }
                        }
                    }
                ]
            },
            {
                "remarks": "Hy2 Noise Before Salamander",
                "outbounds": [
                    {
                        "tag": "proxy",
                        "protocol": "hysteria",
                        "settings": {"version": 2, "address": "hy3.example", "port": 443},
                        "streamSettings": {
                            "network": "hysteria",
                            "security": "tls",
                            "tlsSettings": {"serverName": "hy3.example"},
                            "hysteriaSettings": {"version": 2, "auth": "hy-secret-3"},
                            "finalmask": {
                                "udp": [
                                    {"type": "noise", "settings": {"reset": 0, "noise": [{"type": "rand", "packet": "8-16", "delay": "0"}]}},
                                    {"type": "salamander", "settings": {"password": "ordered-obfs-secret"}}
                                ]
                            }
                        }
                    }
                ]
            },
            {
                "remarks": "Hy2 Gecko Xicmp",
                "outbounds": [
                    {
                        "tag": "proxy",
                        "protocol": "hysteria",
                        "settings": {"version": 2, "address": "hy4.example", "port": 443},
                        "streamSettings": {
                            "network": "hysteria",
                            "security": "tls",
                            "tlsSettings": {"serverName": "hy4.example"},
                            "hysteriaSettings": {"version": 2, "auth": "hy-secret-4"},
                            "finalmask": {
                                "udp": [
                                    {"type": "salamander", "settings": {"password": "gecko-secret", "packetSize": "100-200"}},
                                    {"type": "xicmp", "settings": {"dgram": true, "ips": ["198.51.100.1"]}}
                                ]
                            }
                        }
                    }
                ]
            }
        ]);

        let raw_bytes = serde_json::to_vec(&xray).unwrap();
        let normalized_bytes = Import::parse(&raw_bytes).unwrap().finish().unwrap();
        let normalized_doc: Value = serde_json::from_slice(&normalized_bytes).unwrap();
        let proxies = normalized_doc["proxies"].as_array().unwrap();
        let find_norm = |name: &str| {
            proxies
                .iter()
                .find(|p| p["name"] == name)
                .unwrap_or_else(|| panic!("missing normalized node {name}"))
        };

        // Plain leading Salamander is extracted to obfs without duplicating it inside finalmask.udp.
        let hy_comb_norm = find_norm("Hy2 Combined");
        assert_eq!(hy_comb_norm["obfs"], "salamander");
        assert_eq!(hy_comb_norm["obfs-password"], "obfs-secret");
        let hy_comb_norm_udp = hy_comb_norm["finalmask"]["udp"].as_array().unwrap();
        assert_eq!(hy_comb_norm_udp.len(), 2);
        assert_eq!(hy_comb_norm_udp[0]["type"], "noise");
        assert_eq!(hy_comb_norm_udp[1]["type"], "udphop");

        let hy_plain_norm = find_norm("Hy2 Plain Salamander");
        assert_eq!(hy_plain_norm["obfs"], "salamander");
        assert!(hy_plain_norm.get("finalmask").is_none());

        let compiled = RoutingSource::from_bytes(&normalized_bytes)
            .unwrap()
            .compiled_outbounds()
            .unwrap();

        let vless_tcp = compiled.xray_nodes["VLESS Sudoku"]["streamSettings"]["finalmask"]["tcp"]
            .as_array()
            .unwrap();
        assert_eq!(vless_tcp.len(), 2);
        assert_eq!(vless_tcp[0]["type"], "header-custom");
        assert_eq!(vless_tcp[1]["type"], "sudoku");

        let trojan_tcp = compiled.xray_nodes["Trojan XMC"]["streamSettings"]["finalmask"]["tcp"]
            .as_array()
            .unwrap();
        assert_eq!(trojan_tcp.len(), 1);
        assert_eq!(trojan_tcp[0]["type"], "xmc");

        let ss_tcp = compiled.xray_nodes["SS Sudoku"]["streamSettings"]["finalmask"]["tcp"]
            .as_array()
            .unwrap();
        assert_eq!(ss_tcp.len(), 1);
        assert_eq!(ss_tcp[0]["type"], "sudoku");

        let h3_fm = &compiled.xray_nodes["XHTTP H3"]["streamSettings"]["finalmask"];
        assert_eq!(h3_fm["udp"][0]["type"], "noise");
        assert_eq!(h3_fm["udp"][1]["type"], "xdns");
        assert_eq!(h3_fm["quicParams"]["bbrProfile"], "aggressive");
        assert_eq!(h3_fm["quicParams"]["disableChromeParrot"], true);

        let hy_comb_fm = &compiled.xray_nodes["Hy2 Combined"]["streamSettings"]["finalmask"];
        let hy_comb_udp = hy_comb_fm["udp"].as_array().unwrap();
        assert_eq!(hy_comb_udp.len(), 3);
        assert_eq!(hy_comb_udp[0]["type"], "salamander");
        assert_eq!(hy_comb_udp[1]["type"], "noise");
        assert_eq!(hy_comb_udp[2]["type"], "udphop");
        assert_eq!(hy_comb_fm["quicParams"]["bbrProfile"], "conservative");
        assert_eq!(hy_comb_fm["quicParams"]["brutalUp"], "100 mbps");
        assert_eq!(hy_comb_fm["quicParams"]["brutalDown"], "200 mbps");
        assert_eq!(hy_comb_fm["quicParams"]["disableChromeParrot"], true);

        let hy_plain_udp =
            compiled.xray_nodes["Hy2 Plain Salamander"]["streamSettings"]["finalmask"]["udp"]
                .as_array()
                .unwrap();
        assert_eq!(hy_plain_udp.len(), 1);
        assert_eq!(hy_plain_udp[0]["type"], "salamander");

        let hy_ordered_udp = compiled.xray_nodes["Hy2 Noise Before Salamander"]["streamSettings"]
            ["finalmask"]["udp"]
            .as_array()
            .unwrap();
        assert_eq!(hy_ordered_udp.len(), 2);
        assert_eq!(hy_ordered_udp[0]["type"], "noise");
        assert_eq!(hy_ordered_udp[1]["type"], "salamander");

        let hy_gecko_udp =
            compiled.xray_nodes["Hy2 Gecko Xicmp"]["streamSettings"]["finalmask"]["udp"]
                .as_array()
                .unwrap();
        assert_eq!(hy_gecko_udp.len(), 2);
        assert_eq!(hy_gecko_udp[0]["type"], "salamander");
        assert_eq!(hy_gecko_udp[0]["settings"]["packetSize"], "100-200");
        assert_eq!(hy_gecko_udp[1]["type"], "xicmp");

        // Reject malformed finalmask in Xray JSON without leaking credentials.
        let bad_xray = json!({
            "outbounds": [{
                "tag": "proxy",
                "protocol": "vless",
                "settings": {"address": "v.example", "port": 443, "id": "secret-xray-uuid"},
                "streamSettings": {
                    "network": "raw",
                    "security": "none",
                    "finalmask": {"unknownField": "secret-mask-token"}
                }
            }]
        });
        let bad_bytes = serde_json::to_vec(&bad_xray).unwrap();
        let err = Import::parse(&bad_bytes).err().unwrap().to_string();
        assert!(err.contains("finalmask"), "unexpected error: {err}");
        assert!(!err.contains("secret-xray-uuid"));
        assert!(!err.contains("secret-mask-token"));
        assert!(!err.contains("unknownField"));
    }

    #[test]
    fn imports_uri_finalmask_param_and_rejects_malformed_values() {
        let mut vless_fm = Url::parse(URI).unwrap();
        vless_fm.query_pairs_mut().append_pair(
            "fm",
            r#"{"tcp":[{"type":"sudoku","settings":{"password":"uri-sudoku-pw"}}]}"#,
        );
        let mut vless_h3 = Url::parse(
            "vless://11111111-2222-3333-4444-555555555555@h3.example:443?type=xhttp&path=%2Fh3&security=tls&sni=h3.example&alpn=h3#H3Mask",
        )
        .unwrap();
        vless_h3.query_pairs_mut().append_pair(
            "finalmask",
            r#"{"udp":[{"type":"noise","settings":{"reset":0,"noise":[{"type":"rand","packet":"8-16","delay":"0"}]}}],"quicParams":{"bbrProfile":"aggressive","disableChromeParrot":true}}"#,
        );
        let mut hy_fm = Url::parse(
            "hy2://hy-pass@hy.example:443?sni=hy.example&obfs=salamander&obfs-password=obfs-pw#HyMask",
        )
        .unwrap();
        hy_fm.query_pairs_mut().append_pair(
            "fm",
            r#"{"udp":[{"type":"noise","settings":{"reset":0,"noise":[{"type":"rand","packet":"12-24","delay":"0"}]}}],"quicParams":{"brutalUp":"80 mbps","brutalDown":"160 mbps"}}"#,
        );

        let list = format!("{vless_fm}\n{vless_h3}\n{hy_fm}\n");
        let normalized = Import::parse(list.as_bytes()).unwrap().finish().unwrap();
        let compiled = RoutingSource::from_bytes(&normalized)
            .unwrap()
            .compiled_outbounds()
            .unwrap();

        assert_eq!(
            compiled.xray_nodes["Example One"]["streamSettings"]["finalmask"]["tcp"][0]["type"],
            "sudoku"
        );
        let h3_fm = &compiled.xray_nodes["H3Mask"]["streamSettings"]["finalmask"];
        assert_eq!(h3_fm["udp"][0]["type"], "noise");
        assert_eq!(h3_fm["quicParams"]["bbrProfile"], "aggressive");
        assert_eq!(h3_fm["quicParams"]["disableChromeParrot"], true);

        let hy_out_fm = &compiled.xray_nodes["HyMask"]["streamSettings"]["finalmask"];
        let hy_udp = hy_out_fm["udp"].as_array().unwrap();
        assert_eq!(hy_udp.len(), 2);
        assert_eq!(hy_udp[0]["type"], "salamander");
        assert_eq!(hy_udp[1]["type"], "noise");
        assert_eq!(hy_out_fm["quicParams"]["brutalUp"], "80 mbps");

        let mut bad_json_uri = Url::parse(URI).unwrap();
        bad_json_uri
            .query_pairs_mut()
            .append_pair("fm", "not-json-secret");
        let mut bad_key_uri = Url::parse(URI).unwrap();
        bad_key_uri
            .query_pairs_mut()
            .append_pair("finalmask", r#"{"evilKey":"not-json-secret"}"#);
        let mut dup_uri = Url::parse(URI).unwrap();
        dup_uri
            .query_pairs_mut()
            .append_pair("fm", r#"{"tcp":[]}"#)
            .append_pair("finalmask", r#"{"tcp":[]}"#);
        for bad in [bad_json_uri, bad_key_uri, dup_uri] {
            let err = Import::parse(bad.as_str().as_bytes())
                .err()
                .unwrap()
                .to_string();
            assert!(err.contains("finalmask"), "unexpected error: {err}");
            assert!(!err.contains("not-json-secret"));
            assert!(!err.contains("evilKey"));
            assert!(!err.contains("11111111-2222-3333-4444-555555555555"));
        }
    }
}
