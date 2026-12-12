//! Normalize supported subscriptions to one self-contained Mihomo document.
//! Neither URI strings nor node credentials belong in diagnostic messages.
use crate::{MAX_PROFILE_BYTES, invalid};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use percent_encoding::percent_decode_str;
use regex::{Regex, RegexBuilder};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
};
use url::Url;

fn uri(line: &str, index: usize) -> io::Result<Value> {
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
        percent_decode_str(label)
            .decode_utf8()
            .map_err(|_| fail())?
            .into_owned()
    } else {
        format!("VLESS {index}")
    };
    let mut args = BTreeMap::new();
    for (k, v) in parsed.query_pairs() {
        if args.insert(k.into_owned(), v.into_owned()).is_some() {
            return Err(fail());
        }
    }
    let mut node = json!({"name":name,"type":"vless","uuid":user.to_string(),"server":server,"port":port,"udp":true,"packet-encoding":"xudp"});
    for (field, key) in [
        ("encryption", "encryption"),
        ("flow", "flow"),
        ("sni", "servername"),
        ("fp", "client-fingerprint"),
        ("packetEncoding", "packet-encoding"),
    ] {
        if let Some(value) = args.remove(field).filter(|v| !v.is_empty()) {
            node[key] = value.into();
        }
    }
    if let Some(alpn) = args.remove("alpn").filter(|v| !v.is_empty()) {
        node["alpn"] = json!(alpn.split(',').collect::<Vec<_>>())
    }
    match args.remove("security").as_deref().unwrap_or("none") {
        "none" => {}
        "tls" => node["tls"] = true.into(),
        "reality" => {
            let pk = args
                .remove("pbk")
                .filter(|v| !v.is_empty())
                .ok_or_else(fail)?;
            node["tls"] = true.into();
            node["reality-opts"] =
                json!({"public-key":pk,"short-id":args.remove("sid").unwrap_or_default()});
            if node.get("client-fingerprint").is_none() {
                node["client-fingerprint"] = "chrome".into()
            }
            // The default REALITY spider path needs no carrier override.
            if args.get("spx").is_some_and(|s| s == "/") {
                args.remove("spx");
            }
        }
        _ => return Err(invalid("unsupported VLESS security")),
    }
    match args.remove("type").as_deref().unwrap_or("tcp") {
        "raw" | "tcp" => {
            if args.remove("headerType").is_some_and(|s| s != "none") {
                return Err(invalid("unsupported TCP header"));
            }
            node["network"] = "tcp".into();
        }
        "xhttp" | "splithttp" => {
            node["network"] = "xhttp".into();
            let mut opts = json!({"path":args.remove("path").filter(|p|!p.is_empty()).unwrap_or_else(||"/".into())});
            for key in ["host", "mode"] {
                if let Some(value) = args.remove(key).filter(|v| !v.is_empty()) {
                    opts[key] = value.into()
                }
            }
            if let Some(extra) = args.remove("extra").filter(|s| !s.is_empty()) {
                let mut fields = serde_json::from_str::<serde_json::Map<String, Value>>(&extra)
                    .map_err(|_| fail())?;
                for (field, key) in [
                    ("headers", "headers"),
                    ("noGRPCHeader", "no-grpc-header"),
                    ("xPaddingBytes", "x-padding-bytes"),
                ] {
                    if let Some(value) = fields.remove(field) {
                        opts[key] = value
                    }
                }
                if !fields.is_empty() {
                    return Err(invalid("unsupported XHTTP extra fields"));
                }
            }
            node["xhttp-opts"] = opts;
        }
        _ => return Err(invalid("unsupported VLESS carrier")),
    }
    if args
        .remove("allowInsecure")
        .is_some_and(|s| s != "0" && s != "false")
        || args.values().any(|v| !v.is_empty())
    {
        return Err(invalid("unsupported VLESS options"));
    }
    Ok(node)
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
    if input.starts_with("vless://") {
        let mut nodes = Vec::new();
        for line in input.lines().map(str::trim).filter(|s| !s.is_empty()) {
            if nodes.len() >= 2048 {
                return Err(invalid("too many VLESS nodes"));
            }
            nodes.push(uri(line, nodes.len() + 1)?);
        }
        Ok(json!({"proxies":nodes}))
    } else {
        serde_saphyr::from_str::<Value>(input)
            .ok()
            .filter(Value::is_object)
            .ok_or_else(|| invalid("invalid Mihomo subscription or unsupported URI list"))
    }
}

fn pattern(v: &Value, key: &str) -> io::Result<Option<Regex>> {
    v.get(key)
        .map(|p| {
            let text = p
                .as_str()
                .filter(|s| s.len() <= 1024)
                .ok_or_else(|| invalid("invalid proxy filter"))?;
            RegexBuilder::new(text)
                .size_limit(512 * 1024)
                .build()
                .map_err(|_| invalid("unsupported proxy filter"))
        })
        .transpose()
}
fn filtered(v: &Value) -> io::Result<impl Fn(&str) -> bool + use<>> {
    let include = pattern(v, "filter")?;
    let exclude = pattern(v, "exclude-filter")?;
    Ok(move |name: &str| {
        include.as_ref().is_none_or(|r| r.is_match(name))
            && !exclude.as_ref().is_some_and(|r| r.is_match(name))
    })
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
        let Value::Array(nodes) = nodes else {
            return Err(invalid("invalid proxy provider body"));
        };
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
            let all_providers = entry
                .remove("include-all-providers")
                .is_some_and(|v| v == true);
            if !all && !all_providers && sources.is_empty() {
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
            for provider in sources {
                extend(
                    self.loaded
                        .get(&provider)
                        .ok_or_else(|| invalid("unknown proxy provider"))?,
                )?;
            }
            if all {
                extend(&names)?
            } else if all_providers {
                for nodes in self.loaded.values() {
                    extend(nodes)?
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
}
