use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{self, Read},
    path::Path,
};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub mod awg;
pub mod dns;
pub mod groups;
pub mod rules;
mod vless;

pub use vless::{browser_vless_candidates, vless_tcp_outbound_file};

const MAX_PROFILE_BYTES: usize = 1024 * 1024;

#[derive(Clone, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Document {
    #[serde(default)]
    proxies: Option<Vec<Proxy>>,
    #[serde(default)]
    proxy_groups: Vec<Group>,
    #[serde(default)]
    rule_providers: BTreeMap<String, Value>,
    #[serde(default)]
    proxy_providers: BTreeMap<String, Value>,
    #[serde(default)]
    rules: Vec<String>,
    dns: Option<Map<String, Value>>,
    #[serde(skip)]
    dns_providers: BTreeSet<String>,
}

#[derive(Clone, Deserialize)]
struct Proxy {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(flatten)]
    config: Map<String, Value>,
}

#[derive(Clone, Deserialize)]
struct Group {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    proxies: Option<Vec<String>>,
    #[serde(default, rename = "use")]
    providers: Vec<String>,
    url: Option<String>,
    interval: Option<u64>,
    tolerance: Option<u64>,
}

#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct Preview {
    pub proxies: usize,
    pub vless: usize,
    pub xhttp: usize,
    pub awg: usize,
    pub unclassified_nodes: usize,
    pub groups: usize,
    pub selectors: usize,
    pub rule_providers: usize,
    pub mrs_providers: usize,
    pub rules: usize,
    pub unsupported_rule_shape: usize,
    pub dns: bool,
    pub fake_ip: bool,
}

pub fn preview_file(path: &Path) -> io::Result<Preview> {
    preview(&read_file(path)?)
}

fn read_file(path: &Path) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_PROFILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn parse(bytes: &[u8]) -> io::Result<Document> {
    if bytes.len() > MAX_PROFILE_BYTES {
        return Err(invalid("profile exceeds the 1 MiB limit"));
    }
    let input = std::str::from_utf8(bytes).map_err(|_| invalid("profile is not valid UTF-8"))?;
    // Keep diagnostic output free of YAML excerpts, which may contain UUIDs or private keys.
    serde_saphyr::from_str(input.trim_start_matches('\u{feff}'))
        .map_err(|_| invalid("invalid Mihomo YAML or YAML parse budget exceeded"))
}

pub fn preview(bytes: &[u8]) -> io::Result<Preview> {
    let Document {
        proxies,
        proxy_groups,
        rule_providers,
        proxy_providers,
        rules,
        dns,
        ..
    } = parse(bytes)?;
    let proxies = proxies.unwrap_or_default();
    if proxies.is_empty()
        && proxy_providers.is_empty()
        && proxy_groups.is_empty()
        && rules.is_empty()
    {
        return Err(invalid("no Mihomo nodes, providers, groups or rules found"));
    }
    let names = target_names(&proxies, &proxy_groups, &proxy_providers)?;
    let mut result = Preview {
        proxies: proxies.len(),
        groups: proxy_groups.len(),
        selectors: proxy_groups
            .iter()
            .filter(|group| group.kind == "select")
            .count(),
        rule_providers: rule_providers.len(),
        rules: rules.len(),
        dns: dns.is_some(),
        fake_ip: dns
            .as_ref()
            .and_then(|dns| dns.get("enhanced-mode"))
            .and_then(Value::as_str)
            == Some("fake-ip"),
        mrs_providers: rule_providers
            .values()
            .filter(|provider| provider.get("format").and_then(Value::as_str) == Some("mrs"))
            .count(),
        ..Preview::default()
    };
    for proxy in &proxies {
        match proxy.kind.as_str() {
            "vless" => {
                result.vless += 1;
                if proxy.config.get("network").and_then(Value::as_str) == Some("xhttp") {
                    result.xhttp += 1;
                }
            }
            "wireguard"
                if proxy
                    .config
                    .get("amnezia-wg-option")
                    .is_some_and(Value::is_object) =>
            {
                result.awg += 1
            }
            _ => result.unclassified_nodes += 1,
        }
    }
    for rule in &rules {
        let Some((target, providers)) = rules::shape(rule) else {
            result.unsupported_rule_shape += 1;
            continue;
        };
        if !names.contains(target) {
            return Err(invalid("rule references an unknown target"));
        }
        if providers
            .iter()
            .any(|provider| !rule_providers.contains_key(*provider))
        {
            return Err(invalid("rule references an unknown rule provider"));
        }
    }
    Ok(result)
}

fn target_names<'a>(
    proxies: &'a [Proxy],
    groups: &'a [Group],
    proxy_providers: &BTreeMap<String, Value>,
) -> io::Result<BTreeSet<&'a str>> {
    let mut names = BTreeSet::from([
        "DIRECT",
        "REJECT",
        "REJECT-DROP",
        "PASS",
        "COMPATIBLE",
        "GLOBAL",
    ]);
    for name in proxies
        .iter()
        .map(|proxy| proxy.name.as_str())
        .chain(groups.iter().map(|group| group.name.as_str()))
    {
        if name.trim().is_empty()
            || name.len() > 256
            || name.chars().any(char::is_control)
            || !names.insert(name)
        {
            return Err(invalid("empty, duplicate or reserved node/group name"));
        }
    }
    for group in groups {
        if group
            .proxies
            .iter()
            .flatten()
            .any(|node| !names.contains(node.as_str()))
        {
            return Err(invalid("group references an unknown node or group"));
        }
        if group
            .providers
            .iter()
            .any(|provider| !proxy_providers.contains_key(provider))
        {
            return Err(invalid("group references an unknown proxy provider"));
        }
    }
    Ok(names)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn previews_remnawave_style_xhttp_awg_and_mrs_without_exposing_secrets() {
        let report = preview(
            br#"
proxies:
  - name: one
    type: vless
    network: xhttp
    uuid: secret-fixture
    xhttp-opts: {mode: packet-up}
  - name: two
    type: wireguard
    private-key: secret
    amnezia-wg-option: {version: 3}
proxy-groups: [{name: work, type: select, proxies: [one, two]}]
rule-providers: {private: {type: http, format: mrs}}
dns: {enhanced-mode: fake-ip}
rules: ['RULE-SET,private,DIRECT,no-resolve', 'MATCH,work']
"#,
        )
        .unwrap();
        assert_eq!(
            (
                report.vless,
                report.xhttp,
                report.awg,
                report.mrs_providers,
                report.rules
            ),
            (1, 1, 1, 1, 2)
        );
        assert!(report.fake_ip);
        assert!(!serde_json::to_string(&report).unwrap().contains("secret"));
    }

    #[test]
    fn rejects_broken_references_and_redacts_parse_errors() {
        assert!(preview(b"rules: ['MATCH,missing']").is_err());
        assert!(preview(b"rules: ['RULE-SET,missing,DIRECT']").is_err());
        let error = preview(b"proxies: ['private-token'").unwrap_err();
        assert!(!error.to_string().contains("private-token"));
    }
}
