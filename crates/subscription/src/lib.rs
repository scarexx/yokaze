use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub mod awg;
pub mod dns;
pub mod groups;
pub mod import;
pub mod outbound;
pub mod rules;
pub mod secrets;
mod vless;

pub use groups::{LoadBalanceStrategy, SnifferSkipDomain};
pub use import::{
    RawSubscriptionHeaders, SubscriptionMetadata, SubscriptionUserInfo,
    decode_subscription_header_text, parse_subscription_headers, parse_subscription_userinfo,
    parse_update_interval_hours, sanitize_subscription_url,
};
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
    sub_rules: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    rules: Vec<String>,
    dns: Option<Map<String, Value>>,
    #[serde(default)]
    sniffer: Option<SnifferConfig>,
    #[serde(skip)]
    dns_providers: BTreeSet<String>,
    #[serde(skip)]
    base_dir: Option<PathBuf>,
    #[serde(skip)]
    provider_cache: BTreeMap<String, PathBuf>,
}

#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct SnifferConfig {
    #[serde(default)]
    skip_domain: Option<Vec<String>>,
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
#[serde(rename_all = "kebab-case")]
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
    timeout: Option<u64>,
    #[serde(alias = "expected_status")]
    expected_status: Option<Value>,
    strategy: Option<String>,
    lazy: Option<bool>,
    #[serde(default)]
    hidden: bool,
    #[serde(default)]
    include_all: bool,
    #[serde(default)]
    include_all_proxies: bool,
    #[serde(default)]
    include_all_providers: bool,
    filter: Option<String>,
    exclude_filter: Option<String>,
    exclude_type: Option<String>,
}

#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub struct Preview {
    pub proxies: usize,
    pub vless: usize,
    pub xhttp: usize,
    pub trojan: usize,
    pub awg: usize,
    pub other_supported: usize,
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

fn resolve_provider_file_path(
    raw_path: &str,
    base_dir: Option<&Path>,
) -> io::Result<Option<PathBuf>> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(invalid("invalid local proxy provider path"));
    }
    let path = Path::new(trimmed);
    if path.components().any(|c| {
        matches!(
            c,
            std::path::Component::Prefix(_)
                | std::path::Component::RootDir
                | std::path::Component::ParentDir
        )
    }) {
        return Err(invalid(
            "proxy provider path must be relative to the profile directory",
        ));
    }
    let Some(dir) = base_dir else {
        return Ok(None);
    };
    let joined = dir.join(path);
    if joined.symlink_metadata().is_ok() {
        let canonical_base = std::fs::canonicalize(dir)
            .map_err(|_| invalid("proxy provider base directory could not be resolved"))?;
        let canonical_target = std::fs::canonicalize(&joined)
            .map_err(|_| invalid("proxy provider path could not be resolved"))?;
        if !canonical_target.starts_with(&canonical_base) {
            return Err(invalid("proxy provider path escapes the profile directory"));
        }
        return Ok(Some(canonical_target));
    }
    Ok(Some(joined))
}

fn apply_provider_override(proxy: &mut Proxy, spec: &Map<String, Value>) -> io::Result<()> {
    let Some(ov) = spec.get("override") else {
        return Ok(());
    };
    if ov.is_null() {
        return Ok(());
    }
    let obj = ov
        .as_object()
        .ok_or_else(|| invalid("unsupported proxy provider options"))?;
    for (k, v) in obj {
        match k.as_str() {
            "additional-prefix" => {
                let prefix = v
                    .as_str()
                    .ok_or_else(|| invalid("unsupported proxy provider options"))?;
                proxy.name = format!("{prefix}{}", proxy.name);
            }
            "additional-suffix" => {
                let suffix = v
                    .as_str()
                    .ok_or_else(|| invalid("unsupported proxy provider options"))?;
                proxy.name.push_str(suffix);
            }
            "dialer-proxy" | "detour" | "udp" | "tfo" | "mptcp" | "ip-version" => {
                proxy.config.insert(k.clone(), v.clone());
            }
            _ => return Err(invalid("unsupported proxy provider options")),
        }
    }
    Ok(())
}

impl Document {
    pub(crate) fn expand_outbounds(
        &self,
        allow_unresolved_remote: bool,
    ) -> io::Result<(Vec<Proxy>, Vec<Group>)> {
        if self.proxy_providers.len() > 16 {
            return Err(invalid("too many proxy-providers"));
        }
        let mut all_proxies = self.proxies.clone().unwrap_or_default();
        let inline_names: Vec<String> = all_proxies.iter().map(|p| p.name.clone()).collect();
        let mut provider_members: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut unresolved_providers: BTreeSet<String> = BTreeSet::new();

        for (prov_name, spec) in &self.proxy_providers {
            let spec_obj = spec
                .as_object()
                .ok_or_else(|| invalid("invalid proxy-providers"))?;
            if spec_obj.contains_key("header")
                || spec_obj.contains_key("age-secret-key")
                || spec_obj
                    .get("proxy")
                    .is_some_and(|s| !s.is_null() && s != "DIRECT")
            {
                return Err(invalid("unsupported proxy provider options"));
            }
            let keep = import::filtered(spec)?;
            let raw_nodes: Option<Vec<Value>> = if let Some(cached) =
                self.provider_cache.get(prov_name)
            {
                let bytes = read_file(cached)?;
                Some(import::parse_provider_payload_bytes(&bytes)?)
            } else if let Some(payload) = spec_obj.get("payload") {
                let arr = payload
                    .as_array()
                    .ok_or_else(|| invalid("invalid proxy provider body"))?;
                Some(import::parse_provider_items(arr)?)
            } else {
                let kind = spec_obj
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("file");
                match kind {
                    "inline" => return Err(invalid("missing inline proxy provider payload")),
                    "file" => {
                        let raw_path = spec_obj
                            .get("path")
                            .and_then(Value::as_str)
                            .ok_or_else(|| invalid("missing local proxy provider path"))?;
                        match resolve_provider_file_path(raw_path, self.base_dir.as_deref())? {
                            Some(resolved) => match read_file(&resolved) {
                                Ok(bytes) => Some(import::parse_provider_payload_bytes(&bytes)?),
                                Err(e)
                                    if allow_unresolved_remote
                                        && e.kind() == io::ErrorKind::NotFound =>
                                {
                                    unresolved_providers.insert(prov_name.clone());
                                    None
                                }
                                Err(_) => {
                                    return Err(invalid("missing local proxy provider file"));
                                }
                            },
                            None if allow_unresolved_remote => {
                                unresolved_providers.insert(prov_name.clone());
                                None
                            }
                            None => return Err(invalid("missing local proxy provider file")),
                        }
                    }
                    "http" => {
                        if let Some(url) = spec_obj.get("url").and_then(Value::as_str)
                            && !url.starts_with("https://")
                        {
                            return Err(invalid("proxy providers require HTTPS"));
                        }
                        let local = match spec_obj.get("path").and_then(Value::as_str) {
                            Some(raw_path) => {
                                resolve_provider_file_path(raw_path, self.base_dir.as_deref())?
                                    .filter(|p| p.is_file())
                            }
                            None => None,
                        };
                        if let Some(resolved) = local {
                            let bytes = read_file(&resolved)?;
                            Some(import::parse_provider_payload_bytes(&bytes)?)
                        } else if allow_unresolved_remote {
                            unresolved_providers.insert(prov_name.clone());
                            None
                        } else {
                            return Err(invalid(
                                "proxy provider requires inline payload or local cached file",
                            ));
                        }
                    }
                    _ => return Err(invalid("unsupported proxy provider type")),
                }
            };

            if let Some(nodes) = raw_nodes {
                let mut members = Vec::new();
                for node_val in nodes {
                    let mut proxy: Proxy = serde_json::from_value(node_val)
                        .map_err(|_| invalid("invalid proxy provider node"))?;
                    apply_provider_override(&mut proxy, spec_obj)?;
                    if keep(&proxy.name) {
                        members.push(proxy.name.clone());
                        all_proxies.push(proxy);
                    }
                }
                if members.is_empty() {
                    return Err(invalid("empty or duplicate proxy provider"));
                }
                provider_members.insert(prov_name.clone(), members);
            }
        }

        let proxy_types: BTreeMap<String, String> = all_proxies
            .iter()
            .map(|p| (p.name.clone(), p.kind.to_ascii_lowercase()))
            .collect();

        let mut expanded_groups = Vec::with_capacity(self.proxy_groups.len());
        for group in &self.proxy_groups {
            for prov in &group.providers {
                if !self.proxy_providers.contains_key(prov) {
                    return Err(invalid("group references an unknown proxy provider"));
                }
            }
            let keep = import::compile_name_filter(
                group.filter.as_deref(),
                group.exclude_filter.as_deref(),
            )?;
            let exclude_types: BTreeSet<String> = group
                .exclude_type
                .as_deref()
                .into_iter()
                .flat_map(|s| s.split('|'))
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
            let accepts = |name: &str| -> bool {
                keep(name)
                    && (exclude_types.is_empty()
                        || !proxy_types
                            .get(name)
                            .is_some_and(|kind| exclude_types.contains(kind)))
            };

            let has_dynamic = !group.providers.is_empty()
                || group.include_all
                || group.include_all_proxies
                || group.include_all_providers;
            let has_filter = group.filter.is_some()
                || group.exclude_filter.is_some()
                || group.exclude_type.is_some();
            let touches_unresolved = (group.include_all || group.include_all_providers)
                && !unresolved_providers.is_empty()
                || group
                    .providers
                    .iter()
                    .any(|p| unresolved_providers.contains(p));

            let mut members = group.proxies.clone().unwrap_or_default();
            if !has_dynamic && has_filter {
                members.retain(|m| accepts(m));
            }
            if has_dynamic {
                let mut seen: BTreeSet<String> = members.iter().cloned().collect();
                if group.include_all || group.include_all_proxies {
                    for name in &inline_names {
                        if accepts(name) && seen.insert(name.clone()) {
                            members.push(name.clone());
                        }
                    }
                }
                for prov in &group.providers {
                    if let Some(p_nodes) = provider_members.get(prov) {
                        for name in p_nodes {
                            if accepts(name) && seen.insert(name.clone()) {
                                members.push(name.clone());
                            }
                        }
                    }
                }
                if group.include_all || group.include_all_providers {
                    for (prov, p_nodes) in &provider_members {
                        if !group.providers.contains(prov) {
                            for name in p_nodes {
                                if accepts(name) && seen.insert(name.clone()) {
                                    members.push(name.clone());
                                }
                            }
                        }
                    }
                }
            }
            if (has_dynamic || has_filter)
                && members.is_empty()
                && !(allow_unresolved_remote && touches_unresolved)
            {
                return Err(invalid("empty provider group"));
            }

            let mut next_group = group.clone();
            next_group.proxies = Some(members);
            if !touches_unresolved {
                next_group.providers.clear();
            }
            next_group.include_all = false;
            next_group.include_all_proxies = false;
            next_group.include_all_providers = false;
            next_group.filter = None;
            next_group.exclude_filter = None;
            next_group.exclude_type = None;
            expanded_groups.push(next_group);
        }

        Ok((all_proxies, expanded_groups))
    }
}

pub fn preview_file(path: &Path) -> io::Result<Preview> {
    let mut doc = parse(&read_file(path)?)?;
    doc.base_dir = path.parent().map(Path::to_owned);
    preview_document(&doc)
}

fn read_file(path: &Path) -> io::Result<Vec<u8>> {
    secrets::read(path, MAX_PROFILE_BYTES).map(|(bytes, _)| bytes)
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
    let doc = parse(bytes)?;
    preview_document(&doc)
}

fn preview_document(doc: &Document) -> io::Result<Preview> {
    let (proxies, proxy_groups) = doc.expand_outbounds(true)?;
    if proxies.is_empty()
        && doc.proxy_providers.is_empty()
        && proxy_groups.is_empty()
        && doc.rules.is_empty()
    {
        return Err(invalid("no Mihomo nodes, providers, groups or rules found"));
    }
    let names = target_names(&proxies, &proxy_groups, &doc.proxy_providers)?;
    let mut result = Preview {
        proxies: proxies.iter().filter(|proxy| proxy.kind != "dns").count(),
        groups: proxy_groups.len(),
        selectors: proxy_groups
            .iter()
            .filter(|group| group.kind == "select")
            .count(),
        rule_providers: doc.rule_providers.len(),
        rules: doc.rules.len(),
        dns: doc.dns.is_some(),
        fake_ip: doc
            .dns
            .as_ref()
            .and_then(|dns| dns.get("enhanced-mode"))
            .and_then(Value::as_str)
            == Some("fake-ip"),
        mrs_providers: doc
            .rule_providers
            .values()
            .filter(|provider| provider.get("format").and_then(Value::as_str) == Some("mrs"))
            .count(),
        ..Preview::default()
    };
    for proxy in &proxies {
        match proxy.kind.as_str() {
            "vless" => {
                result.vless += 1;
                if matches!(
                    proxy.config.get("network").and_then(Value::as_str),
                    Some("xhttp" | "splithttp")
                ) {
                    result.xhttp += 1;
                }
            }
            "trojan" => result.trojan += 1,
            "wireguard"
                if proxy
                    .config
                    .get("amnezia-wg-option")
                    .is_some_and(Value::is_object) =>
            {
                result.awg += 1
            }
            "dns" => result.dns = true,
            kind if outbound::is_supported_kind(kind) => result.other_supported += 1,
            _ => result.unclassified_nodes += 1,
        }
    }
    for sub_lines in doc.sub_rules.values() {
        for sub_line in sub_lines {
            if let Some((target, providers)) = rules::shape(sub_line) {
                let is_sub = sub_line
                    .split_once(',')
                    .is_some_and(|(k, _)| k.trim() == "SUB-RULE");
                if is_sub {
                    if !doc.sub_rules.contains_key(target) {
                        return Err(invalid("sub-rule references an unknown sub-rule"));
                    }
                } else if !names.contains(target) {
                    return Err(invalid("rule references an unknown target"));
                }
                if providers
                    .iter()
                    .any(|provider| !doc.rule_providers.contains_key(*provider))
                {
                    return Err(invalid("rule references an unknown rule provider"));
                }
            }
        }
    }
    for rule in &doc.rules {
        let Some((target, providers)) = rules::shape(rule) else {
            result.unsupported_rule_shape += 1;
            continue;
        };
        let is_sub = rule
            .split_once(',')
            .is_some_and(|(k, _)| k.trim() == "SUB-RULE");
        if is_sub {
            if !doc.sub_rules.contains_key(target) {
                return Err(invalid("rule references an unknown sub-rule"));
            }
        } else if !names.contains(target) {
            return Err(invalid("rule references an unknown target"));
        }
        if providers
            .iter()
            .any(|provider| !doc.rule_providers.contains_key(*provider))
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

    #[test]
    fn rejects_unc_absolute_drive_relative_and_traversal_provider_paths() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base_dir = std::env::temp_dir().join(format!("yokaze-path-test-{unique}"));
        std::fs::create_dir_all(base_dir.join("providers")).unwrap();
        let valid_file = base_dir.join("providers").join("p.yaml");
        std::fs::write(&valid_file, b"proxies: []\n").unwrap();

        for rejected in [
            r"\\attacker.tld\share\p.yaml",
            "//attacker.tld/share/p.yaml",
            r"C:\Windows\win.ini",
            "C:rel.yaml",
            r"\Windows\win.ini",
            "/etc/passwd",
            "../secret.yaml",
            "providers/../../secret.yaml",
        ] {
            assert!(
                resolve_provider_file_path(rejected, None).is_err(),
                "expected {rejected} to be rejected without base_dir"
            );
            assert!(
                resolve_provider_file_path(rejected, Some(&base_dir)).is_err(),
                "expected {rejected} to be rejected with base_dir"
            );
        }

        // In-memory preview without base_dir never touches the filesystem for relative paths.
        assert_eq!(
            resolve_provider_file_path("./providers/p.yaml", None).unwrap(),
            None
        );

        // Relative paths inside base_dir resolve cleanly and stay within canonical base_dir.
        let resolved = resolve_provider_file_path("./providers/p.yaml", Some(&base_dir))
            .unwrap()
            .unwrap();
        let canonical_base = std::fs::canonicalize(&base_dir).unwrap();
        assert!(resolved.starts_with(&canonical_base));
        assert!(resolved.ends_with(Path::new("providers").join("p.yaml")));

        // Untrusted YAML with UNC provider path is rejected even during in-memory preview().
        let unc_yaml = br#"
proxy-providers:
  evil:
    type: file
    path: '\\attacker.tld\share\p.yaml'
rules:
  - MATCH,DIRECT
"#;
        assert!(preview(unc_yaml).is_err());

        let _ = std::fs::remove_dir_all(&base_dir);
    }

    #[test]
    fn parses_sniffer_skip_domains_from_mihomo_yaml() {
        let yaml = br#"
sniffer:
  enable: true
  skip-domain:
    - "Mijia Cloud"
    - "+.push.apple.com"
    - "*.stun.l.google.com"
    - "full:dlg.io.mi.com"
    - "+.push.apple.com"
    - "bad\ndomain"
proxies: []
rules:
  - MATCH,DIRECT
"#;
        let source = groups::RoutingSource::from_bytes(yaml).unwrap();
        assert_eq!(
            source.sniffer_skip_domains(),
            vec![
                SnifferSkipDomain::Full("mijia cloud".into()),
                SnifferSkipDomain::Suffix("push.apple.com".into()),
                SnifferSkipDomain::Suffix("stun.l.google.com".into()),
                SnifferSkipDomain::Full("dlg.io.mi.com".into()),
            ]
        );
    }
}
