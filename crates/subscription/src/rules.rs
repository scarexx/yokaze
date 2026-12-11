//! Compile a local Mihomo rule list and report the first route decision.

use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read},
    net::IpAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

pub use meow_common::Network;
use meow_common::{Metadata, Rule, RuleMatchHelper, RuleType};
use meow_rules::{
    ParserContext, RuleSetBehavior, RuleSets, build_rule_set_checked,
    build_rule_set_from_mrs_with_behavior,
    logic::AndRule,
    parse_rule_with_rule_sets,
    parser::{matching_paren, split_logic_groups},
};
use serde::Serialize;
use serde_json::Value;

use crate::{Document, invalid, parse, read_file, target_names};

const MAX_PROVIDER_BYTES: u64 = 16 * 1024 * 1024;
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

#[derive(Clone, Copy)]
pub enum ProviderFormat {
    Mrs,
    Yaml,
    Text,
}

impl ProviderFormat {
    pub fn extension(self) -> &'static str {
        match self {
            Self::Mrs => "mrs",
            Self::Yaml => "yaml",
            Self::Text => "txt",
        }
    }

    pub(super) fn from_provider(provider: &Value) -> Result<Self, &'static str> {
        match provider.get("format") {
            None => Ok(Self::Yaml),
            Some(format) => match format.as_str() {
                Some("mrs") => Ok(Self::Mrs),
                Some("yaml") => Ok(Self::Yaml),
                Some("text") => Ok(Self::Text),
                _ => Err("unsupported provider format"),
            },
        }
    }
}

#[derive(Default)]
pub struct RouteInput<'a> {
    pub host: Option<&'a str>,
    pub ip: Option<IpAddr>,
    pub process_name: Option<&'a str>,
    pub process_path: Option<&'a str>,
    pub network: Option<Network>,
    pub destination_port: Option<u16>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum Decision<'a> {
    Matched {
        line: usize,
        rule: &'a str,
        target: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        provider: Option<&'a str>,
    },
    NeedsIp {
        line: usize,
    },
    NeedsProcess {
        line: usize,
    },
    NeedsFlow {
        line: usize,
    },
    NoMatch,
}

pub struct RoutePolicy {
    rules: Vec<Box<dyn Rule>>,
    providers: RuleSets,
}

impl RoutePolicy {
    /// Provider paths come from the caller's cache manifest, not from the untrusted YAML.
    pub fn load(path: &Path, mrs_cache: &BTreeMap<String, PathBuf>) -> io::Result<Self> {
        Self::compile(&read_file(path)?, mrs_cache)
    }

    fn compile(bytes: &[u8], mrs_cache: &BTreeMap<String, PathBuf>) -> io::Result<Self> {
        let document = parse(bytes)?;
        Self::compile_document(&document, mrs_cache)
    }

    pub(super) fn compile_document(
        document: &Document,
        mrs_cache: &BTreeMap<String, PathBuf>,
    ) -> io::Result<Self> {
        let names = target_names(
            document.proxies.as_deref().unwrap_or_default(),
            &document.proxy_groups,
            &document.proxy_providers,
        )?;
        if document.rules.is_empty() {
            return Err(invalid("profile does not contain routing rules"));
        }
        let context = ParserContext::empty();
        let mut providers = RuleSets::new();
        let mut rules = Vec::with_capacity(document.rules.len());
        for (index, line) in document.rules.iter().enumerate() {
            let (target, dependencies) =
                shape(line).ok_or_else(|| rule_error(index, "unsupported rule"))?;
            if !names.contains(target) {
                return Err(rule_error(index, "unknown rule target"));
            }
            for name in dependencies {
                if providers.contains_key(name) {
                    continue;
                }
                let config = document
                    .rule_providers
                    .get(name)
                    .ok_or_else(|| rule_error(index, "unknown rule provider"))?;
                let set =
                    load_provider(config, mrs_cache.get(name).map(PathBuf::as_path), &context)
                        .map_err(|reason| rule_error(index, reason))?;
                providers.insert(name.to_owned(), set);
            }
            let rule = parse_rule_with_rule_sets(line, &context, &providers)
                .map_err(|_| rule_error(index, "invalid rule value"))?;
            rules.push(rule);
        }
        for name in &document.dns_providers {
            if providers.contains_key(name) {
                continue;
            }
            let config = document
                .rule_providers
                .get(name)
                .ok_or_else(|| invalid("unknown DNS rule provider"))?;
            let set = load_provider(config, mrs_cache.get(name).map(PathBuf::as_path), &context)
                .map_err(invalid)?;
            providers.insert(name.clone(), set);
        }
        Ok(Self { rules, providers })
    }

    pub fn provider_matches_domain(&self, name: &str, host: &str) -> Option<bool> {
        self.providers
            .get(name)
            .map(|provider| provider.matches_domain(host))
    }

    pub fn decide(&self, input: RouteInput<'_>) -> Decision<'_> {
        let path = input.process_path.unwrap_or_default();
        let process = input
            .process_name
            .or_else(|| path.rsplit(['/', '\\']).next())
            .unwrap_or_default();
        let metadata = Metadata {
            host: input
                .host
                .unwrap_or_default()
                .trim_end_matches('.')
                .to_ascii_lowercase()
                .into(),
            dst_ip: input.ip,
            process: process.into(),
            process_path: path.into(),
            network: input.network.unwrap_or(Network::Tcp),
            dst_port: input.destination_port.unwrap_or_default(),
            ..Metadata::default()
        };
        for (index, rule) in self.rules.iter().enumerate() {
            let line = index + 1;
            if rule.adapter() == "PASS" {
                continue;
            }
            match evaluate(rule.as_ref(), &metadata, &input) {
                Match::Miss => continue,
                Match::Ip => return Decision::NeedsIp { line },
                Match::Process => return Decision::NeedsProcess { line },
                Match::Flow => return Decision::NeedsFlow { line },
                Match::Yes => {
                    return Decision::Matched {
                        line,
                        rule: rule.rule_type().as_str(),
                        target: rule.adapter(),
                        provider: (rule.rule_type() == RuleType::RuleSet).then(|| rule.payload()),
                    };
                }
            }
        }
        Decision::NoMatch
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Match {
    Yes,
    Flow,
    Process,
    Ip,
    Miss,
}

fn evaluate(rule: &dyn Rule, metadata: &Metadata, input: &RouteInput<'_>) -> Match {
    if rule.never_matches() {
        return Match::Miss;
    }
    if let Some(and) = rule
        .as_any()
        .and_then(|rule| rule.downcast_ref::<AndRule>())
    {
        let mut outcome = Match::Yes;
        for subrule in and.sub_rules() {
            outcome = outcome.max(evaluate(subrule.as_ref(), metadata, input));
            if outcome == Match::Miss {
                break;
            }
        }
        return outcome;
    }
    if (rule.rule_type() == RuleType::Network && input.network.is_none())
        || (rule.rule_type() == RuleType::DstPort && input.destination_port.is_none())
    {
        return Match::Flow;
    }
    if rule.should_resolve_ip() && metadata.dst_ip.is_none() && !metadata.host.is_empty() {
        return Match::Ip;
    }
    if rule.should_find_process()
        && match rule.rule_type() {
            RuleType::ProcessPath | RuleType::ProcessPathRegex => metadata.process_path.is_empty(),
            _ => metadata.process.is_empty(),
        }
    {
        return Match::Process;
    }
    if rule.match_metadata(metadata, &RuleMatchHelper) {
        Match::Yes
    } else {
        Match::Miss
    }
}

fn load_provider(
    provider: &Value,
    path: Option<&Path>,
    context: &ParserContext,
) -> Result<Arc<dyn meow_rules::RuleSet>, &'static str> {
    let behavior = match provider.get("behavior").and_then(Value::as_str) {
        Some("domain") => RuleSetBehavior::Domain,
        Some("ipcidr") => RuleSetBehavior::IpCidr,
        Some("classical") => RuleSetBehavior::Classical,
        _ => return Err("unsupported provider behavior"),
    };
    match provider.get("type").and_then(Value::as_str) {
        Some("inline") => {
            let entries: Vec<String> = serde_json::from_value(
                provider
                    .get("payload")
                    .ok_or("missing inline provider payload")?
                    .clone(),
            )
            .map_err(|_| "invalid inline provider payload")?;
            compile_entries(behavior, &entries, context)
                .map_err(|_| "invalid inline provider entry")
        }
        Some("http" | "file") => {
            let format = ProviderFormat::from_provider(provider)?;
            match format {
                ProviderFormat::Mrs => read_mrs(
                    path.ok_or("missing local .mrs provider")?,
                    behavior,
                    context,
                ),
                ProviderFormat::Yaml | ProviderFormat::Text => {
                    let bytes = read_provider(path.ok_or("missing local rule provider")?)?;
                    let entries = parse_provider_entries(format, &bytes)?;
                    compile_entries(behavior, &entries, context)
                }
            }
        }
        _ => Err("unsupported provider type or format"),
    }
}

fn compile_entries(
    behavior: RuleSetBehavior,
    entries: &[String],
    context: &ParserContext,
) -> Result<Arc<dyn meow_rules::RuleSet>, &'static str> {
    if behavior == RuleSetBehavior::Classical
        && entries.iter().any(|entry| {
            let line = entry
                .strip_suffix(",no-resolve")
                .filter(|line| line.starts_with("IP-CIDR,") || line.starts_with("IP-CIDR6,"))
                .map_or_else(
                    || format!("{entry},DIRECT"),
                    |line| format!("{line},DIRECT,no-resolve"),
                );
            !shape(&line)
                .is_some_and(|(target, providers)| target == "DIRECT" && providers.is_empty())
                || entry.trim_start().starts_with("MATCH,")
        })
    {
        return Err("unsupported classical provider rule");
    }
    build_rule_set_checked(behavior, entries, context)
        .map(Arc::from)
        .map_err(|_| "invalid rule provider entry")
}

fn read_provider(path: &Path) -> Result<Vec<u8>, &'static str> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(MAX_PROVIDER_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|_| "could not read local rule provider")?;
    if bytes.len() as u64 > MAX_PROVIDER_BYTES {
        return Err("oversized rule provider");
    }
    Ok(bytes)
}

fn parse_provider_entries(
    format: ProviderFormat,
    bytes: &[u8],
) -> Result<Vec<String>, &'static str> {
    let text = std::str::from_utf8(bytes).map_err(|_| "rule provider is not UTF-8")?;
    match format {
        ProviderFormat::Yaml => {
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Body {
                payload: Vec<String>,
            }
            serde_saphyr::from_str::<Body>(text)
                .map(|body| body.payload)
                .map_err(|_| "invalid YAML rule provider payload")
        }
        ProviderFormat::Text => Ok(text
            .trim_start_matches('\u{feff}')
            .lines()
            .map(str::trim)
            .filter(|entry| !entry.is_empty() && !entry.starts_with(['#', ';']))
            .map(str::to_owned)
            .collect()),
        ProviderFormat::Mrs => Err("inconsistent rule provider parser"),
    }
}

fn read_mrs(
    path: &Path,
    behavior: RuleSetBehavior,
    context: &ParserContext,
) -> Result<Arc<dyn meow_rules::RuleSet>, &'static str> {
    let bytes = read_provider(path)?;
    if !bytes.starts_with(&ZSTD_MAGIC) {
        return Err("invalid or oversized .mrs provider");
    }
    build_rule_set_from_mrs_with_behavior(&bytes, context, Some(behavior), true)
        .map(Arc::from)
        .map_err(|_| "invalid .mrs provider or behavior mismatch")
}

pub(super) fn shape(line: &str) -> Option<(&str, Vec<&str>)> {
    let (kind, body) = line.split_once(',')?;
    if kind.trim() == "AND" {
        let body = body.trim_start();
        let end = logic_end(body)?;
        let target = body[end + 1..].trim().strip_prefix(',')?.trim();
        if target.is_empty() || target.contains(',') {
            return None;
        }
        let mut providers = Vec::new();
        logic_dependencies(&body[1..end], &mut providers, 0)?;
        return Some((target, providers));
    }
    if matches!(
        kind.trim(),
        "DOMAIN-REGEX" | "PROCESS-NAME-REGEX" | "PROCESS-PATH-REGEX"
    ) {
        let (pattern, target) = body.rsplit_once(',')?;
        return (!pattern.trim().is_empty() && !target.trim().is_empty())
            .then_some((target.trim(), Vec::new()));
    }
    let fields = line.splitn(5, ',').map(str::trim).collect::<Vec<_>>();
    match fields.as_slice() {
        ["MATCH", target] => Some((target, Vec::new())),
        ["RULE-SET", provider, target] | ["RULE-SET", provider, target, "no-resolve"]
            if !provider.is_empty() =>
        {
            Some((target, vec![provider]))
        }
        [
            "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "IP-CIDR" | "IP-CIDR6" | "PROCESS-NAME"
            | "PROCESS-PATH" | "DOMAIN-WILDCARD" | "NETWORK" | "DST-PORT",
            value,
            target,
        ]
        | ["IP-CIDR" | "IP-CIDR6", value, target, "no-resolve"]
            if !value.is_empty() =>
        {
            Some((target, Vec::new()))
        }
        _ => None,
    }
}

fn logic_end(body: &str) -> Option<usize> {
    body.starts_with('(')
        .then(|| matching_paren(body))
        .flatten()
}

fn logic_dependencies<'a>(
    inner: &'a str,
    providers: &mut Vec<&'a str>,
    depth: usize,
) -> Option<()> {
    if depth >= 16 {
        return None;
    }
    let legs = split_logic_groups(inner).ok()?;
    if legs.is_empty() {
        return None;
    }
    for leg in legs {
        let (kind, body) = leg.trim().split_once(',')?;
        let body = body.trim();
        match kind.trim() {
            "AND" => {
                let end = logic_end(body)?;
                if end + 1 != body.len() {
                    return None;
                }
                logic_dependencies(&body[1..end], providers, depth + 1)?;
            }
            "RULE-SET" => {
                let (name, flags) = body.split_once(',').unwrap_or((body, ""));
                if name.trim().is_empty() || !matches!(flags.trim(), "" | "no-resolve") {
                    return None;
                }
                providers.push(name.trim());
            }
            "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "DOMAIN-WILDCARD" | "DOMAIN-REGEX"
            | "IP-CIDR" | "IP-CIDR6" | "PROCESS-NAME" | "PROCESS-PATH" | "PROCESS-NAME-REGEX"
            | "PROCESS-PATH-REGEX" | "NETWORK" | "DST-PORT"
                if !body.is_empty() => {}
            _ => return None,
        }
    }
    Some(())
}

fn rule_error(index: usize, message: &'static str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("rule {}: {message}", index + 1),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_no_resolve_uses_known_ip_and_preserves_rule_order() {
        let compiled = RoutePolicy::compile(
            br#"
rule-providers:
  private: { type: inline, behavior: ipcidr, payload: ['10.0.0.0/8', 'fc00::/7'] }
rules:
  - DOMAIN,blocked.example,REJECT
  - RULE-SET,private,DIRECT,no-resolve
  - MATCH,REJECT
"#,
            &BTreeMap::new(),
        )
        .unwrap();

        assert!(matches!(
            compiled.decide(RouteInput {
                host: Some("BLOCKED.example."),
                ip: Some("10.0.0.1".parse().unwrap()),
                ..RouteInput::default()
            }),
            Decision::Matched {
                line: 1,
                target: "REJECT",
                ..
            }
        ));
        assert!(matches!(
            compiled.decide(RouteInput {
                host: Some("unknown.example"),
                ip: Some("fc00::1".parse().unwrap()),
                ..RouteInput::default()
            }),
            Decision::Matched {
                line: 2,
                target: "DIRECT",
                ..
            }
        ));
        assert!(matches!(
            compiled.decide(RouteInput {
                host: Some("unknown.example"),
                ..RouteInput::default()
            }),
            Decision::Matched {
                line: 3,
                target: "REJECT",
                ..
            }
        ));
    }

    #[test]
    fn invalid_inline_entry_rejects_the_whole_policy() {
        let error = RoutePolicy::compile(
            br#"
rule-providers:
  private: { type: inline, behavior: ipcidr, payload: ['10.0.0.0/8', 'malformed'] }
rules: ['RULE-SET,private,DIRECT', 'MATCH,REJECT']
"#,
            &BTreeMap::new(),
        )
        .err()
        .unwrap();
        assert_eq!(error.to_string(), "rule 1: invalid inline provider entry");
    }

    #[test]
    fn nested_and_uses_actual_packet_metadata_and_excludes_impossible_matches() {
        let compiled = RoutePolicy::compile(
            br#"
rule-providers:
  private: { type: inline, behavior: ipcidr, payload: ['10.0.0.0/8'] }
rules:
  - 'AND,((PROCESS-NAME-REGEX,^fixture[.]exe$),(NETWORK,udp),(DST-PORT,443)),REJECT'
  - 'AND,((RULE-SET,private,no-resolve),(NETWORK,tcp)),DIRECT'
  - 'DST-PORT,80,REJECT'
  - 'MATCH,DIRECT'
"#,
            &BTreeMap::new(),
        )
        .unwrap();
        for (network, port, process, ip, expected_line) in [
            (Network::Tcp, 443, None, Some("10.0.0.5"), 2),
            (Network::Tcp, 80, None, None, 3),
            (Network::Udp, 443, Some("fixture.exe"), None, 1),
            (Network::Udp, 443, Some("other.exe"), None, 4),
            (Network::Udp, 53, None, None, 4),
        ] {
            assert!(matches!(compiled.decide(RouteInput {
                host: Some("fixture.test"),
                ip: ip.map(|ip| ip.parse().unwrap()),
                network: Some(network), destination_port: Some(port), process_name: process,
                ..RouteInput::default()
            }), Decision::Matched { line, .. } if line == expected_line));
        }
        assert_eq!(
            compiled.decide(RouteInput {
                network: Some(Network::Udp),
                destination_port: Some(443),
                ..RouteInput::default()
            }),
            Decision::NeedsProcess { line: 1 }
        );
    }
}
