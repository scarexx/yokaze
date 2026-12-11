//! Compile a local Mihomo rule list and report the first route decision.

use std::{
    collections::BTreeMap,
    fs::File,
    io::{self, Read},
    net::IpAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

use meow_common::{Metadata, Rule, RuleMatchHelper, RuleType};
use meow_rules::{
    ParserContext, RuleSetBehavior, RuleSets, build_rule_set_checked,
    build_rule_set_from_mrs_with_behavior, parse_rule_with_rule_sets,
};
use serde::Serialize;
use serde_json::Value;

use crate::{Document, invalid, parse, read_file, target_names};

const MAX_COMPRESSED_MRS: u64 = 16 * 1024 * 1024;
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

#[derive(Default)]
pub struct RouteInput<'a> {
    pub host: Option<&'a str>,
    pub ip: Option<IpAddr>,
    pub process_name: Option<&'a str>,
    pub process_path: Option<&'a str>,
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
            let (target, provider) =
                shape(line).ok_or_else(|| rule_error(index, "unsupported rule"))?;
            if !names.contains(target) {
                return Err(rule_error(index, "unknown rule target"));
            }
            if let Some(name) = provider
                && !providers.contains_key(name)
            {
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
            ..Metadata::default()
        };
        for (index, rule) in self.rules.iter().enumerate() {
            let line = index + 1;
            if rule.adapter() == "PASS" {
                continue;
            }
            if rule.should_resolve_ip() && metadata.dst_ip.is_none() && !metadata.host.is_empty() {
                return Decision::NeedsIp { line };
            }
            let needs_process = match rule.rule_type() {
                RuleType::ProcessPath => path.is_empty(),
                RuleType::ProcessName => process.is_empty(),
                _ => false,
            };
            if needs_process {
                return Decision::NeedsProcess { line };
            }
            if rule.match_metadata(&metadata, &RuleMatchHelper) {
                return Decision::Matched {
                    line,
                    rule: rule.rule_type().as_str(),
                    target: rule.adapter(),
                    provider: (rule.rule_type() == RuleType::RuleSet).then(|| rule.payload()),
                };
            }
        }
        Decision::NoMatch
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
        _ => return Err("unsupported provider behavior"),
    };
    match (
        provider.get("type").and_then(Value::as_str),
        provider.get("format").and_then(Value::as_str),
    ) {
        (Some("inline"), _) => {
            let entries: Vec<String> = serde_json::from_value(
                provider
                    .get("payload")
                    .ok_or("missing inline provider payload")?
                    .clone(),
            )
            .map_err(|_| "invalid inline provider payload")?;
            build_rule_set_checked(behavior, &entries, context)
                .map(Arc::from)
                .map_err(|_| "invalid inline provider entry")
        }
        (Some("http" | "file"), Some("mrs")) => {
            let path = path.ok_or("missing local .mrs provider")?;
            read_mrs(path, behavior, context)
        }
        _ => Err("unsupported provider type or format"),
    }
}

fn read_mrs(
    path: &Path,
    behavior: RuleSetBehavior,
    context: &ParserContext,
) -> Result<Arc<dyn meow_rules::RuleSet>, &'static str> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(MAX_COMPRESSED_MRS + 1).read_to_end(&mut bytes))
        .map_err(|_| "could not read local .mrs provider")?;
    if bytes.len() as u64 > MAX_COMPRESSED_MRS || !bytes.starts_with(&ZSTD_MAGIC) {
        return Err("invalid or oversized .mrs provider");
    }
    build_rule_set_from_mrs_with_behavior(&bytes, context, Some(behavior), true)
        .map(Arc::from)
        .map_err(|_| "invalid .mrs provider or behavior mismatch")
}

pub(super) fn shape(line: &str) -> Option<(&str, Option<&str>)> {
    let fields = line.splitn(5, ',').map(str::trim).collect::<Vec<_>>();
    match fields.as_slice() {
        ["MATCH", target] => Some((target, None)),
        ["RULE-SET", provider, target] | ["RULE-SET", provider, target, "no-resolve"]
            if !provider.is_empty() =>
        {
            Some((target, Some(provider)))
        }
        [
            "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "IP-CIDR" | "IP-CIDR6" | "PROCESS-NAME"
            | "PROCESS-PATH",
            value,
            target,
        ]
        | ["IP-CIDR" | "IP-CIDR6", value, target, "no-resolve"]
            if !value.is_empty() =>
        {
            Some((target, None))
        }
        _ => None,
    }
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
}
