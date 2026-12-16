use crate::setup::{CustomService, Plan};
use vpn_ipc::DomainRule;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceCategory {
    Ai,
    Entertainment,
    Social,
    Gaming,
    Custom,
}

#[derive(Clone, Copy, Debug)]
pub struct BuiltinService {
    pub id: &'static str,
    pub name: &'static str,
    pub category: ServiceCategory,
    pub popular: bool,
    pub domains: &'static [&'static str],
}

pub const CATALOG: &[BuiltinService] = &[
    BuiltinService {
        id: "chatgpt",
        name: "ChatGPT",
        category: ServiceCategory::Ai,
        popular: true,
        domains: &[
            "chatgpt.com",
            "openai.com",
            "oaistatic.com",
            "oaiusercontent.com",
        ],
    },
    BuiltinService {
        id: "claude",
        name: "Claude",
        category: ServiceCategory::Ai,
        popular: true,
        domains: &["claude.ai", "anthropic.com"],
    },
    BuiltinService {
        id: "gemini",
        name: "Gemini",
        category: ServiceCategory::Ai,
        popular: true,
        domains: &[
            "gemini.google.com",
            "aistudio.google.com",
            "generativelanguage.googleapis.com",
        ],
    },
    BuiltinService {
        id: "youtube",
        name: "YouTube",
        category: ServiceCategory::Entertainment,
        popular: true,
        domains: &[
            "youtube.com",
            "youtu.be",
            "googlevideo.com",
            "ytimg.com",
            "ggpht.com",
        ],
    },
    BuiltinService {
        id: "discord",
        name: "Discord",
        category: ServiceCategory::Social,
        popular: true,
        domains: &[
            "discord.com",
            "discord.gg",
            "discordapp.com",
            "discordapp.net",
            "discord.media",
        ],
    },
    BuiltinService {
        id: "telegram",
        name: "Telegram",
        category: ServiceCategory::Social,
        popular: true,
        domains: &["telegram.org", "t.me", "tdesktop.com"],
    },
    BuiltinService {
        id: "x",
        name: "X (Twitter)",
        category: ServiceCategory::Social,
        popular: true,
        domains: &["x.com", "twitter.com", "twimg.com", "t.co"],
    },
    BuiltinService {
        id: "instagram",
        name: "Instagram",
        category: ServiceCategory::Social,
        popular: true,
        domains: &["instagram.com", "cdninstagram.com"],
    },
    BuiltinService {
        id: "twitch",
        name: "Twitch",
        category: ServiceCategory::Entertainment,
        popular: false,
        domains: &["twitch.tv", "ttvnw.net", "jtvnw.net"],
    },
    BuiltinService {
        id: "spotify",
        name: "Spotify",
        category: ServiceCategory::Entertainment,
        popular: false,
        domains: &["spotify.com", "scdn.co", "spotifycdn.com"],
    },
    BuiltinService {
        id: "soundcloud",
        name: "SoundCloud",
        category: ServiceCategory::Entertainment,
        popular: false,
        domains: &["soundcloud.com", "sndcdn.com"],
    },
    BuiltinService {
        id: "netflix",
        name: "Netflix",
        category: ServiceCategory::Entertainment,
        popular: false,
        domains: &["netflix.com", "nflxvideo.net", "nflximg.net"],
    },
    BuiltinService {
        id: "tiktok",
        name: "TikTok",
        category: ServiceCategory::Social,
        popular: false,
        domains: &["tiktok.com", "tiktokcdn.com", "tiktokv.com"],
    },
    BuiltinService {
        id: "facebook",
        name: "Facebook",
        category: ServiceCategory::Social,
        popular: false,
        domains: &["facebook.com", "fbcdn.net", "fb.com"],
    },
    BuiltinService {
        id: "steam",
        name: "Steam",
        category: ServiceCategory::Gaming,
        popular: false,
        domains: &[
            "steampowered.com",
            "steamcommunity.com",
            "steamstatic.com",
            "steamcontent.com",
            "steamserver.net",
        ],
    },
    BuiltinService {
        id: "roblox",
        name: "Roblox",
        category: ServiceCategory::Gaming,
        popular: false,
        domains: &["roblox.com", "rbxcdn.com"],
    },
    BuiltinService {
        id: "chess",
        name: "Chess.com",
        category: ServiceCategory::Gaming,
        popular: false,
        domains: &["chess.com", "chesscomfiles.com"],
    },
    BuiltinService {
        id: "github",
        name: "GitHub",
        category: ServiceCategory::Ai,
        popular: false,
        domains: &[
            "github.com",
            "githubusercontent.com",
            "githubassets.com",
            "copilot.github.com",
        ],
    },
];

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct ServiceEntry {
    pub id: String,
    pub name: String,
    pub category: ServiceCategory,
    pub domains: Vec<String>,
    pub custom: bool,
}

pub fn all_services(plan: &Plan) -> Vec<ServiceEntry> {
    let mut out: Vec<ServiceEntry> = CATALOG
        .iter()
        .map(|s| ServiceEntry {
            id: s.id.to_owned(),
            name: s.name.to_owned(),
            category: s.category,
            domains: s.domains.iter().map(|d| (*d).to_owned()).collect(),
            custom: false,
        })
        .collect();
    for c in &plan.custom_services {
        out.push(ServiceEntry {
            id: c.id.clone(),
            name: c.name.clone(),
            category: ServiceCategory::Custom,
            domains: c.domains.clone(),
            custom: true,
        });
    }
    out
}

pub fn find_service(plan: &Plan, id: &str) -> Option<ServiceEntry> {
    if let Some(s) = CATALOG.iter().find(|s| s.id == id) {
        return Some(ServiceEntry {
            id: s.id.to_owned(),
            name: s.name.to_owned(),
            category: s.category,
            domains: s.domains.iter().map(|d| (*d).to_owned()).collect(),
            custom: false,
        });
    }
    plan.custom_services
        .iter()
        .find(|c| c.id == id)
        .map(|c| ServiceEntry {
            id: c.id.clone(),
            name: c.name.clone(),
            category: ServiceCategory::Custom,
            domains: c.domains.clone(),
            custom: true,
        })
}

pub fn default_popular_routes() -> std::collections::BTreeMap<String, String> {
    CATALOG
        .iter()
        .filter(|s| s.popular)
        .map(|s| (s.id.to_owned(), "AUTO".to_owned()))
        .collect()
}

pub fn sanitize_domain_suffix(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if let Some((_, after)) = s.split_once("://") {
        s = after;
    }
    if let Some((head, _)) = s.split_once(['/', '?', '#']) {
        s = head;
    }
    if let Some((_, after)) = s.rsplit_once('@') {
        s = after;
    }
    if let Some((head, _)) = s.split_once(':') {
        s = head;
    }
    let mut s = s
        .trim()
        .trim_start_matches("*.")
        .trim_matches('.')
        .to_ascii_lowercase();
    if let Some(rest) = s.strip_prefix("www.")
        && rest.contains('.')
    {
        s = rest.to_owned();
    }
    if s.is_empty()
        || s.len() > 253
        || !s.contains('.')
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        || s.starts_with('-')
        || s.ends_with('-')
        || s.contains("..")
    {
        return None;
    }
    Some(s)
}

pub fn parse_custom_service(name_raw: &str, domains_raw: &str) -> Option<CustomService> {
    let domains: Vec<String> = domains_raw
        .split([',', ';', ' ', '\n', '\r'])
        .filter_map(sanitize_domain_suffix)
        .take(12)
        .collect();
    if domains.is_empty() {
        return None;
    }
    let clean_name: String = name_raw
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(40)
        .collect();
    let name = if clean_name.is_empty() {
        domains[0].clone()
    } else {
        clean_name
    };
    let slug: String = domains[0]
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .take(36)
        .collect();
    Some(CustomService {
        id: format!("custom_{slug}"),
        name,
        domains,
    })
}

pub fn build_domain_rules(plan: &Plan) -> Vec<DomainRule> {
    let mut out = Vec::new();
    for (id, target) in &plan.service_routes {
        let Some(entry) = find_service(plan, id) else {
            continue;
        };
        let target = target.trim();
        if target.is_empty() {
            continue;
        }
        for domain in entry.domains {
            if out.len() >= 256 {
                return out;
            }
            if let Some(suffix) = sanitize_domain_suffix(&domain) {
                out.push(DomainRule {
                    service: entry.name.clone(),
                    suffix,
                    target: target.to_owned(),
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_service_sanitizes_urls_and_builds_domain_rules() {
        let custom = parse_custom_service("My Lab", "https://api.Example.COM/v1, *.sub.test.org ")
            .expect("valid custom service");
        assert_eq!(custom.name, "My Lab");
        assert_eq!(custom.domains, vec!["api.example.com", "sub.test.org"]);
        assert_eq!(
            sanitize_domain_suffix("https://www.kinopoisk.ru/film/123?from=main"),
            Some("kinopoisk.ru".into())
        );
        assert!(parse_custom_service("Bad", "not_a_domain").is_none());

        let mut plan = Plan::default();
        plan.service_routes.insert("chatgpt".into(), "DE-01".into());
        plan.service_routes
            .insert(custom.id.clone(), "DIRECT".into());
        plan.custom_services.push(custom);

        let rules = build_domain_rules(&plan);
        assert!(
            rules.iter().any(|r| r.service == "ChatGPT"
                && r.suffix == "chatgpt.com"
                && r.target == "DE-01")
        );
        assert!(rules.iter().any(|r| r.service == "My Lab"
            && r.suffix == "api.example.com"
            && r.target == "DIRECT"));
    }
}
