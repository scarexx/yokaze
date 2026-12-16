//! Compile a local Mihomo rule list and report the first route decision.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::File,
    io::{self, Read},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
    sync::Arc,
};

pub use meow_common::Network;
use meow_common::{Metadata, Rule, RuleMatchHelper, RuleType};
use meow_rules::{
    ParserContext, RuleSetBehavior, RuleSets,
    asn_index::AsnIndex,
    build_rule_set_checked, build_rule_set_from_mrs_with_behavior,
    country_index::CountryIndex,
    geosite::GeositeDB,
    logic::{AndRule, NotRule, OrRule},
    parse_rule_flags, parse_rule_with_rule_sets,
    parser::{matching_paren, split_logic_groups},
};
use serde::Serialize;
use serde_json::Value;

use crate::{Document, dns::IpCidr, invalid, parse, read_file, target_names};

const MAX_PROVIDER_BYTES: u64 = 16 * 1024 * 1024;
const MAX_MMDB_BYTES: u64 = 64 * 1024 * 1024;
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
const MMDB_METADATA_MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";

const BUILTIN_PRIVATE_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "::/128",
    "::1/128",
    "fc00:4000::/18",
    "fc00:8000::/17",
    "fc01::/16",
    "fc02::/15",
    "fc04::/14",
    "fc08::/13",
    "fc10::/12",
    "fc20::/11",
    "fc40::/10",
    "fc80::/9",
    "fd00::/8",
    "fe80::/10",
    "ff00::/8",
];

const BUILTIN_PRIVATE_DOMAINS: &[&str] = &[
    "+.localhost",
    "+.localhost.localdomain",
    "+.local",
    "+.localdomain",
    "+.lan",
    "+.home.arpa",
    "+.internal",
    "+.intranet",
    "+.private",
    "+.corp",
    "+.home",
    "+.in-addr.arpa",
    "+.ip6.arpa",
    "+.ip6.int",
    "+.onion",
];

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
    /// True once the caller has already attempted process attribution and
    /// any remaining empty process metadata should treat process rules as non-matching.
    pub process_resolved: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlowContext {
    pub source_ip: Option<IpAddr>,
    pub source_port: Option<u16>,
    pub inbound_port: Option<u16>,
    pub uid: Option<u32>,
    pub dscp: Option<u8>,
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

/// Safe, zero-dependency MaxMind DB Binary Format v2 reader supporting
/// GeoIP2/GeoLite2 Country, Loyalsoldier/MetaCubeX Country.mmdb, DB-IP, and ASN MMDBs.
pub struct MmdbDatabase {
    bytes: Vec<u8>,
    node_count: usize,
    record_size: usize,
    tree_size: usize,
    data_start: usize,
    data_end: usize,
    ip_version: u16,
    ipv4_start_node: usize,
}

#[derive(Clone, Copy)]
enum MmdbHeader {
    Pointer {
        target: usize,
        next_pos: usize,
    },
    Value {
        type_num: u8,
        size: usize,
        payload_pos: usize,
    },
}

fn mmdb_decode_header(section: &[u8], pos: usize) -> Option<MmdbHeader> {
    let ctrl = *section.get(pos)?;
    let raw_type = ctrl >> 5;
    let size_bits = (ctrl & 0x1f) as usize;
    if raw_type == 1 {
        let ptr_size = (size_bits >> 3) & 0x3;
        let vv = size_bits & 0x7;
        return match ptr_size {
            0 => {
                let b1 = *section.get(pos + 1)? as usize;
                Some(MmdbHeader::Pointer {
                    target: (vv << 8) | b1,
                    next_pos: pos + 2,
                })
            }
            1 => {
                let b1 = *section.get(pos + 1)? as usize;
                let b2 = *section.get(pos + 2)? as usize;
                Some(MmdbHeader::Pointer {
                    target: ((vv << 16) | (b1 << 8) | b2) + 2048,
                    next_pos: pos + 3,
                })
            }
            2 => {
                let b1 = *section.get(pos + 1)? as usize;
                let b2 = *section.get(pos + 2)? as usize;
                let b3 = *section.get(pos + 3)? as usize;
                Some(MmdbHeader::Pointer {
                    target: ((vv << 24) | (b1 << 16) | (b2 << 8) | b3) + 526_336,
                    next_pos: pos + 4,
                })
            }
            _ => {
                let b = section.get(pos + 1..pos + 5)?;
                Some(MmdbHeader::Pointer {
                    target: u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize,
                    next_pos: pos + 5,
                })
            }
        };
    }
    let (type_num, hdr_end) = if raw_type == 0 {
        (section.get(pos + 1)?.checked_add(7)?, pos + 2)
    } else {
        (raw_type, pos + 1)
    };
    if type_num == 14 {
        return Some(MmdbHeader::Value {
            type_num,
            size: size_bits,
            payload_pos: hdr_end,
        });
    }
    let (size, payload_pos) = match size_bits {
        0..=28 => (size_bits, hdr_end),
        29 => (29 + (*section.get(hdr_end)? as usize), hdr_end + 1),
        30 => {
            let b = section.get(hdr_end..hdr_end + 2)?;
            (
                285 + (u16::from_be_bytes([b[0], b[1]]) as usize),
                hdr_end + 2,
            )
        }
        _ => {
            let b = section.get(hdr_end..hdr_end + 3)?;
            let v = ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | (b[2] as usize);
            (65_821 + v, hdr_end + 3)
        }
    };
    Some(MmdbHeader::Value {
        type_num,
        size,
        payload_pos,
    })
}

fn mmdb_skip_value(section: &[u8], pos: usize, depth: usize) -> Option<usize> {
    if depth > 16 {
        return None;
    }
    match mmdb_decode_header(section, pos)? {
        MmdbHeader::Pointer { next_pos, .. } => Some(next_pos),
        MmdbHeader::Value {
            type_num,
            size,
            payload_pos,
        } => match type_num {
            2 | 4 | 5 | 6 | 8 | 9 | 10 => {
                let end = payload_pos.checked_add(size)?;
                (end <= section.len()).then_some(end)
            }
            3 => {
                let end = payload_pos.checked_add(8)?;
                (end <= section.len()).then_some(end)
            }
            15 => {
                let end = payload_pos.checked_add(4)?;
                (end <= section.len()).then_some(end)
            }
            7 => {
                let mut cur = payload_pos;
                for _ in 0..size {
                    cur = mmdb_skip_value(section, cur, depth + 1)?;
                    cur = mmdb_skip_value(section, cur, depth + 1)?;
                }
                Some(cur)
            }
            11 | 12 => {
                let mut cur = payload_pos;
                for _ in 0..size {
                    cur = mmdb_skip_value(section, cur, depth + 1)?;
                }
                Some(cur)
            }
            13 | 14 => (payload_pos <= section.len()).then_some(payload_pos),
            _ => None,
        },
    }
}

fn mmdb_resolve_pos(section: &[u8], mut pos: usize) -> Option<(u8, usize, usize)> {
    for _ in 0..16 {
        match mmdb_decode_header(section, pos)? {
            MmdbHeader::Pointer { target, .. } => pos = target,
            MmdbHeader::Value {
                type_num,
                size,
                payload_pos,
            } => return Some((type_num, size, payload_pos)),
        }
    }
    None
}

fn mmdb_read_str(section: &[u8], pos: usize) -> Option<&str> {
    let (type_num, size, payload_pos) = mmdb_resolve_pos(section, pos)?;
    if type_num != 2 {
        return None;
    }
    let slice = section.get(payload_pos..payload_pos.checked_add(size)?)?;
    std::str::from_utf8(slice).ok()
}

fn mmdb_read_uint(section: &[u8], pos: usize) -> Option<u64> {
    let (type_num, size, payload_pos) = mmdb_resolve_pos(section, pos)?;
    if !matches!(type_num, 5 | 6 | 9) || size > 8 {
        return None;
    }
    let slice = section.get(payload_pos..payload_pos.checked_add(size)?)?;
    let mut val = 0u64;
    for &b in slice {
        val = (val << 8) | u64::from(b);
    }
    Some(val)
}

fn mmdb_map_get(section: &[u8], map_pos: usize, wanted_key: &str) -> Option<usize> {
    let (type_num, size, mut cur) = mmdb_resolve_pos(section, map_pos)?;
    if type_num != 7 {
        return None;
    }
    for _ in 0..size {
        let key_str = mmdb_read_str(section, cur)?;
        let val_pos = mmdb_skip_value(section, cur, 0)?;
        if key_str == wanted_key {
            return Some(val_pos);
        }
        cur = mmdb_skip_value(section, val_pos, 0)?;
    }
    None
}

fn mmdb_read_tree_node(tree: &[u8], record_size: usize, node: usize, bit: u8) -> Option<usize> {
    match record_size {
        24 => {
            let base = node.checked_mul(6)?;
            let b = tree.get(base..base + 6)?;
            Some(if bit == 0 {
                ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | (b[2] as usize)
            } else {
                ((b[3] as usize) << 16) | ((b[4] as usize) << 8) | (b[5] as usize)
            })
        }
        28 => {
            let base = node.checked_mul(7)?;
            let b = tree.get(base..base + 7)?;
            Some(if bit == 0 {
                (((b[3] >> 4) as usize) << 24)
                    | ((b[0] as usize) << 16)
                    | ((b[1] as usize) << 8)
                    | (b[2] as usize)
            } else {
                (((b[3] & 0x0f) as usize) << 24)
                    | ((b[4] as usize) << 16)
                    | ((b[5] as usize) << 8)
                    | (b[6] as usize)
            })
        }
        32 => {
            let base = node.checked_mul(8)?;
            let b = tree.get(base..base + 8)?;
            Some(if bit == 0 {
                u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize
            } else {
                u32::from_be_bytes([b[4], b[5], b[6], b[7]]) as usize
            })
        }
        _ => None,
    }
}

impl MmdbDatabase {
    pub fn from_bytes(bytes: Vec<u8>) -> io::Result<Self> {
        let bad = || invalid("invalid GeoIP MMDB database");
        if bytes.len() < MMDB_METADATA_MARKER.len() + 16 || bytes.len() as u64 > MAX_MMDB_BYTES {
            return Err(bad());
        }
        let search_start = bytes.len().saturating_sub(131_072);
        let rel_marker = bytes[search_start..]
            .windows(MMDB_METADATA_MARKER.len())
            .rposition(|w| w == MMDB_METADATA_MARKER)
            .ok_or_else(bad)?;
        let marker_pos = search_start + rel_marker;
        let meta_section = &bytes[marker_pos + MMDB_METADATA_MARKER.len()..];

        let node_count = mmdb_map_get(meta_section, 0, "node_count")
            .and_then(|p| mmdb_read_uint(meta_section, p))
            .and_then(|v| usize::try_from(v).ok())
            .filter(|&n| n > 0)
            .ok_or_else(bad)?;
        let record_size = mmdb_map_get(meta_section, 0, "record_size")
            .and_then(|p| mmdb_read_uint(meta_section, p))
            .and_then(|v| usize::try_from(v).ok())
            .filter(|&r| matches!(r, 24 | 28 | 32))
            .ok_or_else(bad)?;
        let ip_version = mmdb_map_get(meta_section, 0, "ip_version")
            .and_then(|p| mmdb_read_uint(meta_section, p))
            .and_then(|v| u16::try_from(v).ok())
            .filter(|&v| matches!(v, 4 | 6))
            .ok_or_else(bad)?;

        let node_bytes = (record_size * 2) / 8;
        let tree_size = node_count.checked_mul(node_bytes).ok_or_else(bad)?;
        let data_start = tree_size.checked_add(16).ok_or_else(bad)?;
        if data_start > marker_pos {
            return Err(bad());
        }

        let ipv4_start_node = if ip_version == 6 {
            let tree = &bytes[..tree_size];
            let mut node = 0usize;
            for _ in 0..96 {
                if node >= node_count {
                    break;
                }
                node = mmdb_read_tree_node(tree, record_size, node, 0).ok_or_else(bad)?;
            }
            node
        } else {
            0
        };

        Ok(Self {
            bytes,
            node_count,
            record_size,
            tree_size,
            data_start,
            data_end: marker_pos,
            ip_version,
            ipv4_start_node,
        })
    }

    pub fn load(path: &Path) -> io::Result<Self> {
        let mut bytes = Vec::new();
        File::open(path)
            .and_then(|file| file.take(MAX_MMDB_BYTES + 1).read_to_end(&mut bytes))
            .map_err(|_| invalid("could not read local GeoIP MMDB database"))?;
        if bytes.len() as u64 > MAX_MMDB_BYTES {
            return Err(invalid("oversized GeoIP MMDB database"));
        }
        Self::from_bytes(bytes)
    }

    fn data_section(&self) -> &[u8] {
        &self.bytes[self.data_start..self.data_end]
    }

    fn lookup_data_offset(&self, ip: IpAddr) -> Option<usize> {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
            other => other,
        };
        let tree = &self.bytes[..self.tree_size];
        let mut node = match ip {
            IpAddr::V4(v4) => {
                let mut cur = self.ipv4_start_node;
                let bits = u32::from(v4);
                for i in 0..32 {
                    if cur >= self.node_count {
                        break;
                    }
                    let bit = ((bits >> (31 - i)) & 1) as u8;
                    cur = mmdb_read_tree_node(tree, self.record_size, cur, bit)?;
                }
                cur
            }
            IpAddr::V6(v6) => {
                if self.ip_version == 4 {
                    return None;
                }
                let mut cur = 0usize;
                let bits = u128::from(v6);
                for i in 0..128 {
                    if cur >= self.node_count {
                        break;
                    }
                    let bit = ((bits >> (127 - i)) & 1) as u8;
                    cur = mmdb_read_tree_node(tree, self.record_size, cur, bit)?;
                }
                cur
            }
        };
        if node <= self.node_count {
            return None;
        }
        node -= self.node_count;
        let offset = node.checked_sub(16)?;
        (offset < self.data_section().len()).then_some(offset)
    }

    pub fn lookup_country(&self, ip: IpAddr) -> Option<&str> {
        let offset = self.lookup_data_offset(ip)?;
        let section = self.data_section();
        if let Some(direct) = mmdb_read_str(section, offset) {
            return Some(direct);
        }
        if let Some(country_map) = mmdb_map_get(section, offset, "country")
            && let Some(iso_pos) = mmdb_map_get(section, country_map, "iso_code")
            && let Some(iso) = mmdb_read_str(section, iso_pos)
        {
            return Some(iso);
        }
        if let Some(reg_map) = mmdb_map_get(section, offset, "registered_country")
            && let Some(iso_pos) = mmdb_map_get(section, reg_map, "iso_code")
            && let Some(iso) = mmdb_read_str(section, iso_pos)
        {
            return Some(iso);
        }
        for key in ["country_code", "iso_code"] {
            if let Some(iso_pos) = mmdb_map_get(section, offset, key)
                && let Some(iso) = mmdb_read_str(section, iso_pos)
            {
                return Some(iso);
            }
        }
        None
    }

    pub fn lookup_asn(&self, ip: IpAddr) -> Option<u32> {
        let offset = self.lookup_data_offset(ip)?;
        let section = self.data_section();
        for key in ["autonomous_system_number", "asn"] {
            if let Some(pos) = mmdb_map_get(section, offset, key)
                && let Some(val) = mmdb_read_uint(section, pos)
                && let Ok(asn) = u32::try_from(val)
            {
                return Some(asn);
            }
        }
        None
    }
}

fn is_private_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 0
        || o[0] == 10
        || o[0] == 127
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        || (o[0] == 169 && o[1] == 254)
        || (o[0] == 172 && (o[1] & 0xf0) == 16)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 192 && o[1] == 168)
        || o[0] >= 224
}

fn is_private_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return is_private_ipv4(v4);
    }
    let segs = v6.segments();
    let is_fake_ip_v6 = segs[0] == 0xfc00 && (segs[1] & 0xc000) == 0;
    v6.is_unspecified()
        || v6.is_loopback()
        || ((segs[0] & 0xfe00) == 0xfc00 && !is_fake_ip_v6)
        || (segs[0] & 0xffc0) == 0xfe80
        || (segs[0] & 0xff00) == 0xff00
}

pub(crate) fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_ipv4(v4),
        IpAddr::V6(v6) => is_private_ipv6(v6),
    }
}

struct CustomGeoIpRule {
    code: String,
    adapter: String,
    is_src: bool,
    no_resolve: bool,
    is_private: bool,
    mmdb: Option<Arc<MmdbDatabase>>,
}

impl CustomGeoIpRule {
    fn new(
        raw_code: &str,
        adapter: &str,
        is_src: bool,
        no_resolve: bool,
        mmdb: Option<Arc<MmdbDatabase>>,
    ) -> Result<Self, &'static str> {
        let code = raw_code.trim();
        if code.is_empty()
            || code.len() > 32
            || !code
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        {
            return Err("invalid GEOIP code");
        }
        let upper = code.to_ascii_uppercase();
        let is_private = matches!(upper.as_str(), "PRIVATE" | "LAN");
        Ok(Self {
            code: upper,
            adapter: adapter.to_owned(),
            is_src,
            no_resolve: no_resolve || is_src,
            is_private,
            mmdb,
        })
    }

    fn matches_addr(&self, ip: IpAddr) -> bool {
        if self.is_private {
            return is_private_ip(ip);
        }
        self.mmdb
            .as_ref()
            .and_then(|db| db.lookup_country(ip))
            .is_some_and(|iso| iso.eq_ignore_ascii_case(&self.code))
    }
}

impl Rule for CustomGeoIpRule {
    fn rule_type(&self) -> RuleType {
        if self.is_src {
            RuleType::SrcGeoIp
        } else {
            RuleType::GeoIp
        }
    }

    fn match_metadata(&self, metadata: &Metadata, _helper: &RuleMatchHelper) -> bool {
        let addr = if self.is_src {
            metadata.src_ip
        } else {
            metadata.dst_ip
        };
        addr.is_some_and(|ip| self.matches_addr(ip))
    }

    fn adapter(&self) -> &str {
        &self.adapter
    }

    fn payload(&self) -> &str {
        &self.code
    }

    fn should_resolve_ip(&self) -> bool {
        !self.no_resolve && !self.never_matches()
    }

    fn never_matches(&self) -> bool {
        !self.is_private && self.mmdb.is_none()
    }

    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
}

struct CustomIpAsnRule {
    asn: u32,
    payload_text: String,
    adapter: String,
    is_src: bool,
    no_resolve: bool,
    asn_mmdb: Option<Arc<MmdbDatabase>>,
}

impl CustomIpAsnRule {
    fn new(
        raw_asn: &str,
        adapter: &str,
        is_src: bool,
        no_resolve: bool,
        asn_mmdb: Option<Arc<MmdbDatabase>>,
    ) -> Result<Self, &'static str> {
        let trimmed = raw_asn.trim();
        let num_str = trimmed
            .strip_prefix("AS")
            .or_else(|| trimmed.strip_prefix("as"))
            .unwrap_or(trimmed);
        let asn: u32 = num_str.parse().map_err(|_| "invalid IP-ASN number")?;
        if asn == 0 {
            return Err("invalid IP-ASN number");
        }
        Ok(Self {
            asn,
            payload_text: asn.to_string(),
            adapter: adapter.to_owned(),
            is_src,
            no_resolve: no_resolve || is_src,
            asn_mmdb,
        })
    }
}

impl Rule for CustomIpAsnRule {
    fn rule_type(&self) -> RuleType {
        if self.is_src {
            RuleType::SrcIpAsn
        } else {
            RuleType::IpAsn
        }
    }

    fn match_metadata(&self, metadata: &Metadata, _helper: &RuleMatchHelper) -> bool {
        let addr = if self.is_src {
            metadata.src_ip
        } else {
            metadata.dst_ip
        };
        addr.and_then(|ip| self.asn_mmdb.as_ref()?.lookup_asn(ip)) == Some(self.asn)
    }

    fn adapter(&self) -> &str {
        &self.adapter
    }

    fn payload(&self) -> &str {
        &self.payload_text
    }

    fn should_resolve_ip(&self) -> bool {
        !self.no_resolve && !self.never_matches()
    }

    fn never_matches(&self) -> bool {
        self.asn_mmdb.is_none()
    }

    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
}

struct CustomUidRule {
    ranges: Vec<(u32, u32)>,
    payload_text: String,
    adapter: String,
}

impl CustomUidRule {
    fn new(raw_uid: &str, adapter: &str) -> Result<Self, &'static str> {
        let trimmed = raw_uid.trim();
        if trimmed.is_empty() {
            return Err("invalid UID value");
        }
        let mut ranges = Vec::new();
        for seg in trimmed.split('/') {
            let seg = seg.trim();
            if seg.is_empty() {
                return Err("invalid UID value");
            }
            if let Some((a, b)) = seg.split_once('-') {
                let start: u32 = a.trim().parse().map_err(|_| "invalid UID range")?;
                let end: u32 = b.trim().parse().map_err(|_| "invalid UID range")?;
                if start > end {
                    return Err("invalid UID range");
                }
                ranges.push((start, end));
            } else {
                let val: u32 = seg.parse().map_err(|_| "invalid UID value")?;
                ranges.push((val, val));
            }
        }
        Ok(Self {
            ranges,
            payload_text: trimmed.to_owned(),
            adapter: adapter.to_owned(),
        })
    }
}

impl Rule for CustomUidRule {
    fn rule_type(&self) -> RuleType {
        RuleType::Uid
    }

    fn match_metadata(&self, metadata: &Metadata, _helper: &RuleMatchHelper) -> bool {
        metadata.uid.is_some_and(|u| {
            self.ranges
                .iter()
                .any(|&(start, end)| (start..=end).contains(&u))
        })
    }

    fn adapter(&self) -> &str {
        &self.adapter
    }

    fn payload(&self) -> &str {
        &self.payload_text
    }

    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
}

fn normalize_process_path(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let slashed = trimmed.replace('\\', "/");
    let stripped = if let Some(unc_rest) = slashed
        .strip_prefix("//?/UNC/")
        .or_else(|| slashed.strip_prefix("//?/unc/"))
    {
        format!("//{unc_rest}")
    } else if let Some(rest) = slashed.strip_prefix("//?/") {
        rest.to_owned()
    } else {
        slashed
    };
    let (prefix, body) = if let Some(rest) = stripped.strip_prefix("//") {
        ("//", rest)
    } else {
        ("", stripped.as_str())
    };
    let mut out = String::with_capacity(stripped.len());
    out.push_str(prefix);
    let mut prev_slash = false;
    for ch in body.chars() {
        if ch == '/' {
            if !prev_slash {
                out.push('/');
                prev_slash = true;
            }
        } else {
            for lower in ch.to_lowercase() {
                out.push(lower);
            }
            prev_slash = false;
        }
    }
    out
}

enum ProcessPathMatcher {
    Glob(regex::Regex),
    Path { trimmed: String, trailing_sep: bool },
    FileName(String),
}

struct CustomProcessPathRule {
    payload_text: String,
    matcher: ProcessPathMatcher,
    adapter: String,
}

impl CustomProcessPathRule {
    fn new(raw_path: &str, adapter: &str) -> Result<Self, &'static str> {
        let trimmed = raw_path.trim();
        if trimmed.is_empty() {
            return Err("invalid PROCESS-PATH value");
        }
        let normalized = normalize_process_path(trimmed);
        if normalized.is_empty() {
            return Err("invalid PROCESS-PATH value");
        }
        let matcher = if normalized.contains('*') {
            let escaped = regex::escape(&normalized);
            let pattern = escaped.replace(r"\*", "[^/]*");
            let re =
                regex::Regex::new(&format!("^{pattern}$")).map_err(|_| "invalid PROCESS-PATH")?;
            ProcessPathMatcher::Glob(re)
        } else if normalized.contains('/') {
            let trailing_sep = normalized.ends_with('/');
            let trimmed_norm = normalized.trim_end_matches('/').to_owned();
            ProcessPathMatcher::Path {
                trimmed: trimmed_norm,
                trailing_sep,
            }
        } else {
            ProcessPathMatcher::FileName(normalized)
        };
        Ok(Self {
            payload_text: trimmed.to_owned(),
            matcher,
            adapter: adapter.to_owned(),
        })
    }

    fn matches(&self, process_path: &str) -> bool {
        if process_path.is_empty() {
            return false;
        }
        let candidate = normalize_process_path(process_path);
        if candidate.is_empty() {
            return false;
        }
        match &self.matcher {
            ProcessPathMatcher::Glob(re) => re.is_match(&candidate),
            ProcessPathMatcher::Path {
                trimmed,
                trailing_sep,
            } => {
                if trimmed.is_empty() {
                    return candidate.starts_with('/');
                }
                if !*trailing_sep && candidate == *trimmed {
                    return true;
                }
                candidate
                    .strip_prefix(trimmed.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
            }
            ProcessPathMatcher::FileName(name) => candidate
                .rsplit('/')
                .next()
                .is_some_and(|base| base == name),
        }
    }
}

impl Rule for CustomProcessPathRule {
    fn rule_type(&self) -> RuleType {
        RuleType::ProcessPath
    }

    fn match_metadata(&self, metadata: &Metadata, _helper: &RuleMatchHelper) -> bool {
        self.matches(&metadata.process_path)
    }

    fn adapter(&self) -> &str {
        &self.adapter
    }

    fn payload(&self) -> &str {
        &self.payload_text
    }

    fn should_find_process(&self) -> bool {
        true
    }

    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
}

struct CompiledSubRule {
    name: String,
    display: String,
    condition: Option<Box<dyn Rule>>,
    rules: Arc<Vec<Box<dyn Rule>>>,
}

impl Rule for CompiledSubRule {
    fn rule_type(&self) -> RuleType {
        RuleType::SubRule
    }

    fn match_metadata(&self, metadata: &Metadata, helper: &RuleMatchHelper) -> bool {
        if let Some(cond) = &self.condition
            && !cond.match_metadata(metadata, helper)
        {
            return false;
        }
        self.rules
            .iter()
            .any(|r| r.adapter() != "PASS" && r.match_metadata(metadata, helper))
    }

    fn adapter(&self) -> &str {
        &self.name
    }

    fn payload(&self) -> &str {
        &self.display
    }

    fn should_resolve_ip(&self) -> bool {
        self.condition
            .as_ref()
            .is_some_and(|c| !c.never_matches() && c.should_resolve_ip())
            || self
                .rules
                .iter()
                .any(|r| !r.never_matches() && r.should_resolve_ip())
    }

    fn should_find_process(&self) -> bool {
        self.condition
            .as_ref()
            .is_some_and(|c| !c.never_matches() && c.should_find_process())
            || self
                .rules
                .iter()
                .any(|r| !r.never_matches() && r.should_find_process())
    }

    fn never_matches(&self) -> bool {
        self.condition.as_ref().is_some_and(|c| c.never_matches())
            || self.rules.iter().all(|r| r.never_matches())
    }

    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
}

fn populate_builtin_private_geosite(db: &mut GeositeDB) {
    for category in ["private", "lan"] {
        for domain in BUILTIN_PRIVATE_DOMAINS {
            db.insert(category, domain);
        }
    }
}

fn build_parser_context(mrs_cache: &BTreeMap<String, PathBuf>) -> io::Result<ParserContext> {
    let mut geosite = None;
    for key in ["geosite.mrs", "geosite.dat", "geosite"] {
        if let Some(path) = mrs_cache.get(key) {
            let bytes = read_provider(path).map_err(invalid)?;
            let mut db =
                GeositeDB::from_bytes(&bytes, None).map_err(|_| invalid("invalid geosite DB"))?;
            populate_builtin_private_geosite(&mut db);
            geosite = Some(Arc::new(db));
            break;
        }
    }
    let geosite = geosite.unwrap_or_else(|| {
        let mut db = GeositeDB::empty();
        populate_builtin_private_geosite(&mut db);
        Arc::new(db)
    });
    Ok(ParserContext {
        geoip: Some(Arc::new(CountryIndex::default())),
        asn: Some(Arc::new(AsnIndex::default())),
        geosite: Some(geosite),
    })
}

fn load_optional_mmdb(
    mrs_cache: &BTreeMap<String, PathBuf>,
    explicit_path: Option<&Path>,
    explicit_bytes: Option<&[u8]>,
    keys: &[&str],
) -> io::Result<Option<Arc<MmdbDatabase>>> {
    if let Some(bytes) = explicit_bytes {
        return Ok(Some(Arc::new(MmdbDatabase::from_bytes(bytes.to_vec())?)));
    }
    if let Some(path) = explicit_path {
        return Ok(Some(Arc::new(MmdbDatabase::load(path)?)));
    }
    for key in keys {
        if let Some(path) = mrs_cache.get(*key) {
            return Ok(Some(Arc::new(MmdbDatabase::load(path)?)));
        }
    }
    Ok(None)
}

pub struct RoutePolicy {
    rules: Vec<Box<dyn Rule>>,
    providers: RuleSets,
    ipcidr_providers: HashSet<String>,
}

impl RoutePolicy {
    /// Provider paths come from the caller's cache manifest, not from the untrusted YAML.
    pub fn load(path: &Path, mrs_cache: &BTreeMap<String, PathBuf>) -> io::Result<Self> {
        let mut doc = parse(&read_file(path)?)?;
        doc.base_dir = path.parent().map(Path::to_owned);
        Self::compile_document_with_mmdb(&doc, mrs_cache, None, None)
    }

    pub fn load_with_mmdb(
        path: &Path,
        mrs_cache: &BTreeMap<String, PathBuf>,
        geoip_mmdb: Option<&Path>,
    ) -> io::Result<Self> {
        let mut doc = parse(&read_file(path)?)?;
        doc.base_dir = path.parent().map(Path::to_owned);
        Self::compile_document_with_mmdb(&doc, mrs_cache, geoip_mmdb, None)
    }

    pub fn compile_bytes_with_mmdb(
        bytes: &[u8],
        mrs_cache: &BTreeMap<String, PathBuf>,
        geoip_mmdb_bytes: Option<&[u8]>,
    ) -> io::Result<Self> {
        let document = parse(bytes)?;
        Self::compile_document_with_mmdb(&document, mrs_cache, None, geoip_mmdb_bytes)
    }

    #[cfg(test)]
    fn compile(bytes: &[u8], mrs_cache: &BTreeMap<String, PathBuf>) -> io::Result<Self> {
        let document = parse(bytes)?;
        Self::compile_document(&document, mrs_cache)
    }

    pub(super) fn compile_document(
        document: &Document,
        mrs_cache: &BTreeMap<String, PathBuf>,
    ) -> io::Result<Self> {
        Self::compile_document_inner(document, mrs_cache, None, None, false)
    }

    pub(super) fn compile_document_allowing_missing_http(
        document: &Document,
        mrs_cache: &BTreeMap<String, PathBuf>,
    ) -> io::Result<Self> {
        Self::compile_document_inner(document, mrs_cache, None, None, true)
    }

    fn compile_document_with_mmdb(
        document: &Document,
        mrs_cache: &BTreeMap<String, PathBuf>,
        explicit_mmdb_path: Option<&Path>,
        explicit_mmdb_bytes: Option<&[u8]>,
    ) -> io::Result<Self> {
        Self::compile_document_inner(
            document,
            mrs_cache,
            explicit_mmdb_path,
            explicit_mmdb_bytes,
            false,
        )
    }

    fn compile_document_inner(
        document: &Document,
        mrs_cache: &BTreeMap<String, PathBuf>,
        explicit_mmdb_path: Option<&Path>,
        explicit_mmdb_bytes: Option<&[u8]>,
        allow_missing_http: bool,
    ) -> io::Result<Self> {
        let (expanded_proxies, expanded_groups) = document.expand_outbounds(true)?;
        let names = target_names(
            &expanded_proxies,
            &expanded_groups,
            &document.proxy_providers,
        )?;
        if document.rules.is_empty() {
            return Err(invalid("profile does not contain routing rules"));
        }
        let context = build_parser_context(mrs_cache)?;
        let geoip_mmdb = load_optional_mmdb(
            mrs_cache,
            explicit_mmdb_path,
            explicit_mmdb_bytes,
            &[
                "geoip.mmdb",
                "Country.mmdb",
                "GeoLite2-Country.mmdb",
                "geoip",
            ],
        )?;
        let asn_mmdb = load_optional_mmdb(
            mrs_cache,
            None,
            None,
            &["asn.mmdb", "GeoLite2-ASN.mmdb", "ASN.mmdb", "asn"],
        )?;

        // Validate every rule & sub-rule shape/target first and collect the deduplicated provider load list.
        let mut needed: Vec<(&str, Option<usize>, &Value, Option<&Path>)> = Vec::new();
        let mut seen: HashSet<&str> = HashSet::new();

        for sub_lines in document.sub_rules.values() {
            for sub_line in sub_lines {
                let (target, dependencies) =
                    shape(sub_line).ok_or_else(|| invalid("unsupported sub-rule entry"))?;
                let is_sub = sub_line
                    .split_once(',')
                    .is_some_and(|(k, _)| k.trim() == "SUB-RULE");
                if is_sub {
                    if !document.sub_rules.contains_key(target) {
                        return Err(invalid("sub-rule references an unknown sub-rule"));
                    }
                } else if !names.contains(target) {
                    return Err(invalid("sub-rule references an unknown target"));
                }
                for name in dependencies {
                    if !seen.insert(name) {
                        continue;
                    }
                    let config = document
                        .rule_providers
                        .get(name)
                        .ok_or_else(|| invalid("sub-rule references an unknown rule provider"))?;
                    needed.push((
                        name,
                        None,
                        config,
                        mrs_cache.get(name).map(PathBuf::as_path),
                    ));
                }
            }
        }

        for (index, line) in document.rules.iter().enumerate() {
            let (target, dependencies) =
                shape(line).ok_or_else(|| rule_error(index, "unsupported rule"))?;
            let is_sub = line
                .split_once(',')
                .is_some_and(|(k, _)| k.trim() == "SUB-RULE");
            if is_sub {
                if !document.sub_rules.contains_key(target) {
                    return Err(rule_error(index, "unknown sub-rule target"));
                }
            } else if !names.contains(target) {
                return Err(rule_error(index, "unknown rule target"));
            }
            for name in dependencies {
                if !seen.insert(name) {
                    continue;
                }
                let config = document
                    .rule_providers
                    .get(name)
                    .ok_or_else(|| rule_error(index, "unknown rule provider"))?;
                needed.push((
                    name,
                    Some(index),
                    config,
                    mrs_cache.get(name).map(PathBuf::as_path),
                ));
            }
        }
        for name in &document.dns_providers {
            if !seen.insert(name.as_str()) {
                continue;
            }
            let config = document
                .rule_providers
                .get(name)
                .ok_or_else(|| invalid("unknown DNS rule provider"))?;
            needed.push((
                name.as_str(),
                None,
                config,
                mrs_cache.get(name).map(PathBuf::as_path),
            ));
        }

        // Load and compile independent providers in parallel (e.g. oisd_big.mrs + geosite-ru.mrs
        // + classical sets) while preserving deterministic first-error reporting.
        let mut providers = RuleSets::new();
        let mut ipcidr_providers = HashSet::new();
        if needed.len() <= 1 {
            for (name, rule_index, config, path) in needed {
                let set = load_provider(config, path, &context, allow_missing_http).map_err(
                    |reason| {
                        rule_index.map_or_else(|| invalid(reason), |idx| rule_error(idx, reason))
                    },
                )?;
                if config.get("behavior").and_then(Value::as_str) == Some("ipcidr") {
                    ipcidr_providers.insert(name.to_owned());
                }
                providers.insert(name.to_owned(), set);
            }
        } else {
            let worker_count = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(2)
                .clamp(2, 4)
                .min(needed.len());
            let next = std::sync::atomic::AtomicUsize::new(0);
            type ProviderSlot =
                std::sync::Mutex<Option<Result<Arc<dyn meow_rules::RuleSet>, &'static str>>>;
            let slots: Vec<ProviderSlot> = (0..needed.len())
                .map(|_| std::sync::Mutex::new(None))
                .collect();
            let shared_ctx = &context;
            let next_ref = &next;
            let needed_ref = &needed;
            let slots_ref = &slots;
            std::thread::scope(|scope| {
                for _ in 0..worker_count {
                    scope.spawn(move || {
                        loop {
                            let i = next_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            if i >= needed_ref.len() {
                                break;
                            }
                            let (_, _, config, path) = needed_ref[i];
                            let res = load_provider(config, path, shared_ctx, allow_missing_http);
                            *slots_ref[i].lock().unwrap_or_else(|e| e.into_inner()) = Some(res);
                        }
                    });
                }
            });
            for (i, (name, rule_index, config, _)) in needed.into_iter().enumerate() {
                let res = slots[i]
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take()
                    .unwrap_or(Err("provider load aborted"));
                let set = res.map_err(|reason| {
                    rule_index.map_or_else(|| invalid(reason), |idx| rule_error(idx, reason))
                })?;
                if config.get("behavior").and_then(Value::as_str) == Some("ipcidr") {
                    ipcidr_providers.insert(name.to_owned());
                }
                providers.insert(name.to_owned(), set);
            }
        }

        let env = RuleCompileEnv {
            context: &context,
            providers: &providers,
            geoip_mmdb: geoip_mmdb.as_ref(),
            asn_mmdb: asn_mmdb.as_ref(),
            raw_sub_rules: &document.sub_rules,
        };
        let mut compiled_sub_rules: HashMap<String, Arc<Vec<Box<dyn Rule>>>> = HashMap::new();
        for sub_name in document.sub_rules.keys() {
            compile_sub_rule_block(sub_name, &env, &mut compiled_sub_rules, &mut HashSet::new())?;
        }

        let mut rules = Vec::with_capacity(document.rules.len());
        for (index, line) in document.rules.iter().enumerate() {
            let rule = compile_rule_line(line, &env, &compiled_sub_rules, 0)
                .map_err(|_| rule_error(index, "invalid rule value"))?;
            rules.push(rule);
        }
        Ok(Self {
            rules,
            providers,
            ipcidr_providers,
        })
    }

    pub fn is_ipcidr_provider(&self, name: &str) -> bool {
        self.ipcidr_providers.contains(name)
    }

    pub fn provider_matches_domain(&self, name: &str, host: &str) -> Option<bool> {
        self.providers
            .get(name)
            .map(|provider| provider.matches_domain(host))
    }

    pub fn decide(&self, input: RouteInput<'_>) -> Decision<'_> {
        self.decide_with_context(input, FlowContext::default())
    }

    pub fn decide_with_context(&self, input: RouteInput<'_>, flow: FlowContext) -> Decision<'_> {
        let path = input.process_path.unwrap_or_default();
        let process = input
            .process_name
            .or_else(|| path.rsplit(['/', '\\']).next())
            .unwrap_or_default();
        let raw_host = input.host.unwrap_or_default().trim_end_matches('.');
        let host = if raw_host.bytes().any(|b| b.is_ascii_uppercase()) {
            raw_host.to_ascii_lowercase().into()
        } else {
            raw_host.into()
        };
        let metadata = Metadata {
            host,
            dst_ip: input.ip,
            src_ip: flow.source_ip,
            src_port: flow.source_port.unwrap_or_default(),
            in_port: flow.inbound_port.unwrap_or_default(),
            uid: flow.uid,
            dscp: flow.dscp,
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
            match evaluate_rule_entry(rule.as_ref(), &metadata, &input, &flow) {
                EntryOutcome::Miss => continue,
                EntryOutcome::Ip => return Decision::NeedsIp { line },
                EntryOutcome::Process => return Decision::NeedsProcess { line },
                EntryOutcome::Flow => return Decision::NeedsFlow { line },
                EntryOutcome::Matched {
                    rule_name,
                    target,
                    provider,
                } => {
                    return Decision::Matched {
                        line,
                        rule: rule_name,
                        target,
                        provider,
                    };
                }
            }
        }
        Decision::NoMatch
    }
}

struct RuleCompileEnv<'a> {
    context: &'a ParserContext,
    providers: &'a RuleSets,
    geoip_mmdb: Option<&'a Arc<MmdbDatabase>>,
    asn_mmdb: Option<&'a Arc<MmdbDatabase>>,
    raw_sub_rules: &'a BTreeMap<String, Vec<String>>,
}

fn compile_sub_rule_block<'a>(
    name: &'a str,
    env: &RuleCompileEnv<'a>,
    cache: &mut HashMap<String, Arc<Vec<Box<dyn Rule>>>>,
    visiting: &mut HashSet<&'a str>,
) -> io::Result<Arc<Vec<Box<dyn Rule>>>> {
    if let Some(done) = cache.get(name) {
        return Ok(Arc::clone(done));
    }
    if visiting.len() >= 16 || !visiting.insert(name) {
        return Err(invalid("sub-rules contain a cycle or exceed nesting limit"));
    }
    let lines = env
        .raw_sub_rules
        .get(name)
        .ok_or_else(|| invalid("unknown sub-rule block"))?;
    for line in lines {
        if let Some((k, _)) = line.split_once(',')
            && k.trim() == "SUB-RULE"
            && let Some((sub_target, _)) = shape(line)
        {
            let (key_ref, _) = env
                .raw_sub_rules
                .get_key_value(sub_target)
                .ok_or_else(|| invalid("sub-rule references an unknown sub-rule"))?;
            compile_sub_rule_block(key_ref.as_str(), env, cache, visiting)?;
        }
    }
    let mut block_rules = Vec::with_capacity(lines.len());
    for line in lines {
        let r = compile_rule_line(line, env, cache, 0)
            .map_err(|_| invalid("invalid sub-rule entry"))?;
        block_rules.push(r);
    }
    visiting.remove(name);
    let arc = Arc::new(block_rules);
    cache.insert(name.to_owned(), Arc::clone(&arc));
    Ok(arc)
}

fn compile_cond_expr(
    expr: &str,
    env: &RuleCompileEnv<'_>,
    sub_rules: &HashMap<String, Arc<Vec<Box<dyn Rule>>>>,
    depth: usize,
) -> Result<Box<dyn Rule>, &'static str> {
    if depth >= 16 {
        return Err("condition nesting depth exceeded");
    }
    let expr = expr.trim();
    let (kind, rest) = expr.split_once(',').ok_or("invalid condition")?;
    let kind_trimmed = kind.trim();
    if matches!(kind_trimmed, "AND" | "OR" | "NOT") {
        let synth = format!("{kind_trimmed},{},DIRECT", rest.trim());
        return compile_rule_line(&synth, env, sub_rules, depth + 1);
    }
    let rest = rest.trim();
    let synth = if kind_trimmed == "RULE-SET" {
        if let Some((prov, flags)) = rest.split_once(',') {
            format!("RULE-SET,{},DIRECT,{}", prov.trim(), flags.trim())
        } else {
            format!("RULE-SET,{rest},DIRECT")
        }
    } else if matches!(
        kind_trimmed,
        "IP-CIDR"
            | "IP-CIDR6"
            | "SRC-IP-CIDR"
            | "IP-SUFFIX"
            | "SRC-IP-SUFFIX"
            | "GEOIP"
            | "SRC-GEOIP"
            | "IP-ASN"
            | "SRC-IP-ASN"
            | "GEOSITE"
    ) {
        if let Some((payload, flags)) = rest.split_once(',') {
            format!("{kind_trimmed},{},DIRECT,{}", payload.trim(), flags.trim())
        } else {
            format!("{kind_trimmed},{rest},DIRECT")
        }
    } else {
        format!("{kind_trimmed},{rest},DIRECT")
    };
    compile_rule_line(&synth, env, sub_rules, depth + 1)
}

fn compile_rule_line(
    line: &str,
    env: &RuleCompileEnv<'_>,
    sub_rules: &HashMap<String, Arc<Vec<Box<dyn Rule>>>>,
    depth: usize,
) -> Result<Box<dyn Rule>, &'static str> {
    if depth >= 16 {
        return Err("logic nesting depth exceeded");
    }
    let (raw_kind, body) = line.split_once(',').ok_or("invalid rule")?;
    let kind = raw_kind.trim();
    if matches!(kind, "AND" | "OR" | "NOT") {
        let body = body.trim_start();
        let end = logic_end(body).ok_or("invalid logic rule")?;
        let target = body[end + 1..]
            .trim()
            .strip_prefix(',')
            .map(str::trim)
            .filter(|t| !t.is_empty() && !t.contains(','))
            .ok_or("invalid logic target")?;
        let legs = split_logic_groups(&body[1..end]).map_err(|_| "invalid logic group")?;
        if legs.is_empty() || (kind == "NOT" && legs.len() != 1) {
            return Err("invalid logic arity");
        }
        let mut compiled_legs = Vec::with_capacity(legs.len());
        for leg in legs {
            compiled_legs.push(compile_cond_expr(leg, env, sub_rules, depth + 1)?);
        }
        return Ok(match kind {
            "AND" => Box::new(AndRule::new(compiled_legs, target)),
            "OR" => Box::new(OrRule::new(compiled_legs, target)),
            _ => Box::new(NotRule::new(compiled_legs.pop().unwrap(), target)),
        });
    }
    if kind == "SUB-RULE" {
        let body = body.trim();
        if body.starts_with('(') {
            let end = logic_end(body).ok_or("invalid SUB-RULE condition")?;
            let sub_name = body[end + 1..]
                .trim()
                .strip_prefix(',')
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.contains(','))
                .ok_or("invalid SUB-RULE name")?;
            let cond = compile_cond_expr(&body[1..end], env, sub_rules, depth + 1)?;
            let block = sub_rules.get(sub_name).ok_or("unknown SUB-RULE")?;
            return Ok(Box::new(CompiledSubRule {
                name: sub_name.to_owned(),
                display: format!("{},{sub_name}", &body[..=end]),
                condition: Some(cond),
                rules: Arc::clone(block),
            }));
        } else {
            if body.is_empty() || body.contains(',') {
                return Err("invalid SUB-RULE name");
            }
            let block = sub_rules.get(body).ok_or("unknown SUB-RULE")?;
            return Ok(Box::new(CompiledSubRule {
                name: body.to_owned(),
                display: body.to_owned(),
                condition: None,
                rules: Arc::clone(block),
            }));
        }
    }
    if kind == "PROCESS-PATH" {
        let parts: Vec<&str> = line.splitn(4, ',').collect();
        if parts.len() != 3 {
            return Err("invalid PROCESS-PATH rule");
        }
        return CustomProcessPathRule::new(parts[1].trim(), parts[2].trim())
            .map(|r| Box::new(r) as Box<dyn Rule>);
    }
    if matches!(
        kind,
        "GEOIP" | "SRC-GEOIP" | "IP-ASN" | "SRC-IP-ASN" | "UID"
    ) {
        let parts: Vec<&str> = line.splitn(4, ',').collect();
        if parts.len() < 3 {
            return Err("incomplete rule");
        }
        let payload = parts[1].trim();
        let adapter = parts[2].trim();
        let flags = parse_rule_flags(parts.get(3).copied());
        return match kind {
            "UID" => {
                if parts.len() > 3 {
                    return Err("unexpected UID trailing parameters");
                }
                CustomUidRule::new(payload, adapter).map(|r| Box::new(r) as Box<dyn Rule>)
            }
            "GEOIP" => CustomGeoIpRule::new(
                payload,
                adapter,
                flags.is_src,
                flags.no_resolve,
                env.geoip_mmdb.cloned(),
            )
            .map(|r| Box::new(r) as Box<dyn Rule>),
            "SRC-GEOIP" => {
                CustomGeoIpRule::new(payload, adapter, true, true, env.geoip_mmdb.cloned())
                    .map(|r| Box::new(r) as Box<dyn Rule>)
            }
            "IP-ASN" => CustomIpAsnRule::new(
                payload,
                adapter,
                flags.is_src,
                flags.no_resolve,
                env.asn_mmdb.cloned(),
            )
            .map(|r| Box::new(r) as Box<dyn Rule>),
            _ => CustomIpAsnRule::new(payload, adapter, true, true, env.asn_mmdb.cloned())
                .map(|r| Box::new(r) as Box<dyn Rule>),
        };
    }
    let _ = IpCidr::parse;
    parse_rule_with_rule_sets(line, env.context, env.providers).map_err(|_| "invalid rule value")
}

enum EntryOutcome<'a> {
    Matched {
        rule_name: &'static str,
        target: &'a str,
        provider: Option<&'a str>,
    },
    Flow,
    Process,
    Ip,
    Miss,
}

fn evaluate_rule_entry<'a>(
    rule: &'a dyn Rule,
    metadata: &Metadata,
    input: &RouteInput<'_>,
    flow: &FlowContext,
) -> EntryOutcome<'a> {
    if let Some(sub) = rule
        .as_any()
        .and_then(|any| any.downcast_ref::<CompiledSubRule>())
    {
        if sub.never_matches() {
            return EntryOutcome::Miss;
        }
        if let Some(cond) = &sub.condition {
            match evaluate(cond.as_ref(), metadata, input, flow) {
                Match::Miss => return EntryOutcome::Miss,
                Match::Ip => return EntryOutcome::Ip,
                Match::Process => return EntryOutcome::Process,
                Match::Flow => return EntryOutcome::Flow,
                Match::Yes => {}
            }
        }
        for member in sub.rules.iter() {
            if matches!(member.adapter(), "PASS" | "PASS-RULE") {
                continue;
            }
            match evaluate_rule_entry(member.as_ref(), metadata, input, flow) {
                EntryOutcome::Miss => continue,
                EntryOutcome::Matched {
                    target, provider, ..
                } => {
                    return EntryOutcome::Matched {
                        rule_name: RuleType::SubRule.as_str(),
                        target,
                        provider,
                    };
                }
                other => return other,
            }
        }
        return EntryOutcome::Miss;
    }
    match evaluate(rule, metadata, input, flow) {
        Match::Miss => EntryOutcome::Miss,
        Match::Ip => EntryOutcome::Ip,
        Match::Process => EntryOutcome::Process,
        Match::Flow => EntryOutcome::Flow,
        Match::Yes => EntryOutcome::Matched {
            rule_name: rule.rule_type().as_str(),
            target: rule.adapter(),
            provider: (rule.rule_type() == RuleType::RuleSet).then(|| rule.payload()),
        },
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

fn evaluate(
    rule: &dyn Rule,
    metadata: &Metadata,
    input: &RouteInput<'_>,
    flow: &FlowContext,
) -> Match {
    if rule.never_matches() {
        return Match::Miss;
    }
    if let Some(any) = rule.as_any() {
        if let Some(and) = any.downcast_ref::<AndRule>() {
            let mut outcome = Match::Yes;
            for subrule in and.sub_rules() {
                outcome = outcome.max(evaluate(subrule.as_ref(), metadata, input, flow));
                if outcome == Match::Miss {
                    break;
                }
            }
            return outcome;
        }
        if let Some(or) = any.downcast_ref::<OrRule>() {
            let mut pending = Match::Miss;
            for subrule in or.sub_rules() {
                let res = evaluate(subrule.as_ref(), metadata, input, flow);
                if res == Match::Yes {
                    return Match::Yes;
                }
                pending = pending.min(res);
            }
            return pending;
        }
        if let Some(not) = any.downcast_ref::<NotRule>() {
            return match evaluate(not.inner(), metadata, input, flow) {
                Match::Yes => Match::Miss,
                Match::Miss => Match::Yes,
                other => other,
            };
        }
    }
    if (rule.rule_type() == RuleType::Network && input.network.is_none())
        || (rule.rule_type() == RuleType::DstPort && input.destination_port.is_none())
    {
        return Match::Flow;
    }
    if (rule.rule_type() == RuleType::SrcPort && flow.source_port.is_none())
        || (rule.rule_type() == RuleType::InPort && flow.inbound_port.is_none())
    {
        return Match::Miss;
    }
    if rule.should_resolve_ip() && metadata.dst_ip.is_none() && !metadata.host.is_empty() {
        return Match::Ip;
    }
    if rule.should_find_process()
        && match rule.rule_type() {
            RuleType::ProcessPath | RuleType::ProcessPathRegex | RuleType::ProcessPathWildcard => {
                metadata.process_path.is_empty()
            }
            _ => metadata.process.is_empty(),
        }
    {
        return if input.process_resolved {
            Match::Miss
        } else {
            Match::Process
        };
    }
    if rule.match_metadata(metadata, &RuleMatchHelper) {
        Match::Yes
    } else {
        Match::Miss
    }
}

struct EmptyRuleSet(RuleSetBehavior);

impl meow_rules::RuleSet for EmptyRuleSet {
    fn behavior(&self) -> RuleSetBehavior {
        self.0
    }

    fn matches(&self, _metadata: &Metadata, _helper: &RuleMatchHelper) -> bool {
        false
    }

    fn len(&self) -> usize {
        0
    }

    fn should_resolve_ip(&self) -> bool {
        false
    }

    fn should_find_process(&self) -> bool {
        false
    }
}

fn load_provider(
    provider: &Value,
    path: Option<&Path>,
    context: &ParserContext,
    allow_missing_http: bool,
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
        Some("http") if allow_missing_http && path.is_none() => {
            let _ = ProviderFormat::from_provider(provider)?;
            Ok(Arc::new(EmptyRuleSet(behavior)))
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

fn expand_classical_entries(entries: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(entries.len());
    for raw in entries {
        let normalized = normalize_classical_entry(raw);
        if let Some((kind, rest)) = normalized.split_once(',') {
            let kind = kind.trim();
            if matches!(kind, "GEOIP" | "SRC-GEOIP") {
                let (code, flags) = match rest.split_once(',') {
                    Some((c, f)) => (c.trim(), Some(f.trim())),
                    None => (rest.trim(), None),
                };
                if matches!(code.to_ascii_uppercase().as_str(), "PRIVATE" | "LAN") {
                    let is_src = kind == "SRC-GEOIP";
                    for cidr in BUILTIN_PRIVATE_CIDRS {
                        let prefix = if is_src {
                            "SRC-IP-CIDR"
                        } else if cidr.contains(':') {
                            "IP-CIDR6"
                        } else {
                            "IP-CIDR"
                        };
                        match (is_src, flags) {
                            (true, _) | (false, None) | (false, Some("")) => {
                                out.push(format!("{prefix},{cidr}"))
                            }
                            (false, Some(f)) => out.push(format!("{prefix},{cidr},{f}")),
                        }
                    }
                    continue;
                }
            }
        }
        out.push(normalized);
    }
    out
}

fn classical_entry_as_rule_line(entry: &str) -> String {
    let Some((kind, rest)) = entry.split_once(',') else {
        return format!("{entry},DIRECT");
    };
    let kind_trimmed = kind.trim();
    if matches!(
        kind_trimmed,
        "IP-CIDR"
            | "IP-CIDR6"
            | "SRC-IP-CIDR"
            | "IP-SUFFIX"
            | "SRC-IP-SUFFIX"
            | "GEOIP"
            | "SRC-GEOIP"
            | "IP-ASN"
            | "SRC-IP-ASN"
            | "GEOSITE"
    ) && let Some((payload, flags)) = rest.split_once(',')
    {
        return format!("{kind_trimmed},{},DIRECT,{}", payload.trim(), flags.trim());
    }
    format!("{entry},DIRECT")
}

struct IndexedProcessClassicalRuleSet {
    process_names: HashSet<Box<[u8]>>,
    process_paths: Vec<CustomProcessPathRule>,
    rest: Option<Box<dyn meow_rules::RuleSet>>,
    total_len: usize,
}

impl IndexedProcessClassicalRuleSet {
    const MAX_STACK_KEY: usize = 256;

    fn matches_process(&self, name: &str) -> bool {
        if self.process_names.is_empty() || name.is_empty() {
            return false;
        }
        let bytes = name.as_bytes();
        if !bytes.iter().any(u8::is_ascii_uppercase) {
            return self.process_names.contains(bytes);
        }
        if bytes.len() <= Self::MAX_STACK_KEY {
            let mut buf = [0u8; Self::MAX_STACK_KEY];
            let slice = &mut buf[..bytes.len()];
            slice.copy_from_slice(bytes);
            slice.make_ascii_lowercase();
            self.process_names.contains(slice)
        } else {
            let lowered = name.to_ascii_lowercase();
            self.process_names.contains(lowered.as_bytes())
        }
    }
}

impl meow_rules::RuleSet for IndexedProcessClassicalRuleSet {
    fn behavior(&self) -> RuleSetBehavior {
        RuleSetBehavior::Classical
    }

    fn matches(&self, metadata: &Metadata, helper: &RuleMatchHelper) -> bool {
        self.matches_process(&metadata.process)
            || self
                .process_paths
                .iter()
                .any(|rule| rule.matches(&metadata.process_path))
            || self
                .rest
                .as_ref()
                .is_some_and(|rest| rest.matches(metadata, helper))
    }

    fn len(&self) -> usize {
        self.total_len
    }

    fn should_resolve_ip(&self) -> bool {
        self.rest
            .as_ref()
            .is_some_and(|rest| rest.should_resolve_ip())
    }

    fn should_find_process(&self) -> bool {
        !self.process_names.is_empty()
            || !self.process_paths.is_empty()
            || self
                .rest
                .as_ref()
                .is_some_and(|rest| rest.should_find_process())
    }

    fn matches_domain(&self, domain: &str) -> bool {
        self.rest
            .as_ref()
            .is_some_and(|rest| rest.matches_domain(domain))
    }
}

fn normalize_classical_entry(entry: &str) -> String {
    let trimmed = entry.trim();
    if let Some(rest) = trimmed.strip_prefix("DOMAIN-SUFFIX,") {
        let value = rest.trim().trim_start_matches('.');
        if !value.is_empty() {
            return format!("DOMAIN-SUFFIX,{value}");
        }
    }
    trimmed.to_owned()
}

fn compile_entries(
    behavior: RuleSetBehavior,
    entries: &[String],
    context: &ParserContext,
) -> Result<Arc<dyn meow_rules::RuleSet>, &'static str> {
    if behavior == RuleSetBehavior::Classical {
        let normalized = expand_classical_entries(entries);
        if normalized.iter().any(|entry| {
            let line = classical_entry_as_rule_line(entry);
            let trimmed = entry.trim_start();
            !shape(&line)
                .is_some_and(|(target, providers)| target == "DIRECT" && providers.is_empty())
                || trimmed.starts_with("MATCH,")
                || trimmed == "MATCH"
                || trimmed.starts_with("SUB-RULE,")
        }) {
            return Err("unsupported classical provider rule");
        }
        // Index classical rule-sets containing many PROCESS-NAME entries (such as ru-apps's
        // 540 entries) into an O(1) HashSet and handle PROCESS-PATH with Windows-aware matching.
        let mut process_names: HashSet<Box<[u8]>> = HashSet::new();
        let mut process_paths: Vec<CustomProcessPathRule> = Vec::new();
        let mut rest_entries: Vec<String> = Vec::new();
        for entry in &normalized {
            if let Some(raw_proc) = entry.strip_prefix("PROCESS-NAME,") {
                let proc_name = raw_proc.trim();
                if !proc_name.is_empty() && !proc_name.contains(',') {
                    process_names.insert(
                        proc_name
                            .to_ascii_lowercase()
                            .into_bytes()
                            .into_boxed_slice(),
                    );
                    continue;
                }
            }
            if let Some(raw_path) = entry.strip_prefix("PROCESS-PATH,") {
                let proc_path = raw_path.trim();
                if !proc_path.is_empty() && !proc_path.contains(',') {
                    process_paths.push(
                        CustomProcessPathRule::new(proc_path, "DIRECT")
                            .map_err(|_| "invalid rule provider entry")?,
                    );
                    continue;
                }
            }
            rest_entries.push(entry.clone());
        }
        if !process_paths.is_empty() || process_names.len() >= 16 {
            let rest = if rest_entries.is_empty() {
                None
            } else {
                Some(
                    build_rule_set_checked(behavior, &rest_entries, context)
                        .map_err(|_| "invalid rule provider entry")?,
                )
            };
            let total_len =
                process_names.len() + process_paths.len() + rest.as_ref().map_or(0, |r| r.len());
            return Ok(Arc::new(IndexedProcessClassicalRuleSet {
                process_names,
                process_paths,
                rest,
                total_len,
            }));
        }
        return build_rule_set_checked(behavior, &normalized, context)
            .map(Arc::from)
            .map_err(|_| "invalid rule provider entry");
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

fn valid_rule_flags(flags: &[&str]) -> bool {
    !flags.is_empty() && flags.iter().all(|f| matches!(*f, "no-resolve" | "src"))
}

pub(super) fn shape(line: &str) -> Option<(&str, Vec<&str>)> {
    let (kind, body) = line.split_once(',')?;
    let kind = kind.trim();
    if matches!(kind, "AND" | "OR" | "NOT") {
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
    if kind == "SUB-RULE" {
        let body = body.trim();
        if body.starts_with('(') {
            let end = logic_end(body)?;
            let sub_name = body[end + 1..].trim().strip_prefix(',')?.trim();
            if sub_name.is_empty() || sub_name.contains(',') {
                return None;
            }
            let mut providers = Vec::new();
            cond_expr_dependencies(&body[1..end], &mut providers, 0)?;
            return Some((sub_name, providers));
        }
        return (!body.is_empty() && !body.contains(',')).then_some((body, Vec::new()));
    }
    if matches!(
        kind,
        "DOMAIN-REGEX" | "PROCESS-NAME-REGEX" | "PROCESS-PATH-REGEX"
    ) {
        let (pattern, target) = body.rsplit_once(',')?;
        return (!pattern.trim().is_empty() && !target.trim().is_empty())
            .then_some((target.trim(), Vec::new()));
    }
    let fields = line.split(',').map(str::trim).collect::<Vec<_>>();
    match fields.as_slice() {
        ["MATCH", target] if !target.is_empty() => Some((target, Vec::new())),
        ["RULE-SET", provider, target] if !provider.is_empty() && !target.is_empty() => {
            Some((target, vec![provider]))
        }
        ["RULE-SET", provider, target, flags @ ..]
            if !provider.is_empty() && !target.is_empty() && valid_rule_flags(flags) =>
        {
            Some((target, vec![provider]))
        }
        [
            "IP-CIDR" | "IP-CIDR6" | "SRC-IP-CIDR" | "IP-SUFFIX" | "SRC-IP-SUFFIX" | "GEOIP"
            | "SRC-GEOIP" | "IP-ASN" | "SRC-IP-ASN" | "GEOSITE",
            value,
            target,
        ] if !value.is_empty() && !target.is_empty() => Some((target, Vec::new())),
        [
            "IP-CIDR" | "IP-CIDR6" | "SRC-IP-CIDR" | "IP-SUFFIX" | "SRC-IP-SUFFIX" | "GEOIP"
            | "SRC-GEOIP" | "IP-ASN" | "SRC-IP-ASN" | "GEOSITE",
            value,
            target,
            flags @ ..,
        ] if !value.is_empty() && !target.is_empty() && valid_rule_flags(flags) => {
            Some((target, Vec::new()))
        }
        [
            "DOMAIN"
            | "DOMAIN-SUFFIX"
            | "DOMAIN-KEYWORD"
            | "DOMAIN-WILDCARD"
            | "PROCESS-NAME"
            | "PROCESS-PATH"
            | "PROCESS-NAME-WILDCARD"
            | "PROCESS-PATH-WILDCARD"
            | "NETWORK"
            | "SRC-PORT"
            | "DST-PORT"
            | "IN-PORT"
            | "IN-NAME"
            | "IN-TYPE"
            | "IN-USER"
            | "UID"
            | "DSCP",
            value,
            target,
        ] if !value.is_empty() && !target.is_empty() => Some((target, Vec::new())),
        _ => None,
    }
}

fn logic_end(body: &str) -> Option<usize> {
    body.starts_with('(')
        .then(|| matching_paren(body))
        .flatten()
}

fn cond_expr_dependencies<'a>(
    expr: &'a str,
    providers: &mut Vec<&'a str>,
    depth: usize,
) -> Option<()> {
    if depth >= 16 {
        return None;
    }
    let (kind, body) = expr.trim().split_once(',')?;
    let kind = kind.trim();
    let body = body.trim();
    match kind {
        "AND" | "OR" | "NOT" => {
            let end = logic_end(body)?;
            if end + 1 != body.len() {
                return None;
            }
            logic_dependencies(&body[1..end], providers, depth + 1)
        }
        "RULE-SET" => {
            let parts: Vec<&str> = body.split(',').map(str::trim).collect();
            let name = *parts.first()?;
            if name.is_empty() || (parts.len() > 1 && !valid_rule_flags(&parts[1..])) {
                return None;
            }
            providers.push(name);
            Some(())
        }
        "IP-CIDR" | "IP-CIDR6" | "SRC-IP-CIDR" | "IP-SUFFIX" | "SRC-IP-SUFFIX" | "GEOIP"
        | "SRC-GEOIP" | "IP-ASN" | "SRC-IP-ASN" | "GEOSITE" => {
            let parts: Vec<&str> = body.split(',').map(str::trim).collect();
            let val = *parts.first()?;
            (!val.is_empty() && (parts.len() == 1 || valid_rule_flags(&parts[1..]))).then_some(())
        }
        "DOMAIN-REGEX" | "PROCESS-NAME-REGEX" | "PROCESS-PATH-REGEX" => {
            (!body.is_empty()).then_some(())
        }
        "DOMAIN"
        | "DOMAIN-SUFFIX"
        | "DOMAIN-KEYWORD"
        | "DOMAIN-WILDCARD"
        | "PROCESS-NAME"
        | "PROCESS-PATH"
        | "PROCESS-NAME-WILDCARD"
        | "PROCESS-PATH-WILDCARD"
        | "NETWORK"
        | "SRC-PORT"
        | "DST-PORT"
        | "IN-PORT"
        | "IN-NAME"
        | "IN-TYPE"
        | "IN-USER"
        | "UID"
        | "DSCP" => (!body.is_empty() && !body.contains(',')).then_some(()),
        _ => None,
    }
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
        cond_expr_dependencies(leg, providers, depth)?;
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
        // Once process resolution has been attempted and yielded nothing, process rules miss instead of blocking.
        assert!(matches!(
            compiled.decide(RouteInput {
                network: Some(Network::Udp),
                destination_port: Some(443),
                process_resolved: true,
                ..RouteInput::default()
            }),
            Decision::Matched {
                line: 4,
                target: "DIRECT",
                ..
            }
        ));
    }

    #[test]
    fn normalizes_leading_dot_domain_suffix_in_classical_providers_and_supports_or_not() {
        let compiled = RoutePolicy::compile(
            br#"
rule-providers:
  ru: { type: inline, behavior: classical, payload: ['DOMAIN-SUFFIX,.ua'] }
rules:
  - 'RULE-SET,ru,DIRECT'
  - 'OR,((DOMAIN,one.example),(DOMAIN,two.example)),REJECT'
  - 'NOT,((DOMAIN-SUFFIX,safe.example)),REJECT'
  - 'MATCH,DIRECT'
"#,
            &BTreeMap::new(),
        )
        .unwrap();
        assert!(matches!(
            compiled.decide(RouteInput {
                host: Some("news.ua"),
                ..RouteInput::default()
            }),
            Decision::Matched {
                line: 1,
                target: "DIRECT",
                ..
            }
        ));
        assert!(matches!(
            compiled.decide(RouteInput {
                host: Some("two.example"),
                ..RouteInput::default()
            }),
            Decision::Matched {
                line: 2,
                target: "REJECT",
                ..
            }
        ));
        assert!(matches!(
            compiled.decide(RouteInput {
                host: Some("app.safe.example"),
                ..RouteInput::default()
            }),
            Decision::Matched {
                line: 4,
                target: "DIRECT",
                ..
            }
        ));
        assert!(matches!(
            compiled.decide(RouteInput {
                host: Some("other.example"),
                ..RouteInput::default()
            }),
            Decision::Matched {
                line: 3,
                target: "REJECT",
                ..
            }
        ));
    }

    fn build_fixture_country_mmdb() -> Vec<u8> {
        fn encode_country_record(iso: &[u8; 2]) -> Vec<u8> {
            let mut rec = Vec::new();
            rec.push(0xe1); // map(1)
            rec.push(0x47); // str(7) "country"
            rec.extend_from_slice(b"country");
            rec.push(0xe1); // map(1)
            rec.push(0x48); // str(8) "iso_code"
            rec.extend_from_slice(b"iso_code");
            rec.push(0x42); // str(2)
            rec.extend_from_slice(iso);
            rec
        }

        let ru_rec = encode_country_record(b"RU");
        let us_rec = encode_country_record(b"US");
        let node_count: u32 = 2;
        let ru_ptr = node_count + 16; // offset 0
        let us_ptr = node_count + 16 + (ru_rec.len() as u32);

        let mut tree = Vec::new();
        // Node 0 (bit 0): 0.0.0.0/1 -> not found (node_count=2), 128.0.0.0/1 -> node 1
        tree.extend_from_slice(&node_count.to_be_bytes()[1..4]);
        tree.extend_from_slice(&1u32.to_be_bytes()[1..4]);
        // Node 1 (bit 1): 128.0.0.0/2 -> RU, 192.0.0.0/2 -> US
        tree.extend_from_slice(&ru_ptr.to_be_bytes()[1..4]);
        tree.extend_from_slice(&us_ptr.to_be_bytes()[1..4]);

        let mut db = tree;
        db.extend_from_slice(&[0u8; 16]); // 16-byte data section separator
        db.extend_from_slice(&ru_rec);
        db.extend_from_slice(&us_rec);
        db.extend_from_slice(MMDB_METADATA_MARKER);
        // Metadata map(3): node_count=2, record_size=24, ip_version=4
        db.push(0xe3);
        db.push(0x4a);
        db.extend_from_slice(b"node_count");
        db.extend_from_slice(&[0xa1, 2]);
        db.push(0x4b);
        db.extend_from_slice(b"record_size");
        db.extend_from_slice(&[0xa1, 24]);
        db.push(0x4a);
        db.extend_from_slice(b"ip_version");
        db.extend_from_slice(&[0xa1, 4]);
        db
    }

    #[test]
    fn evaluates_builtin_geoip_geosite_private_and_optional_mmdb_lookup() {
        let yaml = br#"
proxies:
  - {name: Proxy, type: socks5, server: proxy.example, port: 1080}
rules:
  - GEOSITE,PRIVATE,DIRECT
  - GEOIP,PRIVATE,DIRECT,no-resolve
  - GEOIP,RU,DIRECT
  - GEOIP,US,Proxy
  - MATCH,REJECT
"#;
        // 1. Offline mode (no MMDB file): PRIVATE rules work out of the box, country GEOIP misses safely without NeedsIp stall.
        let offline = RoutePolicy::compile(yaml, &BTreeMap::new()).unwrap();
        for host in ["localhost", "router.lan", "nas.home.arpa", "printer.local"] {
            assert_eq!(
                offline.decide(RouteInput {
                    host: Some(host),
                    ..RouteInput::default()
                }),
                Decision::Matched {
                    line: 1,
                    rule: "GEOSITE",
                    target: "DIRECT",
                    provider: None,
                }
            );
        }
        for priv_ip in [
            "10.20.30.40",
            "172.16.5.1",
            "192.168.1.1",
            "127.0.0.1",
            "100.64.0.10",
            "::1",
            "fd12:3456::1",
            "fe80::1",
        ] {
            assert_eq!(
                offline.decide(RouteInput {
                    host: Some("public.example"),
                    ip: Some(priv_ip.parse().unwrap()),
                    ..RouteInput::default()
                }),
                Decision::Matched {
                    line: 2,
                    rule: "GEOIP",
                    target: "DIRECT",
                    provider: None,
                }
            );
        }
        // Public domain without IP does NOT stall on NeedsIp when MMDB is absent and GEOIP,PRIVATE has no-resolve.
        assert_eq!(
            offline.decide(RouteInput {
                host: Some("public.example"),
                ..RouteInput::default()
            }),
            Decision::Matched {
                line: 5,
                rule: "MATCH",
                target: "REJECT",
                provider: None,
            }
        );

        // 2. With MMDB provided: GEOIP,RU and GEOIP,US request IP when needed and match accurately.
        let mmdb_bytes = build_fixture_country_mmdb();
        let with_mmdb =
            RoutePolicy::compile_bytes_with_mmdb(yaml, &BTreeMap::new(), Some(&mmdb_bytes))
                .unwrap();
        assert_eq!(
            with_mmdb.decide(RouteInput {
                host: Some("yandex.example"),
                ..RouteInput::default()
            }),
            Decision::NeedsIp { line: 3 }
        );
        assert_eq!(
            with_mmdb.decide(RouteInput {
                host: Some("yandex.example"),
                ip: Some("185.10.20.30".parse().unwrap()),
                ..RouteInput::default()
            }),
            Decision::Matched {
                line: 3,
                rule: "GEOIP",
                target: "DIRECT",
                provider: None,
            }
        );
        assert_eq!(
            with_mmdb.decide(RouteInput {
                host: Some("us.example"),
                ip: Some("198.51.100.5".parse().unwrap()),
                ..RouteInput::default()
            }),
            Decision::Matched {
                line: 4,
                rule: "GEOIP",
                target: "Proxy",
                provider: None,
            }
        );
    }

    #[test]
    fn supports_src_ip_cidr_src_port_in_port_uid_dscp_and_sub_rules_safely() {
        let yaml = br#"
proxies:
  - {name: Proxy, type: socks5, server: proxy.example, port: 1080}
sub-rules:
  tcp-branch:
    - DOMAIN-SUFFIX,internal.corp,DIRECT
    - DST-PORT,8443,Proxy
rules:
  - SRC-IP-CIDR,192.168.50.0/24,DIRECT
  - SRC-PORT,0-65535,REJECT
  - IN-PORT,7890,Proxy
  - UID,1000,DIRECT
  - DSCP,46,DIRECT
  - SUB-RULE,(NETWORK,tcp),tcp-branch
  - MATCH,REJECT
"#;
        let policy = RoutePolicy::compile(yaml, &BTreeMap::new()).unwrap();

        // Offline call with default FlowContext must NOT false-match SRC-PORT,0-65535 or IN-PORT!
        assert_eq!(
            policy.decide(RouteInput {
                host: Some("api.internal.corp"),
                network: Some(Network::Tcp),
                destination_port: Some(443),
                ..RouteInput::default()
            }),
            Decision::Matched {
                line: 6,
                rule: "SUB-RULE",
                target: "DIRECT",
                provider: None,
            }
        );
        assert_eq!(
            policy.decide(RouteInput {
                host: Some("ext.example"),
                network: Some(Network::Tcp),
                destination_port: Some(8443),
                ..RouteInput::default()
            }),
            Decision::Matched {
                line: 6,
                rule: "SUB-RULE",
                target: "Proxy",
                provider: None,
            }
        );

        // With explicit FlowContext, SRC-IP-CIDR, SRC-PORT, IN-PORT, UID, and DSCP match cleanly.
        assert_eq!(
            policy.decide_with_context(
                RouteInput::default(),
                FlowContext {
                    source_ip: Some("192.168.50.12".parse().unwrap()),
                    ..FlowContext::default()
                },
            ),
            Decision::Matched {
                line: 1,
                rule: "SRC-IP-CIDR",
                target: "DIRECT",
                provider: None,
            }
        );
        assert_eq!(
            policy.decide_with_context(
                RouteInput::default(),
                FlowContext {
                    source_port: Some(54321),
                    ..FlowContext::default()
                },
            ),
            Decision::Matched {
                line: 2,
                rule: "SRC-PORT",
                target: "REJECT",
                provider: None,
            }
        );
        assert_eq!(
            policy.decide_with_context(
                RouteInput::default(),
                FlowContext {
                    inbound_port: Some(7890),
                    ..FlowContext::default()
                },
            ),
            Decision::Matched {
                line: 3,
                rule: "IN-PORT",
                target: "Proxy",
                provider: None,
            }
        );
        assert_eq!(
            policy.decide_with_context(
                RouteInput::default(),
                FlowContext {
                    uid: Some(1000),
                    ..FlowContext::default()
                },
            ),
            Decision::Matched {
                line: 4,
                rule: "UID",
                target: "DIRECT",
                provider: None,
            }
        );
        assert_eq!(
            policy.decide_with_context(
                RouteInput::default(),
                FlowContext {
                    dscp: Some(46),
                    ..FlowContext::default()
                },
            ),
            Decision::Matched {
                line: 5,
                rule: "DSCP",
                target: "DIRECT",
                provider: None,
            }
        );
    }

    #[test]
    fn excludes_fake_ip_pools_from_geoip_private_and_classical_expansion() {
        let yaml = br#"
rule-providers:
  priv_classical:
    type: inline
    behavior: classical
    payload:
      - GEOIP,PRIVATE,no-resolve
rules:
  - GEOIP,PRIVATE,DIRECT,no-resolve
  - RULE-SET,priv_classical,DIRECT,no-resolve
  - MATCH,REJECT
"#;
        let policy = RoutePolicy::compile(yaml, &BTreeMap::new()).unwrap();

        // Unmapped IPv4/IPv6 Fake-IPs must NEVER match GEOIP,PRIVATE or its classical expansion.
        for fake_ip in [
            "198.18.0.42",
            "198.19.255.254",
            "::ffff:198.18.0.42",
            "fc00::42",
            "fc00:3fff:ffff::1",
        ] {
            assert_eq!(
                policy.decide(RouteInput {
                    ip: Some(fake_ip.parse().unwrap()),
                    ..RouteInput::default()
                }),
                Decision::Matched {
                    line: 3,
                    rule: "MATCH",
                    target: "REJECT",
                    provider: None,
                },
                "Fake-IP {fake_ip} must not match GEOIP,PRIVATE"
            );
        }

        // Genuine private LAN and non-Fake-IP ULA addresses still match GEOIP,PRIVATE.
        for private_ip in [
            "192.168.1.1",
            "10.0.0.1",
            "172.16.0.5",
            "fd12::1",
            "fc00:4000::1",
            "fc80::1",
        ] {
            assert_eq!(
                policy.decide(RouteInput {
                    ip: Some(private_ip.parse().unwrap()),
                    ..RouteInput::default()
                }),
                Decision::Matched {
                    line: 1,
                    rule: "GEOIP",
                    target: "DIRECT",
                    provider: None,
                },
                "private IP {private_ip} should match GEOIP,PRIVATE"
            );
        }

        // Classical expansion alone also matches genuine non-Fake-IP ULA and skips Fake-IPs.
        let classical_only = RoutePolicy::compile(
            br#"
rule-providers:
  priv_classical:
    type: inline
    behavior: classical
    payload:
      - GEOIP,PRIVATE,no-resolve
rules:
  - RULE-SET,priv_classical,DIRECT,no-resolve
  - MATCH,REJECT
"#,
            &BTreeMap::new(),
        )
        .unwrap();
        for fake_ip in ["198.18.0.42", "fc00::42"] {
            assert_eq!(
                classical_only.decide(RouteInput {
                    ip: Some(fake_ip.parse().unwrap()),
                    ..RouteInput::default()
                }),
                Decision::Matched {
                    line: 2,
                    rule: "MATCH",
                    target: "REJECT",
                    provider: None,
                }
            );
        }
        for private_ip in ["192.168.1.1", "10.0.0.1", "fd12::1", "fc00:4000::1"] {
            assert_eq!(
                classical_only.decide(RouteInput {
                    ip: Some(private_ip.parse().unwrap()),
                    ..RouteInput::default()
                }),
                Decision::Matched {
                    line: 1,
                    rule: "RULE-SET",
                    target: "DIRECT",
                    provider: Some("priv_classical"),
                }
            );
        }
    }

    #[test]
    fn matches_windows_unc_and_unix_process_paths_in_rules_and_classical_rule_sets() {
        let yaml = br#"
rule-providers:
  apps:
    type: inline
    behavior: classical
    payload:
      - 'PROCESS-PATH,C:\Games\Launcher\launcher.exe'
      - 'PROCESS-PATH,\\fileserver\tools\helper.exe'
rules:
  - 'PROCESS-PATH,C:\Program Files\Steam\steam.exe,DIRECT'
  - 'PROCESS-PATH,D:\WorkTools\,DIRECT'
  - 'PROCESS-PATH,/usr/local/bin/curl,DIRECT'
  - 'RULE-SET,apps,DIRECT'
  - 'MATCH,REJECT'
"#;
        let policy = RoutePolicy::compile(yaml, &BTreeMap::new()).unwrap();

        assert_eq!(
            policy.decide(RouteInput::default()),
            Decision::NeedsProcess { line: 1 }
        );

        for steam_path in [
            r"C:\Program Files\Steam\steam.exe",
            "c:/program files/steam/steam.exe",
            r"\\?\C:\Program Files\Steam\STEAM.EXE",
        ] {
            assert_eq!(
                policy.decide(RouteInput {
                    process_path: Some(steam_path),
                    ..RouteInput::default()
                }),
                Decision::Matched {
                    line: 1,
                    rule: "PROCESS-PATH",
                    target: "DIRECT",
                    provider: None,
                },
                "expected {steam_path} to match line 1"
            );
        }

        // Directory prefix matches children, not sibling prefixes or bare directory name.
        assert_eq!(
            policy.decide(RouteInput {
                process_path: Some("d:/worktools/sub/tool.exe"),
                ..RouteInput::default()
            }),
            Decision::Matched {
                line: 2,
                rule: "PROCESS-PATH",
                target: "DIRECT",
                provider: None,
            }
        );
        assert_eq!(
            policy.decide(RouteInput {
                process_path: Some(r"D:\WorkTools2\tool.exe"),
                ..RouteInput::default()
            }),
            Decision::Matched {
                line: 5,
                rule: "MATCH",
                target: "REJECT",
                provider: None,
            }
        );

        // Unix path match.
        assert_eq!(
            policy.decide(RouteInput {
                process_path: Some("/usr/local/bin/curl"),
                ..RouteInput::default()
            }),
            Decision::Matched {
                line: 3,
                rule: "PROCESS-PATH",
                target: "DIRECT",
                provider: None,
            }
        );

        // Classical RULE-SET Windows drive & UNC PROCESS-PATH entries.
        for path in [
            "c:/games/launcher/launcher.exe",
            r"C:\Games\Launcher\launcher.exe",
            "//FILESERVER/Tools/HELPER.EXE",
            r"\\fileserver\tools\helper.exe",
        ] {
            assert_eq!(
                policy.decide(RouteInput {
                    process_path: Some(path),
                    ..RouteInput::default()
                }),
                Decision::Matched {
                    line: 4,
                    rule: "RULE-SET",
                    target: "DIRECT",
                    provider: Some("apps"),
                },
                "expected {path} to match classical RULE-SET"
            );
        }
    }
}
