//! Redacted preview and single-peer runtime configuration.
use std::{collections::BTreeMap, io, net::IpAddr, path::Path};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::Serialize;
use serde_json::Value;

use crate::{invalid, parse, read_file};

#[derive(Debug, Serialize)]
pub struct Preview {
    format: &'static str,
    declared_version: Option<u16>,
    header_ranges: bool,
    signature_fields: usize,
    ipv4_address: bool,
    ipv6_address: bool,
    mtu: Option<u16>,
    pre_shared_key: bool,
}

pub fn preview_file(path: &Path) -> io::Result<Preview> {
    let data = read_file(path)?;
    if path
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("conf"))
    {
        native(&data)
    } else {
        mihomo(&data)
    }
}

fn mihomo(data: &[u8]) -> io::Result<Preview> {
    let document = parse(data)?;
    let mut nodes = document.proxies.into_iter().flatten().filter(|proxy| {
        proxy.kind == "wireguard" && proxy.config.contains_key("amnezia-wg-option")
    });
    let node = nodes
        .next()
        .filter(|_| nodes.next().is_none())
        .ok_or_else(|| invalid("expected one AWG proxy in the local Mihomo file"))?;
    let fields = node.config;
    let parameter = |key| fields.get(key).and_then(text);
    let options = fields
        .get("amnezia-wg-option")
        .and_then(Value::as_object)
        .ok_or_else(|| invalid("expected AWG options as a mapping"))?;
    let options = options
        .iter()
        .map(|(key, value)| {
            Ok((
                key.to_ascii_lowercase(),
                text(value).ok_or_else(|| invalid("invalid AWG option value"))?,
            ))
        })
        .collect::<io::Result<BTreeMap<_, _>>>()?;
    validate_key(parameter("private-key"))?;
    validate_key(parameter("public-key"))?;
    let pre_shared_key = validate_optional_key(parameter("pre-shared-key"))?;
    validate_endpoint(parameter("server"), parameter("port"))?;
    let (ipv4_address, ipv6_address) =
        addresses([parameter("ip"), parameter("ipv6")].into_iter().flatten())?;
    build_preview(
        "mihomo",
        options,
        parameter("mtu"),
        pre_shared_key,
        ipv4_address,
        ipv6_address,
    )
}

fn native(data: &[u8]) -> io::Result<Preview> {
    let (mut interface, mut peer) = sections(data)?;
    validate_key(interface.remove("privatekey"))?;
    validate_key(peer.remove("publickey"))?;
    let pre_shared_key = validate_optional_key(peer.remove("presharedkey"))?;
    let (host, port) = peer
        .get("endpoint")
        .and_then(|endpoint| endpoint.rsplit_once(':'))
        .ok_or_else(|| invalid("invalid AWG peer endpoint"))?;
    validate_endpoint(Some(host.to_owned()), Some(port.to_owned()))?;
    let interface_addresses = interface
        .remove("address")
        .ok_or_else(|| invalid("missing AWG address"))?;
    let (ipv4_address, ipv6_address) = addresses(
        interface_addresses
            .split(',')
            .map(str::trim)
            .map(str::to_owned),
    )?;
    let mtu = interface.remove("mtu");
    for key in ["dns", "listenport"] {
        interface.remove(key);
    }
    build_preview(
        "native_conf",
        interface,
        mtu,
        pre_shared_key,
        ipv4_address,
        ipv6_address,
    )
}

fn text(value: &Value) -> Option<String> {
    value
        .as_str()
        .map(str::to_owned)
        .or_else(|| value.as_u64().map(|number| number.to_string()))
}

fn validate_key(value: Option<String>) -> io::Result<()> {
    let mut buffer = [0; 32];
    if value.is_some_and(|value| STANDARD.decode_slice(value, &mut buffer) == Ok(32)) {
        Ok(())
    } else {
        Err(invalid("invalid AWG key encoding"))
    }
}

fn validate_optional_key(value: Option<String>) -> io::Result<bool> {
    if let Some(value) = value.filter(|value| !value.is_empty()) {
        validate_key(Some(value))?;
        return Ok(true);
    }
    Ok(false)
}

fn validate_endpoint(host: Option<String>, port: Option<String>) -> io::Result<()> {
    if !host.is_some_and(|host| {
        !host.is_empty()
            && host.len() <= 255
            && !host
                .chars()
                .any(|ch| ch.is_control() || ch.is_whitespace() || matches!(ch, '/' | '@' | '?'))
    }) || !port
        .and_then(|port| port.parse::<u16>().ok())
        .is_some_and(|port| port != 0)
    {
        return Err(invalid("invalid AWG peer endpoint"));
    }
    Ok(())
}

fn addresses(values: impl IntoIterator<Item = String>) -> io::Result<(bool, bool)> {
    let (mut ipv4, mut ipv6) = (false, false);
    for value in values {
        let (address, prefix) = value
            .split_once('/')
            .map_or((value.as_str(), None), |(address, prefix)| {
                (address, Some(prefix))
            });
        let ip: IpAddr = address
            .parse()
            .map_err(|_| invalid("invalid AWG interface address"))?;
        if prefix.is_some_and(|prefix| {
            prefix
                .parse::<u8>()
                .map_or(true, |length| length > if ip.is_ipv4() { 32 } else { 128 })
        }) {
            return Err(invalid("invalid AWG address prefix"));
        }
        ipv4 |= ip.is_ipv4();
        ipv6 |= ip.is_ipv6();
    }
    if !ipv4 && !ipv6 {
        return Err(invalid("missing AWG address"));
    }
    Ok((ipv4, ipv6))
}

fn build_preview(
    format: &'static str,
    mut options: BTreeMap<String, String>,
    mtu: Option<String>,
    pre_shared_key: bool,
    ipv4_address: bool,
    ipv6_address: bool,
) -> io::Result<Preview> {
    let bad_value = || invalid("invalid AWG parameter");
    let mut number = |name| {
        options
            .remove(name)
            .map(|value| value.parse::<u16>().map_err(|_| bad_value()))
            .transpose()
    };
    let version = number("version")?;
    let junk_count = number("jc")?.unwrap_or_default();
    let minimum = number("jmin")?;
    let maximum = number("jmax")?;
    if junk_count != 0 && !minimum.zip(maximum).is_some_and(|(min, max)| min <= max) {
        return Err(bad_value());
    }
    for name in ["s1", "s2", "s3", "s4"] {
        number(name)?;
    }
    let mut ranges = Vec::new();
    for (index, name) in ["h1", "h2", "h3", "h4"].into_iter().enumerate() {
        let fallback = (index as u32 + 1).to_string();
        let value = options.remove(name).unwrap_or(fallback);
        let (first, last) = value.split_once('-').unwrap_or((&value, &value));
        let start = first.parse::<u32>().map_err(|_| bad_value())?;
        let end = last.parse::<u32>().map_err(|_| bad_value())?;
        if start > end {
            return Err(bad_value());
        }
        ranges.push((start, end));
    }
    let header_ranges = ranges.iter().any(|(start, end)| start != end);
    ranges.sort_unstable();
    if ranges.windows(2).any(|pair| pair[0].1 >= pair[1].0) {
        return Err(invalid("overlapping AWG header ranges"));
    }
    let mut signature_fields = 0;
    for name in ["i1", "i2", "i3", "i4", "i5"] {
        if let Some(value) = options.remove(name).filter(|s| !s.is_empty()) {
            signature(&value)?;
            signature_fields += 1;
        }
    }
    if !options.is_empty() {
        return Err(invalid("unsupported AWG option"));
    }
    let mtu = mtu
        .map(|value| {
            value
                .parse::<u16>()
                .ok()
                .filter(|&value| value != 0)
                .ok_or_else(bad_value)
        })
        .transpose()?;
    Ok(Preview {
        format,
        declared_version: version,
        header_ranges,
        signature_fields,
        ipv4_address,
        ipv6_address,
        mtu,
        pre_shared_key,
    })
}

type Fields = BTreeMap<String, String>;
fn sections(data: &[u8]) -> io::Result<(Fields, Fields)> {
    if data.len() > crate::MAX_PROFILE_BYTES {
        return Err(invalid("AWG profile exceeds the size limit"));
    }
    let contents = std::str::from_utf8(data).map_err(|_| invalid("AWG profile is not UTF-8"))?;
    let mut interface = BTreeMap::new();
    let mut peer = BTreeMap::new();
    let mut section = 0;
    for line in contents
        .trim_start_matches('\u{feff}')
        .lines()
        .map(str::trim)
    {
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        match line {
            "[Interface]" if section == 0 => {
                section = 1;
                continue;
            }
            "[Peer]" if section == 1 => {
                section = 2;
                continue;
            }
            _ => {}
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| invalid("invalid AWG profile entry"))?;
        let fields = match section {
            1 => &mut interface,
            2 => &mut peer,
            _ => return Err(invalid("AWG profile must begin with [Interface]")),
        };
        if fields
            .insert(key.trim().to_ascii_lowercase(), value.trim().to_owned())
            .is_some()
        {
            return Err(invalid("duplicate AWG field"));
        }
    }
    if section != 2
        || peer.keys().any(|key| {
            !matches!(
                key.as_str(),
                "publickey" | "presharedkey" | "endpoint" | "allowedips" | "persistentkeepalive"
            )
        })
    {
        return Err(invalid(
            "AWG diagnostic expects one peer with supported fields",
        ));
    }
    Ok((interface, peer))
}

// I1-I5 describe independent pre-handshake packets. Input to the
// optional data tags is empty, as in amneziawg-go/device/send.go.
pub enum Field {
    Literal(Vec<u8>),
    Timestamp,
    Bytes(usize),
    Letters(usize),
    Digits(usize),
}

fn signature(spec: &str) -> io::Result<Vec<Field>> {
    let bad = || invalid("invalid or oversized AWG signature");
    let mut fields = Vec::new();
    let mut total = 0usize;
    let mut input = spec.trim();
    while !input.is_empty() {
        let (tag, rest) = input
            .strip_prefix('<')
            .and_then(|s| s.split_once('>'))
            .ok_or_else(bad)?;
        input = rest.trim_start();
        let mut parts = tag.split_ascii_whitespace();
        let name = parts.next().ok_or_else(bad)?;
        let arg = parts.next();
        if parts.next().is_some() {
            return Err(bad());
        }
        let field = match (name, arg) {
            ("t", None) => Field::Timestamp,
            ("d" | "ds", None) => continue,
            ("b", Some(value)) => {
                let hex = value.strip_prefix("0x").unwrap_or(value);
                if hex.is_empty()
                    || hex.len() > 4096
                    || !hex.len().is_multiple_of(2)
                    || !hex.is_ascii()
                {
                    return Err(bad());
                }
                Field::Literal(
                    (0..hex.len())
                        .step_by(2)
                        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).map_err(|_| bad()))
                        .collect::<io::Result<_>>()?,
                )
            }
            (op, Some(value)) => {
                let n = value.parse::<u16>().map_err(|_| bad())? as usize;
                if n > 2048 {
                    return Err(bad());
                }
                match op {
                    "r" => Field::Bytes(n),
                    "rc" => Field::Letters(n),
                    "rd" => Field::Digits(n),
                    "dz" => Field::Literal(vec![0; n]),
                    _ => return Err(bad()),
                }
            }
            _ => return Err(bad()),
        };
        total += match &field {
            Field::Timestamp => 4,
            Field::Literal(b) => b.len(),
            Field::Bytes(n) | Field::Letters(n) | Field::Digits(n) => *n,
        };
        if total > 2048 || fields.len() >= 256 {
            return Err(bad());
        }
        fields.push(field);
    }
    if total == 0 {
        return Err(bad());
    }
    Ok(fields)
}

// Deliberately neither Debug nor Serialize.
pub struct Standalone {
    pub private: [u8; 32],
    pub public: [u8; 32],
    pub psk: Option<[u8; 32]>,
    pub endpoint: String,
    pub addresses: Vec<IpAddr>,
    pub allowed: Vec<String>,
    pub keepalive: Option<u16>,
    pub listen_port: u16,
    pub mtu: u16,
    pub headers: [(u32, u32); 4],
    pub padding: [u16; 4],
    pub junk: [u16; 3],
    pub dns: Vec<IpAddr>,
    pub signatures: Vec<Vec<Field>>,
}

pub fn load(path: &Path) -> io::Result<Standalone> {
    from_bytes(&read_file(path)?)
}

/// Accepts native single-peer .conf and Mihomo regardless of storage suffix.
pub fn from_bytes(bytes: &[u8]) -> io::Result<Standalone> {
    let bad = || invalid("invalid or unsupported single-peer AWG setting");
    let (mut local, mut remote) = if std::str::from_utf8(bytes)
        .map_err(|_| bad())?
        .trim_start_matches('\u{feff}')
        .lines()
        .map(str::trim)
        .find(|s| !s.is_empty() && !s.starts_with(['#', ';']))
        == Some("[Interface]")
    {
        native(bytes)?;
        sections(bytes)?
    } else {
        mihomo(bytes)?;
        let fields = parse(bytes)?
            .proxies
            .into_iter()
            .flatten()
            .find(|p| p.kind == "wireguard" && p.config.contains_key("amnezia-wg-option"))
            .ok_or_else(bad)?
            .config;
        let get = |key| fields.get(key).and_then(text);
        let mut local: Fields = fields["amnezia-wg-option"]
            .as_object()
            .ok_or_else(bad)?
            .iter()
            .map(|(k, v)| Ok((k.to_ascii_lowercase(), text(v).ok_or_else(bad)?)))
            .collect::<io::Result<_>>()?;
        let mut remote = Fields::new();
        local.insert("privatekey".into(), get("private-key").ok_or_else(bad)?);
        local.insert(
            "address".into(),
            [get("ip"), get("ipv6")]
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
                .join(","),
        );
        if let Some(mtu) = get("mtu") {
            local.insert("mtu".into(), mtu);
        }
        let server = get("server").ok_or_else(bad)?;
        let server = if server.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{server}]")
        } else {
            server
        };
        remote.insert(
            "endpoint".into(),
            format!("{}:{}", server, get("port").ok_or_else(bad)?),
        );
        remote.insert("publickey".into(), get("public-key").ok_or_else(bad)?);
        if let Some(psk) = get("pre-shared-key") {
            remote.insert("presharedkey".into(), psk);
        }
        if let Some(n) = get("persistent-keepalive") {
            remote.insert("persistentkeepalive".into(), n);
        }
        let list = |key| -> io::Result<Option<String>> {
            fields
                .get(key)
                .map(|v| {
                    Ok(v.as_array()
                        .ok_or_else(bad)?
                        .iter()
                        .map(|v| v.as_str().ok_or_else(bad))
                        .collect::<io::Result<Vec<_>>>()?
                        .join(","))
                })
                .transpose()
        };
        if let Some(dns) = list("dns")? {
            local.insert("dns".into(), dns);
        }
        remote.insert(
            "allowedips".into(),
            list("allowed-ips")?.unwrap_or_else(|| "0.0.0.0/0,::/0".into()),
        );
        if fields.contains_key("reserved") || fields.contains_key("peers") {
            return Err(bad());
        }
        (local, remote)
    };
    let key = |s: String| -> io::Result<[u8; 32]> {
        let mut k = [0; 32];
        if STANDARD.decode_slice(s, &mut k) != Ok(32) || k == [0; 32] {
            return Err(bad());
        }
        Ok(k)
    };
    let private = key(local.remove("privatekey").ok_or_else(bad)?)?;
    let public = key(remote.remove("publickey").ok_or_else(bad)?)?;
    let psk = remote
        .remove("presharedkey")
        .filter(|s| !s.is_empty())
        .map(key)
        .transpose()?;
    let addresses = local
        .remove("address")
        .ok_or_else(bad)?
        .split(',')
        .map(|s| {
            s.trim()
                .split('/')
                .next()
                .unwrap_or_default()
                .parse()
                .map_err(|_| bad())
        })
        .collect::<io::Result<_>>()?;
    let dns = local
        .remove("dns")
        .unwrap_or_default()
        .split(',')
        .filter(|s| !s.is_empty())
        .map(|s| s.trim().parse().map_err(|_| bad()))
        .collect::<io::Result<_>>()?;
    let endpoint = remote.remove("endpoint").ok_or_else(bad)?;
    let allowed = remote
        .remove("allowedips")
        .ok_or_else(bad)?
        .split(',')
        .map(|s| s.trim().to_owned())
        .collect();
    let number = |s: String| s.parse::<u16>().map_err(|_| bad());
    let keepalive = remote
        .remove("persistentkeepalive")
        .map(number)
        .transpose()?
        .filter(|v| *v != 0);
    let mut take = |k: &str, default| {
        local
            .remove(k)
            .map(number)
            .transpose()
            .map(|n| n.unwrap_or(default))
    };
    let mtu = take("mtu", 1420)?;
    let listen_port = take("listenport", 0)?;
    let padding = [
        take("s1", 0)?,
        take("s2", 0)?,
        take("s3", 0)?,
        take("s4", 0)?,
    ];
    let junk = [take("jc", 0)?, take("jmin", 0)?, take("jmax", 0)?];
    if take("version", 2)? > 2
        || !(576..=9000).contains(&mtu)
        || junk[0] > 128
        || (junk[0] > 0 && (junk[1] == 0 || junk[1] > junk[2] || junk[2] > 1280))
    {
        return Err(bad());
    }
    let mut headers = [(0, 0); 4];
    for (i, h) in headers.iter_mut().enumerate() {
        let n = i + 1;
        let v = local
            .remove(&format!("h{n}"))
            .unwrap_or_else(|| n.to_string());
        let (a, b) = v.split_once('-').unwrap_or((&v, &v));
        *h = (a.parse().map_err(|_| bad())?, b.parse().map_err(|_| bad())?);
    }
    let signatures = (1..=5)
        .filter_map(|n| local.remove(&format!("i{n}")))
        .filter(|s| !s.is_empty())
        .map(|s| signature(&s))
        .collect::<io::Result<_>>()?;
    if local.values().any(|s| !s.is_empty()) {
        return Err(invalid("unsupported AWG signature fields"));
    }
    Ok(Standalone {
        private,
        public,
        psk,
        endpoint,
        addresses,
        allowed,
        keepalive,
        listen_port,
        mtu,
        headers,
        padding,
        junk,
        signatures,
        dns,
    })
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_are_bounded_and_parsed_in_slot_order() {
        let key = STANDARD.encode([1; 32]);
        let raw = format!(
            "[Interface]\nAddress=192.0.2.1\nPrivateKey={key}\nI5=<t>\nI2=<r 32>\nI1=<b 0x0102><rd 4><rc 4>\nI4=<dz 2>\nI3=<r 1>\n[Peer]\nPublicKey={key}\nEndpoint=fixture.test:51820\nAllowedIPs=0.0.0.0/0"
        );
        let p = from_bytes(raw.as_bytes()).unwrap();
        assert_eq!(p.signatures.len(), 5);
        assert!(
            matches!(p.signatures[0].as_slice(),[Field::Literal(v),Field::Digits(4),Field::Letters(4)] if v==&[1,2])
        );
        assert!(matches!(p.signatures[4].as_slice(), [Field::Timestamp]));
        for invalid in [
            "<r 2048><t>",
            "<rd -1>",
            "<b 0x00ffX>",
            "<unknown>",
            "<r 2",
            "<dz 65535>",
        ] {
            assert!(signature(invalid).is_err());
        }
    }

    #[test]
    fn validates_native_and_mihomo_without_returning_peer_details() {
        let key = STANDARD.encode([1; 32]);
        let native_conf = format!(
            "[Interface]\nPrivateKey={key}\nAddress=192.0.2.2/32,2001:db8::2/128\nMTU=1400\nH1=100-102\n[Peer]\nPublicKey={key}\nEndpoint=fixture.test:51820\n"
        );
        let info = native(native_conf.as_bytes()).unwrap();
        assert!(info.ipv4_address && info.ipv6_address && info.header_ranges);
        assert_eq!(info.mtu, Some(1400));
        let yaml = serde_json::json!({"proxies":[{"name":"fixture","type":"wireguard","server":"fixture.test","port":51820,
            "ip":"192.0.2.2","private-key":key,"public-key":key,"amnezia-wg-option":{"s4":0,"h1":"100-102","version":2}}]}).to_string();
        let info = mihomo(yaml.as_bytes()).unwrap();
        assert_eq!(info.declared_version, Some(2));
        let report = serde_json::to_string(&info).unwrap();
        assert!(!report.contains("fixture.test") && !report.contains(&key));
        let overlapping = native_conf.replace("H1=100-102", "H1=2-10");
        assert_eq!(
            native(overlapping.as_bytes()).unwrap_err().to_string(),
            "overlapping AWG header ranges"
        );
    }
}
