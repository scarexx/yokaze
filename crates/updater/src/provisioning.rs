use std::collections::BTreeSet;

include!(concat!(env!("OUT_DIR"), "/provisioning.rs"));

/// Validate a GitHub App public client ID for compile-time provisioning.
pub fn parse_client_id(raw: &str) -> Result<&str, &'static str> {
    let trimmed = raw.trim();
    if !(1..=128).contains(&trimmed.len())
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err("client ID must be 1..=128 ASCII alphanumeric or '_' characters");
    }
    Ok(trimmed)
}

/// Validate a manifest signing key identifier (`key_id`).
pub fn parse_key_id(raw: &str) -> Result<&str, &'static str> {
    let trimmed = raw.trim();
    if !(1..=64).contains(&trimmed.len())
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err("key_id must be 1..=64 ASCII letters, digits, '-' or '_'");
    }
    Ok(trimmed)
}

/// Decode a single `<key_id>=<64-hex>` Ed25519 public key pin.
pub fn parse_key_pin(raw: &str) -> Result<(String, [u8; 32]), &'static str> {
    let trimmed = raw.trim();
    let (id, hex) = trimmed
        .split_once('=')
        .ok_or("pin must have format <key_id>=<64-hex>")?;
    let id = parse_key_id(id)?;
    let bytes = decode_hex_32(hex.trim())?;
    Ok((id.to_owned(), bytes))
}

/// Parse a comma- or semicolon-separated list of `<key_id>=<64-hex>` public key pins.
pub fn parse_trusted_keys(raw: &str) -> Result<Vec<(String, [u8; 32])>, &'static str> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for entry in raw.split([',', ';']) {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            return Err("empty entry in trusted key list");
        }
        let (id, key) = parse_key_pin(trimmed)?;
        if !seen.insert(id.clone()) {
            return Err("duplicate key_id in trusted key list");
        }
        out.push((id, key));
    }
    if out.is_empty() {
        return Err("trusted key list is empty");
    }
    Ok(out)
}

/// Format an Ed25519 public key pin for `YOKAZE_UPDATE_TRUSTED_KEYS`.
pub fn format_key_pin(key_id: &str, public_key: &[u8; 32]) -> Result<String, &'static str> {
    let id = parse_key_id(key_id)?;
    let mut out = String::with_capacity(id.len() + 1 + 64);
    out.push_str(id);
    out.push('=');
    for b in public_key {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

fn decode_hex_32(hex: &str) -> Result<[u8; 32], &'static str> {
    if hex.len() != 64 {
        return Err("Ed25519 public key must be exactly 64 hex characters");
    }
    let mut out = [0u8; 32];
    for (slot, pair) in out.iter_mut().zip(hex.as_bytes().chunks_exact(2)) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, &'static str> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err("non-hex character in Ed25519 public key"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_single_and_rotated_trusted_key_pins() {
        let a = format_key_pin("rel-2026", &[0xab; 32]).unwrap();
        let b = format_key_pin("rel_2027", &[0x01; 32]).unwrap();
        let parsed = parse_trusted_keys(&format!("{a}, {b}")).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0], ("rel-2026".into(), [0xab; 32]));
        assert_eq!(parsed[1], ("rel_2027".into(), [0x01; 32]));
    }

    #[test]
    fn rejects_invalid_or_duplicate_pins_and_client_ids() {
        let valid_hex = "01".repeat(32);
        assert!(parse_trusted_keys(&format!("k1={valid_hex},k1={valid_hex}")).is_err());
        assert!(parse_trusted_keys(&format!("k1={valid_hex},")).is_err());
        assert!(parse_trusted_keys("k1=deadbeef").is_err());
        assert!(parse_trusted_keys(&format!("bad key={valid_hex}")).is_err());
        assert!(parse_client_id("Iv1_abc123XYZ").is_ok());
        assert!(parse_client_id("").is_err());
        assert!(parse_client_id("bad-client-id").is_err());
    }
}
