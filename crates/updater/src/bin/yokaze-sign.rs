//! Offline Ed25519 release-manifest signing and verification tool for yokaze.
//! Keeps private keys outside the client and repository. Never bundled into MSI/ZIP.
#![deny(unsafe_code)]

use ring::digest;
use ring::rand::SystemRandom;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde_json::Value;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use vpn_updater::{MAX_MANIFEST_BYTES, format_key_pin, parse_key_id, parse_key_pin};
use zeroize::Zeroizing;

const MAX_PKCS8_BYTES: usize = 4096;

fn usage() -> &'static str {
    "yokaze-sign — offline Ed25519 manifest signer for yokaze\n\
     \n\
     Usage:\n\
       yokaze-sign keygen --key-id <ID> --out <PRIVATE_KEY.pkcs8>\n\
       yokaze-sign pubkey --key-id <ID> --key <PRIVATE_KEY.pkcs8>\n\
       yokaze-sign sign   --key <PRIVATE_KEY.pkcs8> --manifest <update-manifest.json> --out <update-manifest.sig> [--force]\n\
       yokaze-sign verify --pin <KEY_ID=64HEX> --manifest <update-manifest.json> --sig <update-manifest.sig>"
}

fn read_bounded(path: &Path, max: usize, label: &str) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| format!("cannot stat {label}: {e}"))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!("{label} must be a regular non-symlink file"));
    }
    if meta.len() == 0 || meta.len() > max as u64 {
        return Err(format!(
            "{label} size {} out of range 1..={max}",
            meta.len()
        ));
    }
    fs::read(path).map_err(|e| format!("cannot read {label}: {e}"))
}

fn load_keypair(path: &Path) -> Result<Ed25519KeyPair, String> {
    let bytes = Zeroizing::new(read_bounded(path, MAX_PKCS8_BYTES, "private key")?);
    Ed25519KeyPair::from_pkcs8(&bytes).map_err(|_| "invalid Ed25519 PKCS#8 private key".into())
}

fn validate_manifest_bytes(raw: &[u8]) -> Result<String, String> {
    if raw.is_empty() || raw.len() > MAX_MANIFEST_BYTES {
        return Err(format!(
            "manifest size {} out of range 1..={MAX_MANIFEST_BYTES}",
            raw.len()
        ));
    }
    if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err("manifest must be UTF-8 without BOM".into());
    }
    let val: Value =
        serde_json::from_slice(raw).map_err(|e| format!("manifest is not valid JSON: {e}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| "manifest root must be a JSON object".to_owned())?;
    if obj.get("schema").and_then(Value::as_u64) != Some(1) {
        return Err("manifest schema must be 1".into());
    }
    if obj.get("repository").and_then(Value::as_str) != Some("scarexx/yokaze") {
        return Err("manifest repository must be `scarexx/yokaze`".into());
    }
    if obj.get("platform").and_then(Value::as_str) != Some("windows")
        || obj.get("arch").and_then(Value::as_str) != Some("x64")
    {
        return Err("manifest platform/arch must be windows/x64".into());
    }
    let key_id = obj
        .get("key_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "manifest missing string `key_id`".to_owned())?;
    parse_key_id(key_id).map_err(|e| format!("manifest key_id invalid: {e}"))?;
    Ok(key_id.to_owned())
}

fn write_file(path: &Path, bytes: &[u8], force: bool, label: &str) -> Result<(), String> {
    let mut opts = OpenOptions::new();
    opts.write(true);
    if force {
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("cannot create {label} `{}`: {e}", path.display()))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("cannot write {label}: {e}"))
}

fn cmd_keygen(key_id: &str, out: &Path) -> Result<String, String> {
    let id = parse_key_id(key_id).map_err(str::to_owned)?;
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| "OS CSPRNG failed to generate Ed25519 key".to_owned())?;
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| "generated key failed self-check".to_owned())?;
    let pub_bytes: [u8; 32] = pair
        .public_key()
        .as_ref()
        .try_into()
        .map_err(|_| "unexpected public key length".to_owned())?;
    write_file(out, pkcs8.as_ref(), false, "private key")?;
    let pin = format_key_pin(id, &pub_bytes).map_err(str::to_owned)?;
    Ok(pin)
}

fn cmd_pubkey(key_id: &str, key_path: &Path) -> Result<String, String> {
    let id = parse_key_id(key_id).map_err(str::to_owned)?;
    let pair = load_keypair(key_path)?;
    let pub_bytes: [u8; 32] = pair
        .public_key()
        .as_ref()
        .try_into()
        .map_err(|_| "unexpected public key length".to_owned())?;
    format_key_pin(id, &pub_bytes).map_err(str::to_owned)
}

fn cmd_sign(
    key_path: &Path,
    manifest_path: &Path,
    out_path: &Path,
    force: bool,
) -> Result<(String, String), String> {
    let raw = read_bounded(manifest_path, MAX_MANIFEST_BYTES, "manifest")?;
    let key_id = validate_manifest_bytes(&raw)?;
    let pair = load_keypair(key_path)?;
    let sig = pair.sign(&raw);
    if sig.as_ref().len() != 64 {
        return Err("unexpected signature length".into());
    }
    UnparsedPublicKey::new(&ED25519, pair.public_key().as_ref())
        .verify(&raw, sig.as_ref())
        .map_err(|_| "self-verification of signature failed".to_owned())?;
    write_file(out_path, sig.as_ref(), force, "signature")?;
    let sha: String = digest::digest(&digest::SHA256, &raw)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok((key_id, sha))
}

fn cmd_verify(pin: &str, manifest_path: &Path, sig_path: &Path) -> Result<String, String> {
    let (pin_id, pub_bytes) = parse_key_pin(pin).map_err(str::to_owned)?;
    let raw = read_bounded(manifest_path, MAX_MANIFEST_BYTES, "manifest")?;
    let manifest_key_id = validate_manifest_bytes(&raw)?;
    if manifest_key_id != pin_id {
        return Err(format!(
            "manifest key_id `{manifest_key_id}` does not match pin `{pin_id}`"
        ));
    }
    let sig = read_bounded(sig_path, 64, "signature")?;
    if sig.len() != 64 {
        return Err(format!(
            "signature must be exactly 64 raw bytes, got {}",
            sig.len()
        ));
    }
    UnparsedPublicKey::new(&ED25519, &pub_bytes)
        .verify(&raw, &sig)
        .map_err(|_| "Ed25519 signature verification FAILED".to_owned())?;
    Ok(pin_id)
}

fn take_flag(args: &[String], name: &str) -> Result<String, String> {
    let pos = args
        .iter()
        .position(|a| a == name)
        .ok_or_else(|| format!("missing required flag `{name}`"))?;
    args.get(pos + 1)
        .cloned()
        .ok_or_else(|| format!("missing value for `{name}`"))
}

fn run(args: &[String]) -> Result<(), String> {
    let Some(cmd) = args.first().map(String::as_str) else {
        return Err(usage().into());
    };
    let rest = &args[1..];
    match cmd {
        "keygen" => {
            let key_id = take_flag(rest, "--key-id")?;
            let out = PathBuf::from(take_flag(rest, "--out")?);
            let pin = cmd_keygen(&key_id, &out)?;
            println!("Saved Ed25519 PKCS#8 private key to: {}", out.display());
            println!("Keep this file outside Git and never ship it in a release.");
            println!("YOKAZE_UPDATE_TRUSTED_KEYS={pin}");
            Ok(())
        }
        "pubkey" => {
            let key_id = take_flag(rest, "--key-id")?;
            let key = PathBuf::from(take_flag(rest, "--key")?);
            let pin = cmd_pubkey(&key_id, &key)?;
            println!("{pin}");
            Ok(())
        }
        "sign" => {
            let key = PathBuf::from(take_flag(rest, "--key")?);
            let manifest = PathBuf::from(take_flag(rest, "--manifest")?);
            let out = PathBuf::from(take_flag(rest, "--out")?);
            let force = rest.iter().any(|a| a == "--force");
            let (key_id, sha) = cmd_sign(&key, &manifest, &out, force)?;
            println!(
                "OK signed {} (key_id={key_id}, manifest_sha256={sha}) -> {}",
                manifest.display(),
                out.display()
            );
            Ok(())
        }
        "verify" => {
            let pin = take_flag(rest, "--pin")?;
            let manifest = PathBuf::from(take_flag(rest, "--manifest")?);
            let sig = PathBuf::from(take_flag(rest, "--sig")?);
            let key_id = cmd_verify(&pin, &manifest, &sig)?;
            println!("OK verified {} with key_id={key_id}", manifest.display());
            Ok(())
        }
        "-h" | "--help" | "help" => {
            println!("{}", usage());
            Ok(())
        }
        other => Err(format!("unknown command `{other}`\n\n{}", usage())),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_manifest(key_id: &str) -> Vec<u8> {
        format!(
            r#"{{"arch":"x64","channel":"prerelease","compatibility":{{"client":"0.2.0-rc.3","ipc":1,"service":"0.2.0-rc.3"}},"key_id":"{key_id}","min_version":"0.2.0-rc.1","packages":[{{"kind":"msi","name":"yokaze-0.2.0-rc.3-windows-x64.msi","sha256":"{}","size":16}},{{"kind":"portable","name":"yokaze-0.2.0-rc.3-windows-x64-portable.zip","sha256":"{}","size":16}}],"platform":"windows","release_id":99,"repository":"scarexx/yokaze","schema":1,"version":"0.2.0-rc.3"}}"#,
            "a".repeat(64),
            "b".repeat(64)
        )
        .into_bytes()
    }

    #[test]
    fn keygen_sign_and_verify_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("release.pkcs8");
        let manifest_path = dir.path().join("update-manifest.json");
        let sig_path = dir.path().join("update-manifest.sig");

        let pin = cmd_keygen("release-2026", &key_path).unwrap();
        assert_eq!(cmd_pubkey("release-2026", &key_path).unwrap(), pin);
        // Must refuse overwriting an existing private key.
        assert!(cmd_keygen("release-2026", &key_path).is_err());

        let raw = sample_manifest("release-2026");
        fs::write(&manifest_path, &raw).unwrap();

        let (signed_id, _) = cmd_sign(&key_path, &manifest_path, &sig_path, false).unwrap();
        assert_eq!(signed_id, "release-2026");
        assert_eq!(fs::metadata(&sig_path).unwrap().len(), 64);

        assert_eq!(
            cmd_verify(&pin, &manifest_path, &sig_path).unwrap(),
            "release-2026"
        );

        // Tampering a single byte must fail verification.
        let mut tampered = raw.clone();
        tampered.push(b'\n');
        fs::write(&manifest_path, &tampered).unwrap();
        assert!(cmd_verify(&pin, &manifest_path, &sig_path).is_err());

        // UTF-8 BOM must be rejected before signing.
        let mut with_bom = vec![0xEF, 0xBB, 0xBF];
        with_bom.extend_from_slice(&raw);
        fs::write(&manifest_path, &with_bom).unwrap();
        assert!(cmd_sign(&key_path, &manifest_path, &sig_path, true).is_err());
    }
}
