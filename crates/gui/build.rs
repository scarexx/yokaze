#[path = "src/mark.rs"]
mod mark;
fn main() {
    println!("cargo:rerun-if-changed=src/mark.rs");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=YOKAZE_SERVICE_SHA256");
    println!("cargo:rerun-if-env-changed=YOKAZE_EMBED_WINTUN");
    println!("cargo::rustc-check-cfg=cfg(yokaze_embedded_wintun)");
    let path = std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let embed_wintun = std::env::var_os("YOKAZE_EMBED_WINTUN")
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_file());
    if let Some(src) = embed_wintun {
        println!("cargo:rerun-if-changed={}", src.display());
        std::fs::copy(&src, path.join("wintun.dll")).expect("copy embedded wintun.dll");
        println!("cargo::rustc-cfg=yokaze_embedded_wintun");
    }
    let mut bytes = vec![0, 0, 1, 0, 1, 0, 64, 64, 0, 0, 1, 0, 32, 0];
    for v in [
        40u32 + 64 * 64 * 4 + 512,
        22,
        40,
        64,
        128,
        0x200001,
        0,
        64 * 64 * 4,
        0,
        0,
        0,
        0,
    ] {
        bytes.extend(v.to_le_bytes());
    }
    for row in mark::icon(64).chunks(256).rev() {
        for p in row.chunks(4) {
            bytes.extend([p[2], p[1], p[0], p[3]])
        }
    }
    bytes.extend([0; 512]);
    let ico = path.join("wind.ico");
    std::fs::write(&ico, bytes).unwrap();
    let rc = path.join("wind.rc");
    std::fs::write(
        &rc,
        format!(
            "1 ICON \"{}\"\n",
            ico.display().to_string().replace('\\', "/"),
        ),
    )
    .unwrap();
    embed_resource::compile(rc, embed_resource::NONE)
        .manifest_required()
        .unwrap();
}
