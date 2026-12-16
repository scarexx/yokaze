"""Small task briefs and reproducible local checkpoints for yokaze."""
import argparse
import ctypes
import hashlib
import html
import json
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parents[1]
SKILLS = ROOT / ".agents/skills"
OUT = ROOT / "artifacts/yk-tasks"
CAPTURE = SKILLS / "yokaze-screens/scripts/capture.py"
FOCUS = SKILLS / "yokaze-core/scripts/focus.py"
RTK = ["rtk", "proxy"] if shutil.which("rtk") else []
UI = {
    "welcome": "dashboard:welcome_screen",
    "setup": "dashboard:home_idle_screen pages:settings",
    "connecting": "dashboard:home_idle_screen main:is_connecting art:connection_trails",
    "home": "dashboard:home_idle_screen dashboard:mode_segmented_control shell:sidebar",
    "recovery": "dashboard:home_idle_screen pages:diagnostics",
    "servers": "shell:server_picker_modal shell:server_modal_row shell:apply_server_modal_choice",
    "apps": "services_ui:apps_routing_tab",
    "sites": "services_ui:sites_routing_tab services_ui:services_catalog_tab",
    "groups": "pages:proxies services_ui:subscription_rules_tab",
    "activity": "pages:connections",
    "trace": "pages:routing",
    "settings": "pages:settings shell:section_subtabs",
    "profiles": "pages:profiles",
    "network": "pages:settings shell:section_subtabs",
    "diagnostics": "pages:diagnostics",
    "direct": "dashboard:home_idle_screen dashboard:mode_segmented_control",
    "error": "dashboard:welcome_screen main:event",
}
CORE = {
    "ipc": ("lifecycle", "ipc/lib:Snapshot host/network/mod:apply_control gui/main:event",
            "A late snapshot from instance A must not replace the active B."),
    "rollback": ("lifecycle", "host/network/mod:disconnect host/network/journal:restore_with host/network/journal:validate_recovery",
                 "Model an interrupted write and a foreign change. Repeat recovery without modifying Windows."),
    "policy": ("policy", "subscription/rules:evaluate_rule_entry host/providers:refresh ipc/lib:RouteDecision",
               "Compare the first matching rule on the same revision. Try an invalid refresh."),
    "stream": ("async", "host/network/mod:connect_inner host/network/mod:disconnect vless/lib:opens_vless_to_a_local_peer_and_preserves_every_byte",
               "Check bytes at EOF, a slow reader and cancellation. A handshake is insufficient."),
    "observer": ("lifecycle", "gui/worker:allowed_in_observer gui/main:event",
                 "Prove the observer cannot mutate the host before taking GUI screenshots."),
    "install": ("bundle", "gui/setup:service_binary_matches gui/setup:installed_matches",
                "Verify the archive separately. Passing unit tests do not establish installability."),
    "motion": ("motion", "gui/motion:Slide gui/shell:render",
               "Reverse mid-flight and check the same instant at 60/120 Hz and reduced motion."),
    "selection": ("motion", "gui/motion:stretch gui/dashboard:mode_segmented_control",
                  "Check intermediate and final geometry. Do not copy tests between worktrees."),
}


def git(*args):
    return subprocess.check_output(RTK + ["git", *args], text=True, encoding="utf-8").strip()


def checksum(path):
    digest = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sources():
    paths = [ROOT / p for p in ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml")]
    paths.extend(p for p in (ROOT / "crates").rglob("*")
                 if p.suffix.lower() in {".rs", ".toml", ".svg", ".png", ".ico", ".ttf", ".wgsl"})
    return {p.relative_to(ROOT).as_posix(): checksum(p) for p in sorted(paths) if p.is_file()}


def identity():
    return dict(root=str(ROOT), head=git("rev-parse", "HEAD"), branch=git("branch", "--show-current"),
                files=sources())


def changes(before, after):
    return sorted(p for p in before.keys() | after.keys() if before.get(p) != after.get(p))


def brief(topic, state):
    stamp = hashlib.sha256(json.dumps(state["files"], sort_keys=True).encode()).hexdigest()[:12]
    print(ROOT, state["branch"], state["head"][:10], "source fingerprint", stamp)
    print("Pre-existing git entries:", len(git("status", "--short").splitlines()))
    decision = {"ipc": "001-state", "rollback": "002-recovery", "policy": "003-routing",
                "stream": "003-routing", "install": "005-package"}.get(topic, "004-preview")
    print("Decision:", f"docs/decisions/{decision}.md")
    if topic in UI:
        symbols = ["gui/" + pair for pair in UI[topic].split()]
        main = (ROOT / "crates/gui/src/main.rs").read_text(encoding="utf-8")
        wide = "rail_wide:" in main
        print("Expandable navigation field:", wide)
        if not wide:
            print("CAUTION: this checkout lacks rail_wide. Verify intended design before porting changes.")
        colors = re.findall(r"const (RAIL_BG|PANEL|FG|MUTED|LAVENDER|SELECTED|LINE): u32 = (0x\w+)", main)
        print("Local tokens:", " ".join(f"{k}={v}" for k, v in colors))
        ref = runpy.run_path(str(CAPTURE))["SCENES"][topic][3]
        print("Open reference (target style, not current output):",
              f".agents/skills/yokaze-screens/assets/{ref}.png")
        print("Decide: primary action, failure state, keyboard path, space at 720x580.")
        skill = "design"
    else:
        skill, names, risk = CORE[topic]
        symbols = names.split()
        print("Counterexample:", risk)
        print("Trace owner -> change -> confirmation -> cleanup. Add a failing case for the actual bug.")
    print("Read:", f".agents/skills/yokaze-{skill}/SKILL.md")
    for item in symbols:
        crate, rest = item.split("/", 1)
        module, symbol = rest.split(":")
        path = Path(f"crates/{crate}/src/{module}.rs")
        if not path.is_file():
            continue
        lines = path.read_text(encoding="utf-8").splitlines()
        for i, line in enumerate(lines, 1):
            if re.search(r"\b(?:fn|struct|enum)\s+" + symbol + r"\b", line):
                print(f"{path.as_posix()}:{i}  {symbol}")
                break


def frames(folder, topic, state):
    if sys.platform != "win32":
        sys.exit("Windows desktop required for screenshots. Use brief for read-only context.")
    api = runpy.run_path(str(CAPTURE))
    main = (ROOT / "crates/gui/src/main.rs").read_text(encoding="utf-8")
    if "args.pipe != DEFAULT_PIPE" not in main or "preview_scene" not in main:
        sys.exit("Observer contract changed. Review first.")
    subprocess.run(RTK + ["cargo", "build", "--locked", "--bin", "yokaze",
                          "--target-dir", str(ROOT / "target")], check=True)
    exe = ROOT / "target/debug/yokaze.exe"
    sig = checksum(exe)
    ctypes.windll.user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
    captures = []
    for compact, lang in ((False, "ru"), (True, "ru"), (True, "en")):
        row = api["capture"](exe, topic, lang, compact, folder)
        captures.append(row)
        print(folder / row["file"], row["pixels"], "DPI", row["dpi"])
    if sig != checksum(exe) or state != identity():
        sys.exit("Sources or binary changed while capturing. Discard these frames.")
    return {"binary": sig, "frames": captures}


def save(folder, data):
    (folder / "run.json").write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def compare(folder, first, last):
    rows = []
    for old, new in zip(first["frames"], last["frames"], strict=True):
        if any(old[key] != new[key] for key in ("scene", "lang", "pixels", "dpi", "file")):
            sys.exit("Mismatched captures. Check DPI and size.")
        name = new["file"]
        if not re.fullmatch(r"[a-z]+-(ru|en)-(720|1100)\.png", name):
            sys.exit("Unexpected frame name")
        src = folder.parent / "before" / name
        same = checksum(src) == checksum(folder / name)
        status = "Совпадают" if same else "Есть различия"
        rows.append(f'<h2>{html.escape(name)} · {new["dpi"]} DPI · {status}</h2>'
                    f'<div><a href="../before/{name}">До<img src="../before/{name}"></a>'
                    f'<a href="{name}">После<img src="{name}"></a></div>')
    report = folder / "compare.html"
    report.write_text("""<!doctype html><html lang="ru"><meta charset="utf-8">
<title>yokaze · Сравнение</title><style>body{background:#0c0d10;color:#eee;font:16px Segoe UI;
margin:3vw}div{display:grid;grid-template-columns:1fr 1fr;gap:16px}
img{display:block;width:100%;margin-top:8px}a{color:#c6bfff}h2{font-size:17px;margin-top:32px}
@media(max-width:850px){div{grid-template-columns:1fr}}</style><h1>yokaze · Сравнение</h1>
Синтетические данные. Нажмите на кадр для просмотра в полном размере.
Изменение пикселей само по себе не доказывает улучшение.""" + "".join(rows) + "</html>", encoding="utf-8")
    print("Open the actual images; confirm the requested scene and inspect clipping and state:", report)


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(line_buffering=True)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["brief", "start", "finish"])
    parser.add_argument("task", help="finish: checkpoint ID. Otherwise: " + ", ".join([*UI, *CORE]))
    args = parser.parse_args()
    if Path.cwd().resolve() != ROOT or Path(git("rev-parse", "--show-toplevel")).resolve() != ROOT:
        sys.exit("Use tools/yk.py from its own repository root.")
    state = identity()
    if args.action == "finish":
        if not re.fullmatch("[a-f0-9]{12}", args.task):
            sys.exit("Expected a 12-character checkpoint ID.")
        base = OUT / args.task
        previous = json.loads((base / "before/run.json").read_text(encoding="utf-8"))
        if any(previous[k] != state[k] for k in ("root", "branch", "head")):
            sys.exit("Checkout or commit changed. Start a fresh checkpoint.")
        topic = previous["topic"]
        delta = changes(previous["files"], state["files"])
        print("Source changes since start (including concurrent edits):", len(delta))
        for name in delta[:30]:
            print(name)
    else:
        topic = args.task
        base = OUT / uuid.uuid4().hex[:12]
    if topic not in UI and topic not in CORE:
        parser.error("Unknown topic. See --help.")
    if args.action != "finish":
        brief(topic, state)
    if args.action == "brief":
        return
    folder = base / ("before" if args.action == "start" else "after-" + uuid.uuid4().hex[:8])
    folder.mkdir(parents=True, exist_ok=False)
    if topic in UI:
        state.update(frames(folder, topic, state))
        if args.action == "finish":
            compare(folder, previous, state)
    else:
        profile = {"install": "setup", "rollback": "recovery"}.get(topic, topic)
        command = [sys.executable, str(FOCUS), profile]
        if args.action == "finish":
            command.append("--run")
        with (folder / "test-plan-or-results.txt").open("w", encoding="utf-8") as log:
            with subprocess.Popen(command, stdout=subprocess.PIPE, text=True, errors="replace") as job:
                for line in job.stdout:
                    print(line, end="", flush=True)
                    log.write(line)
                if job.wait():
                    sys.exit(f"Review failed checks in {folder}")
        if identity() != state:
            sys.exit("Workspace changed while checking. Repeat after edits stop.")
    save(folder, dict(state, topic=topic))
    if args.action == "start":
        print("After editing: rtk proxy python tools/yk.py finish", base.name)
    else:
        print("Evidence:", folder, "Focused checks only. See AGENTS.md for workspace checks.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, subprocess.CalledProcessError, ValueError, RuntimeError) as error:
        sys.exit(str(error))
