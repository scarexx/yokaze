"""Run a small, explicit regression set. Does not launch installed services."""
from pathlib import Path
import argparse
import re
import shutil
import subprocess
import sys

CASES = {
    "ipc": ("ipc:rejects_invalid_and_truncated_frames",
            "ipc:rejects_oversized_frame_before_receiving_body",
            "host:connect_stage_guard_records_and_resets_stage"),
    "recovery": ("host:interrupted_writes_keep_foreign_rows_and_only_uncertain_owned_rows",
                 "host:recovery_rejects_journal_entries_outside_the_original_lease",
                 "host:mtu_rollback_is_family_specific_and_preserves_uncertain_or_external_values"),
    "policy": ("host:refresh_replaces_live_providers_and_keeps_last_valid_snapshot_on_error",
               "subscription:rejects_broken_references_and_redacts_parse_errors",
               "gui:evaluates_rules_modes_overrides_and_group_resolution"),
    "stream": ("vless:opens_vless_to_a_local_peer_and_preserves_every_byte",
               "host:connections_details_enriches_flows_and_clears_on_disconnect"),
    "observer": ("gui:observer_cannot_mutate_the_system_or_export_from_the_default_pipe",
                 "gui:import_errors_keep_secrets_private"),
    "setup": ("gui:stage_config_writes_dual_backends_and_disables_persistent_kill_switch_by_default",
              "gui:classify_admin_error_redacts_paths_and_maps_known_codes"),
    "motion": ("gui:reversal_is_continuous_and_frame_rate_independent",),
    "selection": ("gui:selection_stays_within_track_and_settles",),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", choices=CASES)
    parser.add_argument("--run", action="store_true")
    args = parser.parse_args()
    root = Path.cwd().resolve()
    print("Workspace", root, flush=True)
    if not (root / "crates/host/src/network/mod.rs").is_file():
        sys.exit("Run from the yokaze workspace root")
    if args.run and subprocess.check_output(["rustc", "--version"], text=True).split()[1] != "1.100.1":
        sys.exit("Expected Rust 1.100.1")
    prefix = ["rtk", "proxy"] if shutil.which("rtk") else []
    missing = []
    commands = []
    for case in CASES[args.profile]:
        crate, name = case.split(":")
        locations = []
        for f in (root / "crates" / crate / "src").rglob("*.rs"):
            src = f.read_text(encoding="utf-8")
            m = re.search(r"\bfn\s+" + name + r"\s*\(", src)
            if m:
                locations.append(f"{f.relative_to(root)}:{1+src.count(chr(10), 0, m.start())}")
        if len(locations) != 1:
            missing.append(case)
            continue
        cmd = prefix + ["cargo", "test", "--locked", "-p", "vpn-" + crate]
        cmd += ["--bin", "yokaze"] if crate == "gui" else ["--lib"]
        cmd += [name, "--", "--color", "never"]
        commands.append((name, cmd))
        print(locations[0], " ".join(cmd), flush=True)
    if missing:
        sys.exit("Review missing or ambiguous tests in this checkout: " + ", ".join(missing))
    if not args.run:
        print("Plan only")
        return
    for name, cmd in commands:
        result = subprocess.run(cmd, stdout=subprocess.PIPE, text=True, errors="replace")
        print(result.stdout, flush=True)
        if result.returncode or not re.search(r"^test (?:\w+::)*" + name + r" \.\.\. ok\s*$",
                                             result.stdout, re.M):
            sys.exit("Test failed or did not run: " + name)
    print("Confirmed tests:", len(commands))


if __name__ == "__main__":
    main()
