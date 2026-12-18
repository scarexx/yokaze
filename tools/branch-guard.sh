#!/bin/bash
# yokaze: keep commits in specialist worktrees focused. No file edits.
set -eu
branch=$(git symbolic-ref --quiet --short HEAD) || exit 0
case "$branch" in
  codex/core|codex/core-*) lane=core ;;
  codex/ui|codex/ui-*) lane=ui ;;
  codex/tooling|codex/tooling-*) lane=tooling ;;
  *) exit 0 ;;
esac
# A merge or a replay can carry changes from other lanes.
for marker in MERGE_HEAD CHERRY_PICK_HEAD REVERT_HEAD rebase-merge rebase-apply; do
  if [[ -e "$(git rev-parse --git-path "$marker")" ]]; then exit 0; fi
done
# Treat both sides of renames separately. NUL separation handles spaces and newlines.
set -o pipefail
git diff --cached --no-renames --name-only -z -- | (
  rejected=0
  while IFS= read -r -d '' file; do
    case "$file" in
      crates/gui/*|design/*|docs/DESIGN.md|docs/MOTION.md|tests/phase6_ui.py) owner=ui ;;
      .agents/*|.agent/*|.github/*|AGENTS.md|GEMINI.md|tools/*|tests/build_windows_bundle.py) owner=tooling ;;
      crates/*|vendor/*|tests/core_benchmark_suite.py|tests/protocol_interop_matrix.py) owner=core ;;
      *) continue ;;
    esac
    if [[ "$owner" != "$lane" ]]; then
      printf 'yokaze: %q belongs on codex/%s (current: %s).\n' "$file" "$owner" "$branch" >&2
      rejected=1
    fi
  done
  if ((rejected)); then
    echo 'Split the staged changes by area, or use codex/integration for a coupled change. Files and index are unchanged.' >&2
    exit 1
  fi
)
