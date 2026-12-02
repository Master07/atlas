#!/usr/bin/env bash
# Local stand-in for .github/workflows/test.yml, for when hosted CI is unavailable.
#
#   scripts/local_ci.sh            all checks
#   scripts/local_ci.sh --no-linux skip the Linux run in Docker
#
# Checks: Python tests (this machine), browser tests, frontend tests + type check,
# a rebuild that must reproduce the committed cockpit bundle, and the Python tests
# on Linux in a throwaway container. Windows cannot be checked here: follow the
# cross-platform checklist in Build_Learnings.md and say so in the PR.
#
# Never touches the real Atlas config/state: the tests isolate HOME themselves,
# and the keyring is forced to the null backend here as well.
set -uo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
export PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring

linux=1
for arg in "$@"; do
  case "$arg" in
    --no-linux) linux=0 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done

logdir="$(mktemp -d "${TMPDIR:-/tmp}/atlas-local-ci.XXXXXX")"
names=(); results=()

run() {  # run <name> <command...>
  local name="$1"; shift
  local log="$logdir/${name// /_}.log"
  printf '\n== %s\n' "$name"
  local start=$SECONDS
  if "$@" >"$log" 2>&1; then
    results+=("PASS  $((SECONDS - start))s")
  else
    results+=("FAIL  $((SECONDS - start))s  (log: $log)")
    tail -n 25 "$log"
  fi
  tail -n 2 "$log"
  names+=("$name")
}

bundle_hash() {
  (cd src/atlas/interfaces/web_ui && find . -type f | LC_ALL=C sort | xargs shasum -a 256) | shasum -a 256
}

frontend_build_matches() {
  local before after
  before="$(bundle_hash)"
  (cd web && npm run build) || return 1
  after="$(bundle_hash)"
  if [ "$before" != "$after" ]; then
    echo "rebuilding web/ changed src/atlas/interfaces/web_ui: commit the rebuilt bundle"
    return 1
  fi
  echo "bundle reproduces"
}

linux_tests() {
  # Ship the working tree (tracked + untracked, minus ignored files such as .venv
  # and node_modules) into a fresh container, so uncommitted work is tested too.
  # COPYFILE_DISABLE and --no-mac-metadata stop macOS tar adding ._* AppleDouble files,
  # which the source-scanning tests would try to parse as Python.
  # Files deleted but not yet committed are still listed by git, so skip what is missing.
  git ls-files -co --exclude-standard -z |
    while IFS= read -r -d '' f; do [ -e "$f" ] && printf '%s\0' "$f"; done |
    COPYFILE_DISABLE=1 tar --no-mac-metadata --no-xattrs --null -T - -cf - |
    # Laid out like GitHub's Linux runners, with the sandboxes really on: bubblewrap installed, uv's Python
    # and the code under /home/runner (the sandboxes hide /home; this is what caught the CI failures of
    # Dec 2026). --privileged only so bubblewrap can make its namespaces inside Docker.
    docker run --rm -i --privileged -e PYTHON_KEYRING_BACKEND \
      -e UV_PYTHON_INSTALL_DIR=/home/runner/.local/share/uv/python ghcr.io/astral-sh/uv:python3.12-bookworm \
      sh -ec 'apt-get update -qq >/dev/null && apt-get install -y -qq bubblewrap >/dev/null
              mkdir -p /home/runner/work/atlas && cd /home/runner/work/atlas && tar -xf -
              uv python install -q 3.12 && uv sync -q --python-preference only-managed
              uv run pytest -q -m "not browser"'
}

if [ ! -d web/node_modules ]; then
  echo "web/node_modules is missing (a fresh worktree?): run 'cd web && npm ci' first, then re-run." >&2
  exit 2
fi

run "python tests (macOS)" uv run pytest -q -m "not browser"
run "browser tests"        uv run pytest -q -m browser tests/e2e
run "frontend tests"       sh -c 'cd web && npm test'
run "frontend build"       frontend_build_matches
if [ "$linux" = 1 ]; then
  if docker info >/dev/null 2>&1; then
    run "python tests (Linux)" linux_tests
  else
    names+=("python tests (Linux)"); results+=("SKIP  docker is not running")
  fi
fi

printf '\n== Summary\n'
status=0
for i in "${!names[@]}"; do
  printf '%-24s %s\n' "${names[$i]}" "${results[$i]}"
  case "${results[$i]}" in FAIL*) status=1 ;; esac
done
printf '%-24s %s\n' "python tests (Windows)" "NOT RUN  no local Windows; see Build_Learnings.md 3.4"
printf 'logs: %s\n' "$logdir"
exit $status
