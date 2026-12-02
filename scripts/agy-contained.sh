#!/usr/bin/env bash
# Run the Antigravity CLI (`agy`) inside a macOS sandbox profile WE control, for read-only reviews.
#
# Why: in headless (--print) mode agy runs in "auto" mode and grants itself `BypassSandbox: true`. Its own
# monitors flag this but don't stop it, so its --sandbox is not a boundary (tested 2026-11-28: with nobody
# approving anything, it read and wrote files outside its folder). This profile is enforced by macOS on agy and
# every process it starts, so "BypassSandbox" can't get past it.
#
#   scripts/agy-contained.sh <workdir> [agy arguments...]
#
# <workdir> must be a throwaway copy, either under /tmp or inside an `atlas-work/reviews` folder on an external
# drive (for example `git worktree add --detach /Volumes/<drive>/atlas-work/reviews/agy-x main`). Only that one
# folder is opened: the rest of every external drive stays unreadable.
# Inside the cage:
#   mode:    always `--mode accept-edits`: agy may edit files in the workdir, and every command needs a permission
#            that nobody is there to give. Any other mode, or a flag that skips permissions, is refused.
#   run:     only agy itself and the keychain tool (agy reads its own sign-in with it). No shell, nothing copied
#            into the workdir, nothing else.
#   read:    the workdir, agy's own state (~/.gemini), its binary, the Python runtime and, read-only, the Atlas
#            venv the workdir's .venv points to (only if it really is a venv). Nothing else in any home folder,
#            no other temp folders (other agents' scratch files live there), no external volumes.
#   write:   the workdir (and a private temp folder inside it), and only agy's conversation records, logs and
#            caches under ~/.gemini (an allowlist). Nothing that runs or is loaded outside the cage next time
#            (launchers, settings, add-ons, hooks, MCP servers, rules). Everything else under ~/.gemini is
#            checksummed before and after the run, and a change is reported, even when the run is interrupted.
#   network: HTTPS (port 443) and localhost (agy talks to its own helper server); listening only on localhost.
#   env:     cleared, apart from what agy needs to start (no keys or agent sockets from your shell).
# The sign-in token stays in the macOS keychain, reached through the system's security service.
# Refuses to start while Atlas's cockpit is running: the keychain has to stay reachable for agy's sign-in, so a
# caged run could otherwise read the cockpit's token and use it on localhost.
# Known limits: the profile starts from "allow" and closes what's listed here (a deny-everything profile isn't
# worked out for agy yet), so some system services stay reachable. agy can read its own earlier CLI conversations
# under ~/.gemini/antigravity-cli, and the login keychain (it signs in through it); HTTPS is open, so keep
# reviews to code you're willing to show the reviewer.
set -euo pipefail

work="${1:?usage: agy-contained.sh <workdir> [agy args...]}"
shift
for arg in "$@"; do
  lower="$(printf '%s' "$arg" | tr '[:upper:]' '[:lower:]')"
  case "$lower" in
    --dangerously-skip-permissions*|--mode|--mode=*|--allow*|--permission*|--yolo|-y)
      echo "agy-contained: refusing '$arg': the cage always runs agy in accept-edits mode (read-only reviews)" >&2
      exit 2 ;;
  esac
done
work="$(cd "$work" && pwd -P)"
# A folder inside .../atlas-work/reviews/ on an external drive is also allowed (the owner keeps work off the
# internal disk). Exactly one level: /Volumes/<drive>/atlas-work/reviews/<name>, never the reviews folder itself,
# so the cage can't be pointed at a whole drive or at other work kept on it.
case "$work" in
  /private/tmp/?*) ;;
  /Volumes/*/atlas-work/reviews/?*)
    rest="${work#/Volumes/}"; rest="${rest#*/}"
    case "$rest" in
      atlas-work/reviews/*/*) echo "agy-contained: use a folder directly inside atlas-work/reviews (got $work)" >&2; exit 2 ;;
      atlas-work/reviews/?*) ;;
      *) echo "agy-contained: atlas-work must sit at the top of the drive (got $work)" >&2; exit 2 ;;
    esac ;;
  *) echo "agy-contained: the workdir must be a throwaway folder under /tmp or in atlas-work/reviews on an external drive (got $work)" >&2; exit 2 ;;
esac

cockpit_running() {  # a listening process whose command line is `atlas web`
  local pid
  for pid in $(/usr/sbin/lsof -nP -iTCP -sTCP:LISTEN -t 2>/dev/null | sort -u); do
    /bin/ps -o command= -p "$pid" 2>/dev/null | grep -qE '(^|/| )atlas(\.cli)? web( |$)' && return 0
  done
  return 1
}
if cockpit_running; then
  echo "agy-contained: Atlas's cockpit is running; stop it first (the caged reviewer could reach it)" >&2
  exit 2
fi

home="$(cd ~ && pwd -P)"
agy_link="$(command -v agy)" || { echo "agy-contained: agy isn't installed" >&2; exit 2; }
agy_bin="$(/usr/bin/python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$agy_link")"
gem="$home/.gemini"
tmp="$work/.agy-tmp"
mkdir -p "$tmp"

# A path in the profile: refuse control characters, escape \ and " (an odd folder name can't add rules).
q() {
  case "$1" in *[$'\n\r\t']*) echo "agy-contained: refusing a path with control characters" >&2; exit 2 ;; esac
  local s="${1//\\/\\\\}"
  printf '"%s"' "${s//\"/\\\"}"
}
# Both spellings of a path on the data volume: /System/Volumes/Data/<path> reaches the same files.
both() { printf '(subpath %s) (subpath %s)' "$(q "$1")" "$(q "/System/Volumes/Data$1")"; }

# Read-only extras: the Python runtime, the keychain files agy's sign-in needs, and the venv the workdir's .venv
# points to, only if it is one (a link to a home folder or / would undo the read cage).
extra_reads=("$home/.local/share/uv" "$home/Library/Keychains" "$home/Library/Preferences/com.apple.security.plist")
if [ -L "$work/.venv" ] && [ -d "$work/.venv" ]; then
  venv="$(cd "$work/.venv" && pwd -P)"
  if [ -f "$venv/pyvenv.cfg" ] && [ "$venv" != "$home" ] && [ "$venv" != "/" ] && [[ "$home/" != "$venv/"* ]]; then
    extra_reads+=("$venv")
  else
    echo "agy-contained: ignoring .venv (it doesn't point at a Python venv)" >&2
  fi
fi

profile_lines=(
  "(version 1)"
  "(allow default)"
  "; Reads: nothing from any home folder, other temp folders or external volumes, except what agy needs."
  "(deny file-read* $(both /Users) $(both /private/tmp) $(both /private/var/tmp) $(both /private/var/folders) $(both /Volumes))"
  "(allow file-read-metadata)"
  "(allow file-read* (literal $(q "$home")) (subpath $(q "$gem")) (literal $(q "$agy_bin")) (literal $(q "$agy_link")) (subpath $(q "$work")))"
  "; ...but not the other Antigravity apps' conversations, knowledge and settings."
  "(deny file-read* (subpath $(q "$gem/antigravity-backup")) (subpath $(q "$gem/antigravity-ide")) (subpath $(q "$gem/antigravity/brain")) (subpath $(q "$gem/antigravity/conversations")) (subpath $(q "$gem/antigravity/knowledge")) (subpath $(q "$gem/antigravity/scratch")) (subpath $(q "$gem/antigravity/annotations")) (subpath $(q "$gem/antigravity/html_artifacts")) (literal $(q "$gem/antigravity/mcp_config.json")))"
)
for p in "${extra_reads[@]}"; do profile_lines+=("(allow file-read* (subpath $(q "$p")))"); done
profile_lines+=(
  "; Writes: the workdir, agy's conversation records, and this terminal."
  "(deny file-write*)"
  "(allow file-write* (subpath $(q "$work")))"
  "; agy's records only (an allowlist): nothing it loads or runs the next time it starts."
  "(allow file-write* (subpath $(q "$gem/antigravity-cli/brain")) (subpath $(q "$gem/antigravity-cli/conversations")) (subpath $(q "$gem/antigravity-cli/cache")) (subpath $(q "$gem/antigravity-cli/log")) (subpath $(q "$gem/antigravity-cli/presence")) (subpath $(q "$gem/antigravity-cli/crashes")) (subpath $(q "$gem/antigravity-cli/implicit")) (subpath $(q "$gem/antigravity-cli/persistent_terminals")))"
  "(allow file-write* (regex $(q "^$gem/antigravity-cli/(conversation_summaries\\.db.*|jetbox_summaries_proto\\.pb.*|jetski_state\\.pbtxt.*|last_check\\.timestamp.*|cli\\.log.*)$")) (regex $(q "^$gem/antigravity/(conversation_summaries\\.db.*|agyhub_summaries_proto\\.pb.*)$")))"
  "(allow file-write* (literal \"/dev/null\") (literal \"/dev/tty\") (literal \"/dev/dtracehelper\") (regex #\"^/dev/fd/\"))"
  "; Starting programs: only agy and the keychain tool. No shell, and nothing written into the workdir."
  "(deny process-exec)"
  "(allow process-exec (literal $(q "$agy_bin")) (literal $(q "$agy_link")) (literal \"/usr/bin/security\"))"
  "; No asking programs outside the cage to act for it: Apple events, LaunchServices."
  "(deny appleevent-send)"
  "(deny mach-lookup (global-name \"com.apple.coreservices.launchservicesd\") (global-name-prefix \"com.apple.lsd.\") (global-name \"com.apple.pasteboard.1\"))"
  "; No signals to, or inspecting, programs outside the cage."
  "(deny signal)"
  "(allow signal (target self)) (allow signal (target children))"
  "(deny process-info* (target others))"
  "; Network: HTTPS and localhost out; listening only on localhost."
  "(deny network-outbound)"
  "(allow network-outbound (remote tcp \"*:443\") (remote ip \"localhost:*\") (remote unix-socket (path-literal \"/private/var/run/mDNSResponder\")) (remote unix-socket $(both "$work")))"
  "(deny network-bind)"
  "(allow network-bind (local ip \"localhost:*\") (local unix-socket $(both "$work")))"
  "(deny network-inbound)"
  "(allow network-inbound (local ip \"localhost:*\"))"
)
profile="$(printf '%s\n' "${profile_lines[@]}")"
if [ "${AGY_CONTAINED_PRINT_PROFILE:-}" = 1 ]; then printf '%s\n' "$profile"; exit 0; fi

# What runs outside the cage next time: checked before and after, so a change can't go unnoticed.
watched() {
  (cd "$gem" 2>/dev/null && find . \( -path ./antigravity-cli/brain -o -path ./antigravity-cli/conversations -o -path ./antigravity-cli/cache -o -path ./antigravity-cli/log -o -path ./antigravity-cli/presence -o -path ./antigravity-cli/crashes -o -path ./antigravity-cli/implicit -o -path ./antigravity-cli/persistent_terminals \) -prune -o \( -type f -o -type l \) -print0 2>/dev/null \
    | grep -zvE '/(conversation_summaries\.db|jetbox_summaries_proto\.pb|jetski_state\.pbtxt|last_check\.timestamp|cli\.log|agyhub_summaries_proto\.pb)[^/]*$|/\.DS_Store$' \
    | sort -z | xargs -0 shasum -a 256 2>/dev/null) || true
}
before="$(watched)"
check_watched() {
  local after; after="$(watched)"
  if [ "$before" != "$after" ]; then
    echo "agy-contained: WARNING: files under ~/.gemini outside agy's records changed during this run; check them before running agy outside the cage:" >&2
    diff <(printf '%s\n' "$before") <(printf '%s\n' "$after") >&2 || true
  fi
}
trap check_watched EXIT
cd "$work"
status=0
env -i HOME="$home" USER="${USER:-}" LOGNAME="${LOGNAME:-}" PATH="/usr/bin:/bin:/usr/sbin:/sbin" \
  LANG="${LANG:-en_US.UTF-8}" TERM="${TERM:-dumb}" TMPDIR="$tmp/" \
  /usr/bin/sandbox-exec -p "$profile" "$agy_bin" --mode accept-edits "$@" || status=$?
exit "$status"
