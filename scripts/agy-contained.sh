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
# <workdir> must be a throwaway copy under /tmp (for example a `git worktree add --detach /tmp/agy-x main`).
# Inside the cage:
#   mode:    always `--mode accept-edits`: agy may edit files in the workdir, and every command needs a permission
#            that nobody is there to give. Any other mode, or a flag that skips permissions, is refused.
#   run:     only agy itself and the keychain tool (agy reads its own sign-in with it). No shell, nothing copied
#            into the workdir, nothing else.
#   read:    the workdir, agy's own state (~/.gemini), its binary, the Python runtime and, read-only, the Atlas
#            venv the workdir's .venv points to (only if it really is a venv). Nothing else in any home folder,
#            no other temp folders (other agents' scratch files live there), no external volumes.
#   write:   the workdir (and a private temp folder inside it), and agy's conversation records under ~/.gemini.
#            Not agy's settings, launchers or add-ons: those run outside the cage next time. They're also
#            checked after every run, and a change is reported.
#   network: HTTPS (port 443) and localhost (agy talks to its own helper server); listening only on localhost.
#   env:     cleared, apart from what agy needs to start (no keys or agent sockets from your shell).
# The sign-in token stays in the macOS keychain, reached through the system's security service.
# Known limits: the profile starts from "allow" and closes what's listed here (a deny-everything profile isn't
# worked out for agy yet); Mach services other than LaunchServices stay reachable, and so does localhost.
set -euo pipefail

work="${1:?usage: agy-contained.sh <workdir> [agy args...]}"
shift
for arg in "$@"; do
  lower="$(printf '%s' "$arg" | tr '[:upper:]' '[:lower:]')"
  case "$lower" in
    --dangerously-skip-permissions*|--mode|--mode=*|*'command('*)
      echo "agy-contained: refusing '$arg': the cage always runs agy in accept-edits mode (read-only reviews)" >&2
      exit 2 ;;
  esac
done
work="$(cd "$work" && pwd -P)"
case "$work" in
  /private/tmp/*) ;;
  *) echo "agy-contained: the workdir must be a throwaway folder under /tmp (got $work)" >&2; exit 2 ;;
esac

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
if [ -L "$work/.venv" ]; then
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
)
for p in "${extra_reads[@]}"; do profile_lines+=("(allow file-read* (subpath $(q "$p")))"); done
profile_lines+=(
  "; Writes: the workdir, agy's conversation records, and this terminal."
  "(deny file-write*)"
  "(allow file-write* (subpath $(q "$work")))"
  "(allow file-write* (subpath $(q "$gem/antigravity-cli")) (subpath $(q "$gem/antigravity")) (subpath $(q "$gem/sandbox")))"
  "; ...but not agy's settings, launchers or add-ons, which run outside the cage the next time agy starts."
  "(deny file-write* (subpath $(q "$gem/antigravity-cli/bin")) (literal $(q "$gem/antigravity-cli/settings.json")) (subpath $(q "$gem/antigravity-cli/builtin")) (subpath $(q "$gem/antigravity-cli/updater")) (subpath $(q "$gem/antigravity/bin")) (subpath $(q "$gem/antigravity/lib")) (subpath $(q "$gem/antigravity/builtin")) (literal $(q "$gem/antigravity/settings.json")) (literal $(q "$gem/settings.json")) (subpath $(q "$gem/extensions")) (subpath $(q "$gem/commands")))"
  "(allow file-write* (literal \"/dev/null\") (literal \"/dev/tty\") (literal \"/dev/dtracehelper\") (regex #\"^/dev/fd/\"))"
  "; Starting programs: only agy and the keychain tool. No shell, and nothing written into the workdir."
  "(deny process-exec)"
  "(allow process-exec (literal $(q "$agy_bin")) (literal $(q "$agy_link")) (literal \"/usr/bin/security\"))"
  "; No asking programs outside the cage to act for it: Apple events, LaunchServices."
  "(deny appleevent-send)"
  "(deny mach-lookup (global-name \"com.apple.coreservices.launchservicesd\"))"
  "; Network: HTTPS and localhost out; listening only on localhost."
  "(deny network-outbound)"
  "(allow network-outbound (remote tcp \"*:443\") (remote ip \"localhost:*\") (remote unix-socket (path-literal \"/private/var/run/mDNSResponder\")) (remote unix-socket $(both "$work")))"
  "(deny network-bind (local ip \"*:*\"))"
  "(allow network-bind (local ip \"localhost:*\") (local unix-socket $(both "$work")))"
  "(deny network-inbound (local ip \"*:*\"))"
  "(allow network-inbound (local ip \"localhost:*\"))"
)
profile="$(printf '%s\n' "${profile_lines[@]}")"
if [ "${AGY_CONTAINED_PRINT_PROFILE:-}" = 1 ]; then printf '%s\n' "$profile"; exit 0; fi

# What runs outside the cage next time: checked before and after, so a change can't go unnoticed.
watched() {
  (cd "$gem" 2>/dev/null && find antigravity-cli/bin antigravity-cli/settings.json antigravity-cli/builtin antigravity/bin antigravity/settings.json settings.json extensions commands -type f 2>/dev/null | sort | xargs -I{} shasum -a 256 {} 2>/dev/null) || true
}
before="$(watched)"
cd "$work"
status=0
env -i HOME="$HOME" USER="${USER:-}" LOGNAME="${LOGNAME:-}" PATH="/usr/bin:/bin:/usr/sbin:/sbin" \
  LANG="${LANG:-en_US.UTF-8}" TERM="${TERM:-dumb}" TMPDIR="$tmp/" \
  /usr/bin/sandbox-exec -p "$profile" "$agy_bin" --mode accept-edits "$@" || status=$?
after="$(watched)"
if [ "$before" != "$after" ]; then
  echo "agy-contained: WARNING: agy's settings, launchers or add-ons changed during this run; check them before running agy outside the cage:" >&2
  diff <(printf '%s\n' "$before") <(printf '%s\n' "$after") >&2 || true
fi
exit "$status"
