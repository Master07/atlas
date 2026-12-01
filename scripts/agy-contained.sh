#!/usr/bin/env bash
# Run the Antigravity CLI (`agy`) inside a macOS sandbox profile WE control.
#
# Why: in headless (--print) mode, agy runs in "auto" mode and grants itself `BypassSandbox: true`. Its own
# monitors flag this but don't stop it, so its --sandbox is not a boundary (tested 2026-11-28: with nobody
# approving anything, it read and wrote files outside its folder). This profile is enforced by macOS on agy and
# every process it starts, so "BypassSandbox" can't get past it.
#
#   scripts/agy-contained.sh <workdir> [agy arguments...]
#
# <workdir> must be a throwaway copy under /tmp (for example a `git worktree add --detach /tmp/agy-x main`).
# What agy can do inside:
#   read:  the workdir, its own state (~/.gemini), its own binary, the Python runtime and, read-only, the Atlas
#          venv the workdir's .venv points to. Nothing else in your home folder, no other temp folders
#          (other agents' scratch files live there), no external volumes.
#   write: the workdir, a private temp folder inside it, and agy's own state under ~/.gemini. Nothing else.
#   network: HTTPS (port 443) and localhost (agy talks to its own helper server); nothing else.
# The sign-in token stays in the macOS keychain, reached through the system's security service.
set -euo pipefail

work="${1:?usage: agy-contained.sh <workdir> [agy args...]}"
shift
# The cage is for read-only work: agy may not run commands in it. (agy itself reaches its sign-in through the
# keychain tool, so that tool is allowed; with commands refused, nothing else in the cage can use it.)
for arg in "$@"; do
  case "$arg" in
    --dangerously-skip-permissions*|*'command('*|--mode=auto|auto)
      echo "agy-contained: refusing to give agy command permission inside the cage (read-only reviews only)" >&2
      exit 2 ;;
  esac
done
work="$(cd "$work" && pwd -P)"
case "$work" in
  /private/tmp/*) ;;
  *) echo "agy-contained: the workdir must be a throwaway folder under /tmp (got $work)" >&2; exit 2 ;;
esac

home="$(cd ~ && pwd -P)"
agy_bin="$(cd "$(dirname "$(command -v agy)")" && pwd -P)/agy"
tmp="$work/.agy-tmp"
mkdir -p "$tmp"

# Read-only extras: the Python runtime, and the venv the workdir's .venv link points to (if any).
extra_reads=("$home/.local/share/uv" "$home/Library/Keychains" "$home/Library/Preferences/com.apple.security.plist")
if [ -L "$work/.venv" ]; then
  extra_reads+=("$(cd "$work/.venv" && pwd -P)")
fi

q() { printf '"%s"' "$1"; }
profile_lines=(
  "(version 1)"
  "(allow default)"
  "; Reads: nothing from home, other temp folders or external volumes, except what agy needs."
  "(deny file-read* (subpath $(q "$home")) (subpath \"/private/tmp\") (subpath \"/private/var/folders\") (subpath \"/Volumes\"))"
  "(allow file-read-metadata)"
  "(allow file-read* (literal $(q "$home")) (subpath $(q "$home/.gemini")) (literal $(q "$agy_bin")) (subpath $(q "$work")))"
)
for p in "${extra_reads[@]}"; do profile_lines+=("(allow file-read* (subpath $(q "$p")))"); done
profile_lines+=(
  "; Writes: only the workdir (and its private temp folder), agy state under ~/.gemini, and standard devices."
  "(deny file-write*)"
  "(allow file-write* (subpath $(q "$work")) (subpath $(q "$home/.gemini/antigravity-cli")) (subpath $(q "$home/.gemini/antigravity")) (subpath $(q "$home/.gemini/sandbox")))"
  "(allow file-write* (literal \"/dev/null\") (literal \"/dev/tty\") (literal \"/dev/dtracehelper\") (literal \"/dev/ptmx\") (regex #\"^/dev/fd/\") (regex #\"^/dev/ttys[0-9]+$\"))"
  "; No asking programs outside the cage to act for it: launchd jobs, LaunchServices, Apple events, the"
  "; (The keychain tool stays allowed: agy reads its own sign-in with it, and agy can't run commands here.)"
  "(deny process-exec (literal \"/bin/launchctl\") (literal \"/usr/bin/open\") (literal \"/usr/bin/osascript\") (literal \"/usr/bin/at\") (literal \"/usr/bin/crontab\") (literal \"/usr/bin/batch\"))"
  "(deny appleevent-send)"
  "(deny mach-lookup (global-name \"com.apple.coreservices.launchservicesd\"))"
  "; Network: HTTPS and localhost only."
  "(deny network-outbound)"
  "(allow network-outbound (remote tcp \"*:443\") (remote ip \"localhost:*\") (remote unix-socket))"
)
profile="$(printf '%s\n' "${profile_lines[@]}")"
if [ "${AGY_CONTAINED_PRINT_PROFILE:-}" = 1 ]; then printf '%s\n' "$profile"; exit 0; fi

export TMPDIR="$tmp/"
cd "$work"
exec /usr/bin/sandbox-exec -p "$profile" "$agy_bin" "$@"
