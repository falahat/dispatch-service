#!/usr/bin/env bash
# The drain check before a worker update; this fixture starts no services or containers.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
temporary=$(mktemp -d)
trap 'rm -rf -- "$temporary"' EXIT
export HOME=$temporary/home
mkdir -p "$HOME" "$temporary/bin"
export PATH=$temporary/bin:$PATH
# A unit named in $HOME/missing has no unit file; stopping it fails as systemd does.
cat >"$temporary/bin/systemctl" <<'SH'
#!/bin/sh
test "$1" = --user || exit 91
case "$2" in
  show)
    case "$4" in
      --property=LoadState)
        if grep -qx "$3" "$HOME/missing" 2>/dev/null; then echo not-found; else echo loaded; fi;;
      --property=ActiveState,Result)
        if test -e "$HOME/$3.active"; then echo ActiveState=active; else echo ActiveState=inactive; fi
        echo Result=success;;
      *) exit 92;;
    esac;;
  stop)
    grep -qx "$3" "$HOME/missing" 2>/dev/null && exit 5
    echo "$3" >>"$HOME/stopped";;
  *) exit 91;;
esac
SH
chmod 700 "$temporary/bin/systemctl"
profile=$HOME/.config/plane-runners/first
mkdir -p "$profile/cred"
chmod 700 "$HOME/.config/plane-runners" "$profile" "$profile/cred"
printf '{"NAME": "first", "MODE": "http", "COUNT": "1", "SMOKESCREEN_IMAGE": "sha256:%064d"}\n' 1 \
  >"$profile/profile.json"
printf '{"pubkey_hex": "%064d", "biscuit": "b", "seed_b64": "s"}\n' 2 >"$profile/cred/runner.json"
chmod 600 "$profile/profile.json" "$profile/cred/runner.json"
settle() { python3 -I "$here/worker.py" first settle; }

# Drained and installed: compute and the egress guard are stopped before the update.
settle >/dev/null
test "$(cat "$HOME/stopped")" = "$(printf 'first-compute.service\nfirst-smokescreen.service')"

# Its unit files removed: nothing is left to stop, so the drain check passes.
rm -f "$HOME/stopped"
printf '%s\n' first-runner.service first-compute.service first-smokescreen.service >"$HOME/missing"
settle >/dev/null
test ! -e "$HOME/stopped"

# A runner still running has not drained: refused before anything is stopped.
rm -f "$HOME/missing"
touch "$HOME/first-runner.service.active"
if settle 2>"$temporary/refusal"; then
  echo "an undrained runner was settled" >&2
  exit 1
fi
grep -q 'did not drain cleanly' "$temporary/refusal"
test ! -e "$HOME/stopped"
echo "worker drain check: green"
