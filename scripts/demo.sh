#!/usr/bin/env bash
# Shows why history scanning matters: a key is committed, "fixed" in the next commit,
# and is still in the repository.
set -euo pipefail
BIN=${BIN:-target/release/leakscan}
[ -x "$BIN" ] || cargo build --release -q
BIN=$(realpath "$BIN")

D=$(mktemp -d)
trap 'rm -rf "$D"' EXIT
g() { git -C "$D" -c user.name=demo -c user.email=demo@example.invalid -c commit.gpgsign=false "$@"; }

# Build a fake key at runtime so this script itself never contains one.
KEY="AK""IA$(LC_ALL=C tr -dc 'A-Z2-7' </dev/urandom | head -c 16 || true)"
g init -q -b main
mkdir -p "$D/app"
printf 'DEBUG = True\nAWS_ACCESS_KEY_ID = "%s"\n' "$KEY" > "$D/app/settings.py"
g add . && g commit -qm "add settings"
printf 'DEBUG = True\nAWS_ACCESS_KEY_ID = os.environ["AWS_ACCESS_KEY_ID"]\n' > "$D/app/settings.py"
g commit -qam "read key from env"

echo "\$ leakscan dir .        # working tree looks clean"
(cd "$D" && "$BIN" dir .) || true
echo
echo "\$ leakscan git .        # history does not"
(cd "$D" && "$BIN" git .) || true
