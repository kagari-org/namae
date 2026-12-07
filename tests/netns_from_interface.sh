#!/usr/bin/env bash
set -euo pipefail

if [ "${NAMAE_NETNS_INNER:-0}" != "1" ]; then
    exec env NAMAE_NETNS_INNER=1 unshare -Urnm bash -c '
        set -e
        ipdir=$(dirname "$(readlink -f "$(command -v ip)")")
        resolv=$(mktemp /tmp/namae-resolv.XXXXXX)
        printf "nameserver 127.0.0.1\n" > "$resolv"
        mount --bind "$resolv" /etc/resolv.conf
        rm -f "$resolv"
        mount -t tmpfs tmpfs /run
        mkdir -p /run/netns
        PATH="$ipdir:$PATH"
        export PATH
        exec "$@"
    ' _ "$0" "$@"
fi

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${NAMAE_BIN:-$ROOT/target/debug/namae}
DIG=${DIG:-$(command -v dig || true)}
TMP=$(mktemp -d "$ROOT/target/namae-netns-from-interface.XXXXXX")
PIDS=()

cleanup() {
    for pid in "${PIDS[@]:-}"; do
        kill "$pid" 2>/dev/null || true
    done
    wait 2>/dev/null || true
    rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

fail() {
    echo "FAIL: $*" >&2
    cat "$TMP/namae.log" 2>/dev/null >&2 || true
    exit 1
}

[ -x "$BIN" ] || fail "missing $BIN; run cargo build first"
[ -n "$DIG" ] || fail "missing dig; set DIG=/path/to/dig"

ip link set lo up
ip link add veth1 type veth peer name veth2
ip link set veth1 up
ip link set veth2 up
ip addr add 10.200.0.1/24 dev veth1
ip addr add 10.200.0.2/24 dev veth2
# The same address on two interfaces must be published once.
ip addr add 10.200.0.9/32 dev veth1
ip addr add 10.200.0.9/32 dev veth2

mkdir -p "$TMP/namae.d"
cat > "$TMP/namae.toml" <<CONFIG
zone = "namae."
dns_listen = ["127.0.0.1:15353"]
port = 17654
secret = "netns-from-interface"

[[records]]
name = "a.namae."
type = "A"
from_interface = "veth*"

[[records]]
name = "b.namae."
type = "A"
from_interface = "re:^veth[0-9]+$"
CONFIG

"$BIN" daemon \
    --config "$TMP/namae.toml" --config-dir "$TMP/namae.d" --ctl-path "$TMP/ctl.sock" \
    >"$TMP/namae.log" 2>&1 &
PIDS+=("$!")

for _ in $(seq 1 50); do
    [ -S "$TMP/ctl.sock" ] && break
    sleep 0.1
done
[ -S "$TMP/ctl.sock" ] || fail "daemon did not start"

answers() {
    "$DIG" @127.0.0.1 -p 15353 +short +time=1 +tries=1 "$1" A 2>/dev/null | sort
}

wait_for_answers() {
    local name=$1 expected=$2
    for _ in $(seq 1 60); do
        [ "$(answers "$name")" = "$expected" ] && return 0
        sleep 0.2
    done
    fail "$name answers were '$(answers "$name")', expected '$expected'"
}

expected=$(printf '%s\n' 10.200.0.1 10.200.0.2 10.200.0.9 | sort)
wait_for_answers "a.namae." "$expected"
wait_for_answers "b.namae." "$expected"

echo "PASS: netns from_interface (glob and regex match interfaces, duplicate addresses dedup)"
