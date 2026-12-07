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
TMP=$(mktemp -d "$ROOT/target/namae-netns-seed.XXXXXX")
N1="namae-seed-$$-1"
N2="namae-seed-$$-2"
PIDS=()

cleanup() {
    for pid in "${PIDS[@]:-}"; do
        kill "$pid" 2>/dev/null || true
    done
    wait 2>/dev/null || true
    for ns in "$N1" "$N2"; do
        ip netns del "$ns" 2>/dev/null || true
    done
    rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

fail() {
    echo "FAIL: $*" >&2
    for ns in 1 2; do
        echo "--- n$ns log ---" >&2
        cat "$TMP/n$ns.log" 2>/dev/null >&2 || true
    done
    exit 1
}

[ -x "$BIN" ] || fail "missing $BIN; run cargo build first"

for ns in "$N1" "$N2"; do
    ip netns add "$ns"
done

ip link add veth1 type veth peer name veth2
ip link set veth1 netns "$N1"
ip link set veth2 netns "$N2"

ip -n "$N1" addr add 10.200.0.1/24 dev veth1
ip -n "$N2" addr add 10.200.0.2/24 dev veth2

for ns in "$N1" "$N2"; do
    ip -n "$ns" link set lo up
done
ip -n "$N1" link set veth1 up
ip -n "$N2" link set veth2 up

# Only n1 knows n2: once through a bird route, once as a manual seed.
ip -n "$N1" route add 10.200.0.2/32 proto bird dev veth1

write_config() {
    local path=$1 id=$2 seeds=$3
    mkdir -p "$path.d"
    cat > "$path" <<CONFIG
zone = "namae."
dns_listen = ["127.0.0.1:15353"]
port = 17654
secret = "netns-seed"
proto = "bird"
id = $id
seeds = [$seeds]
announce_interval = "1s"
origin_timeout = "10s"
CONFIG
}

write_config "$TMP/n1.toml" 1 '"10.200.0.2:17654"'
write_config "$TMP/n2.toml" 2 ''

start_node() {
    local ns=$1 cfg=$2 sock=$3 log=$4
    ip netns exec "$ns" "$BIN" daemon \
        --config "$cfg" --config-dir "$cfg.d" --ctl-path "$sock" \
        >"$log" 2>&1 &
    PIDS+=("$!")
}

start_node "$N1" "$TMP/n1.toml" "$TMP/n1.sock" "$TMP/n1.log"
start_node "$N2" "$TMP/n2.toml" "$TMP/n2.sock" "$TMP/n2.log"

for ns in 1 2; do
    for _ in $(seq 1 50); do
        [ -S "$TMP/n$ns.sock" ] && break
        sleep 0.1
    done
    [ -S "$TMP/n$ns.sock" ] || fail "node n$ns did not start"
done

peer_count() {
    "$BIN" ctl --socket "$TMP/n1.sock" peers 2>/dev/null \
        | grep -c '"addr": "10.200.0.2:17654"' || true
}

# n1 reaches n2 via the route and the seed.
for _ in $(seq 1 50); do
    [ "$(peer_count)" = "1" ] && break
    sleep 0.2
done
[ "$(peer_count)" = "1" ] || fail "n1 did not connect to its seed"

# Dropping the seed must not drop the peer while the route still discovers it.
write_config "$TMP/n1.toml" 1 ''
if ! "$BIN" ctl --socket "$TMP/n1.sock" reload >/dev/null 2>&1; then
    fail "reload failed"
fi
for _ in $(seq 1 25); do
    [ "$(peer_count)" = "1" ] || fail "n1 dropped n2 after seed removal while the route remained"
    sleep 0.2
done

# Restore the seed so both sources are present again.
write_config "$TMP/n1.toml" 1 '"10.200.0.2:17654"'
if ! "$BIN" ctl --socket "$TMP/n1.sock" reload >/dev/null 2>&1; then
    fail "reload failed"
fi
sleep 0.5

# Dropping the route must not drop the peer while it is still seeded.
ip -n "$N1" route del 10.200.0.2/32 proto bird
for _ in $(seq 1 25); do
    [ "$(peer_count)" = "1" ] || fail "n1 dropped n2 after route removal while still seeded"
    sleep 0.2
done

# With neither source left, removing the seed disconnects the peer.
write_config "$TMP/n1.toml" 1 ''
if ! "$BIN" ctl --socket "$TMP/n1.sock" reload >/dev/null 2>&1; then
    fail "reload failed"
fi
for _ in $(seq 1 50); do
    [ "$(peer_count)" = "0" ] && break
    sleep 0.2
done
[ "$(peer_count)" = "0" ] || fail "n1 did not drop n2 after seed removal"

echo "PASS: netns seed (seed removal keeps route, route removal keeps seed, both off disconnects)"
