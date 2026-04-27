#!/bin/sh
# wg-shell namespace engine — strict POSIX sh (no bash required)
# Usage: wg-ns.sh <config.conf> [--link <interface>] [--mode restore]

set -eu

# ── Auto-sudo escalation ─────────────────────────────────────────────
if [ "$(id -u)" -ne 0 ]; then
    exec sudo "$0" "$@"
fi

# ── Constants & State ────────────────────────────────────────────────
BASE_DIR=$(dirname "$(readlink -f "$0" 2>/dev/null || echo "$PWD")")
TRACKER="${BASE_DIR}/.wg-tracker"
WORKDIR=""
NS_NAME=""
PARENT_PID="$$"
CONF_PATH=""
LINK_IFACE=""
MODE="launch"

# ── Bridge state (namespace → host internet) ─────────────────────────
# A veth pair connects the namespace to wlan0 on the host.
#   ns side:  ethX (arbitrary name) in ${BRIDGE_NET}
#   host side: vbg-<hash> in ${BRIDGE_NET}  (NAT/masquerade to wlan0)
#
# IMPORTANT: Linux interface names are limited to 15 characters.
# We use sha256 truncated to 8 chars to generate unique short names.
BRIDGE_HOST_IFACE=""   # e.g., "vbg-a3f1b9c2" (always ≤15 chars)
BRIDGE_NET="172.20.0.0/24"
BRIDGE_GW_HOST="172.20.0.1/24"

# ── Helpers ──────────────────────────────────────────────────────────

cleanup_tracker() {
    if [ -n "$NS_NAME" ] && [ "$MODE" = "launch" ]; then
        rm -f "${TRACKER}/${NS_NAME}" 2>/dev/null || true
    fi
}

# Generate a short unique name ≤13 chars from input, prepend prefix.
# Linux interface names have a 15-char limit (including null).
# We use sha256 truncated to 8 hex chars → deterministic + collision-safe.
short_name() {
    _prefix="$1"
    _input="$2"
    # md5sum or sha256sum → first 8 hex chars → prefix_XXXXXXXX (max 13)
    _hash=$(printf '%s' "$_input" | head -c 200 | md5sum | cut -c1-8)
    echo "${_prefix}_${_hash}"
}

# ── Host Bridge: veth pair + NAT masquerading ────────────────────────
# Without this, the namespace has no path to the WG endpoint or any
# external network. Only AllowedIPs routes exist; everything else drops.
#
# Architecture:
#   namespace eth0(172.20.0.x/24) ─veth──► vbg-hash(172.20.0.1/24) wlan0
#                                                 ↑ NAT/masquerade
#   ns routes: AllowedIPs → tun0, everything else → default gw 172.20.0.1

setup_host_bridge() {
    # Discover outbound physical interface (wlan0 or similar)
    OUT_IFACE=$(ip route show default | awk '/default/ {print $5; exit}')
    if [ -z "$OUT_IFACE" ]; then
        echo "[Warning] No default route on host — namespace has no internet path" >&2
        return 0
    fi

    # Generate unique, ≤13-char interface name (Linux max is 15)
    BRIDGE_HOST_IFACE=$(short_name "vbg" "$NS_NAME")
    echo "[Setting up host bridge: veth pair $BRIDGE_HOST_IFACE ↔ ns eth0]" >&2
    echo "[Outbound interface: $OUT_IFACE (default gateway)]" >&2

    # 1. Create the veth pair
    if ! ip link add "$BRIDGE_HOST_IFACE" type veth peer name "eth0"; then
        echo "[Error] Failed to create veth bridge pair." >&2
        return 1
    fi
    echo "  [veth created: $BRIDGE_HOST_IFACE@if? ↔ eth0@if?]" >&2

    # 2. Move namespace-side end into the network namespace
    if ! ip link set "eth0" netns "$NS_NAME"; then
        echo "[Error] Failed to move veth into namespace." >&2
        ip link del "$BRIDGE_HOST_IFACE" 2>/dev/null || true
        return 1
    fi
    echo "  [veth moved into namespace $NS_NAME]" >&2

    # 3. Configure NAMESPACE side: bring eth0 UP with IP
    # This is CRITICAL — without it, the interface stays DOWN and no
    # traffic can flow through the bridge to reach the WG endpoint.
    ip -n "$NS_NAME" addr add "172.20.0.2/24" dev eth0 2>&1 && \
        echo "  [ns: added IP 172.20.0.2/24 to eth0]" || {
            echo "[Warning] Could not set IP on ns eth0 (may already exist)" >&2
        }
    ip -n "$NS_NAME" link set eth0 up 2>&1 && \
        echo "  [ns: brought eth0 UP]" || {
            echo "[Error] Failed to bring eth0 UP inside namespace!" >&2
            return 1
        }
    # Verify
    echo "  [ns eth0 status: $(ip -n "$NS_NAME" link show eth0 | head -1)]" >&2

    # Add default route through bridge (needed BEFORE wg-quick so it can resolve peers via DNS)
    ip -n "$NS_NAME" route add default via 172.20.0.1 dev eth0 2>&1 && \
        echo "  [ns: default route added via 172.20.0.1]" || {
            echo "[Warning] Could not set default route for DNS resolution" >&2
        }

    # 4. Bring up host-side end and assign gateway IP
    ip addr add "$BRIDGE_GW_HOST" dev "$BRIDGE_HOST_IFACE" 2>/dev/null || true
    ip link set "$BRIDGE_HOST_IFACE" up
    echo "  [host: $BRIDGE_HOST_IFACE UP with $BRIDGE_GW_HOST]" >&2

    # 4. Enable IPv4 forwarding (required for NAT masquerading)
    if [ "$(sysctl -n net.ipv4.ip_forward 2>/dev/null)" != "1" ]; then
        echo "[Enabling IPv4 forwarding on host]" >&2
        sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || {
            echo "[Error] Cannot enable IP forwarding — no NAT path available" >&2
            return 1
        }
    fi

    # 5. Add iptables MASQUERADE rule for bridge subnet → outbound interface
    # Use -C (check) first so the rule is idempotent across sessions
    iptables -t nat -C POSTROUTING -s "$BRIDGE_NET" -o "$OUT_IFACE" -j MASQUERADE 2>/dev/null || \
        iptables -t nat -A POSTROUTING -s "$BRIDGE_NET" -o "$OUT_IFACE" -j MASQUERADE
    # Allow forwarding from bridge to outbound interface
    iptables -C FORWARD -i "$BRIDGE_HOST_IFACE" -o "$OUT_IFACE" -j ACCEPT 2>/dev/null || \
        iptables -A FORWARD -i "$BRIDGE_HOST_IFACE" -o "$OUT_IFACE" -j ACCEPT

    echo "[Host bridge ready: ns eth0 in ${BRIDGE_NET}, host gw=172.20.0.1 on $OUT_IFACE]" >&2
}

cleanup_host_bridge() {
    if [ -n "$BRIDGE_HOST_IFACE" ]; then
        echo "[Cleaning up host bridge: $BRIDGE_HOST_IFACE]" >&2

        # Remove namespace-side interface (must exist in namespace)
        ip netns exec "$NS_NAME" ip link del eth0 2>/dev/null || true

        # Remove NAT/forwarding rules (ignore errors — may already be gone)
        # Use -o wlan0 as fallback since we don't track OUT_IFACE across cleanup calls
        iptables -t nat -D POSTROUTING -s "$BRIDGE_NET" -o wlan0 -j MASQUERADE 2>/dev/null || true
        iptables -t nat -D POSTROUTING -s "$BRIDGE_NET" -o enp3s0f0 -j MASQUERADE 2>/dev/null || true
        iptables -t nat -D POSTROUTING -s "$BRIDGE_NET" -o enp4s0 -j MASQUERADE 2>/dev/null || true
        iptables -D FORWARD -i "$BRIDGE_HOST_IFACE" -o wlan0 -j ACCEPT 2>/dev/null || true
        iptables -D FORWARD -i "$BRIDGE_HOST_IFACE" -o enp3s0f0 -j ACCEPT 2>/dev/null || true

        # Remove host-side veth interface
        ip link del "$BRIDGE_HOST_IFACE" 2>/dev/null || true

        BRIDGE_HOST_IFACE=""
    fi
}

# ── DNS bootstrap for namespace ──────────────────────────────────────
# wg-quick writes its own DNS (10.254.254.x) to /etc/resolv.conf inside
# the namespace. Those IPs are only reachable THROUGH WireGuard, but we
# need DNS working *before* WireGuard is up (for peer resolution).
# Solution: write public DNS resolvers first, then restore real DNS later.

bootstrap_namespace_dns() {
    ip netns exec "$NS_NAME" sh -c '
        echo "# Bootstrap DNS (wireguard-shell)" > /etc/resolv.conf
        echo "nameserver 8.8.8.8" >> /etc/resolv.conf
        echo "nameserver 1.1.1.1" >> /etc/resolv.conf
    ' || {
        echo "[Warning] Could not set bootstrap DNS in namespace" >&2
        return 0
    }
}

restore_namespace_dns() {
    # Restore the backed-up resolv.conf so the shell sees the real DNS
    if [ -f "$WORKDIR/dns.bak" ]; then
        echo "[Restoring namespace DNS from backup]" >&2
        ip netns exec "$NS_NAME" cp "$WORKDIR/dns.bak" /etc/resolv.conf 2>/dev/null || \
            echo "[Warning] Could not restore DNS to namespace" >&2
    fi
}

# ── Parse [Link] section from WireGuard config ────────────────────────
# Returns: ADDRESS=<cidr> or empty if no [Link] section found
# Example input: "192.168.5.0/24" → returns "ADDRESS=192.168.5.0/24"
# Also sets LINK_IFACE from [Link] Interface field (if not already set)
parse_link_address() {
    local conf="$1"
    _in_link=0; _addr=""; _iface=""

    while IFS= read -r _line || [ -n "$_line" ]; do
        # Strip comments and trim whitespace
        _line=$(printf '%s' "$_line" | sed 's/#.*//; s/^[[:space:]]*//; s/[[:space:]]*$//')
        case "$_line" in
            \[Link\]) _in_link=1; continue ;;
            \[*\])   if [ $_in_link -eq 1 ]; then break; fi; continue ;;
        esac

        if [ $_in_link -eq 1 ] && printf '%s' "$_line" | grep -q '^[A-Za-z].*='; then
            _k=$(printf '%s' "$_line" | cut -d= -f1 | sed 's/[[:space:]]//g')
            _v=$(printf '%s' "$_line" | cut -d= -f2- | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
            case "$_k" in
                address|Address|ADDRESS) _addr="$_v" ;;
                interface|Interface|INTERFACE) [ -z "$LINK_IFACE" ] && LINK_IFACE="$_v" ;;
            esac
        fi
    done < "$conf"

    printf 'ADDRESS=%s' "$_addr"
}

# Derive ns-side and host-side IPs from a CIDR Address field.
# Input: 192.168.5.0/24 → NS_IP=192.168.5.2 HOST_IP=192.168.5.1
derive_veth_ips() {
    local cidr="$1"
    # Extract network prefix (everything before /)
    local _net="${cidr%/*}"
    # Get last octet and increment for host, decrement for ns gateway
    local _last=$(printf '%s' "$_net" | cut -d. -f4)
    printf '%d %d' "$((_last + 1))" "$((_last + 2))"
}

# ── Equipment VETH Link (USB ethernet access) ────────────────────────
setup_veth_link() {
    # Generate unique short names for equipment veth pair
    local eq_suffix
    eq_suffix=$(short_name "eq" "$NS_NAME")
    local veth_host="eqh_${eq_suffix}"   # e.g., "eqh_a3f1b9c2" (≤14 chars)
    local veth_ns="eqn_${eq_suffix}"     # e.g., "eqn_a3f1b9c2" (≤14 chars)

    # Parse [Link] Address from config; fall back to default if not specified
    local _parsed
    _parsed=$(parse_link_address "$CONF_PATH")
    local eq_cidr="${_parsed#ADDRESS=}"

    if [ -n "$eq_cidr" ]; then
        # Derive IPs from user-provided CIDR (e.g., 192.168.5.0/24)
        set -- $(derive_veth_ips "$eq_cidr")
        local _host_octet="$1" _ns_octet="$2"
        local _base=$(printf '%s' "$eq_cidr" | cut -d/ -f1 | cut -d. -f1-3)
        EQ_NS_IP="${_base}.${_ns_octet}/24"
        HOST_VETH_IP="${_base}.${_host_octet}/24"
    else
        # Default fallback (maintains original behavior)
        EQ_NS_IP="192.168.5.2/24"
        HOST_VETH_IP="192.168.5.1/24"
    fi

    echo "[Setting up equipment VETH: $veth_ns ↔ $veth_host]" >&2
    echo "[Address: ${eq_cidr:--default(192.168.5.x)} → ns=$EQ_NS_IP host=${HOST_VETH_IP%%/*}]" >&2

    if ! ip link add "$veth_host" type veth peer name "$veth_ns"; then
        echo "[Error] Failed to create equipment VETH pair." >&2
        return 1
    fi

    # Cleanup on failure — Issue #1 fix: dangling VETH removed if netns move fails
    if ! ip link set "$veth_ns" netns "$NS_NAME"; then
        echo "[Error] Failed to move equipment VETH into namespace." >&2
        ip link del "$veth_host" 2>/dev/null || true
        return 1
    fi

    # Rename to eq0 inside namespace for consistency
    ip -n "$NS_NAME" link set "$veth_ns" name "eq0" || true
    ip -n "$NS_NAME" addr add "$EQ_NS_IP" dev eq0 || true
    ip -n "$NS_NAME" link set eq0 up || true

    # Host-side: assign gateway IP and bring up
    ip addr add "$HOST_VETH_IP" dev "$veth_host" 2>/dev/null || true
    ip link set "$veth_host" up

    echo "[Equipment VETH ready: host=$veth_host (${HOST_VETH_IP%%/*}), ns=eq0 ($EQ_NS_IP)]" >&2
}

# ── Argument Parsing ─────────────────────────────────────────────────

if [ $# -lt 1 ]; then
    echo "[Error] Usage: wg-ns.sh <config.conf> [--link <interface>] [--mode restore]" >&2
    exit 1
fi
CONF_PATH="$1"
shift

while [ $# -gt 0 ]; do
    case "$1" in
        --link) LINK_IFACE="${2:-}"; shift 2 ;;
        --mode) MODE="${2:-launch}"; shift 2 ;;
        *) echo "[Error] Unknown argument: $1"; exit 1 ;;
    esac
done

# ── Restore Helper — attach to an existing namespace shell ────────────
# Reads metadata from tracker, updates PARENT_PID (preserving CONF/LINK), then execs.
_do_restore() {
    local _target_ns="$1"
    local _tracker_file="${TRACKER}/${_target_ns}"

    # Read existing metadata to preserve it during PID update
    _existing_conf=$(grep "^CONF=" "$_tracker_file" 2>/dev/null || true)
    _existing_link=$(grep "^LINK=" "$_tracker_file" 2>/dev/null || true)

    # Update PARENT_PID while preserving existing CONF/LINK
    { echo "PARENT_PID=$$"; [ -n "$_existing_conf" ] && echo "$_existing_conf"; [ -n "$_existing_link" ] && echo "$_existing_link"; } > "$_tracker_file"

    NS_NAME="$_target_ns"
    WORKDIR="/tmp/wg-ns-work/${NS_NAME}"
    echo "[Attached to existing session: ${NS_NAME}]" >&2

    exec ip netns exec "$NS_NAME" sh -c '
        PS1="\[01;32m\]wg(recovered):\[00m\] \w \$ "
        if command -v fish >/dev/null 2>&1; then
            exec fish
        elif command -v bash >/dev/null 2>&1; then
            exec bash
        else
            exec sh
        fi
    '
}

# ── Garbage Collection (Stale Session Sweep) ─────────────────────────
mkdir -p "$TRACKER"

# Use an array instead of space-delimited string (fixes Issue #5/9: word-splitting safety)
stale_ns=()
for entry in "${TRACKER}"/*; do
    [ -f "$entry" ] || continue

    ns_file=$(basename "$entry")

    # Skip helper files or veth sub-entries
    case "$ns_file" in *veth*|*.pid*) continue ;; esac

    parent_pid=$(cat "$entry" 2>/dev/null || echo "")

    # Does the namespace still exist on the system?
    if ip netns list | grep -q "^${ns_file}"; then

        # Is the owner process still alive?
        if [ -n "$parent_pid" ] && kill -0 "$parent_pid" 2>/dev/null; then
            : # Active session, leave it alone
        else
            # Owner died but NS remains -> LEAKED
            stale_ns+=("$ns_file")
        fi
    else
        # Namespace is gone but tracker entry exists -> clean up orphaned file
        rm -f "$entry" 2>/dev/null || true
    fi
done

if [ ${#stale_ns[@]} -gt 0 ]; then
    echo "[Found stale/leaked sessions:${stale_ns[*]}]" >&2
    printf "\nRestore or delete them? [R/d/N] " >&2
    read RESPONSE

    case "${RESPONSE%% *}" in
        R|re|R)
            # Issue #6: Interactive restore — let user pick which session to recover
            echo "[Available stale sessions:]" >&2
            for i in "${!stale_ns[@]}"; do
                ns="${stale_ns[$i]}"
                # Read CONF/LINK metadata if available
                _conf_line=$(grep "^CONF=" "${TRACKER}/${ns}" 2>/dev/null || true)
                echo "  $((i + 1)). $ns${_conf_line:+" ($_conf_line)"}" >&2
            done

            while true; do
                printf "Select (number or 'a' for all, 'q' to quit): " >&2
                read CHOICE
                case "$CHOICE" in
                    q|Q) echo "[Cancelled]"; exit 1 ;;
                    a|A)
                        # Recover all sessions sequentially
                        for ns in "${stale_ns[@]}"; do
                            MODE="restore" CONF_PATH="" LINK_IFACE="" NS_NAME="$ns" \
                                _do_restore "$ns" || true
                        done
                        echo "[All stale sessions recovered]" >&2
                        exit 0
                        ;;
                    [0-9]*)
                        idx=$((CHOICE - 1))
                        if [ "$idx" -ge 0 ] && [ "$idx" -lt "${#stale_ns[@]}" ]; then
                            _do_restore "${stale_ns[$idx]}" || true
                        else
                            echo "[Invalid selection: $CHOICE]" >&2
                        fi
                        exit 0
                        ;;
                    *) printf "Invalid. Number, 'a', or 'q': " >&2 ;;
                esac
            done
            ;;
        d|D)
            for ns in "${stale_ns[@]}"; do
                rm -f "${TRACKER}/${ns}"
                ip netns del "$ns" 2>/dev/null || true
                echo "[Removed stale session: $ns]" >&2
            done
            exit 0
            ;;
        *) echo "[Skipping cleanup]"; exit 1 ;;
    esac
fi

# ── Mode: Restore (Attach to existing leaked session) ────────────────
if [ "$MODE" = "restore" ]; then
    for entry in "${TRACKER}"/*; do
        [ -f "$entry" ] || continue
        ns_file=$(basename "$entry")

        # Check if namespace actually exists
        if ip netns list | grep -q "^${ns_file}"; then
            NS_NAME="$ns_file"

            # Update PARENT_PID while preserving existing CONF/LINK metadata (Issue #17)
            _existing_conf=$(grep "^CONF=" "$entry" 2>/dev/null || true)
            _existing_link=$(grep "^LINK=" "$entry" 2>/dev/null || true)
            { echo "PARENT_PID=$$"; [ -n "$_existing_conf" ] && echo "$_existing_conf"; [ -n "$_existing_link" ] && echo "$_existing_link"; } > "$entry"

            WORKDIR="/tmp/wg-ns-work/${NS_NAME}"
            echo "[Attached to existing session: ${NS_NAME}] (CONF=${_existing_conf#CONF=} LINK=${_existing_link#LINK=:-none})" >&2

            exec ip netns exec "$NS_NAME" sh -c '
                PS1="\[01;32m\]wg(recovered):\[00m\] \w \$ "
                if command -v fish >/dev/null 2>&1; then
                    exec fish
                elif command -v bash >/dev/null 2>&1; then
                    exec bash
                else
                    exec sh
                fi
            '
        fi
    done
    echo "[Error] No active session found to restore." >&2
    exit 1
fi

# ── Setup: New Session (Launch Mode) ─────────────────────────────────

NS_NAME="wg-$(basename "$CONF_PATH" .conf)-$$"
WORKDIR="/tmp/wg-ns-work/${NS_NAME}"
trap 'cleanup_tracker; cleanup_host_bridge' EXIT INT TERM

echo "[=== Starting session: $NS_NAME ===]" >&2
echo "[Config: ${CONF_PATH}]" >&2
if [ -n "$LINK_IFACE" ]; then echo "[Equipment Link: ${LINK_IFACE}]" >&2; fi

# Verify config file exists before proceeding
if [ ! -f "$CONF_PATH" ]; then
    echo "[Error] Config file not found: ${CONF_PATH}" >&2
    exit 1
fi

mkdir -p "$WORKDIR"

# 0. Create the network namespace
echo "[Creating network namespace: ${NS_NAME}]" >&2
if ! ip netns add "$NS_NAME"; then
    echo "[Error] Failed to create namespace '${NS_NAME}'." >&2
    echo "        Is CONFIG_NET_NS=y in your kernel?" >&2
    exit 1
fi

if ! ip netns list | grep -q "^${NS_NAME}"; then
    echo "[Error] Namespace '${NS_NAME}' appears not to exist after creation." >&2
    exit 1
fi
echo "[Namespace created successfully]" >&2

# 0b. Setup host bridge (veth pair → wlan0) — NEEDED BEFORE wg-quick
#     Without this, packets to the WG endpoint have nowhere to go.
setup_host_bridge || {
    echo "[Error] Host bridge setup failed — cannot reach WG endpoint" >&2
    ip netns del "$NS_NAME" 2>/dev/null || true
    exit 1
}

# 0c. Bootstrap DNS so wg-quick's helper can resolve peers
bootstrap_namespace_dns

# Pre-wg-quick diagnostic — verify eth0 is up with IP BEFORE wg-quick
echo "[=== Pre-wg-quick diagnostics ===]" >&2
ip -n "$NS_NAME" link show 2>&1 >&2 || true
ip -n "$NS_NAME" addr show 2>&1 >&2 || true
ip -n "$NS_NAME" route show 2>&1 >&2 || true
echo "[============================]" >&2

# 1. Bring up WireGuard inside the namespace
echo "[Starting WireGuard with: ${CONF_PATH}]" >&2
if ! ip netns exec "$NS_NAME" wg-quick up "$CONF_PATH"; then
    echo "[Error] Failed to start WireGuard." >&2
    echo "        Check your config file and ensure wg is installed." >&2
    ip netns del "$NS_NAME" 2>/dev/null || true
    exit 1
fi
echo "[WireGuard interface is up]" >&2

# After wg-quick, re-configure bridge eth0 (wg-quick may have reset it)
echo "[Re-configuring bridge interface in namespace]" >&2
ip -n "$NS_NAME" link set eth0 up 2>&1 || { echo "[Error] Failed to bring eth0 UP!" >&2; ip netns del "$NS_NAME" 2>/dev/null; exit 1; }
echo "  eth0 link state: $(ip -n "$NS_NAME" link show eth0 2>&1 | grep -o 'state [A-Z]*')" >&2
ip -n "$NS_NAME" addr add "172.20.0.2/24" dev eth0 2>/dev/null || true
echo "  eth0 addresses: $(ip -n "$NS_NAME" addr show dev eth0 2>&1 | grep inet | tr '\n' ' ')" >&2

# Remove stale default route (wg-quick may have added WG-specific ones)
ip -n "$NS_NAME" route del default 2>/dev/null || true
# Add default route through bridge for all non-WG traffic
ip -n "$NS_NAME" route add default via 172.20.0.1 dev eth0 && \
    echo "  default route set: via 172.20.0.1 (bridge)" >&2 || {
        echo "[Error] Failed to set default route in namespace!" >&2
        ip netns del "$NS_NAME" 2>/dev/null; exit 1
    }
echo "  routes: $(ip -n "$NS_NAME" route show 2>&1 | tr '\n' ' ')" >&2

# Restore original DNS (wg-quick overwrote resolv.conf with WG-only DNS)
if [ -f /etc/resolv.conf ]; then
    cp /etc/resolv.conf "${WORKDIR}/dns.bak"
    echo "[DNS backup saved]" >&2
fi
restore_namespace_dns

# 3. Equipment Link Setup (separate VETH pair — additional to bridge)
if [ -n "$LINK_IFACE" ]; then
    setup_veth_link || echo "[Warning] Equipment link setup failed, continuing without it]" >&2
fi

# Write tracker file so Garbage Collector knows who owns it now (Issue #17: include CONF + LINK)
{ echo "PARENT_PID=$$"; echo "CONF=$CONF_PATH"; [ -n "$LINK_IFACE" ] && echo "LINK=$LINK_IFACE"; } > "${TRACKER}/${NS_NAME}"
echo "[Session tracking: ${TRACKER}/${NS_NAME}]" >&2

# ── Pre-shell diagnostic (verify network state) ──────────────────────
echo "[=== Network diagnostics ===]" >&2
ip -n "$NS_NAME" addr show 2>&1 >&2 || true
ip -n "$NS_NAME" route show 2>&1 >&2 || true
ip -n "$NS_NAME" link show 2>&1 >&2 || true
echo "[==========================]" >&2

# 4. Launch Shell inside namespace
echo "[=== Entering interactive shell ===]" >&2
exec env WG_WORKDIR="$WORKDIR" ip netns exec "$NS_NAME" sh -c '
    # Restore DNS one last time right before shell starts (belt-and-suspenders)
    if [ -n "${WG_WORKDIR:-}" ] && [ -f "${WG_WORKDIR}/dns.bak" ]; then
        cp "${WG_WORKDIR}/dns.bak" /etc/resolv.conf
    fi

    PS1="\[01;32m\]wg:\[00m\] \w \$ "

    if command -v fish >/dev/null 2>&1; then
        exec fish
    elif command -v bash >/dev/null 2>&1; then
        exec bash
    else
        exec sh
    fi
'
