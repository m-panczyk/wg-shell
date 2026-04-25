#!/bin/sh
# wg-shell namespace engine — strict POSIX sh (no bash required)
# Usage: wg-ns.sh <config.conf> [--link <interface>] [--mode restore]

set -eu

# ── Auto-sudo escalation ─────────────────────────────────────────────
# If not root, re-execute this script under sudo with the same arguments.
# This eliminates "Permission denied" errors and means you don't need
# to prefix the launcher command with sudo.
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

# ── Helper Functions ─────────────────────────────────────────────────

cleanup_tracker() {
    # Remove our tracking entry on normal exits.
    # On crashes, we intentionally leave it so the Garbage Collector can find it next run.
    if [ -n "$NS_NAME" ] && [ "$MODE" = "launch" ]; then
        rm -f "${TRACKER}/${NS_NAME}" 2>/dev/null || true
    fi
}

setup_veth_link() {
    # Creates a virtual cable between host and namespace for equipment access.
    # Keeps the physical USB-ethernet interface on the host completely untouched.
    
    local veth_ns="veth-ns-${NS_NAME}"
    local veth_host="veth-host-${NS_NAME}"
    local EQ_NS_IP="192.168.5.2/24"  # Namespace-side IP for equipment link
    
    echo "[Setting up VETH pair: $veth_ns <-> $veth_host]" >&2
    
    if ! ip link add "$veth_host" type veth peer name "$veth_ns"; then
        echo "[Error] Failed to create VETH pair." >&2
        return 1
    fi
    
    # Move namespace side into our network namespace and rename it to 'eq0'
    if ! ip link set "$veth_ns" netns "$NS_NAME"; then
        echo "[Error] Failed to move VETH into namespace." >&2
        return 1
    fi
    
    ip -n "$NS_NAME" link set "$veth_ns" name "eq0" || true
    ip -n "$NS_NAME" addr add "$EQ_NS_IP" dev eq0 || true
    ip -n "$NS_NAME" link set eq0 up || true
    
    # Host side: assign an IP in the equipment subnet to reach the namespace
    local HOST_VETH_IP="192.168.5.1/24"
    ip addr add "$HOST_VETH_IP" dev "$veth_host" 2>/dev/null || true
    ip link set "$veth_host" up
    
    # Inside the namespace: direct L2 route to equipment subnet (no gateway needed)
    ip netns exec "$NS_NAME" ip route add 192.168.5.0/24 dev eq0 2>/dev/null || true
    
    echo "[VETH link ready: host=$veth_host (192.168.5.1), ns=eq0 (192.168.5.2)]" >&2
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

# ── Garbage Collection (Stale Session Sweep) ─────────────────────────
mkdir -p "$TRACKER"

stale_sessions=""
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
            stale_sessions="${stale_sessions} ${ns_file}"
        fi
    else
        # Namespace is gone but tracker entry exists -> clean up orphaned file
        rm -f "$entry" 2>/dev/null || true
    fi
done

if [ -n "$stale_sessions" ]; then
    echo "[Found stale/leaked sessions:${stale_sessions}]" >&2
    printf "\nRestore or delete them? [R/d/N] " >&2
    read RESPONSE
    
    case "${RESPONSE%% *}" in # Take first word only
        R|re|R) MODE="restore"; CONF_PATH="${CONF_PATH:-user01}" ;;
        d|D) 
            for ns in ${stale_sessions}; do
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
            
            # Update tracker with current PID to claim ownership
            echo "PARENT_PID=$$" > "${TRACKER}/${NS_NAME}"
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
        fi
    done
    echo "[Error] No active session found to restore." >&2
    exit 1
fi

# ── Setup: New Session (Launch Mode) ─────────────────────────────────

NS_NAME="wg-$(basename "$CONF_PATH" .conf)-$$"
WORKDIR="/tmp/wg-ns-work/${NS_NAME}"
trap cleanup_tracker EXIT INT TERM

echo "[=== Starting session: $NS_NAME ===]" >&2
echo "[Config: ${CONF_PATH}]" >&2
if [ -n "$LINK_IFACE" ]; then echo "[Equipment Link: ${LINK_IFACE}]" >&2; fi

# Verify config file exists before proceeding
if [ ! -f "$CONF_PATH" ]; then
    echo "[Error] Config file not found: ${CONF_PATH}" >&2
    exit 1
fi

mkdir -p "$WORKDIR"

# Save host DNS before wg-quick clobbers it
if [ -f /etc/resolv.conf ]; then
    cp /etc/resolv.conf "${WORKDIR}/dns.bak"
    echo "[DNS backup saved]" >&2
else
    echo "[Warning] No /etc/resolv.conf found, skipping DNS backup" >&2
fi

# 1. Create the namespace
echo "[Creating network namespace: ${NS_NAME}]" >&2
if ! ip netns add "$NS_NAME"; then
    echo "[Error] Failed to create namespace '${NS_NAME}'." >&2
    echo "        Is CONFIG_NET_NS=y in your kernel?" >&2
    exit 1
fi

# Verify the namespace was created
if ! ip netns list | grep -q "^${NS_NAME}"; then
    echo "[Error] Namespace '${NS_NAME}' appears not to exist after creation." >&2
    exit 1
fi
echo "[Namespace created successfully]" >&2

# 2. Bring up WireGuard inside the namespace
echo "[Starting WireGuard with: ${CONF_PATH}]" >&2
if ! ip netns exec "$NS_NAME" wg-quick up "$CONF_PATH"; then
    echo "[Error] Failed to start WireGuard." >&2
    echo "        Check your config file and ensure wg is installed." >&2
    # Clean up the namespace on failure
    ip netns del "$NS_NAME" 2>/dev/null || true
    exit 1
fi
echo "[WireGuard interface is up]" >&2

# 3. Restore DNS (wg-quick replaces it with its own peers)
if [ -f "${WORKDIR}/dns.bak" ]; then
    echo "[Restoring host DNS to namespace]" >&2
    ip netns exec "$NS_NAME" cp "${WORKDIR}/dns.bak" /etc/resolv.conf 2>/dev/null || \
        echo "[Warning] Could not restore DNS (namespace resolv.conf may be read-only)" >&2
fi

# 4. Equipment Link Setup (VETH pair)
if [ -n "$LINK_IFACE" ]; then
    setup_veth_link || echo "[Warning] Equipment link setup failed, continuing without it]" >&2
fi

# Write tracker file so Garbage Collector knows who owns it now
echo "PARENT_PID=$$" > "${TRACKER}/${NS_NAME}"
echo "[Session tracking: ${TRACKER}/${NS_NAME}]" >&2

# 5. Launch Shell inside namespace
echo "[=== Entering interactive shell ===]" >&2
exec env WG_WORKDIR="$WORKDIR" ip netns exec "$NS_NAME" sh -c '
    # Restore DNS one last time right before shell starts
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
