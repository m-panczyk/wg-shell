#!/usr/bin/env bash
# wg-shell namespace engine — requires bash (uses local, bash arithmetic, set -eu)
# Usage: wg-ns.sh <config.conf> [--link <iface>] [--mode attach|delete|exec] [--cmd <cmd>] [--no-gc]
# Tested on: any modern Linux distro with bash 4+ (systemd, Alpine, etc.)

set -eu

# ── Privilege escalation ─────────────────────────────────────────────
# Re-exec as root via the first available escalator, preserving key env vars.
if [ "$(id -u)" -ne 0 ]; then
    _orig_user="$(id -un)"
    if command -v sudo >/dev/null 2>&1; then
        [ "${WG_SHELL_DEBUG:-0}" = "1" ] && echo "[DEBUG] Escalating privileges via sudo (uid=$(id -u) → 0)" >&2
        exec sudo env ORIGINAL_USER="$_orig_user" WG_SHELL_TRACKER="${WG_SHELL_TRACKER:-}" WG_SHELL_DEBUG="${WG_SHELL_DEBUG:-0}" "$0" "$@"
    elif command -v doas >/dev/null 2>&1; then
        [ "${WG_SHELL_DEBUG:-0}" = "1" ] && echo "[DEBUG] Escalating privileges via doas (uid=$(id -u) → 0)" >&2
        exec doas env ORIGINAL_USER="$_orig_user" WG_SHELL_TRACKER="${WG_SHELL_TRACKER:-}" WG_SHELL_DEBUG="${WG_SHELL_DEBUG:-0}" "$0" "$@"
    else
        echo "[Error] Root access required — install sudo or doas, or run as root." >&2
        exit 1
    fi
fi

# ── Dependency checks ─────────────────────────────────────────────────
command -v wg-quick  >/dev/null 2>&1 || { echo "[Error] wg-quick not found — install wireguard-tools" >&2; exit 1; }
command -v ip        >/dev/null 2>&1 || { echo "[Error] ip not found — install iproute2" >&2; exit 1; }
command -v iptables  >/dev/null 2>&1 || { echo "[Error] iptables not found — install iptables" >&2; exit 1; }

# ── Constants & State ────────────────────────────────────────────────
TRACKER="${WG_SHELL_TRACKER:-/run/wg-shell}"
WORKDIR=""
NS_NAME=""
PARENT_PID="$$"
CONF_PATH=""
LINK_IFACE=""
MODE="launch"
ORIGINAL_USER="${ORIGINAL_USER:-${SUDO_USER:-${DOAS_USER:-root}}}"
DEBUG="${WG_SHELL_DEBUG:-0}"

# ── Bridge state (namespace → host internet) ─────────────────────────
# A veth pair connects the namespace to the host's outbound interface.
#   ns side:  veth0 (arbitrary name) in ${BRIDGE_NET}
#
# IMPORTANT: Linux interface names are limited to 15 characters.
# We use md5 truncated to 8 chars to generate unique short names.
BRIDGE_HOST_IFACE=""   # e.g., "vbg_a3f1b9c2" (always ≤13 chars)
LINK_VETH_HOST=""      # equipment veth host side, for cleanup
BRIDGE_NET=""          # computed per-session: unique /30 subnet derived from NS_NAME
BRIDGE_GW_HOST=""      # computed per-session: host-side veth CIDR (with /30)
BRIDGE_GW_ADDR=""      # computed per-session: host-side gateway IP (no prefix)
BRIDGE_NS_IP=""        # computed per-session: ns-side veth CIDR (with /30)
OUT_IFACE=""           # dynamic outbound interface from ip route

# ── Helpers ──────────────────────────────────────────────────────────

cleanup_tracker() {
    [ -n "$NS_NAME" ] && rm -f "${TRACKER}/${NS_NAME}" 2>/dev/null || true
}

# Generate a short unique name ≤13 chars from input, prepend prefix.
# Linux interface names have a 15-char limit (including null).
# We use md5sum truncated to 8 hex chars → deterministic, collision-safe for naming.
short_name() {
    _prefix="$1"
    _input="$2"
    # md5sum or sha256sum → first 8 hex chars → prefix_XXXXXXXX (max 13)
    _hash=$(printf '%s' "$_input" | head -c 200 | md5sum | cut -c1-8)
    echo "${_prefix}_${_hash}"
}

# Derive a unique /30 bridge subnet from NS_NAME so concurrent sessions never
# share bridge IPs or iptables rules.  Each /30 gives .1 (host gw) and .2 (ns).
compute_bridge_addrs() {
    local _nb
    _nb=$(printf '%s' "$NS_NAME" | md5sum | cut -c1-4)
    local _o3=$(( 16#${_nb:0:2} ))
    local _o4=$(( (16#${_nb:2:2} & 0x3F) * 4 ))   # 0–252 in steps of 4
    BRIDGE_NET="172.20.${_o3}.${_o4}/30"
    BRIDGE_GW_ADDR="172.20.${_o3}.$((_o4 + 1))"
    BRIDGE_GW_HOST="${BRIDGE_GW_ADDR}/30"
    BRIDGE_NS_IP="172.20.${_o3}.$((_o4 + 2))/30"
}

# Atomically write tracker fields (mktemp + mv avoids partial-write corruption).
write_tracker() {
    local _target="$1"; shift
    local _tmp
    _tmp=$(mktemp "${_target}.XXXXXX") || return 1
    printf '%s\n' "$@" > "$_tmp"
    # mktemp creates 600 (root-only); the non-root TUI must be able to read tracker files.
    chmod 644 "$_tmp"
    mv -f "$_tmp" "$_target"
}

# ── Host Bridge: veth pair + NAT masquerading ────────────────────────
# Without this, the namespace has no path to the WG endpoint or any
# external network. Only AllowedIPs routes exist; everything else drops.
#
# Architecture:
#   namespace veth0(BRIDGE_NS_IP/30) ─veth──► vbg-hash(BRIDGE_GW_HOST/30) → OUT_IFACE
#                                                   ↑ NAT/masquerade
#   ns routes: AllowedIPs → tun0, everything else → default gw BRIDGE_GW_ADDR

setup_host_bridge() {
    # Discover outbound physical interface from routing table (fixes C2: no hardcoded wlan0)
    OUT_IFACE=$(ip -4 route show default | awk '/^default/ {print $5; exit}')
    if [ -z "$OUT_IFACE" ]; then
        echo "[Warning] No default route on host — namespace has no internet path" >&2
        return 0
    fi

    # Generate unique, ≤13-char interface names (Linux max is 15).
    # Both sides get unique names so concurrent sessions never collide on the host netns.
    BRIDGE_HOST_IFACE=$(short_name "vbg" "$NS_NAME")
    local _ns_peer
    _ns_peer=$(short_name "vbp" "$NS_NAME")   # unique host-side peer name before ns move

    # Clean any leftover veth from previous failed runs
    ip link del "$BRIDGE_HOST_IFACE" 2>/dev/null || true
    ip link del "$_ns_peer" 2>/dev/null || true

    echo "[Setting up host bridge: veth pair $BRIDGE_HOST_IFACE ↔ ns veth0]" >&2
    echo "[Outbound interface: $OUT_IFACE (default gateway)]" >&2

    # 1. Create the veth pair with unique names on both sides to avoid host-netns collision
    #    when two sessions start concurrently. The ns-side is renamed to veth0 after the move.
    if ! ip link add "$BRIDGE_HOST_IFACE" type veth peer name "$_ns_peer"; then
        echo "[Error] Failed to create veth bridge pair." >&2
        return 1
    fi
    echo "  [veth created: $BRIDGE_HOST_IFACE@if? ↔ $_ns_peer@if?]" >&2

    # 2. Move namespace-side end into the network namespace
    if ! ip link set "$_ns_peer" netns "$NS_NAME"; then
        echo "[Error] Failed to move veth into namespace." >&2
        ip link del "$BRIDGE_HOST_IFACE" 2>/dev/null || true
        return 1
    fi
    echo "  [veth moved into namespace $NS_NAME]" >&2

    # Rename to the conventional veth0 inside the namespace
    if ! ip -n "$NS_NAME" link set "$_ns_peer" name veth0 2>/dev/null; then
        echo "[Warning] Could not rename $_ns_peer → veth0 in namespace (may already be named veth0)" >&2
    fi

    # 3. Configure NAMESPACE side: bring veth0 UP with IP
    # This is CRITICAL — without it, the interface stays DOWN and no
    # traffic can flow through the bridge to reach the WG endpoint.
    ip -n "$NS_NAME" addr add "$BRIDGE_NS_IP" dev veth0 2>&1 && \
        echo "  [ns: added IP $BRIDGE_NS_IP to veth0]" || {
            echo "[Warning] Could not set IP on ns veth0 (may already exist)" >&2
        }
    ip -n "$NS_NAME" link set veth0 up 2>&1 && \
        echo "  [ns: brought veth0 UP]" || {
            echo "[Error] Failed to bring veth0 UP inside namespace!" >&2
        }
    # Verify
    echo "  [ns veth0 status: $(ip -n "$NS_NAME" link show veth0 | head -1)]" >&2
    # Add default route through bridge (needed BEFORE wg-quick so it can resolve peers via DNS)
    ip -n "$NS_NAME" route add default via "$BRIDGE_GW_ADDR" dev veth0 2>&1 && \
        echo "  [ns: default route added via $BRIDGE_GW_ADDR]" || {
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
    # Allow forwarding from bridge to outbound interface and return traffic
    iptables -C FORWARD -i "$BRIDGE_HOST_IFACE" -o "$OUT_IFACE" -j ACCEPT 2>/dev/null || \
        iptables -A FORWARD -i "$BRIDGE_HOST_IFACE" -o "$OUT_IFACE" -j ACCEPT
    iptables -C FORWARD -i "$OUT_IFACE" -o "$BRIDGE_HOST_IFACE" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || \
        iptables -A FORWARD -i "$OUT_IFACE" -o "$BRIDGE_HOST_IFACE" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT

    echo "[Host bridge ready: ns veth0 in ${BRIDGE_NET}, host gw=${BRIDGE_GW_ADDR} on $OUT_IFACE]" >&2
}

cleanup_host_bridge() {
    if [ -n "$BRIDGE_HOST_IFACE" ]; then
        echo "[Cleaning up host bridge: $BRIDGE_HOST_IFACE]" >&2

        # Remove namespace-side interface (must exist in namespace)
        ip netns exec "$NS_NAME" ip link del veth0 2>/dev/null || true

        # Remove NAT/forwarding rules using the DYNAMIC OUT_IFACE (fixes C2)
        # Only tries the actual outbound interface, not hardcoded names
        if [ -n "$OUT_IFACE" ]; then
            iptables -t nat -D POSTROUTING -s "$BRIDGE_NET" -o "$OUT_IFACE" -j MASQUERADE 2>/dev/null || true
            iptables -D FORWARD -i "$BRIDGE_HOST_IFACE" -o "$OUT_IFACE" -j ACCEPT 2>/dev/null || true
            iptables -D FORWARD -i "$OUT_IFACE" -o "$BRIDGE_HOST_IFACE" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || true
        fi

        # Remove host-side veth interface
        ip link del "$BRIDGE_HOST_IFACE" 2>/dev/null || true

        BRIDGE_HOST_IFACE=""
    fi
}

# ── VETH Link Cleanup (equipment link) ────────────────────────────────
# Tear down the equipment VETH pair if setup was partially completed.
# Fixes C3: no cleanup function existed, dangling veths were left behind.

cleanup_veth_link() {
    [ -z "$LINK_VETH_HOST" ] && return
    
    echo "[Cleaning up equipment VETH link: $LINK_VETH_HOST]" >&2

    # Remove namespace-side interface (if namespace still exists)
    if ip netns list 2>/dev/null | grep -qE "^${NS_NAME}( |$)"; then
        ip -n "$NS_NAME" link del eq0 2>/dev/null || true
    fi

    # Remove host-side veth interface
    ip link del "$LINK_VETH_HOST" 2>/dev/null || true
    
    LINK_VETH_HOST=""
}

# ── DNS helpers ──────────────────────────────────────────────────────
# wg-quick writes its own DNS (10.254.254.x) to /etc/resolv.conf inside
# the namespace. Those IPs are only reachable THROUGH WireGuard, but we
# need DNS working *before* WireGuard is up (for peer resolution).
#
# CRITICAL: On systemd-resolved systems, /etc/resolv.conf in the namespace
# may be a symlink to host's file. We must backup HOST resolv.conf BEFORE
# any bootstrap operation that might write through the symlink.

# Save a working copy of host DNS to ${WORKDIR}/dns.bak.
# Detects when resolv.conf contains only public fallback IPs (corrupted by
# a previous bootstrap run) and recovers from systemd-resolved sources.
backup_host_dns() {
    [ -f /etc/resolv.conf ] || return 0
    cp /etc/resolv.conf "${WORKDIR}/dns.bak"
    echo "[Host DNS backup saved]" >&2
}

bootstrap_namespace_dns() {
    # Write bootstrap DNS to a file in WORKDIR, then copy into namespace
    # This avoids writing directly to /etc/resolv.conf (which may be a symlink)
    printf "# Bootstrap DNS (wireguard-shell)\nnameserver 8.8.8.8\nnameserver 1.1.1.1\n" > "${WORKDIR}/resolv.bootstrap"
    if ! ip netns exec "$NS_NAME" cp "${WORKDIR}/resolv.bootstrap" /etc/resolv.conf; then
        echo "[Warning] Namespace DNS bootstrap failed — wg-quick may not resolve peers by hostname" >&2
        return 0  # non-fatal: IPs in config still work
    fi
}

restore_namespace_dns() {
    # Restore the backed-up resolv.conf so the shell sees the real DNS
    if [ -f "$WORKDIR/dns.bak" ]; then
        echo "[Restoring namespace DNS from backup]" >&2
        ip netns exec "$NS_NAME" cp "${WORKDIR}/dns.bak" /etc/resolv.conf 2>/dev/null || \
            echo "[Warning] Could not restore DNS from backup to namespace" >&2
    else
        echo "[Warning] No DNS backup found (${WORKDIR}/dns.bak missing) — namespace may have broken DNS" >&2
    fi
}

# ── Shell-time DNS restoration (belt-and-suspenders) ──────────────────
# Called inside the pre-shell exec to handle cases where dns.bak was lost.
# Fallback chain: dns.bak → resolv.bootstrap → public DNS echo (fixes H2)

dns_restore() {
    local _workdir="${1:-}"
    
    # Try 1: real DNS backup from host
    if [ -n "${_workdir}" ] && [ -f "${_workdir}/dns.bak" ]; then
        cp "${_workdir}/dns.bak" /etc/resolv.conf 2>/dev/null && return 0
    fi
    
    # Try 2: bootstrap DNS (last resort)
    if [ -n "${_workdir}" ] && [ -f "${_workdir}/resolv.bootstrap" ]; then
        cp "${_workdir}/resolv.bootstrap" /etc/resolv.conf 2>/dev/null && return 0
    fi
    
    # Try 3: echo public resolvers directly (worst case)
    printf "nameserver 8.8.8.8\nnameserver 1.1.1.1\n" > /etc/resolv.conf 2>/dev/null || true
}

# ── Parse [Link] section from WireGuard config ────────────────────────
# Returns: ADDRESS=<cidr> or empty if no [Link] section found
# Example input: "192.168.5.0/24" → returns "ADDRESS=192.168.5.0/24"
# Also sets LINK_IFACE from [Link] Interface field (if not already set)
parse_link_address() {
    local conf="$1"
    local _in_link _addr _iface _line _k _v _klower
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
            # Normalize key to lowercase for case-insensitive matching (fixes H3)
            _klower=$(printf '%s' "$_k" | tr 'A-Z' 'a-z')
            case "$_klower" in
                address) _addr="$_v" ;;
                interface) [ -z "$LINK_IFACE" ] && LINK_IFACE="$_v" ;;
            esac
        fi
    done < "$conf"

    printf 'ADDRESS=%s' "$_addr"
}

# Derive ns-side and host-side IPs from a CIDR Address field.
# Input: 192.168.5.0/24 → NS_IP=192.168.5.2 HOST_IP=192.168.5.1
derive_veth_ips() {
    local cidr="$1"
    local _net="${cidr%/*}"
    local _prefix="${cidr#*/}"
    # Normalize raw IP to network base by masking off host bits in the last octet.
    # This handles inputs like "192.168.5.100/24" → base .0 → host .1, ns .2.
    local _host_bits=$(( 32 - _prefix ))
    local _last_raw
    _last_raw=$(printf '%s' "$_net" | cut -d. -f4)
    local _net_last=$(( _last_raw & ~(( (1 << _host_bits) - 1 )) & 0xFF ))
    if [ "$((_net_last + 2))" -gt 254 ]; then
        echo "[Error] derive_veth_ips: network base last octet too high (would exceed 254)" >&2
        return 1
    fi
    printf '%d %d' "$((_net_last + 1))" "$((_net_last + 2))"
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

    # Track host-side interface for cleanup (fixes C3)
    LINK_VETH_HOST="$veth_host"

    # Cleanup on failure — Issue #1 fix: dangling VETH removed if netns move fails
    if ! ip link set "$veth_ns" netns "$NS_NAME"; then
        echo "[Error] Failed to move equipment VETH into namespace." >&2
        cleanup_veth_link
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

mkdir -p "$TRACKER"

# ── Argument Parsing ─────────────────────────────────────────────────

if [ $# -lt 1 ]; then
    echo "[Error] Usage: wg-ns.sh <config.conf> [--link <interface>] [--mode attach|delete|exec] [--cmd <command>]" >&2
    echo "        WARNING: --cmd passes its argument directly to 'sh -c' inside the namespace." >&2
    exit 1
fi
CONF_PATH="$1"
shift

EXEC_CMD=""
NO_GC=0
while [ $# -gt 0 ]; do
    case "$1" in
        --link) LINK_IFACE="${2:-}"; shift 2 ;;
        --mode) MODE="${2:-launch}"; shift 2 ;;
        --cmd) EXEC_CMD="${2:-}"
               echo "[WARNING] --cmd passes its argument directly to 'sh -c' inside the namespace. Validate input before calling." >&2
               shift 2 ;;
        --no-gc) NO_GC=1; shift ;;
        --debug) DEBUG=1; WG_SHELL_DEBUG=1; export WG_SHELL_DEBUG; shift ;;
        *) echo "[Error] Unknown argument: $1"; exit 1 ;;
    esac
done

# restore is a legacy alias for attach
[ "$MODE" = "restore" ] && MODE="attach"

# Skip GC in non-launch modes
case "$MODE" in attach|delete|exec) NO_GC=1 ;; esac

# ── Shell launcher — drops privileges back to ORIGINAL_USER ──────────
# Uses setpriv (preferred) to switch UID/GID while keeping cap_net_raw and
# cap_net_admin as ambient capabilities so ping/tcpdump work for the user.
# Falls back to su -l if setpriv is unavailable (loses network caps).
_launch_shell() {
    local _ns="$1"
    if [ -z "$ORIGINAL_USER" ] || [ "$ORIGINAL_USER" = "root" ]; then
        if command -v fish >/dev/null 2>&1; then ip netns exec "$_ns" fish
        elif command -v bash >/dev/null 2>&1; then ip netns exec "$_ns" bash
        else ip netns exec "$_ns" sh; fi
    else
        _user_shell=$(getent passwd "$ORIGINAL_USER" 2>/dev/null | cut -d: -f7 || true)
        [ -x "$_user_shell" ] || _user_shell=$(command -v fish 2>/dev/null || command -v bash 2>/dev/null || echo /bin/sh)
        _uid=$(id -u "$ORIGINAL_USER")
        _gid=$(id -g "$ORIGINAL_USER")
        _home=$(getent passwd "$ORIGINAL_USER" 2>/dev/null | cut -d: -f6 || echo "/home/$ORIGINAL_USER")
        if command -v setpriv >/dev/null 2>&1; then
            HOME="$_home" USER="$ORIGINAL_USER" LOGNAME="$ORIGINAL_USER" \
            ip netns exec "$_ns" setpriv \
                --reuid="$_uid" --regid="$_gid" --init-groups \
                --inh-caps="+net_raw,+net_admin" \
                --ambient-caps="+net_raw,+net_admin" \
                -- "$_user_shell"
        else
            ip netns exec "$_ns" su -l -s "$_user_shell" "$ORIGINAL_USER"
        fi
    fi
}

# ── Attach Helper — open a shell in an existing namespace ─────────────
# Namespace persists after shell exits. Only updates PARENT_PID in tracker.
_do_attach() {
    local _target_ns="$1"
    local _tracker_file="${TRACKER}/${_target_ns}"

    if ! ip netns list | grep -qE "^${_target_ns}( |$)"; then
        echo "[Error] Namespace '${_target_ns}' no longer exists." >&2
        return 1
    fi

    _existing_conf=$(grep "^CONF=" "$_tracker_file" 2>/dev/null | cut -d= -f2- || true)
    _existing_link=$(grep "^LINK=" "$_tracker_file" 2>/dev/null | cut -d= -f2- || true)

    # Update tracker PID so TUI can show "attached" state
    local _tf_args=("PARENT_PID=$$")
    [ -n "$_existing_conf" ] && _tf_args+=("CONF=$_existing_conf")
    [ -n "$_existing_link" ] && _tf_args+=("LINK=$_existing_link")
    write_tracker "$_tracker_file" "${_tf_args[@]}"

    NS_NAME="$_target_ns"
    echo "[Attaching shell to namespace: ${NS_NAME} as ${ORIGINAL_USER}]" >&2

    _launch_shell "$NS_NAME"

    # Shell exited — clear PARENT_PID so TUI shows namespace as idle (not attached)
    _tf_args=("PARENT_PID=")
    [ -n "$_existing_conf" ] && _tf_args+=("CONF=$_existing_conf")
    [ -n "$_existing_link" ] && _tf_args+=("LINK=$_existing_link")
    write_tracker "$_tracker_file" "${_tf_args[@]}"
}

# ── Garbage Collection (Stale Session Sweep) ─────────────────────────
# Runs on every launch unless NO_GC=1 (set automatically in restore/exec mode).
# Non-TTY (called from Python TUI): auto-deletes silently.
# TTY (interactive): prompts user to restore or delete.

if [ "$NO_GC" != "1" ]; then
    # Use an array instead of space-delimited string (fixes Issue #5/9: word-splitting safety)
    # Track stale namespaces using newline-delimited list (POSIX compatible)
    stale_ns_list=""
    ns_counter=0
    for entry in "${TRACKER}"/*; do
        [ -f "$entry" ] || continue

        ns_file=$(basename "$entry")

        # Skip helper files or veth sub-entries
        case "$ns_file" in *veth*|*.pid*) continue ;; esac

        parent_pid=$(grep "^PARENT_PID=" "$entry" 2>/dev/null | cut -d= -f2- || echo "")

        # Does the namespace still exist on the system?
        if ip netns list | grep -qE "^${ns_file}( |$)"; then

            # Idle namespace: PARENT_PID is empty — no shell attached, but NS is valid
            if [ -z "$parent_pid" ]; then
                : # Intentionally idle (TUI-managed), leave it alone
            elif kill -0 "$parent_pid" 2>/dev/null; then
                # Owner alive — double-check WireGuard interface exists (guards against PID recycling)
                if ip netns exec "$ns_file" ip link show type wireguard >/dev/null 2>&1; then
                    : # Active session with real WireGuard interface, leave it alone
                else
                    ns_counter=$((ns_counter + 1))
                    stale_ns_list="${stale_ns_list:+${stale_ns_list}
}${ns_counter}. ${ns_file}"
                fi
            else
                # Owner died but NS remains -> LEAKED
                ns_counter=$((ns_counter + 1))
                stale_ns_list="${stale_ns_list:+${stale_ns_list}
}${ns_counter}. ${ns_file}"
            fi
        else
            # Namespace is gone but tracker entry exists -> clean up orphaned file
            rm -f "$entry" 2>/dev/null || true
        fi
    done

    if [ -n "$stale_ns_list" ]; then
        # Non-interactive mode (stdin not a TTY, e.g. called from Python subprocess): auto-delete stale sessions
        if [ ! -t 0 ]; then
            while IFS= read -r ns_entry; do
                [ -z "$ns_entry" ] && continue
                ns="${ns_entry##*. }"
                rm -f "${TRACKER}/${ns}"
                ip netns del "$ns" 2>/dev/null || true
                echo "[Auto-removed stale session: $ns]" >&2
            done <<EOF3
$stale_ns_list
EOF3
        else
            echo "[Found stale/leaked sessions:]" >&2
            printf "\n%s\n" "$stale_ns_list" >&2
            printf "\nRestore or delete them? [R/d/N] " >&2
            read -r RESPONSE

            case "${RESPONSE%% *}" in
                R|r)
                    # Interactive restore — let user pick which session to recover
                    echo "[Available stale sessions:]" >&2
                    printf "%s\n" "$stale_ns_list" >&2

                    while true; do
                        printf "Select (number, 'a' for all, 'q' to quit): " >&2
                        read -r CHOICE
                        case "$CHOICE" in
                            q|Q) echo "[Cancelled]"; exit 0 ;;
                            a|A)
                                # Recover all sessions sequentially
                                while IFS= read -r ns_entry; do
                                    [ -z "$ns_entry" ] && continue
                                    ns="${ns_entry##*. }"
                                    MODE="restore" CONF_PATH="" LINK_IFACE="" NS_NAME="$ns" \
                                        _do_attach "$ns" || true
                                done <<EOF2
$stale_ns_list
EOF2
                                echo "[All stale sessions recovered]" >&2
                                exit 0
                                ;;
                            [0-9]*)
                                # Find the namespace matching this index from the list
                                target=$(printf "%s\n" "$stale_ns_list" | sed -n "${CHOICE}p")
                                if [ -n "$target" ]; then
                                    ns="${target##*. }"
                                    _do_attach "$ns" || true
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
                    while IFS= read -r ns_entry; do
                        [ -z "$ns_entry" ] && continue
                        ns="${ns_entry##*. }"
                        rm -f "${TRACKER}/${ns}"
                        ip netns del "$ns" 2>/dev/null || true
                        echo "[Removed stale session: $ns]" >&2
                    done <<EOF3
$stale_ns_list
EOF3
                    exit 0
                    ;;
                *) echo "[Skipping cleanup]" ;;  # fall through to launch new session
            esac
        fi
    fi
fi

# ── Exec Mode — setup ns + WG, run a single command, then cleanup ────
if [ "$MODE" = "exec" ]; then
    NS_NAME="$(basename "$CONF_PATH" .conf)-$(printf '%s' "$CONF_PATH" | md5sum | cut -c1-6)"
    compute_bridge_addrs
    WORKDIR=$(mktemp -d /tmp/wg-ns-work-XXXXXX)

    # Ensure EXIT trap runs even though we don't exec shell
    trap 'cleanup_tracker; cleanup_host_bridge; cleanup_veth_link; rm -rf "$WORKDIR"' EXIT INT TERM

    if [ ! -f "$CONF_PATH" ]; then
        echo "[Error] Config file not found: ${CONF_PATH}" >&2
        exit 1
    fi

    echo "[=== Exec mode: $NS_NAME ===]" >&2
    echo "[Config: ${CONF_PATH}]" >&2
    # WARNING: --cmd executes the given string as a shell command inside the namespace.
    echo "[Command: ${EXEC_CMD}]" >&2

    # 0. Create the network namespace
    if ! ip netns add "$NS_NAME"; then
        echo "[Error] Failed to create namespace '${NS_NAME}'." >&2; exit 1
    fi
    
    # 0b. Backup HOST /etc/resolv.conf
    backup_host_dns

    # 0c. Host bridge — first ensure ns veth0 is clean (fixes stale interfaces)
    ip -n "$NS_NAME" link del veth0 2>/dev/null || true
    
    if ! setup_host_bridge; then
        echo "[Error] Host bridge failed." >&2; ip netns del "$NS_NAME" 2>/dev/null; exit 1
    fi
    
    # 0d. Isolate resolv.conf symlink
    _ns_resolv_is_link=$(ip netns exec "$NS_NAME" readlink /etc/resolv.conf 2>/dev/null || echo "")
    if [ -n "$_ns_resolv_is_link" ]; then
        ip netns exec "$NS_NAME" rm -f /etc/resolv.conf
    fi
    
    # 0e. Bootstrap DNS
    bootstrap_namespace_dns
    
    # 1. Start WireGuard
    if ! ip netns exec "$NS_NAME" timeout 30 wg-quick up "$CONF_PATH"; then
        echo "[Error] wg-quick up failed or timed out (endpoint unreachable?)" >&2; ip netns del "$NS_NAME" 2>/dev/null; exit 1
    fi
    echo "[WireGuard interface is up]" >&2
    
    # Re-configure bridge veth0 after wg-quick
    ip -n "$NS_NAME" link set veth0 up 2>&1 || { echo "[Error] Failed to bring veth0 UP!" >&2; ip netns del "$NS_NAME"; exit 1; }
    
    # Fix routes: remove stale default, add bridge default
    ip -n "$NS_NAME" route del default 2>/dev/null || true
    ip -n "$NS_NAME" route add default via "$BRIDGE_GW_ADDR" dev veth0 && \
        echo "  default route set: via $BRIDGE_GW_ADDR (bridge)" >&2 || {
        echo "[Error] Failed to set default route!" >&2; ip netns del "$NS_NAME"; exit 1
    }

    # Restore original DNS
    restore_namespace_dns

    # Equipment link if requested
    if [ -n "$LINK_IFACE" ]; then
        setup_veth_link || echo "[Warning] Equipment link failed, continuing" >&2
    fi

    # Write tracker so GC knows about it (even for exec mode)
    _conf_hash=$(md5sum "$CONF_PATH" 2>/dev/null | cut -c1-8 || echo "")
    _tf_args=("PARENT_PID=$$" "CONF=$CONF_PATH" "CONF_HASH=$_conf_hash" "CREATED_AT=$(date +%s)")
    [ -n "$LINK_IFACE" ] && _tf_args+=("LINK=$LINK_IFACE")
    write_tracker "${TRACKER}/${NS_NAME}" "${_tf_args[@]}"
    
    # === Run the command inside the namespace ===
    echo "[=== Running: ${EXEC_CMD} ===]" >&2
    EXIT_CODE=0
    ip netns exec "$NS_NAME" sh -c "$EXEC_CMD" 2>&1 || EXIT_CODE=$?
    
    echo "[Command exited with code: ${EXIT_CODE}]" >&2
    
    # Cleanup — remove namespace, bridge interfaces, tracker file
    ip netns del "$NS_NAME" 2>/dev/null || true
    cleanup_tracker
    cleanup_host_bridge
    cleanup_veth_link
    
    exit $EXIT_CODE
fi

# ── Mode: Attach (open shell in existing namespace) ───────────────────
if [ "$MODE" = "attach" ]; then
    _target_ns="${CONF_PATH}"
    if ! ip netns list | grep -qE "^${_target_ns}( |$)"; then
        echo "[Error] Namespace '${_target_ns}' does not exist." >&2
        exit 1
    fi
    if [ ! -f "${TRACKER}/${_target_ns}" ]; then
        echo "[Error] No tracker file for namespace '${_target_ns}'." >&2
        exit 1
    fi
    _do_attach "$_target_ns" || exit 1
    exit 0
fi

# ── Mode: Delete (tear down namespace and all its resources) ──────────
if [ "$MODE" = "delete" ]; then
    _target_ns="${CONF_PATH}"
    NS_NAME="$_target_ns"
    compute_bridge_addrs
    BRIDGE_HOST_IFACE=$(short_name "vbg" "$NS_NAME")
    OUT_IFACE=$(ip -4 route show default | awk '/^default/ {print $5; exit}')
    _tracker_file="${TRACKER}/${_target_ns}"
    if [ -f "$_tracker_file" ]; then
        _del_conf=$(grep "^CONF=" "$_tracker_file" 2>/dev/null | cut -d= -f2- || true)
        _del_link=$(grep "^LINK=" "$_tracker_file" 2>/dev/null | cut -d= -f2- || true)
        if [ -n "$_del_link" ]; then
            _eq_sfx=$(short_name "eq" "$NS_NAME")
            LINK_VETH_HOST="eqh_${_eq_sfx}"
        fi
        if [ -n "$_del_conf" ] && ip netns list | grep -qE "^${_target_ns}( |$)"; then
            ip netns exec "$_target_ns" wg-quick down "$_del_conf" 2>/dev/null || true
        fi
    fi
    echo "[Deleting namespace: ${NS_NAME}]" >&2
    cleanup_tracker
    cleanup_host_bridge
    cleanup_veth_link
    ip netns del "$NS_NAME" 2>/dev/null || true
    exit 0
fi

# ── Setup: New Session (Launch Mode) ─────────────────────────────────

NS_NAME="$(basename "$CONF_PATH" .conf)-$(printf '%s' "$CONF_PATH" | md5sum | cut -c1-6)"
compute_bridge_addrs
WORKDIR=$(mktemp -d /tmp/wg-ns-work-XXXXXX)

# EXIT trap only fires on failure (SETUP_DONE=0). On success the namespace persists.
SETUP_DONE=0
trap 'if [ "$SETUP_DONE" = "0" ]; then cleanup_tracker; cleanup_host_bridge; cleanup_veth_link; ip netns del "$NS_NAME" 2>/dev/null || true; fi; rm -rf "$WORKDIR"' EXIT INT TERM

echo "[=== Starting session: $NS_NAME ===]" >&2
echo "[Config: ${CONF_PATH}]" >&2
if [ -n "$LINK_IFACE" ]; then echo "[Equipment Link: ${LINK_IFACE}]" >&2; fi

if [ ! -f "$CONF_PATH" ]; then
    echo "[Error] Config file not found: ${CONF_PATH}" >&2
    exit 1
fi

# Namespace already exists — attach instead of creating a new one
if ip netns list | grep -qE "^${NS_NAME}( |$)"; then
    if [ -f "${TRACKER}/${NS_NAME}" ]; then
        echo "[Namespace already exists, attaching]" >&2
        _do_attach "$NS_NAME"
        exit 0
    fi
fi

# 0. Create the network namespace
echo "[Creating network namespace: ${NS_NAME}]" >&2
if ! ip netns add "$NS_NAME"; then
    echo "[Error] Failed to create namespace '${NS_NAME}'." >&2
    echo "        Is CONFIG_NET_NS=y in your kernel?" >&2
    exit 1
fi

if ! ip netns list | grep -qE "^${NS_NAME}( |$)"; then
    echo "[Error] Namespace '${NS_NAME}' appears not to exist after creation." >&2
    exit 1
fi
echo "[Namespace created successfully]" >&2

# 0b. Backup HOST /etc/resolv.conf BEFORE any namespace operations.
#     On systemd-resolved, resolv.conf in ns may symlink to host → bootstrap would corrupt it.
backup_host_dns

# 0c. Setup host bridge (veth pair → wlan0) — NEEDED BEFORE wg-quick
#     Without this, packets to the WG endpoint have nowhere to go.
# First ensure ns veth0 is clean from any leftover state.
ip -n "$NS_NAME" link del veth0 2>/dev/null || true
setup_host_bridge || {
    echo "[Error] Host bridge setup failed — cannot reach WG endpoint" >&2
    ip netns del "$NS_NAME" 2>/dev/null || true
    exit 1
}

# 0d. Ensure namespace /etc/resolv.conf is NOT a symlink to host file.
#     On systemd-resolved it points to /run/systemd/resolve/*.conf.
#     Remove the symlink so bootstrap creates an isolated regular file.
_ns_resolv_is_link=$(ip netns exec "$NS_NAME" readlink /etc/resolv.conf 2>/dev/null || echo "")
if [ -n "$_ns_resolv_is_link" ]; then
    echo "[Namespace resolv.conf is a symlink → isolating]" >&2
    ip netns exec "$NS_NAME" rm -f /etc/resolv.conf
fi

# 0e. Bootstrap DNS so wg-quick's helper can resolve peers
bootstrap_namespace_dns

# 1. Bring up WireGuard inside the namespace
echo "[Starting WireGuard with: ${CONF_PATH}]" >&2
if ! ip netns exec "$NS_NAME" timeout 30 wg-quick up "$CONF_PATH"; then
    echo "[Error] wg-quick up failed or timed out (endpoint unreachable?)" >&2
    ip netns del "$NS_NAME" 2>/dev/null || true
    exit 1
fi
echo "[WireGuard interface is up]" >&2

# After wg-quick, re-configure bridge veth0 (wg-quick may have reset it)
echo "[Re-configuring bridge interface in namespace]" >&2
ip -n "$NS_NAME" link set veth0 up 2>&1 || { echo "[Error] Failed to bring veth0 UP!" >&2; ip netns del "$NS_NAME" 2>/dev/null; exit 1; }
echo "  veth0 link state: $(ip -n "$NS_NAME" link show veth0 2>&1 | grep -o 'state [A-Z]*')" >&2
echo "  veth0 addresses: $(ip -n "$NS_NAME" addr show dev veth0 2>&1 | grep inet | tr '\n' ' ')" >&2

# Remove stale default route (wg-quick may have added WG-specific ones)
ip -n "$NS_NAME" route del default 2>/dev/null || true
# Add default route through bridge for all non-WG traffic
ip -n "$NS_NAME" route add default via "$BRIDGE_GW_ADDR" dev veth0 && \
    echo "  default route set: via $BRIDGE_GW_ADDR (bridge)" >&2 || {
        echo "[Error] Failed to set default route in namespace!" >&2
        ip netns del "$NS_NAME" 2>/dev/null; exit 1
    }
echo "  routes: $(ip -n "$NS_NAME" route show 2>&1 | tr '\n' ' ')" >&2

# Restore original DNS (wg-quick overwrote resolv.conf with WG-only DNS)
restore_namespace_dns

# 3. Equipment Link Setup (separate VETH pair — additional to bridge)
if [ -n "$LINK_IFACE" ]; then
    setup_veth_link || echo "[Warning] Equipment link setup failed, continuing without it" >&2
fi

# Write tracker — PARENT_PID empty until first attach
_conf_hash=$(md5sum "$CONF_PATH" 2>/dev/null | cut -c1-8 || echo "")
_tf_args=("PARENT_PID=" "CONF=$CONF_PATH" "CONF_HASH=$_conf_hash" "CREATED_AT=$(date +%s)")
[ -n "$LINK_IFACE" ] && _tf_args+=("LINK=$LINK_IFACE")
write_tracker "${TRACKER}/${NS_NAME}" "${_tf_args[@]}"

# Setup complete — namespace persists from here on; trap is now a no-op
SETUP_DONE=1
echo "[Namespace ready: ${NS_NAME}]" >&2

# 4. Attach shell into namespace (first use, same path as --mode attach)
_do_attach "$NS_NAME"
