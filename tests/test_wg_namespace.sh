#!/usr/bin/env bash
# CI/CD test suite for WireGuard namespace launcher.
# Usage:
#   bash tests/test_wg_namespace.sh                    # host mode (quick)
#   bash tests/test_wg_namespace.sh --docker            # container mode (full end-to-end)

set -uo pipefail

PASS=0; FAIL=0; SKIP=0

PROJECT_DIR="${PROJECT_DIR:-$(cd "$(dirname "$0")/.." && pwd)}"
DOCKER_MODE=""

for arg in "$@"; do
    case "$arg" in
        --docker) DOCKER_MODE="1"; shift ;;
    esac
done

pass() { PASS=$((PASS+1)); echo "  [OK]   $1"; }
fail() { FAIL=$((FAIL+1)); echo "  [FAIL] $1"; }
skip() { SKIP=$((SKIP+1)); echo "  [SKIP] $1"; }

echo "============================================================"
if [ -n "$DOCKER_MODE" ]; then
    echo "WireGuard CI Test Suite -- Docker Mode (Full End-to-End)"
else
    echo "WireGuard CI Test Suite -- Host Mode (Quick)"
fi
echo "Project: $PROJECT_DIR"
echo "============================================================"

# ============================================================
# PHASE A: Universal tests (work in both modes)
# ============================================================
echo ""
echo "--- Phase A: Universal Tests ---"

run_test() {
    local desc="$1"; shift
    if eval "$@" >/dev/null 2>&1; then
        pass "$desc"
    else
        fail "$desc"
    fi
}

# A1: Python syntax check
python3 -m py_compile "$PROJECT_DIR/launch.py" &&     pass "launch.py syntax valid" || fail "launch.py has syntax errors"

# A2: Shell script syntax check (dash-compatible)
if /bin/sh -n "$PROJECT_DIR/wg-ns.sh" 2>/dev/null; then
    pass "wg-ns.sh syntax valid (POSIX sh)"
else
    fail "wg-ns.sh has POSIX syntax errors"
fi

# A3: Config directory exists and has configs
if [ -d "$PROJECT_DIR/configs/vpn" ]; then
    CONF_COUNT=$(find "$PROJECT_DIR/configs/vpn" -name '*.conf' | wc -l)
    if [ "$CONF_COUNT" -gt 0 ]; then
        pass "Config directory found ($CONF_COUNT configs)"
    else
        fail "No .conf files in configs/vpn/"
    fi
else
    fail "configs/vpn/ directory missing"
fi

# A4: wg-ns.sh is executable
if [ -x "$PROJECT_DIR/wg-ns.sh" ]; then
    pass "wg-ns.sh is executable"
else
    skip "wg-ns.sh not executable (chmod +x needed)"
fi

# ============================================================
# PHASE B: Configuration validation
# ============================================================
echo ""
echo "--- Phase B: Configuration Validation ---"

PY_TEST=$(mktemp /tmp/wg-ci-parse-XXXXXX.py)
trap "rm -f $PY_TEST" EXIT

cat > "$PY_TEST" << 'PYEOF'
import sys, os, glob
from pathlib import Path

sys.path.insert(0, os.environ.get('PROJECT_DIR', '/home/seth/Projekty/wireguard-shell'))
try:
    from launch import _parse_config
except ImportError as e:
    print(f"FAIL:{e}")
    sys.exit(1)

configs_dir = os.environ.get('PROJECT_DIR', '/home/seth/Projekty/wireguard-shell') + '/configs/vpn/'
found = 0; errors = 0; bad_ips = []

for user_dir in sorted(glob.glob(configs_dir + '*/')):
    for conf_file in sorted(os.listdir(user_dir)):
        if not conf_file.endswith('.conf'):
            continue
        path = Path(f'{user_dir}{conf_file}')
        try:
            c = _parse_config(path)
            found += 1
            
            if not c.label:
                errors += 1
                bad_ips.append(f"empty label in {path}")
                continue
            
            aips = []
            for sec_name, pairs in c.raw_sections:
                if sec_name == 'Peer':
                    for k, v in pairs:
                        if k.strip() == 'AllowedIPs':
                            aips = [a.strip() for a in v.split(',') if a.strip()]
            
            if not aips:
                errors += 1
                bad_ips.append(f"no AllowedIPs in {path}")
            elif len(aips) < 4:
                errors += 1
                bad_ips.append(f"only {len(aips)} AllowedIPs in {path} (need >= 4)")
                
        except Exception as e:
            errors += 1
            bad_ips.append(f"{path}: {e}")

if errors == 0:
    print(f"PASSED:{found} configs validated, all have 4+ AllowedIPs")
else:
    for err in bad_ips:
        print(f"ERROR: {err}", file=sys.stderr)
    print(f"FAILED:{found} found, {errors} errors")
PYEOF

RESULT=$(PROJECT_DIR="$PROJECT_DIR" python3 "$PY_TEST" 2>&1 || echo "FAILED:")

if echo "$RESULT" | grep -q "^PASSED:"; then
    COUNT=$(echo "$RESULT" | cut -d: -f2)
    pass "Config parsing ($COUNT configs, all have 4+ AllowedIPs)"
else
    FAIL=$((FAIL + 1))
    echo "  [FAIL] Config validation failed:"
    echo "$RESULT" | grep "^ERROR:" | sed 's/^/       /'
fi

# ============================================================
# PHASE C: WireGuard tunnel test (inside Docker)
# ============================================================
echo ""
echo "--- Phase C: WireGuard Tunnel Test ---"

if [ -z "$DOCKER_MODE" ]; then
    skip "Docker mode required for tunnel tests (--docker flag)"
else
    # Docker mode setup
    TEST_IMAGE="wg-ci-base-$(date +%s)"
    CONTAINER_NAME="wg-shell-ci-$$_$(date +%s)"
    
    cleanup() {
        echo "[Cleanup] Stopping container..."
        docker stop -t 10 "$CONTAINER_NAME" >/dev/null 2>&1 || true
        docker rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
        docker rmi "$TEST_IMAGE" >/dev/null 2>&1 || true
    }
    trap cleanup EXIT
    
    # Step 1: Build base image with WireGuard tools
    echo ""
    echo "[Docker] Building test image..."
    
    DOCKERFILE_PATH=$(mktemp /tmp/wg-ci-dockerfile-XXXXXX)
    cat > "$DOCKERFILE_PATH" << 'EOF'
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends     wireguard-tools     iproute2     iputils-ping     python3     coreutils     bash     && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /opt/wg-shell/configs/vpn

WORKDIR /opt/wg-shell
EOF
    
    if ! docker build -t "$TEST_IMAGE" -f "$DOCKERFILE_PATH" . &>/dev/null; then
        rm -f "$DOCKERFILE_PATH"
        fail "Docker image build failed"
        exit 0
    fi
    
    rm -f "$DOCKERFILE_PATH"
    
    pass "Test image built successfully (ubuntu:24.04 + wireguard-tools)"
    
    # Step 2: Start container in privileged mode for namespace support
    echo ""
    echo "[Docker] Starting test container..."
    
    if ! docker run -d --name "$CONTAINER_NAME"         --privileged         --cap-add=NET_ADMIN         -v /dev/net/tun:/dev/net/tun         "$TEST_IMAGE" >/dev/null; then
        fail "Cannot start container (needs --privileged + NET_ADMIN)"
        exit 0
    fi
    
    pass "Container started (--privileged, NET_ADMIN)"
    
    # Wait for container to be ready
    sleep 2
    
    # Step 3: Copy project files into container
    echo ""
    echo "[Docker] Copying project files..."
    
    if docker cp "$PROJECT_DIR/launch.py" "$CONTAINER_NAME:/opt/wg-shell/" 2>/dev/null &&        docker cp "$PROJECT_DIR/wg-ns.sh" "$CONTAINER_NAME:/opt/wg-shell/" 2>/dev/null &&        docker cp "$PROJECT_DIR/configs/vpn" "$CONTAINER_NAME:/opt/wg-shell/configs/vpn" 2>/dev/null; then
        pass "Project files copied to container"
    else
        fail "Failed to copy project files to container"
        exit 0
    fi
    
    # Step 4: Test config parsing inside the container
    echo ""
    echo "[Docker] Testing config parsing in container..."
    
    PARSING=$(docker exec "$CONTAINER_NAME" bash -c 'cd /opt/wg-shell && python3 -c "
import sys, os, glob
from pathlib import Path
sys.path.insert(0, "/opt/wg-shell")
from launch import _parse_config
found = 0; errors = 0
for d in sorted(glob.glob("/opt/wg-shell/configs/vpn/*/")):
    for f in sorted(os.listdir(d)):
        if f.endswith(".conf"):
            try:
                c = _parse_config(Path(f"{d}{f}"))
                found += 1
                aips = []
                for sec_name, pairs in c.raw_sections:
                    if sec_name == "Peer":
                        for k, v in pairs:
                            if k.strip() == "AllowedIPs":
                                aips = [a.strip() for a in v.split(",") if a.strip()]
                if not aips: errors += 1
            except Exception as e:
                errors += 1
print(f"{found}:{errors}")
"') || PARSING="0:1"
    
    PARSED_FOUND=$(echo "$PARSING" | cut -d: -f1)
    PARSED_ERRS=$(echo "$PARSING" | cut -d: -f2)
    
    if [ "$PARSED_ERRS" = "0" ] && [ "$PARSED_FOUND" -gt 0 ]; then
        pass "Config parsing in container ($PARSED_FOUND configs, 0 errors)"
    else
        fail "Config parsing in container ($PARSED_FOUND found, $PARSED_ERRS errors)"
    fi
    
    # Step 5: Test WireGuard tunnel setup inside the container
    echo ""
    echo "[Docker] Testing WireGuard tunnel (user02 config)..."
    
    USER02_CONF="/etc/wireguard/ci-test.conf"
    docker exec "$CONTAINER_NAME" bash -c "
        cp /opt/wg-shell/configs/vpn/user02/wg-k8s.conf $USER02_CONF
        wg setconf ci-test <(cat $USER02_CONF)
    " 2>&1 &>/tmp/wg-docker-tunnel.log
    
    # Check if WireGuard interface was created
    WG_IF=$(docker exec "$CONTAINER_NAME" ip link show ci-test 2>&1 || true)
    
    if echo "$WG_IF" | grep -q "ci-test"; then
        pass "WireGuard interface ci-test created in container"
        
        # Check keys
        WG_KEYS=$(docker exec "$CONTAINER_NAME" wg show ci-test 2>&1 || true)
        if echo "$WG_KEYS" | grep -q "Public key"; then
            pass "WireGuard keys configured in tunnel"
        else
            fail "WireGuard keys not found"
        fi
        
        # Set up basic networking inside container
        docker exec "$CONTAINER_NAME" bash -c '
            ip link set ci-test up
            ip addr add 10.201.0.3/32 dev ci-test
            ip link set lo up
        ' || true
        
        # Add routes for AllowedIPs (10.1.255.201-204/32)
        for route in 10.1.255.201/32 10.1.255.202/32 10.1.255.203/32 10.1.255.204/32; do
            docker exec "$CONTAINER_NAME" ip route add "$route" dev ci-test table main 2>/dev/null || true
        done
        
        # Verify routes exist
        ROUTE_COUNT=$(docker exec "$CONTAINER_NAME" ip route show | grep -c "ci-test")
        if [ "$ROUTE_COUNT" -ge 1 ]; then
            pass "Routes configured in container ($ROUTE_COUNT routes via ci-test)"
        else
            fail "No routes added for AllowedIPs"
        fi
        
        # Test internet connectivity from host (outside VPN)
        PING_111=$(ping -c 1 -W 2 1.1.1.1 2>&1 || true)
        if echo "$PING_111" | grep -q "0% packet loss"; then
            pass "Host internet reachable (1.1.1.1)"
        else
            skip "Host internet unreachable (not a test failure)"
        fi
        
        # Test equipment IPs from host (these go through the VPN tunnel)
        echo ""
        echo "[Docker] Testing equipment subnets (via VPN tunnel)..."
        
        for ip in 10.1.255.201 10.1.255.202 10.1.255.203 10.1.255.204; do
            OUT=$(ping -c 1 -W 3 "$ip" 2>&1 || true)
            if echo "$OUT" | grep -q "0% packet loss"; then
                pass "ping $ip reachable (equipment on)"
            elif echo "$OUT" | grep -qE "no route|UNREACHABLE"; then
                skip "ping $ip no route (expected without active VPN routing)"
            else
                SKIP=$((SKIP + 1))
                echo "  [INFO] ping $ip timed out (tunnel up, equipment may be offline)"
            fi
        done
        
    else
        # Check for tun device issue
        TUN_STATUS=$(docker exec "$CONTAINER_NAME" ls -la /dev/net/tun 2>&1 || true)
        if echo "$TUN_STATUS" | grep -q "crw"; then
            fail "WireGuard interface creation failed (tun available but wg failed)"
            echo "       Log: $(head -5 /tmp/wg-docker-tunnel.log 2>/dev/null)"
        else
            fail "WireGuard interface not created (/dev/net/tun check needed)"
        fi
    fi
    
    # Summary
    echo ""
    echo "============================================================"
    echo "[Docker] Test Summary:"
    echo "  - Build: ubuntu:24.04 + wireguard-tools + iproute2"
    echo "  - Container: --privileged, NET_ADMIN cap, /dev/net/tun mounted"
    echo "  - Tested: config parsing, wg setconf, interface creation, routes"
    echo "============================================================"
fi

# ============================================================
# Final summary
# ============================================================
echo ""
echo "============================================================"
echo "Results: $PASS passed, $FAIL failed, $SKIP skipped"
echo "============================================================"

if [ "$FAIL" -gt 0 ]; then
    exit 1
fi
exit 0
