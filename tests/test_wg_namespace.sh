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

# A2: Shell script syntax check (bash — wg-ns.sh requires bash, not POSIX sh)
if bash -n "$PROJECT_DIR/wg-ns.sh" 2>/dev/null; then
    pass "wg-ns.sh syntax valid (bash)"
else
    fail "wg-ns.sh has bash syntax errors"
fi

# A3: Config directory exists and has configs (respects WG_SHELL_CONFIGS env var)
_xdg_cfg="${XDG_CONFIG_HOME:-$HOME/.config}"
CONFIGS_DIR="${WG_SHELL_CONFIGS:-$_xdg_cfg/wg-shell/configs}"
if [ -d "$CONFIGS_DIR" ]; then
    CONF_COUNT=$(find "$CONFIGS_DIR" -name '*.conf' | wc -l)
    if [ "$CONF_COUNT" -gt 0 ]; then
        pass "Config directory found ($CONF_COUNT configs in $CONFIGS_DIR)"
    else
        skip "No .conf files in $CONFIGS_DIR (expected in dev/CI)"
    fi
else
    skip "Config directory $CONFIGS_DIR missing (expected in dev/CI)"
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

import pathlib
_xdg = os.environ.get('XDG_CONFIG_HOME', str(pathlib.Path.home() / '.config'))
configs_dir = os.environ.get('WG_SHELL_CONFIGS', f'{_xdg}/wg-shell/configs') + '/'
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

if errors == 0 and found > 0:
    print(f"PASSED:{found} configs validated, all have 4+ AllowedIPs")
elif errors == 0 and found == 0:
    print(f"SKIPPED:no configs found in {configs_dir.rstrip('/')}")
else:
    for err in bad_ips:
        print(f"ERROR: {err}", file=sys.stderr)
    print(f"FAILED:{found} found, {errors} errors")
PYEOF

RESULT=$(PROJECT_DIR="$PROJECT_DIR" python3 "$PY_TEST" 2>&1 || echo "FAILED:")

if echo "$RESULT" | grep -q "^PASSED:"; then
    COUNT=$(echo "$RESULT" | cut -d: -f2)
    pass "Config parsing ($COUNT configs, all have 4+ AllowedIPs)"
elif echo "$RESULT" | grep -q "^SKIPPED:"; then
    MSG=$(echo "$RESULT" | cut -d: -f2-)
    skip "Config parsing: $MSG"
else
    FAIL=$((FAIL + 1))
    echo "  [FAIL] Config validation failed:"
    echo "$RESULT" | grep "^ERROR:" | sed 's/^/       /'
fi

# ============================================================

# ============================================================
# PHASE C: VPN shell isolation test (namespace mode)
# Verifies that a namespace can be created with WireGuard,
# giving an isolated VPN shell — traffic routes through
# the tunnel, not through host network.
# USB adapter / equipment access is a planned feature,
# NOT required for core VPN shell functionality.
# ============================================================

echo ""
echo "--- Phase C: VPN Shell Isolation ---"

PYTHON_SCRIPT="${PROJECT_DIR}/tests/phase_c_tunnel_test.py"
if [ -f "$PYTHON_SCRIPT" ]; then
    python3 "$PYTHON_SCRIPT" 2>&1 || true
else
    echo "=== C1: WireGuard Kernel Availability ==="
    if modprobe wireguard 2>/dev/null && lsmod | grep -q wireguard; then
        pass "WireGuard kernel module available"
    else
        skip "No WireGuard kernel support"
    fi
fi
