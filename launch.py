#!/usr/bin/env python3
"""TUI launcher: pick a WireGuard config, drop into network namespace shell."""

import curses
import hashlib
import os
import shlex
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field, replace
from pathlib import Path

SCRIPT_DIR = Path(__file__).parent.resolve()

_xdg_config = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
CONFIGS_DIR = Path(os.environ.get("WG_SHELL_CONFIGS", _xdg_config / "wg-shell" / "configs"))
TRACKER_DIR = Path(os.environ.get("WG_SHELL_TRACKER", "/run/wg-shell"))

_DEBUG = os.environ.get("WG_SHELL_DEBUG") == "1"
_debug_log = open("/tmp/wg-shell-debug.log", "a") if _DEBUG else None  # noqa: SIM115


def _dbg(msg: str) -> None:
    if _debug_log:
        _debug_log.write(f"{time.strftime('%H:%M:%S')} {msg}\n")
        _debug_log.flush()


def config_ns_name(path: Path) -> str:
    """Deterministic namespace name: stem + 6-char hash of full path."""
    h = hashlib.md5(str(path).encode()).hexdigest()[:6]
    return f"{path.stem}-{h}"


REDACTED = "*** redacted ***"
SENSITIVE_KEYS = {"privatekey", "presharedkey"}

WG_TEMPLATE = """\
# {name}
# IP:
# Access:

[Interface]
PrivateKey =
Address =
DNS =

[Peer]
PublicKey =
PresharedKey =
AllowedIPs =
Endpoint =
PersistentKeepalive = 25
"""


# ── Data model ────────────────────────────────────────────────────────

@dataclass(frozen=True)
class WgConfig:
    path: Path
    label: str
    description: str
    ip: str
    access: str
    link_iface: str = ""
    raw_sections: list[tuple[str, list[tuple[str, str]]]] = field(default_factory=list)
    ns_name: str | None = None   # active namespace name if namespace exists
    ns_attached: bool = False    # True if a shell is currently attached
    ns_uptime: str = ""          # human-readable uptime since session was created

    @property
    def rel_path(self) -> str:
        return str(self.path.relative_to(CONFIGS_DIR))


@dataclass(frozen=True)
class StaleSession:
    """Namespace with no matching config file (truly orphaned)."""
    ns_name: str
    config_path: str | None = None


def _format_uptime(created_at: str) -> str:
    try:
        secs = int(time.time()) - int(created_at)
    except (ValueError, TypeError):
        return ""
    if secs < 60:
        return f"{secs}s"
    if secs < 3600:
        return f"{secs // 60}m {secs % 60}s"
    h, rem = divmod(secs, 3600)
    return f"{h}h {rem // 60}m"


def validate_config(path: Path) -> str | None:
    """Return an error string if required WireGuard fields are missing, else None."""
    required_interface: list[str] = ["PrivateKey", "Address"]
    required_peer: list[str] = ["PublicKey", "Endpoint", "AllowedIPs"]
    iface_fields: dict[str, str] = {}
    all_peer_fields: list[dict[str, str]] = []
    current_peer: dict[str, str] | None = None
    section: str | None = None
    try:
        text = path.read_text()
    except OSError as e:
        return f"cannot read config: {e.strerror}"
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("[") and line.endswith("]"):
            if section == "Peer" and current_peer is not None:
                all_peer_fields.append(current_peer)
            section = line[1:-1]
            current_peer = {} if section == "Peer" else None
        elif "=" in line and section:
            k, _, v = line.partition("=")
            key, val = k.strip(), v.strip()
            if section == "Interface":
                iface_fields[key] = val
            elif section == "Peer" and current_peer is not None:
                current_peer[key] = val
    if section == "Peer" and current_peer is not None:
        all_peer_fields.append(current_peer)
    if not iface_fields:
        return "config missing [Interface] section"
    for key in required_interface:
        if not iface_fields.get(key):
            return f"config [Interface] missing {key}"
    if not all_peer_fields:
        return "config missing [Peer] section"
    for i, peer_fields in enumerate(all_peer_fields):
        for key in required_peer:
            if not peer_fields.get(key):
                label = f"[Peer #{i + 1}]" if len(all_peer_fields) > 1 else "[Peer]"
                return f"config {label} missing {key}"
    return None


def _parse_config(path: Path) -> WgConfig:
    description = ip = link_iface = ""
    access_lines: list[str] = []
    sections: list[tuple[str, list[tuple[str, str]]]] = []
    current_section = ""
    current_pairs: list[tuple[str, str]] = []

    with path.open() as f:
        for raw in f:
            line = raw.rstrip()
            if line.startswith("#"):
                text = line.lstrip("# ").strip()
                if not description:
                    description = text
                elif text.lower().startswith("ip:"):
                    ip = text[3:].strip()
                else:
                    access_lines.append(text)
                continue
            if line.startswith("["):
                if current_section:
                    sections.append((current_section, current_pairs))
                current_section = line.strip("[]")
                current_pairs = []
            elif "=" in line and current_section:
                k, _, v = line.partition("=")
                current_pairs.append((k.strip(), v.strip()))

    if current_section:
        sections.append((current_section, current_pairs))

    # Extract Link interface if [Link] section exists
    for sec_name, pairs in sections:
        if sec_name == "Link":
            for k, v in pairs:
                if k.lower() == "interface":
                    link_iface = v.strip()

    return WgConfig(
        path=path, label=path.parent.name, description=description, ip=ip,
        access=" | ".join(access_lines), link_iface=link_iface, raw_sections=sections,
    )


def _live_ns() -> set[str]:
    netns = Path("/run/netns")
    try:
        return {p.name for p in netns.iterdir()}
    except PermissionError:
        # Non-root: /run/netns is not listable, but x-bit allows stat on known names.
        # Fall back to tracker-tracked namespaces only.
        known: set[str] = set()
        if TRACKER_DIR.exists():
            for entry in TRACKER_DIR.iterdir():
                if (netns / entry.name).exists():
                    known.add(entry.name)
        return known


def find_configs() -> tuple[list[WgConfig], set[str]]:
    """Return (configs, live_ns_set). Ghost tracker files are pruned. live_ns_set shared with caller."""
    live = _live_ns()
    if not CONFIGS_DIR.exists():
        return [], live

    # Load all tracker files once
    trackers: dict[str, dict[str, str]] = {}
    if TRACKER_DIR.exists():
        for entry in TRACKER_DIR.iterdir():
            if entry.is_file() and "veth" not in entry.name:
                try:
                    meta: dict[str, str] = {}
                    for line in entry.read_text().splitlines():
                        if "=" in line:
                            k, _, v = line.partition("=")
                            meta[k.strip()] = v.strip()
                    trackers[entry.name] = meta
                except OSError:
                    pass

    configs: list[WgConfig] = []
    for path in sorted(CONFIGS_DIR.rglob("*.conf")):
        base = _parse_config(path)
        ns = config_ns_name(path)
        meta = trackers.get(ns)

        if meta is not None and ns in live and meta.get("CONF") == str(path):
            pid = meta.get("PARENT_PID", "")
            attached = False
            if pid:
                try:
                    os.kill(int(pid), 0)
                    attached = True
                except (OSError, ValueError):
                    pass
            uptime = _format_uptime(meta.get("CREATED_AT", ""))
            configs.append(replace(base, ns_name=ns, ns_attached=attached, ns_uptime=uptime))
        else:
            # Prune ghost tracker (tracker exists but namespace gone or conf mismatch)
            if meta is not None and ns not in live:
                try:
                    (TRACKER_DIR / ns).unlink()
                except OSError:
                    pass
            configs.append(base)

    return configs, live


def find_orphaned_sessions(configs: list[WgConfig], live: set[str]) -> list[StaleSession]:
    """Return namespaces that exist but don't match any config. Reuses live set from find_configs."""
    claimed = {c.ns_name for c in configs if c.ns_name}
    return [StaleSession(ns_name=ns) for ns in sorted(live - claimed)]


def _detail_lines(cfg: WgConfig) -> list[str]:
    lines: list[str] = []
    for text in [cfg.description, f"IP: {cfg.ip}" if cfg.ip else "", cfg.access]:
        if text:
            lines.append(text)
    if lines:
        lines.append("")
    for section, pairs in cfg.raw_sections:
        if section == "Link":
            continue
        lines.append(f"[{section}]")
        for k, v in pairs:
            display_v = REDACTED if k.lower() in SENSITIVE_KEYS else v
            lines.append(f"  {k} = {display_v}")
        lines.append("")
    if cfg.link_iface:
        lines.append(f"  Equipment Link: {cfg.link_iface} (VETH)")
    lines.append(f"file: {cfg.rel_path}")
    return lines


# ── Session Tracker / Recovery ────────────────────────────────────────

# ── Drawing ───────────────────────────────────────────────────────────

def _draw(stdscr, items, selected, list_scroll, detail_scroll, status):
    stdscr.erase()
    h, w = stdscr.getmaxyx()

    TITLE_H = 1
    HINT_H = 1
    STATUS_H = 1
    BODY_H = max(1, h - TITLE_H - HINT_H - STATUS_H - 1)
    LIST_W = max(28, w // 3)
    DETAIL_W = w - LIST_W - 1

    # Title
    stdscr.attron(curses.A_REVERSE | curses.A_BOLD)
    stdscr.addstr(0, 0, " WireGuard Namespace Launcher ".center(w)[:w])
    stdscr.attroff(curses.A_REVERSE | curses.A_BOLD)

    # ── List panel (left column) ──────────────────────────────────────
    for i in range(BODY_H):
        idx = i + list_scroll
        y = TITLE_H + i
        if y >= h - HINT_H - STATUS_H - 1 or idx >= len(items):
            break

        item = items[idx]

        if item is None:
            # Sentinel for "bare shell (no VPN)" option
            row = " ────────────────"
            stdscr.addstr(y, 0, row[:LIST_W - 1])
            continue

        is_stale = isinstance(item, StaleSession)
        if is_stale:
            label = item.ns_name
            state = "?"
            ip_tag = ""
        else:
            label = item.label
            ip_tag = f" {item.ip}" if item.ip else ""
            if item.ns_name:
                state = "~" if item.ns_attached else "*"
            else:
                state = " "
        prefix = '>' if idx == selected else ' '
        row = f" {prefix}{state} {label}{ip_tag}"[:LIST_W - 1]

        if idx == selected:
            stdscr.attron(curses.A_REVERSE | curses.A_BOLD)
        stdscr.addstr(y, 0, row.ljust(LIST_W - 1)[:LIST_W - 1])
        if idx == selected:
            stdscr.attroff(curses.A_REVERSE | curses.A_BOLD)

    # ── Divider ───────────────────────────────────────────────────────
    for y in range(TITLE_H, h - HINT_H - STATUS_H - 1):
        try:
            stdscr.addch(y, LIST_W, curses.ACS_VLINE)
        except curses.error as _e:
            _dbg(f"draw divider y={y}: {_e}")

    # ── Detail panel (right column) ───────────────────────────────────
    detail = []
    if selected < len(items):
        item = items[selected]
        is_stale = isinstance(item, StaleSession)
        if item is None:
            detail = [
                "No VPN selected.",
                "",
                "Launches a bare shell on the host network."
            ]
        elif is_stale:
            detail = [
                f"Orphaned namespace: {item.ns_name}",
                "",
                "No matching config. Press d to delete.",
            ]
        else:
            detail = _detail_lines(item)
            if item.ns_name:
                state = "attached" if item.ns_attached else "idle"
                uptime = f"  up {item.ns_uptime}" if item.ns_uptime else ""
                state_line = f"Namespace: {item.ns_name}  [{state}{uptime}]"
                detail = [state_line, ""] + detail

    dx = LIST_W + 1
    for i in range(BODY_H):
        dl = i + detail_scroll
        y = TITLE_H + i
        end_y = h - HINT_H - STATUS_H - 1
        if y >= end_y or dl >= len(detail):
            break

        text = detail[dl]
        try:
            if text.startswith("[") and text.endswith("]"):
                stdscr.attron(curses.A_BOLD)
                stdscr.addstr(y, dx, text[:DETAIL_W - 1])
                stdscr.attroff(curses.A_BOLD)
            elif text.startswith("file:") or REDACTED in text:
                stdscr.attron(curses.A_DIM)
                stdscr.addstr(y, dx, text[:DETAIL_W - 1])
                stdscr.attroff(curses.A_DIM)
            else:
                stdscr.addstr(y, dx, text[:DETAIL_W - 1])
        except curses.error as _e:
            _dbg(f"draw detail dl={i + detail_scroll}: {_e}")

    # ── Hint bar & status bar ─────────────────────────────────────────
    hint = " ↑↓/jk/^FB select   gg/G top/bot   ^D/^U detail   Enter launch   dd delete   x del-all-ns   n new   l/e edit   q quit "
    stdscr.attron(curses.A_DIM)
    stdscr.addstr(h - HINT_H - STATUS_H - 1, 0, hint.ljust(w)[:w])
    stdscr.attroff(curses.A_DIM)

    if status:
        # Truncate very long errors to fit on one line
        truncated = status[:w - 1].ljust(w - 1)
        stdscr.attron(curses.A_BOLD)
        stdscr.addstr(h - STATUS_H - 1, 0, truncated)
        stdscr.attroff(curses.A_BOLD)

    stdscr.noutrefresh()
    curses.doupdate()


# ── Input prompt ──────────────────────────────────────────────────────

def _input_prompt(stdscr, prompt: str) -> str | None:
    """Single-line input overlay. Returns text or None if cancelled."""
    h, w = stdscr.getmaxyx()
    box_w = min(60, w - 4)
    box_h = 3
    by = h // 2 - 1
    bx = (w - box_w) // 2

    curses.curs_set(1)
    text = ""

    while True:
        # Draw box
        stdscr.attron(curses.A_REVERSE)
        for row in range(box_h):
            stdscr.addstr(by + row, bx, " " * box_w)
        stdscr.attroff(curses.A_REVERSE)

        label = f" {prompt}: "
        stdscr.attron(curses.A_BOLD | curses.A_REVERSE)
        stdscr.addstr(by, bx, label[:box_w])
        stdscr.attroff(curses.A_BOLD | curses.A_REVERSE)

        input_x = bx + 1
        input_w = box_w - 2
        stdscr.addstr(by + 1, bx, " " * box_w)
        stdscr.addstr(by + 1, input_x, text[-input_w:])

        hint = " Enter confirm   Esc cancel "
        stdscr.attron(curses.A_DIM | curses.A_REVERSE)
        stdscr.addstr(by + 2, bx, hint.ljust(box_w)[:box_w])
        stdscr.attroff(curses.A_DIM | curses.A_REVERSE)

        stdscr.move(by + 1, input_x + min(len(text), input_w))
        stdscr.refresh()

        key = stdscr.getch()
        if key in (ord("\n"), ord("\r"), curses.KEY_ENTER):
            curses.curs_set(0)
            return text.strip() or None
        elif key in (27,):  # Esc
            curses.curs_set(0)
            return None
        elif key in (curses.KEY_BACKSPACE, 127, 8):
            text = text[:-1]
        elif 32 <= key < 127:
            text += chr(key)


# ── Vim helpers ───────────────────────────────────────────────────────

def _open_vim(stdscr, path: Path):
    editor = os.environ.get("VISUAL") or os.environ.get("EDITOR") or "vim"
    curses.endwin()
    subprocess.call(shlex.split(editor) + [str(path)])
    stdscr.refresh()
    curses.doupdate()


# ── Actions ───────────────────────────────────────────────────────────

def _action_new(stdscr) -> tuple[WgConfig | None, str]:
    name = _input_prompt(stdscr, "New config name")
    if not name:
        return None, ""

    # Sanitise: only alphanum, dash, underscore
    safe = "".join(c for c in name if c.isalnum() or c in "-_")
    if not safe:
        return None, "Invalid name."

    dest_dir = CONFIGS_DIR / safe
    if dest_dir.exists():
        return None, f"'{safe}' already exists."

    dest_dir.mkdir(parents=True)
    conf_path = dest_dir / f"{safe}.conf"
    conf_path.write_text(WG_TEMPLATE.format(name=safe))

    _open_vim(stdscr, conf_path)

    cfg = _parse_config(conf_path)
    return cfg, f"Created {cfg.rel_path}"


def _action_edit(stdscr, cfg: WgConfig) -> tuple[WgConfig, str]:
    _open_vim(stdscr, cfg.path)
    try:
        updated = _parse_config(cfg.path)
    except OSError:
        return cfg, f"File not found: {cfg.rel_path}"
    return replace(updated, ns_name=cfg.ns_name, ns_attached=cfg.ns_attached), f"Saved {updated.rel_path}"


def _action_delete(stdscr, cfg: WgConfig) -> str:
    h, w = stdscr.getmaxyx()
    msg = f" Delete '{cfg.rel_path}'? (y/N) "
    stdscr.attron(curses.A_BOLD | curses.A_REVERSE)
    stdscr.addstr(h // 2, max(0, (w - len(msg)) // 2), msg[:w])
    stdscr.attroff(curses.A_BOLD | curses.A_REVERSE)
    stdscr.refresh()

    key = stdscr.getch()
    if key in (ord("y"), ord("Y")):
        target = cfg.path.parent.resolve()
        configs_root = CONFIGS_DIR.resolve()
        if target == configs_root or target.parent != configs_root:
            return "Cannot delete: config must be exactly one level under configs dir."
        shutil.rmtree(target)
        return f"Deleted {cfg.rel_path}"
    return ""


# ── Namespace helpers ─────────────────────────────────────────────────

def _refresh_tui(stdscr) -> None:
    """Restore TUI after subprocess — safe curses reset after returning from shell."""
    try:
        curses.endwin()          # exit full-screen, restore tty settings
    except curses.error:
        pass                     # already out of full-screen mode
    try:
        stdscr.clear()           # clear screen buffer
        stdscr.refresh()         # push to terminal
        curses.doupdate()
    except curses.error:
        pass                     # ignore draw errors on recovery


def _run_script(args: list[str], stdscr) -> str:
    """Run wg-ns.sh (auto-escalates if needed). Restores terminal first. Returns '' on success."""
    ns_script = SCRIPT_DIR / "wg-ns.sh"
    try:
        curses.endwin()
        proc = subprocess.run(
            [str(ns_script)] + args,
            env={**os.environ, "WG_SHELL_TRACKER": str(TRACKER_DIR)},
        )
    except FileNotFoundError:
        return "wg-ns.sh not found"
    except PermissionError:
        return "Permission denied"
    except Exception as exc:
        return str(exc)
    _refresh_tui(stdscr)
    return "" if proc.returncode == 0 else f"wg-ns.sh exited with code {proc.returncode}"


def launch_session(cfg: WgConfig, stdscr) -> str:
    """Create namespace for cfg (or attach if already exists)."""
    err = validate_config(cfg.path)
    if err:
        return err
    args = [str(cfg.path), "--no-gc"]
    if cfg.link_iface:
        args += ["--link", cfg.link_iface]
    return _run_script(args, stdscr)


def attach_session(ns_name: str, stdscr) -> str:
    """Open a shell in an existing namespace."""
    return _run_script([ns_name, "--mode", "attach", "--no-gc"], stdscr)


def delete_session(ns_name: str, stdscr) -> str:
    """Tear down a namespace and its networking resources."""
    return _run_script([ns_name, "--mode", "delete", "--no-gc"], stdscr)


# ── Main TUI loop ─────────────────────────────────────────────────────

def _confirm(stdscr, msg: str) -> bool:
    h, w = stdscr.getmaxyx()
    stdscr.attron(curses.A_BOLD | curses.A_REVERSE)
    stdscr.addstr(h // 2, max(0, (w - len(msg)) // 2), msg[:w])
    stdscr.attroff(curses.A_BOLD | curses.A_REVERSE)
    stdscr.refresh()
    return stdscr.getch() in (ord("y"), ord("Y"))


def tui(stdscr):
    curses.curs_set(0)
    h, _ = stdscr.getmaxyx()
    visible = max(1, h - 4)
    selected = 0
    list_scroll = 0
    detail_scroll = 0
    status = ""
    count_buf = ""
    pending = ""

    def refresh_items():
        cfgs, live = find_configs()
        orphaned = find_orphaned_sessions(cfgs, live)
        return cfgs, orphaned, cfgs + orphaned + [None]

    configs, orphaned, current_items = refresh_items()
    if not configs:
        status = "No configs found — press n to create one"

    while True:
        _draw(stdscr, current_items, selected, list_scroll, detail_scroll, status)
        status = ""
        key = stdscr.getch()

        n_items = len(current_items)

        # Digit prefix accumulation for motion counts (e.g. 3j, 5G)
        if (ord("1") <= key <= ord("9")) or (key == ord("0") and count_buf):
            count_buf += chr(key)
            continue

        count = int(count_buf) if count_buf else 1
        count_was_set = bool(count_buf)
        count_buf = ""

        # Two-key sequence: gg — jump to top
        if pending == "g":
            pending = ""
            if key == ord("g"):
                selected, list_scroll, detail_scroll = 0, 0, 0
            continue

        # Two-key sequence: dd — delete
        if pending == "d":
            pending = ""
            if key == ord("d"):
                item = current_items[selected]
                if item is None:
                    status = "Nothing to delete."
                elif isinstance(item, StaleSession):
                    if _confirm(stdscr, f" Delete orphaned '{item.ns_name}'? (y/N) "):
                        err = _run_script([item.ns_name, "--mode", "delete"], stdscr)
                        status = f"Deleted {item.ns_name}" if not err else err
                    else:
                        status = "Cancelled."
                    configs, orphaned, current_items = refresh_items()
                    selected = min(selected, len(current_items) - 1)
                elif item.ns_name:
                    if _confirm(stdscr, f" Delete namespace '{item.ns_name}'? (y/N) "):
                        err = delete_session(item.ns_name, stdscr)
                        status = err if err else f"Namespace {item.ns_name} deleted."
                    else:
                        status = "Cancelled."
                    configs, orphaned, current_items = refresh_items()
                    selected = min(selected, len(current_items) - 1)
                else:
                    status = _action_delete(stdscr, item)
                    if status.startswith("Deleted"):
                        configs, orphaned, current_items = refresh_items()
                        selected = min(selected, len(current_items) - 1)
            continue

        # 259/258: xterm arrow keys; 57399/57400: kitty keyboard protocol extended codes
        if key in (curses.KEY_UP, 259, 57399, ord("k"), ord("K")):
            for _ in range(count):
                if selected > 0:
                    selected -= 1
                    detail_scroll = 0
                    if selected < list_scroll:
                        list_scroll = selected

        elif key in (curses.KEY_DOWN, 258, 57400, ord("j"), ord("J")):  # see UP comment
            for _ in range(count):
                if selected < n_items - 1:
                    selected += 1
                    detail_scroll = 0
                    if selected >= list_scroll + visible:
                        list_scroll = selected - visible + 1

        elif key == ord("G"):
            selected = min(count - 1, n_items - 1) if count_was_set else n_items - 1
            list_scroll = max(0, selected - visible + 1)
            detail_scroll = 0

        elif key == ord("g"):
            pending = "g"

        elif key == ord("d"):
            pending = "d"

        elif key == 21:  # Ctrl-u — scroll detail up half page
            detail_scroll = max(0, detail_scroll - visible // 2)

        elif key == 4:   # Ctrl-d — scroll detail down half page
            detail_scroll += visible // 2

        elif key == 2:   # Ctrl-b — page list selection backward
            for _ in range(visible):
                if selected > 0:
                    selected -= 1
                    detail_scroll = 0
                    if selected < list_scroll:
                        list_scroll = selected

        elif key == 6:   # Ctrl-f — page list selection forward
            for _ in range(visible):
                if selected < n_items - 1:
                    selected += 1
                    detail_scroll = 0
                    if selected >= list_scroll + visible:
                        list_scroll = selected - visible + 1

        elif key == curses.KEY_PPAGE:
            detail_scroll = max(0, detail_scroll - visible)

        elif key == curses.KEY_NPAGE:
            detail_scroll += visible

        elif key in (ord("\n"), ord("\r"), curses.KEY_ENTER):
            item = current_items[selected]

            if item is None:
                curses.endwin()
                _preferred = os.environ.get("SHELL", "")
                _shells = ([_preferred] if _preferred else []) + ["fish", "bash", "sh"]
                for _sh in _shells:
                    try:
                        subprocess.run([_sh])
                        break
                    except FileNotFoundError:
                        continue
                _refresh_tui(stdscr)

            elif isinstance(item, StaleSession):
                status = "Orphaned namespace — press dd to delete."

            else:
                # Config: attach if namespace exists, launch if not
                if item.ns_name:
                    err = attach_session(item.ns_name, stdscr)
                else:
                    err = launch_session(item, stdscr)
                if err:
                    status = err
            configs, orphaned, current_items = refresh_items()
            selected = min(selected, len(current_items) - 1)

        elif key == ord("n"):
            new_cfg, status = _action_new(stdscr)
            if new_cfg:
                configs, orphaned, current_items = refresh_items()
                try:
                    selected = next(i for i, c in enumerate(configs) if c.path == new_cfg.path)
                except StopIteration:
                    selected = 0

        elif key in (ord("e"), ord("l")):
            if selected < len(configs):
                updated, status = _action_edit(stdscr, configs[selected])
                configs, orphaned, current_items = refresh_items()
                selected = min(selected, len(current_items) - 1)
            else:
                status = "Select a config to edit."

        elif key == ord("x"):
            all_ns = [c.ns_name for c in configs if c.ns_name] + [s.ns_name for s in orphaned]
            if not all_ns:
                status = "No namespaces to delete."
            elif _confirm(stdscr, f" Delete ALL {len(all_ns)} namespace(s)? (y/N) "):
                for ns in all_ns:
                    delete_session(ns, stdscr)
                status = f"Deleted {len(all_ns)} namespace(s)."
                configs, orphaned, current_items = refresh_items()
                selected = min(selected, len(current_items) - 1)
            else:
                status = "Cancelled."

        elif key == ord("q") or key == 27:
            return

        elif key == curses.KEY_RESIZE:
            h, _ = stdscr.getmaxyx()
            visible = max(1, h - 4)


def main():
    try:
        curses.wrapper(tui)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
