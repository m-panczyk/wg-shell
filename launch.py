#!/usr/bin/env python3
"""TUI launcher: pick a WireGuard config, drop into network namespace shell."""

import curses
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

SCRIPT_DIR = Path(__file__).parent.resolve()
CONFIGS_DIR = SCRIPT_DIR / "configs"
TRACKER_DIR = SCRIPT_DIR / ".wg-tracker"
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


# ── Data model ────────────────────────────────────────────────────────────

@dataclass
class WgConfig:
    path: Path
    label: str
    description: str
    ip: str
    access: str
    link_iface: str = ""  # NEW: equipment interface for multi-link mode
    raw_sections: list[tuple[str, list[tuple[str, str]]]] = field(default_factory=list)

    @property
    def rel_path(self) -> str:
        return str(self.path.relative_to(CONFIGS_DIR))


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


def find_configs() -> list[WgConfig]:
    CONFIGS_DIR.mkdir(exist_ok=True)
    return [_parse_config(p) for p in sorted(CONFIGS_DIR.rglob("*.conf"))]


def _detail_lines(cfg: WgConfig) -> list[str]:
    lines: list[str] = []
    for text in [cfg.description, f"IP: {cfg.ip}" if cfg.ip else "", cfg.access]:
        if text:
            lines.append(text)
    if lines:
        lines.append("")
    for section, pairs in cfg.raw_sections:
        lines.append(f"[{section}]")
        for k, v in pairs:
            display_v = REDACTED if k.lower() in SENSITIVE_KEYS else v
            lines.append(f"  {k} = {display_v}")
        lines.append("")
    if cfg.link_iface:
        lines.append(f"  Equipment Link: {cfg.link_iface} (VETH)")
    lines.append(f"file: {cfg.rel_path}")
    return lines


# ── Session Tracker / Recovery ────────────────────────────────────────────

def get_stale_sessions() -> list[tuple[str, Path]]:
    """Returns [(namespace_name, config_path_or_None)] for orphaned sessions."""
    if not TRACKER_DIR.exists():
        return []
    
    stale = []
    # Map active namespaces to their tracker entries
    for entry in sorted(TRACKER_DIR.iterdir()):
        if not entry.is_file():
            continue
        ns_name = entry.name
        if "veth" in ns_name:
            continue
            
        pid_line = entry.read_text().strip()
        if "PARENT_PID=" in pid_line:
            parent_pid = pid_line.split("=")[1]
            # Check if namespace still exists but owner is dead
            result = subprocess.run(["ip", "netns", "list"], capture_output=True, text=True)
            if ns_name + " " in result.stdout or ns_name == result.stdout.strip():
                # Try to match by config path stored in the tracker, or just list it
                stale.append((ns_name, None))
    return stale


# ── Drawing ───────────────────────────────────────────────────────────────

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
        
        is_stale = isinstance(item, str)  # Stale sessions are just names
        label = item if is_stale else item.label
        ip_tag = f"  {item.ip}" if not is_stale and item.ip else ""
        prefix = '>' if idx == selected else ' '
        row = f" {prefix} {label}{ip_tag}"[:LIST_W - 1]
        
        if idx == selected:
            stdscr.attron(curses.A_REVERSE | curses.A_BOLD)
        stdscr.addstr(y, 0, row.ljust(LIST_W - 1)[:LIST_W - 1])
        if idx == selected:
            stdscr.attroff(curses.A_REVERSE | curses.A_BOLD)

    # ── Divider ───────────────────────────────────────────────────────
    for y in range(TITLE_H, h - HINT_H - STATUS_H - 1):
        try:
            stdscr.addch(y, LIST_W, curses.ACS_VLINE)
        except curses.error:
            pass

    # ── Detail panel (right column) ───────────────────────────────────
    detail = []
    if selected < len(items):
        item = items[selected]
        is_stale = isinstance(item, str)
        if item is None:
            detail = [
                "No VPN selected.",
                "",
                "Launches a bare shell on the host network."
            ]
        elif is_stale:
            detail = [
                f"Orphaned session found: {item}",
                "",
                "Press Enter to recover / attach to this namespace.",
                "It will be automatically cleaned up when you exit."
            ]
        else:
            detail = _detail_lines(item)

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
        except curses.error:
            pass

    # ── Hint bar & status bar ─────────────────────────────────────────
    hint = " ↑↓/jk select   Enter launch/recover   n new   e edit   d delete   m link   q quit "
    stdscr.attron(curses.A_DIM)
    stdscr.addstr(h - HINT_H - STATUS_H - 1, 0, hint.ljust(w)[:w])
    stdscr.attroff(curses.A_DIM)

    if status:
        stdscr.attron(curses.A_BOLD)
        stdscr.addstr(h - STATUS_H - 1, 0, status[:w - 1].ljust(w - 1))
        stdscr.attroff(curses.A_BOLD)

    stdscr.noutrefresh()
    curses.doupdate()


# ── Input prompt ──────────────────────────────────────────────────────────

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


# ── Vim helpers ───────────────────────────────────────────────────────────

def _open_vim(stdscr, path: Path):
    curses.endwin()
    subprocess.call(["vim", str(path)])
    stdscr.refresh()
    curses.doupdate()


# ── Actions ───────────────────────────────────────────────────────────────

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
    updated = _parse_config(cfg.path)
    return updated, f"Saved {updated.rel_path}"


def _action_delete(stdscr, cfg: WgConfig) -> str:
    h, w = stdscr.getmaxyx()
    msg = f" Delete '{cfg.rel_path}'? (y/N) "
    stdscr.attron(curses.A_BOLD | curses.A_REVERSE)
    stdscr.addstr(h // 2, max(0, (w - len(msg)) // 2), msg[:w])
    stdscr.attroff(curses.A_BOLD | curses.A_REVERSE)
    stdscr.refresh()

    key = stdscr.getch()
    if key in (ord("y"), ord("Y")):
        shutil.rmtree(cfg.path.parent)
        return f"Deleted {cfg.rel_path}"
    return ""


# ── Namespace helpers ─────────────────────────────────────────────────────

def _check_root() -> bool:
    """Return True if running as root (or we have /var/run/netns write access)."""
    try:
        with open("/var/run/netns/.wg-perm-test", "w") if os.path.exists("/var/run/netns") else open("/run/netns/.wg-perm-test", "w"):
            pass
        return True
    except PermissionError:
        return False
    except FileNotFoundError:
        # Neither dir exists — namespace support probably not available
        return False
    finally:
        for p in ("/var/run/netns/.wg-perm-test", "/run/netns/.wg-perm-test"):
            try:
                os.remove(p)
            except OSError:
                pass


def launch_session(cfg: WgConfig | None):
    ns_script = SCRIPT_DIR / "wg-ns.sh"
    
    # Pre-flight root check with a user-friendly message
    if not _check_root():
        print("\n[Error] Network namespace operations require root/sudo.")
        print("        Run as: sudo python3 launch.py")
        sys.exit(126)

    cmd = [str(ns_script), str(cfg.path)]
    if cfg.link_iface:
        cmd += ["--link", cfg.link_iface]
    
    print(f"\nLaunching namespace shell...")
    os.execv(str(ns_script), cmd)


def recover_session(ns_name: str):
    ns_script = SCRIPT_DIR / "wg-ns.sh"
    
    # Pre-flight root check
    if not _check_root():
        print("\n[Error] Network namespace operations require root/sudo.")
        print("        Run as: sudo python3 launch.py")
        sys.exit(126)
    
    cmd = [str(ns_script), ns_name, "--mode", "restore"]
    
    print(f"\nRecovering namespace session...")
    os.execv(str(ns_script), cmd)


# ── Main TUI loop ─────────────────────────────────────────────────────────

def tui(stdscr):
    curses.curs_set(0)

    configs = find_configs()
    selected = 0
    list_scroll = 0
    detail_scroll = 0
    status = ""

    if not configs:
        status = f"No configs found — press n to create one"

    h, _ = stdscr.getmaxyx()
    visible = max(1, h - 4)

    # Check for stale/leaked sessions on startup
    stale = get_stale_sessions()
    if stale:
        status = f"WARNING: {len(stale)} stale session(s) detected! (Press Enter to recover)"

    def items_len():
        return len(configs) + len(stale) + 1

    while True:
        # Combine configs and stale sessions for the list
        current_items = [c for c in configs] + stale + [None]
        
        _draw(stdscr, current_items, selected, list_scroll, detail_scroll, status)
        key = stdscr.getch()
        status = ""

        # ── Navigation (robust: support curses keys + numeric fallbacks) ──
        if key in (curses.KEY_UP, 259, 57399, ord("k"), ord("K")):          # KEY_UP + numeric + vim k/K
            if selected > 0:
                selected -= 1
                detail_scroll = 0
                if selected < list_scroll:
                    list_scroll = selected

        elif key in (curses.KEY_DOWN, 261, 57400, ord("j"), ord("J")):      # KEY_DOWN + numeric + vim j/J
            if selected < items_len() - 1:
                selected += 1
                detail_scroll = 0
                if selected >= list_scroll + visible:
                    list_scroll = selected - visible + 1

        elif key == curses.KEY_PPAGE:
            detail_scroll = max(0, detail_scroll - visible)

        elif key == curses.KEY_NPAGE:
            detail_scroll += visible

        elif key in (ord("\n"), ord("\r"), curses.KEY_ENTER):
            chosen_item = current_items[selected]
            
            if chosen_item is None:
                # Launch without VPN
                status = "Launching bare shell..."
                curses.endwin()
                os.execvp("fish", ["fish"])
                return
            
            elif isinstance(chosen_item, str):
                # Recover stale session
                recover_session(chosen_item)
                return
                
            else:
                # Launch new VPN session
                launch_session(chosen_item)
                return

        elif key == ord("n"):
            new_cfg, status = _action_new(stdscr)
            if new_cfg:
                configs = find_configs()
                # Select the newly created config
                try:
                    selected = next(i for i, c in enumerate(configs) if c.path == new_cfg.path)
                except StopIteration:
                    selected = 0

        elif key == ord("e"):
            if selected < len(configs):
                updated, status = _action_edit(stdscr, configs[selected])
                configs[selected] = updated
            else:
                status = "Nothing to edit."

        elif key == ord("d"):
            if selected < len(configs):
                status = _action_delete(stdscr, configs[selected])
                if status.startswith("Deleted"):
                    configs = find_configs()
                    selected = min(selected, items_len() - 1)
            else:
                status = "Cannot delete (no VPN)."

        elif key == ord("m"):
            if selected < len(configs):
                cfg = configs[selected]
                if not cfg.link_iface:
                    status = "No equipment interface configured in this config."
                else:
                    status = f"Starting equipment session for '{cfg.label}'..."
                    curses.endwin()
                    launch_session(cfg)
                    return
            else:
                status = "Nothing to link."

        elif key in (ord("q"), ord("Q"), 27):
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
