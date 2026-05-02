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


# ── Data model ────────────────────────────────────────────────────────

@dataclass(frozen=True)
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


@dataclass(frozen=True)
class StaleSession:
    """Discriminator for orphaned namespace sessions (fixes Issue #12)."""
    ns_name: str
    config_path: Path | None = None  # Loaded from tracker CONF metadata if available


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


# ── Session Tracker / Recovery ────────────────────────────────────────

def _read_tracker(entry: Path) -> dict[str, str]:
    """Parse a tracker file into a dict of key→value."""
    result: dict[str, str] = {}
    for line in entry.read_text().splitlines():
        if "=" in line:
            k, _, v = line.partition("=")
            result[k.strip()] = v.strip()
    return result


def find_active_session(cfg: WgConfig) -> str | None:
    """Return ns_name of a live session for this config, or None."""
    if not TRACKER_DIR.exists():
        return None
    ns_result = subprocess.run(["ip", "netns", "list"], capture_output=True, text=True)
    live_ns = {line.split("(")[0].strip() for line in ns_result.stdout.splitlines() if line.strip()}
    for entry in TRACKER_DIR.iterdir():
        if not entry.is_file() or "veth" in entry.name:
            continue
        meta = _read_tracker(entry)
        if meta.get("CONF") != str(cfg.path):
            continue
        ns_name = entry.name
        if ns_name not in live_ns:
            continue
        pid = meta.get("PARENT_PID", "")
        if pid:
            try:
                os.kill(int(pid), 0)
                return ns_name  # namespace alive, PID alive → active session
            except (OSError, ValueError):
                pass
    return None


def get_stale_sessions() -> list[StaleSession]:
    """Returns [StaleSession] for orphaned sessions.
    
    Detects two kinds of orphaning:
      1) Tracker file exists but namespace is gone (orphaned tracker)
      2) Namespace exists but no tracker file (orphaned namespace, e.g. from crash)
    """
    stale = []
    
    # ── Pass 1: Check all tracker files — find ones with missing namespaces ──
    if TRACKER_DIR.exists():
        result = subprocess.run(["ip", "netns", "list"], capture_output=True, text=True)
        existing_ns_names: set[str] = set()
        for ns_line in result.stdout.strip().split("\n"):
            ns_line = ns_line.strip()
            if ns_line:
                name = ns_line.split("(")[0].strip()
                existing_ns_names.add(name)

        for entry in sorted(TRACKER_DIR.iterdir()):
            if not entry.is_file():
                continue
            ns_name = entry.name
            if "veth" in ns_name:
                continue

            # Namespace missing but tracker exists → orphaned tracker
            if ns_name not in existing_ns_names:
                config_path: Path | None = None
                pid_line = entry.read_text().strip()
                for line in pid_line.split("\n"):
                    stripped = line.strip()
                    if stripped.startswith("CONF="):
                        conf_file = stripped[5:]
                        if conf_file and (CONFIGS_DIR / conf_file).is_file():
                            config_path = CONFIGS_DIR / conf_file
                        break
                stale.append(StaleSession(ns_name=ns_name, config_path=config_path))
                continue

            # Namespace exists — check if PID owner is alive
            pid_line = entry.read_text().strip()
            parent_pid: str | None = None
            for line in pid_line.split("\n"):
                stripped = line.strip()
                if stripped.startswith("PARENT_PID="):
                    parent_pid = stripped[11:]
                    break

            is_alive = False
            if parent_pid:
                try:
                    os.kill(int(parent_pid), 0)
                    is_alive = True
                except (OSError, ValueError):
                    is_alive = False

            # Namespace exists but PID owner dead → stale session
            if not is_alive:
                config_path: Path | None = None
                for line in pid_line.split("\n"):
                    stripped = line.strip()
                    if stripped.startswith("CONF="):
                        conf_file = stripped[5:]
                        if conf_file and (CONFIGS_DIR / conf_file).is_file():
                            config_path = CONFIGS_DIR / conf_file
                        break
                stale.append(StaleSession(ns_name=ns_name, config_path=config_path))

    # ── Pass 2: Check for namespaces with no tracker file ──
    result = subprocess.run(["ip", "netns", "list"], capture_output=True, text=True)
    all_ns_names: set[str] = set()
    for ns_line in result.stdout.strip().split("\n"):
        ns_line = ns_line.strip()
        if ns_line:
            name = ns_line.split("(")[0].strip()
            all_ns_names.add(name)

    tracker_ns_names: set[str] = set()
    if TRACKER_DIR.exists():
        for entry in TRACKER_DIR.iterdir():
            if entry.is_file() and "veth" not in entry.name:
                tracker_ns_names.add(entry.name)

    orphaned = all_ns_names - tracker_ns_names
    for ns_name in sorted(orphaned):
        stale.append(StaleSession(ns_name=ns_name))

    return stale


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

        is_stale = isinstance(item, StaleSession)  # Issue #12 fix: typed discriminator
        label = item.ns_name if is_stale else item.label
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
        is_stale = isinstance(item, StaleSession)  # Issue #12 fix: typed discriminator
        if item is None:
            detail = [
                "No VPN selected.",
                "",
                "Launches a bare shell on the host network."
            ]
        elif is_stale:
            cfg_hint = ""
            if item.config_path:
                cfg_hint = f"  Config: {item.config_path.relative_to(CONFIGS_DIR)}"
            detail = [
                f"Orphaned session: {item.ns_name}{cfg_hint}",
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
    hint = " ↑↓/jk select   Enter launch/recover   d/x delete   m link   n new   e edit   q quit "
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
    curses.endwin()
    subprocess.call(["vim", str(path)])
    stdscr.refresh()
    curses.doupdate()


# ── Session Cleanup ───────────────────────────────────────────────────

def _cleanup_stale_sessions(stdscr, stale: list[StaleSession]) -> str:
    """Remove ALL stale sessions immediately — namespace + tracker files."""
    if not stale:
        return "No stale sessions to clean up."

    h, w = stdscr.getmaxyx()
    msg = f" Delete {len(stale)} stale session(s)? (y/N) ".center(w)[:w]
    stdscr.attron(curses.A_BOLD | curses.A_REVERSE)
    stdscr.addstr(h // 2 - 1, max(0, (w - len(msg)) // 2), msg.ljust(w)[:w])
    stdscr.attroff(curses.A_BOLD | curses.A_REVERSE)
    stdscr.refresh()

    key = stdscr.getch()
    if key not in (ord("y"), ord("Y")):
        return "Cleanup cancelled."

    removed = 0
    for s in stale:
        # Remove namespace
        subprocess.run(["ip", "netns", "del", s.ns_name], capture_output=True)
        # Remove tracker file
        tracker_file = TRACKER_DIR / s.ns_name
        if tracker_file.is_file():
            tracker_file.unlink()
        removed += 1

    return f"Removed {removed} stale session(s)."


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
        # Clean up any stale sessions associated with this config
        rel = cfg.rel_path
        if TRACKER_DIR.exists():
            for entry in TRACKER_DIR.iterdir():
                if not entry.is_file() or "veth" in entry.name:
                    continue
                try:
                    content = entry.read_text().strip()
                    for line in content.split("\n"):
                        stripped = line.strip()
                        if stripped.startswith("CONF=") and stripped[5:] == rel:
                            ns_name = entry.name
                            subprocess.run(["ip", "netns", "del", ns_name], capture_output=True)
                            entry.unlink()
                except Exception:
                    pass  # Skip entries we can't read/parse
        shutil.rmtree(cfg.path.parent)
        return f"Deleted {cfg.rel_path}"
    return ""


# ── Namespace helpers ─────────────────────────────────────────────────

def _refresh_tui(stdscr) -> None:
    """Przywróć TUI po wyjściu z sesji — bezpieczny reset curses po subprocess."""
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


def _cleanup_stale_ns(ns_name: str) -> None:
    """Destroy a stale namespace and remove its tracker file. No-ops if gone."""
    subprocess.run(["ip", "netns", "del", ns_name], capture_output=True)
    tracker = TRACKER_DIR / ns_name
    if tracker.is_file():
        tracker.unlink()


def launch_session(cfg: WgConfig, stdscr, timeout: int = 300) -> str:
    """Launch wg-ns.sh via subprocess. Returns error message or '' on success."""
    ns_script = SCRIPT_DIR / "wg-ns.sh"

    cmd = [str(ns_script), str(cfg.path), "--no-gc"]
    if cfg.link_iface:
        cmd += ["--link", cfg.link_iface]

    try:
        curses.endwin()  # restore terminal before handing it to the child shell
        proc = subprocess.run(cmd, timeout=timeout)
    except FileNotFoundError:
        return "wg-ns.sh not found"
    except PermissionError:
        return "Permission denied running wg-ns.sh (check sudoers config)"
    except subprocess.TimeoutExpired:
        # Child was killed — clean up any stale namespace left behind.
        ns_name = f"wg-{cfg.label}-{os.getpid()}"
        _cleanup_stale_ns(ns_name)
        return f"Session timed out after {timeout}s — namespace cleaned up."
    except Exception as exc:
        return f"Failed to launch session: {exc}"

    _refresh_tui(stdscr)

    if proc.returncode == 0:
        return ""
    else:
        # On failure, try to detect and clean up stale namespace
        ns_name = f"wg-{cfg.label}-{os.getpid()}"
        _cleanup_stale_ns(ns_name)
        return f"Session exited with code {proc.returncode}"


def recover_session(ns_name: str, stdscr, timeout: int = 300) -> str:
    """Recover an orphaned namespace. Same TTY-aware pattern as launch."""
    ns_script = SCRIPT_DIR / "wg-ns.sh"

    cmd = [str(ns_script), ns_name, "--mode", "restore", "--no-gc"]

    try:
        curses.endwin()  # restore terminal before handing it to the child shell
        proc = subprocess.run(cmd, timeout=timeout)
    except FileNotFoundError:
        return "wg-ns.sh not found"
    except PermissionError:
        return "Permission denied running wg-ns.sh (check sudoers config)"
    except subprocess.TimeoutExpired:
        # Auto-cleanup on timeout — no hanging GC prompt
        _cleanup_stale_ns(ns_name)
        return f"Recovery timed out after {timeout}s — namespace cleaned up."
    except Exception as exc:
        return f"Failed to recover session: {exc}"

    _refresh_tui(stdscr)

    if proc.returncode == 0:
        return ""
    else:
        # On failure, clean up the orphaned namespace
        _cleanup_stale_ns(ns_name)
        return f"Recovery exited with code {proc.returncode}"


# ── Main TUI loop ─────────────────────────────────────────────────────

def tui(stdscr):
    curses.curs_set(0)

    configs = find_configs()
    selected = 0
    list_scroll = 0
    detail_scroll = 0
    status = ""  # message for the next _draw() cycle

    if not configs:
        status = f"No configs found — press n to create one"

    h, _ = stdscr.getmaxyx()
    visible = max(1, h - 4)

    # Check for stale/leaked sessions on startup — offer immediate cleanup
    stale = get_stale_sessions()
    if stale:
        status = f"WARNING: {len(stale)} stale session(s) detected! Press 'd' to delete, Enter to recover"

    def items_len():
        return len(configs) + len(stale) + 1

    while True:

        # Combine configs and stale sessions for the list
        current_items = [c for c in configs] + stale + [None]

        _draw(stdscr, current_items, selected, list_scroll, detail_scroll, status)
        key = stdscr.getch()

        # ── Navigation (robust: support curses keys + numeric fallbacks) ──
        if key in (curses.KEY_UP, 259, 57399, ord("k"), ord("K")):
            if selected > 0:
                selected -= 1
                detail_scroll = 0
                if selected < list_scroll:
                    list_scroll = selected

        elif key in (curses.KEY_DOWN, 261, 57400, ord("j"), ord("J")):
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
                # Launch without VPN — exit curses so shell gets the raw TTY
                curses.endwin()
                shells_found = False
                last_exit = 0
                for _shell in ["fish", "bash", "sh"]:
                    try:
                        _proc = subprocess.run([_shell])
                        last_exit = _proc.returncode
                        shells_found = True
                        break
                    except FileNotFoundError:
                        continue
                if not shells_found:
                    curses.curs_set(0)
                    stdscr.refresh()
                    curses.doupdate()
                    status = "ERROR: no shell available (fish/bash/sh not found)"
                elif last_exit != 0:
                    _refresh_tui(stdscr)
                    status = f"Shell exited with code {last_exit}"
                else:
                    _refresh_tui(stdscr)
                continue

            elif isinstance(chosen_item, StaleSession):  # Issue #12 fix: typed discriminator
                # Recover stale session — use subprocess to capture errors
                result = recover_session(chosen_item.ns_name, stdscr)
                if result:
                    status = f"Recovery failed: {result}"
                continue

            else:
                # Block duplicate sessions — same config can only run once
                active_ns = find_active_session(chosen_item)
                if active_ns:
                    result = recover_session(active_ns, stdscr)
                    if result:
                        status = f"Attach failed: {result}"
                    continue
                result = launch_session(chosen_item, stdscr)
                if result:
                    status = f"Launch failed: {result}"
                continue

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
            # Delete config (normal) OR stale session
            if selected >= len(configs) and selected < items_len() - 1:
                # Focused on a stale session — delete that one immediately
                stale_idx = selected - len(configs)
                if 0 <= stale_idx < len(stale):
                    s = stale[stale_idx]
                    h, w = stdscr.getmaxyx()
                    msg = f" Delete orphaned '{s.ns_name}'? (y/N) ".center(w)[:w]
                    stdscr.attron(curses.A_BOLD | curses.A_REVERSE)
                    stdscr.addstr(h // 2, max(0, (w - len(msg)) // 2), msg.ljust(w)[:w])
                    stdscr.attroff(curses.A_BOLD | curses.A_REVERSE)
                    stdscr.refresh()

                    confirm = stdscr.getch()
                    if confirm in (ord("y"), ord("Y")):
                        # Remove namespace
                        subprocess.run(["ip", "netns", "del", s.ns_name], capture_output=True)
                        # Remove tracker file
                        tracker_file = TRACKER_DIR / s.ns_name
                        if tracker_file.is_file():
                            tracker_file.unlink()
                        stale.pop(stale_idx)
                        selected = min(selected, items_len() - 1)
                        status = f"Removed orphaned session: {s.ns_name}"
                    else:
                        status = "Deletion cancelled."
                continue

            elif selected < len(configs):
                status = _action_delete(stdscr, configs[selected])
                if status.startswith("Deleted"):
                    configs = find_configs()
                    selected = min(selected, items_len() - 1)
            else:
                status = "Nothing to delete."

        elif key == ord("m"):
            if selected < len(configs):
                cfg = configs[selected]
                if not cfg.link_iface:
                    status = "No equipment interface configured in this config."
                else:
                    status = f"Starting equipment session for '{cfg.label}'..."
                    result = launch_session(cfg, stdscr)
                    if result:
                        status = f"Equipment session failed: {result}"
                    continue
            else:
                status = "Nothing to link."

        elif key == ord("x"):
            # Bulk cleanup ALL stale sessions (immediate, no recovery)
            if stale:
                status = _cleanup_stale_sessions(stdscr, stale)
                stale = get_stale_sessions()  # refresh list after cleanup
                selected = min(selected, items_len() - 1)
            else:
                status = "No stale sessions to clean up."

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
