# WireGuard Shell Launcher

A lightweight terminal UI for managing WireGuard configurations and launching isolated network namespaces with VPN tunnels.

## Features

* **Pure & Equipment Modes**: Connect to remote VPNs or bridge to USB-ethernet connected equipment simultaneously via VETH pairs.
* **Crash-Safe Recovery**: Tracks active sessions. If your terminal crashes or SSH drops, you can restore the orphaned namespace on next launch.
* **TUI Management**: Create, edit, and delete WireGuard configs directly from the curses menu (`n`, `e`, `d`).

## Quick Start

1. Place your `.conf` files in `configs/vpn/`.
2. Run: `python3 launch.py`
3. Select a config and press **Enter**.

### Equipment Link Mode (VETH)

To configure USB-connected devices (PLCs, switches) while keeping internet on the host:

1. Add a `[Link]` section to your WireGuard config:
   ```ini
   [Link]
   Interface = enp3s0u1  # Physical USB-ethernet device name
   Address = 192.168.5.0/24  # Subnet — host gets .1, namespace eq0 gets .2
   ```
   If `Address` is omitted, defaults to `192.168.5.x/24`. The IPs are auto-derived: host=network+1, ns=gateway+2 (e.g., `/24` → 192.168.5.1/24 host, 192.168.5.2/24 ns).

2. Launch normally — equipment link is enabled automatically when the config contains a `[Link]` section.
3. The shell will have `wg0` for VPN traffic and `eq0` (VETH link) for direct equipment access.

## Architecture

* **`launch.py`**: Python TUI for config discovery, parsing, and workflow.
* **`wg-ns.sh`**: Strict POSIX shell engine handling namespace lifecycle, routing, and DNS preservation.
* **`/run/wg-shell`** (or `$WG_SHELL_TRACKER`): Session state directory for tracking active/orphaned namespaces.

## Troubleshooting

* **"Stale session" warnings on startup?** A previous terminal crashed or SSH dropped. Press **Enter** on the stale entry to recover it, or **d** to force-remove the orphaned namespace.
* **No DNS inside the shell?** `wg-quick` overwrites `/etc/resolv.conf`. The engine automatically saves and restores your host's DNS configuration on every launch.

## Known Limitations

* **SIGKILL (kill -9) leaves orphaned sessions**: The cleanup trap catches EXIT, INT, and TERM signals but not SIGKILL (by design — `trap` does not support SIGKILL). A `kill -9` will leave the network namespace behind until the next launch's garbage collection sweep detects and removes it. Always use Ctrl-C or `SIGTERM` to exit cleanly.
