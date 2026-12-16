# netview

btop-style network inspector & diagnostics for Linux, written in Rust.

One command tells you **how the machine's networking is configured** and
**what needs fixing** — with actionable fixes, not just data.

```
┌ netview ─────────────────────────────────────────────────────────┐
│ netview-host   up 3d 1h   ↓ 1.2 MiB/s   ↑ 340 KiB/s          │
│ FAIL:0 WARN:2 INFO:1                                             │
└──────────────────────────────────────────────────────────────────┘
  Overview │ Interfaces │ Routes │ Firewall │ Sockets │ DNS │ Diagnostics
```

## What it shows

| Tab           | Content |
|---------------|---------|
| Overview      | interface summary + live rx/tx rates + sparkline history, default route, firewall status, top findings |
| Interfaces    | every NIC: type (nic/bridge/veth/tunnel/lo), operstate, carrier, negotiated speed & duplex, MTU, MAC, byte/error counters, live rates, all addresses |
| Routes        | full IPv4 routing table (IPv6 rows dimmed), default route highlighted |
| Firewall      | ufw status + allowed ports, nftables tables/rule counts, iptables policies + sample rules |
| Sockets       | every listening TCP/UDP socket with owning process; yellow = bound to all interfaces |
| DNS           | resolv.conf nameservers, options, nsswitch, systemd-resolved detection |
| Diagnostics   | ranked findings with suggested fixes |

## Diagnostics engine

Rules include (severity → fix):

- **FAIL** no default route → `ip route add default via <gw>`
- **WARN** NIC up but negotiated at **10 Mbps** → classic bad-cable/switch-port symptom
- **WARN** NIC up but no carrier → cable unplugged / switch port down
- **WARN** NIC up with no IPv4 address → missing DHCP lease
- **WARN** no active firewall (ufw inactive + no nft rules + iptables ACCEPT-all) → `ufw enable && ufw allow 22/tcp`
- **WARN** sshd exposed on all interfaces without a firewall
- **WARN** RX error counters > 0 → physical-layer problems
- **INFO** unusual MTU, stale-looking default route, bridge down with members attached, IPv6-only gaps, ports exposed without firewall
- **INFO** firewall data needs root → run with sudo for the full picture

## Usage

```
netview              # interactive TUI (tab/arrows to switch, r refresh, q quit)
netview --plain      # one-shot text report, no TUI (for scripts / SSH-on-the-fly)
netview -i 5         # TUI refresh interval in seconds
sudo netview         # full firewall detail + process names for all sockets
```

## Data sources (no daemons, read-only)

`ip -j -s link show`, `ip -j addr show`, `ip -j route show`,
`/sys/class/net/*` (speed/duplex/carrier), `/proc/uptime`,
`nft -j list ruleset`, `iptables -S`, `ufw status`, `ss -ltnp/-lunp`,
`/etc/resolv.conf`, `/etc/nsswitch.conf`.

## Build

```
cargo build --release
```

Requires Rust 2021 + ratatui/crossterm/serde. Tested on aarch64 Linux.
`cargo test` renders every tab through ratatui's TestBackend and writes
`snapshot.txt` for visual regression.
