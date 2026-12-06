# systemd diagnostics quick reference (single host)

Read-only commands, ordered host -> unit -> journal -> cgroup. Safe to run on
production hosts at any time. Always pass `--no-pager` and bound `journalctl`
output with `-n` or `--since`.

## Host and manager health

| Command | Purpose |
|---------|---------|
| `systemctl --version` | Installed systemd version and compiled feature flags |
| `systemctl is-system-running` | Overall boot/runtime state (`running`, `degraded`, `starting`, `maintenance`) |
| `systemctl list-units --failed --no-pager` | Currently failed units across the system manager |
| `systemctl list-units --type=service --state=running --no-pager \| head -50` | Bounded snapshot of running services |
| `systemctl list-timers --all --no-pager` | Active and inactive scheduled timers with next/last trigger times |
| `systemd-analyze time` | Firmware/loader/kernel/userspace boot timing summary |
| `systemd-analyze blame --no-pager \| head -20` | Top 20 slowest units during last boot |
| `systemd-analyze critical-chain --no-pager` | Critical-path dependency chain blocking default target |

## Single unit inspection

| Command | Purpose |
|---------|---------|
| `systemctl status --no-pager -- <unit>` | Concise unit state, PID, memory/CPU, and recent log tail |
| `systemctl is-active -- <unit>` | Script-friendly active state (`active`, `inactive`, `failed`, `activating`) |
| `systemctl is-enabled -- <unit>` | Boot enablement state (`enabled`, `disabled`, `static`, `masked`) |
| `systemctl cat --no-pager -- <unit>` | Effective unit file plus all `/etc/systemd/system/<unit>.d/*.conf` drop-ins |
| `systemctl show --no-pager -p LoadState,ActiveState,SubState,Result,NRestarts,ExecMainStatus,FragmentPath -- <unit>` | Machine-readable failure and restart counters |
| `systemctl list-dependencies --no-pager -- <unit>` | Forward dependency tree (`Requires`, `Wants`, `ConsistsOf`) |
| `systemctl list-dependencies --reverse --no-pager -- <unit>` | Reverse dependents (blast radius before stopping/restarting) |

## Bounded journal triage

| Command | Purpose |
|---------|---------|
| `journalctl --no-pager -n 50 -- _SYSTEMD_UNIT=<unit> + UNIT=<unit>` | Last 50 lines for a unit (daemon output + PID 1 lifecycle events) |
| `journalctl --no-pager --since "30 min ago" -p err -n 100` | Recent error-or-higher messages host-wide, bounded to 100 lines |
| `journalctl --no-pager -b -p warning -n 100` | Warnings and errors from the current boot |
| `journalctl --no-pager -b -1 -n 100` | Tail of the previous boot (requires persistent `/var/log/journal`) |
| `journalctl --no-pager -k --since "1 hour ago" -n 100` | Kernel ring buffer events (OOM killer, hardware, segfaults) |
| `journalctl --disk-usage` | Current disk footprint of archived and active journal files |

## Unit validation and cgroup / OOM checks

| Command | Purpose |
|---------|---------|
| `systemd-analyze verify -- /etc/systemd/system/<unit>` | Static syntax, ordering cycle, and executable path verification |
| `systemd-analyze calendar --iterations=5 "<expr>"` | Preview next 5 trigger timestamps for an `OnCalendar=` expression |
| `systemctl show --no-pager -p MemoryCurrent,MemoryHigh,MemoryMax,MemoryPeak,OOMPolicy,TasksCurrent,TasksMax -- <unit>` | Live cgroup v2 memory limits, peak usage, and OOM policy |
| `systemd-cgtop -b -n 1 --depth=3 \| head -30` | One-shot non-interactive cgroup CPU/memory/IO snapshot |
| `systemctl show --no-pager -p NeedDaemonReload -- <unit>` | Check whether on-disk unit or drop-in files differ from PID 1 memory |

## Built-in diagnostic helper

```bash
# Machine-readable or human-readable read-only checks (zero external deps)
./scripts/systemd-inspect.sh summary
./scripts/systemd-inspect.sh status --unit nginx.service --json
./scripts/systemd-inspect.sh failed --limit 20
./scripts/systemd-inspect.sh timers
./scripts/systemd-inspect.sh journal --unit nginx.service --since "1 hour ago" --lines 50
./scripts/systemd-inspect.sh unit-check --file /etc/systemd/system/myapp.service
./scripts/systemd-inspect.sh boot --limit 15
```
