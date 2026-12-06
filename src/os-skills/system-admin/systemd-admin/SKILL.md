---
name: systemd-admin
version: 0.1.0
description: Use this skill when operating and diagnosing systemd on a Linux host - inspecting unit health, investigating failed services and restart loops, auditing systemd timers, performing bounded journalctl triage, verifying unit files and drop-in overrides with systemd-analyze verify, checking cgroup memory pressure and OOM kills, and following a safe daemon-reload/restart checklist. Triggers on systemctl status/show/list-units/list-timers/cat, failed services, restart storms, journalctl error analysis, systemd-analyze verify/blame/time, unit file safety reviews, and cgroup OOM troubleshooting.
layer: system
lifecycle: production
category: system-admin
tags: [systemd, systemctl, journalctl, timers, cgroups, service-management, linux, troubleshooting]
dependencies: []
platforms:
  - cosh
  - claude-code
  - gemini-cli
  - openai-codex
license: Apache-2.0
maintainers:
  - github: XinOrigin
---

# systemd Operational Administration

Single-host day-2 administration and read-only diagnostics for Linux hosts
managed by `systemd`. This skill treats every running server as a production
asset: read-only inspection always comes first, `journalctl` queries are
strictly bounded, unit changes are verified statically before
`systemctl daemon-reload`, secrets in `Environment=` and logs are never echoed
in plaintext, and destructive or access-critical unit operations require
explicit user confirmation.

---

## When to use this skill

Trigger this skill when the user:

- Wants to inspect overall systemd host health (`is-system-running`, boot
  timing, slow startup units) or the live status of a specific unit
- Needs to investigate failed units, crash/restart loops (`NRestarts`,
  `StartLimitBurst`, exit codes), or `degraded` system state
- Wants to audit scheduled `.timer` units (`list-timers --all`, missed runs,
  `OnCalendar=` schedules, `Persistent=true`)
- Needs bounded `journalctl` log triage for a unit, priority level, boot, or
  kernel OOM event
- Wants to audit or validate a `.service` / `.timer` / `.socket` unit file or
  drop-in override before `daemon-reload`
- Suspects cgroup memory pressure, `MemoryMax` throttling, or `oom-kill`
  terminations on a managed service
- Needs a safe, reversible procedure for `daemon-reload`, `reload`, `restart`,
  or `reset-failed`

Do NOT trigger this skill for:

- General Alibaba Cloud Linux host networking, `firewalld`, `nmcli`, SSH
  configuration, or `yum` package tasks — use `alinux-admin`
- Container runtime diagnostics (`docker ps`, `docker logs`, Compose) — use
  `docker-admin`
- Kernel `sysctl` parameter tuning and profiling — use `ktuner`
- Database-internal diagnostics (SQL queries, locks, replication, Redis
  `INFO`) — use `mysql-admin` or `redis-admin` (use `systemd-admin` only for
  the surrounding OS service unit, restart policy, and cgroup limits)
- Writing application business code or debugging language-level logic inside
  the managed daemon

---

## Key principles

1. **Read-only first** — Always diagnose with `status`, `show`, `list-units`,
   `list-timers`, `cat`, `systemd-analyze verify`, and bounded `journalctl`
   before proposing any state-changing command (`start`, `stop`, `restart`,
   `reload`, `enable`, `disable`, `mask`, `daemon-reload`, `reset-failed`).
2. **Always bound output and avoid interactive pagers** — Agent runtimes are
   non-interactive. Always pass `--no-pager` and bound `journalctl` with `-n`
   and/or `--since`. Never run a bare `journalctl -f` follow or `systemctl edit`
   interactive editor session.
3. **Separate options from unit names with `--`** — Always pass `--` before
   unit names or file paths (`systemctl status --no-pager -- <unit>`,
   `systemd-analyze verify -- <file>`, `journalctl --no-pager -n 50 -- _SYSTEMD_UNIT=<unit> + UNIT=<unit>`)
   to prevent option injection when unit names originate from untrusted input.
4. **Verify before `daemon-reload` and prefer drop-ins** — Never edit
   vendor-packaged `/usr/lib/systemd/system/*` files directly. Put overrides in
   `/etc/systemd/system/<unit>.d/override.conf`, run `systemd-analyze verify`,
   and confirm blast radius (`list-dependencies --reverse`) before reloading.
5. **Protect secrets and credentials** — Never store or print plaintext
   passwords, API keys, bearer tokens, or cookies from `Environment=`
   directives or journal lines. Use `EnvironmentFile=` (`chmod 0600`) or
   systemd `LoadCredential=` / `SetCredentialEncrypted=` instead.
6. **Degrade gracefully in non-systemd containers** — Containers and chroots
   frequently lack PID 1 systemd or a D-Bus system bus. Detect this explicitly
   rather than mistaking bus connection errors for a crashed host service, and
   use offline `unit-check --file` / `--log-file` inspection when needed.

---

## Step zero: probe the environment

Run read-only environment checks before inspecting individual services:

```bash
# Confirm CLI tools and systemd version
command -v systemctl journalctl systemd-analyze
systemctl --version | head -2

# Overall manager state (handles container/non-systemd PID 1 explicitly)
systemctl is-system-running 2>&1 || true

# Or run the bundled read-only diagnostic helper (human-readable or --json)
./scripts/systemd-inspect.sh summary
./scripts/systemd-inspect.sh summary --json
```

If `systemctl` reports `System has not been booted with systemd as init system`,
`Failed to connect to bus`, `Failed to connect to system scope bus`, or
`Failed to get D-Bus connection`, the environment is a non-systemd container or
chroot. Report `available: false` (`state: unavailable`), do not claim services
are crashed, and switch to offline unit-file (`unit-check --file`) or exported
log (`journal --log-file`) checks.

---

## Built-in read-only diagnostic helper

This skill ships a zero-dependency wrapper (`scripts/systemd-inspect.sh`) and
Python 3.8+ standard-library helper (`scripts/systemd_diagnose.py`) that
enforces `LC_ALL=C`, `--` argument separation, bounded 16 MiB file reads,
linear-time secret redaction, and container-safe degradation:

```bash
# Host status or single-unit health (includes cgroup memory & redacted Environment)
./scripts/systemd-inspect.sh status
./scripts/systemd-inspect.sh status --unit nginx.service
./scripts/systemd-inspect.sh status --unit nginx.service --json

# Failed units with restart-loop and OOM-kill correlation
./scripts/systemd-inspect.sh failed --limit 20

# Scheduled timers (including inactive/unscheduled n/a timers)
./scripts/systemd-inspect.sh timers

# Bounded journal triage (live journalctl or offline --log-file)
./scripts/systemd-inspect.sh journal --unit nginx.service --since "1 hour ago" --lines 50
./scripts/systemd-inspect.sh journal --priority err --lines 50 --json
./scripts/systemd-inspect.sh journal --log-file /tmp/exported-journal.log --lines 50

# Static + systemd-analyze unit verification (works offline with --file)
./scripts/systemd-inspect.sh unit-check --file /etc/systemd/system/myapp.service
./scripts/systemd-inspect.sh unit-check --file /etc/systemd/system/myapp.service --offline --json

# Boot performance and critical-path analysis
./scripts/systemd-inspect.sh boot --limit 15

# Aggregated host or unit summary
./scripts/systemd-inspect.sh summary --json
```

All flags (`--json`, `--unit`, `--since`, `--file`, `--timeout`, `--lines`,
`--limit`, `--priority`, `--user`, `--offline`) work either before or after the
subcommand name.

---

## Core diagnostic workflows

### 1. Unit health, failed units, and restart loops

```bash
# List failed units without pager or legend noise
systemctl list-units --failed --no-legend --no-pager --plain

# Inspect machine-readable state, restart count, exit code, and unit path
systemctl show --no-pager \
  -p Id,LoadState,ActiveState,SubState,UnitFileState,Result,NRestarts,ExecMainCode,ExecMainStatus,Restart,RestartUSec,FragmentPath,NeedDaemonReload \
  -- <unit>

# Inspect effective unit + all drop-ins (redact secrets before sharing)
systemctl cat --no-pager -- <unit>
```

Key signals to distinguish:

- **`Result=start-limit-hit`** — The service restarted faster than
  `StartLimitBurst` within `StartLimitIntervalSec`. Inspect the root crash in
  the journal before running `systemctl reset-failed -- <unit>`.
- **`Result=oom-kill` or `ExecMainStatus=137` (`SIGKILL`)** — The kernel OOM
  killer or cgroup `MemoryMax` terminated the process. Inspect cgroup limits
  and kernel logs before increasing limits or restarting.
- **`Result=timeout`** — Startup or shutdown exceeded `TimeoutStartSec=` /
  `TimeoutStopSec=`. Check upstream dependency readiness (`After=`,
  `Requires=`) and graceful shutdown handling.
- **`NeedDaemonReload=yes`** — On-disk unit or drop-in files changed without a
  subsequent `systemctl daemon-reload`.

### 2. Timers and scheduled jobs

```bash
# List all timers (active and inactive) with next/last trigger timestamps
systemctl list-timers --all --no-pager

# Verify an OnCalendar expression before deploying a timer
systemd-analyze calendar --iterations=5 "*-*-* 02:30:00"

# Inspect timer properties and the service unit it activates
systemctl show --no-pager \
  -p Id,ActiveState,Unit,Persistent,RandomizedDelaySec,LastTriggerUSec,NextElapseUSecRealtime \
  -- <unit>.timer
```

Check for timers showing `n/a` in the `NEXT` column (disabled, elapsed one-shot,
or misconfigured calendar), missing `Persistent=true` on daily backup/housekeeping
timers that must catch up after downtime, and missing `RandomizedDelaySec=` on
fleet-wide cron replacements that can cause thundering-herd spikes.

### 3. Bounded `journalctl` triage

```bash
# Unit logs (both daemon stdout/stderr and PID 1 lifecycle events)
journalctl --no-pager -n 50 --output=short-iso -- _SYSTEMD_UNIT=<unit> + UNIT=<unit>

# Recent host-wide errors bounded by both time and line count
journalctl --no-pager --since "30 min ago" -p err -n 100

# Kernel messages for OOM kills, segfaults, or I/O errors
journalctl --no-pager -k --since "1 hour ago" -n 100

# Check journal disk usage before proposing any vacuum operation
journalctl --disk-usage
```

Safety rules:

- Always combine `--no-pager` with `-n <lines>` (and `--since` when investigating
  a recent incident). Never dump unbounded journals into the session.
- Never run a bare `journalctl -f`; if live tailing is genuinely required,
  bound it with `timeout 10 journalctl --no-pager -f -n 20 ...`.
- Redact credentials (`Authorization: Bearer`, `Cookie:`, `Set-Cookie:`,
  `password=`, `token=`, `api_key=`, URI userinfo) before quoting log lines.

### 4. Unit file verification and drop-ins

```bash
# Validate syntax, ordering cycles, and referenced paths before daemon-reload
systemd-analyze verify -- /etc/systemd/system/<unit>

# Run static security & reliability audit (works offline without PID 1 systemd)
./scripts/systemd-inspect.sh unit-check --file /etc/systemd/system/<unit>
```

Static checks to enforce before deploying any service unit:

- `ExecStart=` is present and uses an absolute binary path.
- `Restart=always` or `Restart=on-failure` is paired with a non-zero
  `RestartSec=` (for example `RestartSec=5s`) to prevent CPU/PID spin loops.
- No inline plaintext secrets in `Environment=` directives.
- Dedicated non-root `User=` / `Group=` unless root privileges are explicitly
  required.
- No deprecated `KillMode=none`.
- Customizations live in `/etc/systemd/system/<unit>.d/override.conf`, never
  inside `/usr/lib/systemd/system/`.

### 5. Cgroup OOM and memory pressure

```bash
# Inspect live memory usage, peak, limits, tasks, and OOM policy
systemctl show --no-pager \
  -p MemoryCurrent,MemoryHigh,MemoryMax,MemoryPeak,MemorySwapMax,OOMPolicy,TasksCurrent,TasksMax,CPUUsageNSec \
  -- <unit>

# One-shot non-interactive cgroup resource snapshot
systemd-cgtop -b -n 1 --depth=3 | head -30

# Correlate kernel OOM killer events
journalctl --no-pager -k --since "2 hours ago" -n 100 | grep -iE 'oom|killed process|memory cgroup' || true
```

When `MemoryCurrent` approaches `MemoryMax` (or `MemoryPeak` equals `MemoryMax`),
check whether the service has a memory leak or an undersized `MemoryMax=`.
Setting `MemoryHigh=` below `MemoryMax=` throttles memory allocation gracefully
before triggering an abrupt OOM kill, and `OOMPolicy=kill` vs `continue`
controls whether the entire cgroup is torn down cleanly.

### 6. Safe `daemon-reload`, `reload`, and `restart` checklist

Before any state change, complete `references/unit-safety-checklist.md`:

1. Inspect reverse dependents: `systemctl list-dependencies --reverse --no-pager -- <unit>`.
2. Back up any modified unit or drop-in file.
3. Run `systemd-analyze verify -- <file>` and `./scripts/systemd-inspect.sh unit-check --file <file>`.
4. Present the exact commands and blast radius to the user for confirmation.
5. Apply in order: `sudo systemctl daemon-reload` -> `sudo systemctl reload -- <unit>` (or `restart` if `ExecReload=` is absent).
6. Post-check: `systemctl is-active -- <unit>`, `systemctl show -p ActiveState,SubState,Result,NRestarts -- <unit>`, and `journalctl --no-pager -n 30 -- _SYSTEMD_UNIT=<unit> + UNIT=<unit>`.

---

## High-risk operations and outright refusals

Require explicit user confirmation (with affected units and rollback steps
listed first) before:

- `systemctl start|stop|restart|reload|enable|disable|mask|unmask|reset-failed`
- `systemctl daemon-reload` after modifying unit or drop-in files
- `journalctl --vacuum-size=` / `--vacuum-time=` / `--rotate`

Refuse outright without executing:

- Stopping, disabling, or masking `sshd.service`, primary network managers
  (`NetworkManager.service`, `systemd-networkd.service`), `dbus.service`, or
  `systemd-journald.service` on a remote host without an explicit out-of-band
  recovery plan
- Running `systemctl daemon-reexec`, `systemctl isolate`, `systemctl reboot`,
  `systemctl poweroff`, or `systemctl emergency` as a troubleshooting shortcut
- Editing `/usr/lib/systemd/system/*` vendor unit files directly or running
  `rm -rf /var/log/journal/*`

---

## Reference documents

Load only the reference needed for the current task:

- `references/diagnostics-quickref.md` — Read-only command quick reference for
  host health, unit inspection, bounded journal queries, timers, and cgroups
- `references/unit-safety-checklist.md` — Pre-edit, pre-reload, post-restart,
  and rollback safety checklist
