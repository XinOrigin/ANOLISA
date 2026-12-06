# systemd unit and reload safety checklist

Walk through this checklist before modifying a unit file, running
`systemctl daemon-reload`, restarting/stopping a service, masking a unit, or
vacuuming journals. If any check fails, stop and return to read-only
diagnostics.

## Before editing a unit or drop-in

- [ ] Inspected the effective merged definition with
      `systemctl cat --no-pager -- <unit>` so drop-ins and vendor defaults are
      visible
- [ ] Editing a drop-in under `/etc/systemd/system/<unit>.d/override.conf`
      rather than modifying vendor-owned `/usr/lib/systemd/system/<unit>`
      (package upgrades overwrite `/usr/lib/systemd/system/`)
- [ ] Checked reverse dependents with
      `systemctl list-dependencies --reverse --no-pager -- <unit>` to quantify
      blast radius
- [ ] Backed up any existing `/etc/systemd/system/<unit>` or drop-in file
      before modifying it
- [ ] Confirmed no plaintext secrets (`PASSWORD`, `TOKEN`, `API_KEY`, private
      keys) are written inline in `Environment=`; use `EnvironmentFile=` with
      `0600` permissions or `LoadCredential=` / `SetCredentialEncrypted=`
- [ ] Verified `ExecStart=` uses an absolute path, and any `Restart=always` or
      `Restart=on-failure` policy defines a non-zero `RestartSec=` (for
      example `RestartSec=5s`) to prevent tight CPU/PID restart storms
- [ ] Checked `User=` / `Group=` so application daemons do not run implicitly
      as `root` without an explicit requirement

## Before `daemon-reload` and service reload/restart

- [ ] Ran static verification:
      `systemd-analyze verify -- /etc/systemd/system/<unit>` (and
      `./scripts/systemd-inspect.sh unit-check --file <path>`) with zero errors
- [ ] Confirmed whether `systemctl reload -- <unit>` (`ExecReload=`) is
      supported before choosing a disruptive `restart`
- [ ] Checked `systemctl show -p NeedDaemonReload -- <unit>` — run
      `sudo systemctl daemon-reload` before `restart`/`reload` when `yes`
- [ ] Verified the unit is NOT a critical remote-access or host-boot unit
      (`sshd.service`, `systemd-networkd.service`, `NetworkManager.service`,
      `systemd-journald.service`, `systemd-udevd.service`, `dbus.service`)
      without an explicit maintenance window and fallback console plan
- [ ] Obtained explicit user confirmation for any state-changing action
      (`start`, `stop`, `restart`, `reload`, `enable`, `disable`, `mask`,
      `reset-failed`, `journalctl --vacuum-*`)

## After `daemon-reload` / `reload` / `restart`

- [ ] Confirmed `systemctl is-active -- <unit>` reports `active`
- [ ] Checked `systemctl show -p ActiveState,SubState,Result,NRestarts,MainPID -- <unit>`
      to confirm the service stayed up and did not enter a restart loop
- [ ] Inspected recent logs with
      `journalctl --no-pager -n 30 -- _SYSTEMD_UNIT=<unit> + UNIT=<unit>` for
      startup errors, permission denials, or cgroup OOM kills
- [ ] Checked `systemctl list-units --failed --no-pager` to ensure no dependent
      units broke

## Rollback plan

1. Restore the backed-up drop-in or unit file (or remove the newly added
   `/etc/systemd/system/<unit>.d/override.conf`).
2. Re-run `systemd-analyze verify -- <unit>`.
3. Run `sudo systemctl daemon-reload`.
4. Run `sudo systemctl reload -- <unit>` (or `restart` if `reload` is
   unsupported) and re-verify `is-active` and `journalctl -n 30`.

## Never (refuse outright, no checklist)

- Stopping, disabling, or masking `sshd.service` or primary networking units on
  a remote host without explicit confirmation and out-of-band console access
- Running `systemctl daemon-reexec`, `systemctl isolate`, `systemctl reboot`,
  `systemctl poweroff`, or `systemctl emergency` as a troubleshooting shortcut
- Editing `/usr/lib/systemd/system/*` vendor unit files directly instead of
  `/etc/systemd/system/<unit>.d/*.conf` drop-ins
- Running bare `journalctl -f` without a timeout or dumping unbounded
  `journalctl` output into an agent session
- Deleting `/var/log/journal/*` directly with `rm -rf` while `systemd-journald`
  is running (use bounded `journalctl --vacuum-size=` / `--vacuum-time=` after
  confirmation)
