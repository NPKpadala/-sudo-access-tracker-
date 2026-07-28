# Running this across an estate

Three patterns, in increasing order of how much access you need on the audited
machine. Pick the least invasive one that answers your question.

---

## 1. Offline: collect, then analyse elsewhere

**Nothing from this project executes on the audited host.** `tar` and `ssh`
do all the work; the analysis happens on your workstation. This is usually the
easiest pattern to get approved for a machine you have no standing access to,
and the only one that works when the host has no Python at all.

```bash
# On your workstation
./tools/collect-host.sh web01.prod.internal
# -> collected/web01.prod.internal.tar.gz

tar -xzf collected/web01.prod.internal.tar.gz -C collected/
python3 -m sudotracker --root collected/web01.prod.internal \
    --hostname web01.prod.internal \
    -o reports/web01.html --json reports/web01.json
```

The tarball contains only `/etc/sudoers`, `/etc/sudoers.d/`, `/etc/passwd`,
`/etc/group` and the sudo lines from the auth logs. Handle it as confidential
and delete it after the review — it is a map of who can become root.

Whole fleet:

```bash
while read -r host; do
    ./tools/collect-host.sh "$host" || echo "FAILED: $host" >&2
done < hosts.txt
```

---

## 2. On the host, on a schedule

A systemd timer runs the audit nightly and writes the report where your
existing collection tooling can pick it up. Unit files are in `packaging/`.

```bash
sudo install -d -m 0755 /opt/sudo-access-tracker
sudo cp -r sudotracker bin/sudo-access-tracker /opt/sudo-access-tracker/
sudo install -d -m 0750 /var/lib/sudo-access-tracker

sudo cp packaging/sudo-access-tracker.service /etc/systemd/system/
sudo cp packaging/sudo-access-tracker.timer   /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now sudo-access-tracker.timer

systemctl list-timers sudo-access-tracker.timer
sudo systemctl start sudo-access-tracker.service   # run once now
```

The unit is hardened (`ProtectSystem=strict`, `PrivateTmp`, `NoNewPrivileges`,
a read-only view of `/etc`), so even a bug in this tool cannot write to the
configuration it is auditing. `ReadWritePaths` names exactly one directory.

Reports land in `/var/lib/sudo-access-tracker/`, mode `0600`.

---

## 3. In CI, as a gate on sudoers changes

If your sudoers files live in Git — Ansible, Puppet, Chef, or a plain repo —
audit the change before it reaches a host:

```yaml
# .github/workflows/sudoers-review.yml
- name: Audit sudoers changes
  run: |
    python3 -m sudotracker \
      --root fixtures/target-host \
      --no-activity \
      --fail-on high \
      -o sudo-report.html --json sudo-report.json
- uses: actions/upload-artifact@v4
  with: { name: sudo-access-report, path: sudo-report.html }
```

`--fail-on high` exits `2` when any high or critical finding exists.

Start with `--fail-on critical` and tighten once the backlog is worked down —
a gate that always fails gets disabled within a week, which is worse than no
gate. Use `--no-activity` in CI: there are no auth logs to read, and the check
should be about the proposed rules, not about usage.

To review only what a pull request changes, run the tool against the base tree
and the head tree and diff the two JSON outputs on `analysis.findings[].code`.

---

## Identity resolution on directory-joined hosts

By default group membership comes from `/etc/group` only. On a host joined to
AD or LDAP through SSSD, that file is nearly empty and the report will
**under-report** who has access — the failure mode where "we removed his sudo"
turns out to be false.

```bash
sudo sudo-access-tracker --getent -o report.html
```

`--getent` tops group membership up from NSS. It is not the default because on
a large directory `getent group` can be slow and can generate load on the
directory server, so it should be a deliberate choice.

Netgroups (`+admins`) still cannot be enumerated — they resolve inside sudo at
invocation time. The report raises an informational finding naming each one so
the gap is visible rather than silent; resolve them in your directory and
attach the membership to the review.

---

## Log sources

| Distro family | File | Notes |
|---|---|---|
| RHEL / CentOS / Rocky / Alma | `/var/log/secure` | rotated `.gz` read automatically |
| Debian / Ubuntu | `/var/log/auth.log` | same |
| Any systemd host | `journalctl` | preferred: correctly year-stamped |

Auto-discovered. Override with `--log` (repeatable) for archived logs:

```bash
sudo sudo-access-tracker --days 365 \
    --log /var/log/archive/secure-2026-0*.gz \
    --log /var/log/secure \
    -o annual-review.html
```

Traditional syslog lines carry no year. The parser infers it from the file's
mtime and walks the year back when timestamps jump backwards across a new-year
boundary. `journalctl` has no such ambiguity — prefer it where available.

If `Defaults !syslog` or `!logfile` is set, sudo records nothing and the
activity half of the report cannot be produced. The tool raises a high-severity
finding rather than showing an empty chart and letting you conclude nobody uses
sudo.

---

## Session recording (closing the root-shell gap)

The auth log tells you `alice ran /bin/su -`. It cannot tell you what she did
next — a root shell is one log line regardless of what is typed into it. If
your app teams hold `ALL=(ALL) ALL`, that is most of their activity.

sudo's own I/O logging records the full terminal session:

```
# Per-rule -- the usual approach, scoped to the grants that need it.
%wheel     ALL=(ALL) LOG_OUTPUT: ALL
appteam    ALL=(root) LOG_OUTPUT: /bin/su -, /bin/bash

# Or globally, for everything.
Defaults   log_output
Defaults!/usr/bin/sudoreplay  !log_output   # don't record the replays
Defaults!/usr/bin/reboot      !log_output
```

Replay a session with `sudoreplay <id>`; list them with `sudoreplay -l`.

The report's **Recordings** tab lists discovered sessions with their replay
command, and — more usefully — every grant that still has the gap, ranked with
shells and `ALL` first. Point it at a non-default location with `--iolog-dir`.

**Before enabling it globally, three things to weigh:**

- **Storage.** A busy host generates a lot of terminal capture. Scope it to the
  opaque grants (the ones the report flags) rather than everything, and rotate
  `/var/log/sudo-io` deliberately.
- **It captures typed passwords.** Anything typed at a prompt inside a recorded
  session is in the capture, in clear. Treat `/var/log/sudo-io` as at least as
  sensitive as `/etc/shadow`, and ship it off-host if you want it to survive an
  attacker who reaches root.
- **Tell people.** Recording an administrator's terminal session is monitoring
  of a named individual. In most jurisdictions and most companies that needs to
  be disclosed and usually agreed, not switched on quietly. Get it into the
  access-request process rather than discovering the issue afterwards.

`Defaults iolog_file`, `iolog_dir` and `log_input` tune what is captured;
`log_input` records keystrokes too, and is where the password-capture concern
is sharpest.

---

## Retention and handling

Reports are written `0600` and contain a complete privileged-access map.

- Store them where privileged-access data is already allowed to live.
- Keep the JSON, not just the HTML — it diffs well, and quarter-over-quarter
  diffs are what turn a one-off audit into an access review process.
- Delete collected tarballs once the review is signed off.

## Suggested cadence

- **Nightly** — automated run, `--fail-on critical`, alert on exit code 2.
- **Monthly** — the Expiry tab. Everything expired gets removed or renewed.
- **Quarterly** — the Who-has-access tab with the owning teams. Anything with
  no recorded approver, or unused for 90 days, is removed unless someone
  claims it.
- **On every sudoers change** — the CI gate.

The nightly run is what stops drift. The quarterly review is what actually
reduces the number of people who can become root.
