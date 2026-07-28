# sudo-access-tracker

Answers four questions about a Linux host, in one HTML page:

1. **Who has sudo?** — including everyone who gets it through a group or a
   `User_Alias`, resolved to real login names.
2. **Who granted it, and on what authority?** — approver, ticket, reason.
3. **How long is it valid?** — expiry date, and what has already lapsed.
4. **What have they actually run?** — recovered from the auth logs, so you can
   see which grants are used and which have been dead for months. And, where
   sudo session recording is on, **what they did inside a root shell.**

It is **read-only by construction**. It never writes to `/etc`, never reloads
sudo, never restarts a service. That is the whole point: an access review has
to be runnable on someone else's production box, by someone who is not that
box's owner, without any possibility of breaking how the machine
authenticates. See [docs/SAFETY.md](docs/SAFETY.md) for how that is enforced
and tested.

No dependencies — Python 3.6+ standard library only, so it runs on the system
Python of a RHEL 8 box with no pip, no venv and no network.

---

## Quick start

```bash
# Audit this host (needs root to read /etc/sudoers)
sudo ./bin/sudo-access-tracker -o /var/tmp/sudo-report.html

# Try it on the bundled sample host first — no root, no risk
python3 examples/generate_sample_log.py
python3 -m sudotracker --root examples/sample-host --hostname app-prod-web01 \
    -o /tmp/sample-report.html
```

Open the HTML file in any browser. It is a single self-contained page: no CDN,
no fonts, no network calls of any kind — it works on an air-gapped jump host,
and it never phones your privileged-account inventory anywhere.

```
sudo access report for app-prod-web01
---------------------------------------
  people with sudo      : 15
  rules / grants        : 11 / 14
  full-root grants      : 8
  passwordless grants   : 6
  expired, still active : 1
  expiring <= 30 days   : 1
  no approver/expiry    : 5
  sudo commands seen    : 4181 (6 denied) over 90 days
  findings              : critical 7, high 12, medium 13, low 15
```

---

## The idea behind it

`/etc/sudoers` records **what** a principal may do. It has no field for who
approved it, why, or when it should go away — so in practice that context lives
in a ticket nobody can find two years later, and temporary access becomes
permanent by default.

This tool reads that context from structured comments placed above each rule:

```
# @granted-to:  payments application team
# @granted-by:  s.kulkarni
# @approver:    change-board
# @granted-on:  2026-06-01
# @expires:     2026-08-10
# @ticket:      CHG-4471
# @reason:      restart the payments service during the ledger migration
%payments ALL=(root) NOPASSWD: /bin/systemctl restart payments
```

Comments are **inert to sudo**. Adopting this convention cannot change how any
host authenticates — which is what makes it safe to roll out across a live
estate. The full spec is in [docs/ANNOTATIONS.md](docs/ANNOTATIONS.md).

Where a rule carries no annotation the report says *"not recorded"* rather than
guessing, and raises a low-severity finding so the gap is visible instead of
invisible.

**sudo does not enforce `@expires`.** Nothing does. That is exactly why the
report has an Expiry tab: a rule written for a two-week migration keeps working
for years, and the only thing that stops it is a human reading a list like this
one.

---

## What the report contains

| Tab | What it answers |
|---|---|
| **Overview** | Headline counts, findings by severity, sudo volume over time |
| **Who has access** | One row per human. Group/alias membership expanded, approver, ticket, validity, permitted commands, last sudo use. Filterable and sortable |
| **Findings** | Every issue with the reason it matters and the change that fixes it |
| **Expiry** | What has lapsed, what lapses soon, what has no expiry recorded |
| **Activity** | Commands per day, most-used commands, per-account usage, denials and auth failures |
| **Recordings** | Recorded sudo sessions with their `sudoreplay` command, and the grants whose use leaves no usable audit trail |
| **Rules** | The sudoers files as written, with owner, mode and SHA-256 per file |
| **Aliases & defaults** | Alias definitions and every `Defaults` line |
| **Method** | Exactly what was read, what was skipped, and the coverage limits |

The report renders in light and dark, prints cleanly, and severity is never
carried by colour alone — every chip pairs its colour with a distinct glyph and
the word itself.

---

## What sudo actually logs — and where it stops

This tool reads what sudo already wrote; it does not hook or intercept
anything. So it inherits sudo's own limits, and they are worth stating plainly:

sudo logs the command it was **asked to run**, not what happened next.

```
sudo systemctl restart nginx   → fully described by its log line
sudo su -                      → one log line for an entire root session
sudo vim /etc/shadow           → logs the filename, not the edit, not the :!bash
```

Anything that hands the caller an interactive context — a shell, an editor, a
pager, `docker exec`, an interpreter — is opaque. The report has a **Recordings**
tab for exactly this: it lists every grant with that gap, and the fix.

The fix is sudo's own I/O logging, which records the full terminal session:

```
%wheel ALL=(ALL) LOG_OUTPUT: ALL          # per-rule, the usual way
Defaults!/bin/su   log_output             # or scoped to specific commands
```

Replay with `sudoreplay <id>`. The tool discovers those recordings under
`/var/log/sudo-io`, links each to its replay command, and stops flagging the
grants they cover. It reads only the small per-session metadata file — never
the captured terminal streams, which contain typed passwords verbatim.

Two further limits, stated in the report itself: if `Defaults !syslog` is set
sudo records nothing (raised as a high-severity finding, rather than showing an
empty chart), and a root-level attacker can edit the logs — so treat activity
data as an operational signal, not forensic evidence.

---

## What it flags

Risk is scored on **what a grant actually lets someone do**, not on how narrow
the rule looks:

- **Full root** — `ALL`, worse without a password.
- **Commands equivalent to full root** — `vim`, `find`, `tar`, `less`, `git`,
  `systemctl`, `docker`, `psql`, `awk`, `make`, and ~150 more. Every one of
  these can spawn a shell, write an arbitrary file, or load arbitrary code, so
  `alice ALL=(root) NOPASSWD: /usr/bin/find` is root with extra steps. The
  categories mirror the public GTFOBins research.
- **Loose scoping** — trailing wildcards, relative paths (PATH hijack), risky
  sub-commands, `..` traversal.
- **`SETENV`** — the caller sets the environment for a root command, i.e.
  `LD_PRELOAD`.
- **Blacklist bypass** — `ALL, !/bin/su`. sudo's own manual says this cannot be
  made safe; copy the binary and it is defeated.
- **Dangerous `Defaults`** — `!authenticate`, `!env_reset`, disabled logging,
  risky `env_keep`, unbounded `timestamp_timeout`.
- **File hygiene** — sudoers files not owned by root, or group/world writable.
- **Lifecycle** — expired grants still active, expiring soon, no expiry, no
  approver.
- **Stale access** — grants never exercised in the log window. The cheapest
  privilege to remove is the kind nobody will notice going.
- **Ghost accounts** — rules for users who no longer exist (they go live again
  the moment someone recreates the name), empty groups, non-login service
  accounts with sudo.
- **Usage without a visible grant** — someone used sudo but no parsed rule
  explains it, which usually means an LDAP sudoers backend this run could not
  see.
- **No usable audit trail** — the grant permits shells, editors or other
  commands whose log entry does not show what was done, and session recording
  is not enabled for it.

Findings are grouped per rule and per reason: a rule listing eight `systemctl`
commands is one problem, not eight.

---

## Usage

```
sudo-access-tracker [options]

what to audit
  --root DIR              analyse a copied tree instead of the live host
  --sudoers PATH          entry file (default /etc/sudoers)
  --hostname NAME         hostname to record in the report

sudo usage
  --days N                activity window (default 90)
  --log PATH              explicit auth log, repeatable, .gz supported
  --no-journal            do not query journalctl
  --no-activity           sudoers only, skip logs entirely

session recording
  --iolog-dir DIR         sudo I/O log directory (default /var/log/sudo-io)
  --no-iolog              do not look for recorded sudo sessions
  --iolog-limit N         stop after N session records (default 5000)

identity resolution
  --getent                also resolve groups through NSS (LDAP/SSSD/AD)

review thresholds
  --expiry-warn-days N    flag grants expiring within N days (default 30)
  --stale-days N          call a grant stale after N days unused (default 90)

output
  -o, --output PATH       HTML report (default sudo-access-report.html)
  --json PATH             machine-readable twin for pipelines
  --stdout                write HTML to stdout
  -q, --quiet             no terminal summary
  --redact-commands       shorten logged commands to binary + first argument
                          (the default; runtime arguments leak secrets)
  --no-redact-commands    show full logged command lines

checks
  --visudo-check          also run 'visudo -c' (read-only) and include it
  --fail-on LEVEL         exit 2 if a finding at this severity or worse exists
```

Exit codes: `0` clean, `1` error, `2` findings at or above `--fail-on`.

### Running it across an estate

Two patterns, both covered in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md):

- **On the host** — a systemd timer runs it nightly and drops the report
  somewhere your reporting stack collects. Unit files in `packaging/`.
- **Offline** — `tools/collect-host.sh` copies the handful of read-only files
  off a host into a tarball; you run the analysis somewhere else with
  `--root`. Nothing but `tar` and `cat` ever executes on the audited machine,
  which is usually the easiest thing to get approved.

### Least privilege for the tool itself

You do not need to hand out full root to run this. `packaging/sudoers.d/` has
a rule granting only the reads it needs. It is a chicken-and-egg grant, so it
is annotated in the convention it audits.

---

## Development

```bash
make test        # 115 unit tests, no network, no root
make sample      # regenerate the sample log and build a sample report
make lint        # pyflakes if available
```

Layout:

```
sudotracker/
  safety.py       the single audited I/O path -- read-only, enforced here
  sudoers.py      tolerant parser: aliases, Defaults, rules, @includedir
  annotations.py  the @granted-by / @expires comment convention
  nameservice.py  /etc/passwd, /etc/group, optional NSS top-up
  activity.py     journalctl + /var/log/secure|auth.log, incl. rotated .gz
  iolog.py        recorded sudo sessions under /var/log/sudo-io
  risk.py         what a permitted command really grants
  analyze.py      expansion, correlation, findings
  report.py       self-contained HTML + JSON
  cli.py          argument handling and exit codes
```

The parser is deliberately tolerant — a line it cannot read becomes a recorded
finding, not a traceback, because an audit of forty hosts must not die on one
hand-edited file. It is not a validator; use `visudo -c` for that (`--visudo-check`
will run it for you).

## Known limits

Stated in the report itself, not just here:

- **Netgroups and LDAP-backed sudoers** resolve at sudo time and cannot be
  fully enumerated from the filesystem. Access reached that way is
  under-reported; `--getent` closes part of the gap.
- **"Never used" means "not seen in the available logs"**, which log retention
  bounds. It is not proof of non-use.
- **Command logging stops at the command.** Without `log_output`, what happened
  inside a root shell is unrecoverable — by anything, not just by this tool.
- **The report reflects one host.** Sudo grants that arrive via configuration
  management are only visible here once applied.

## License

MIT — see [LICENSE](LICENSE).
