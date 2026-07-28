# Why this cannot break the host

This tool is designed to be run on production machines by people who do not own
them — a security team, an auditor, a contractor doing a review. That only works
if "it cannot change anything" is a property you can verify rather than a
promise in a README.

## The guarantees

**1. Every audited file is opened read-only, through one function.**

All reads of the audited host go through `safety.read_text()`, which uses
`os.open(path, O_RDONLY | O_NOCTTY | O_CLOEXEC)`. There is no other read path in
the package. Reviewing this guarantee means reviewing one 40-line function.

**2. Nothing under a protected prefix is ever opened for writing.**

Output goes through `safety.open_output()`, which refuses any destination under
`/etc/sudoers`, `/etc/sudoers.d`, `/etc/passwd`, `/etc/group`, `/etc/shadow`,
`/etc/pam.d`, `/etc/security` or `/var/log` — after resolving symlinks, so a
symlinked output path cannot smuggle a write into `/etc`.

```python
>>> open_output("/etc/sudoers.d/evil", "w")
SafetyError: refusing to write to /etc/sudoers.d/evil: it is inside a
protected system path. sudo-access-tracker never modifies system configuration.
```

**3. No `chmod`, `chown`, `rename`, `unlink` or `mkdir` on audited paths.**

The package calls `os.chmod` exactly once — on its *own output file*, to make
the report `0600`, because it contains a map of every privileged account on the
host.

**4. No service is reloaded, restarted or signalled.** There is no code path
that touches systemd, `sudo -k`, or any daemon.

**5. External commands come from a fixed allow-list**, run without a shell,
with a timeout and a scrubbed environment:

| Command | Why | Side effects |
|---|---|---|
| `journalctl --no-pager -o short-iso --since -Nd SYSLOG_IDENTIFIER=sudo` | sudo usage on systemd hosts | none, read-only |
| `getent group` / `getent passwd` | resolve LDAP/SSSD group membership | none, read-only |
| `visudo -c` | syntax check, only with `--visudo-check` | none; `-c` is check-only and never edits |

Nothing is interpolated into a shell string — `subprocess` is called with an
argument list and `shell=False`, so a hostile filename cannot become a command.

**6. Parsing is total.** A malformed sudoers line becomes a recorded finding,
never an exception and never a partial write. The tool has no state to corrupt
because it has no state.

## How it is enforced

`tests/test_analysis.py::SafetyTests` includes a static check that scans every
module in the package for `open(...)` calls in write or append mode, and fails
if one appears outside the two files allowed to write output. A future edit
that reintroduces a write path breaks the build.

```bash
make test
```

## Running it with less than full root

Reading `/etc/sudoers` requires root. If handing out root to run an audit tool
is itself the problem, `packaging/sudoers.d/sudo-access-tracker` grants only
the reads it needs.

Or avoid running it on the host at all: `tools/collect-host.sh` copies the
handful of files into a tarball using nothing but `tar`, and you analyse it
elsewhere with `--root`. In that mode no code from this project ever executes
on the audited machine — usually the easiest thing to get approved, and the
right answer for a machine you have no standing access to.

## What the report itself discloses

The HTML report contains a complete map of privileged accounts on the host.
Treat it as confidential:

- It is written `0600`.
- It makes **no external requests** — no CDN, no fonts, no analytics, no
  images. Verified by a test that greps the output for `http://`, `https://`,
  `src=` and `<link`. It cannot beacon your privileged-account inventory
  anywhere, and it works on an air-gapped host.
- It carries `<meta name="robots" content="noindex, nofollow">` in case someone
  drops it on an internal web server anyway.
- Logged commands are truncated to binary plus first argument, in the HTML and
  the JSON alike. Full argument vectors routinely contain passwords, tokens and
  connection strings; including them would turn the audit report into a secrets
  leak. `--no-redact-commands` restores them for an investigation where the
  arguments are the point — use it knowing what the output then contains.
- **Session recordings are indexed, never copied.** Where sudo I/O logging is
  enabled, the tool reads each session's small metadata file (who, what, when,
  how long) and prints the `sudoreplay` command. It never opens `ttyin`,
  `ttyout`, `stdin`, `stdout` or `stderr` — those hold the terminal capture,
  including every password typed at a prompt during the session. A test asserts
  those files are never opened.

## What it does not protect against

Stated plainly, because a safety document that only lists strengths is not one:

- **It does not make the host safer by itself.** It produces a list. Somebody
  still has to act on it through `visudo`.
- **It cannot see LDAP-backed sudoers rules** or netgroup membership that
  resolves at sudo time. Access reached that way is under-reported, and the
  report says so on the Method tab rather than quietly implying full coverage.
- **"Never used" is bounded by log retention.** It means "not seen in the
  available logs", not "never happened".
- **Reading logs is not the same as trusting them.** A root-level attacker can
  edit `/var/log/secure`. Treat the activity section as an operational signal,
  not forensic evidence; for that you want remote log shipping and
  `log_output`.
