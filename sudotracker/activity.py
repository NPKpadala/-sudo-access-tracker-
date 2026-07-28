"""Recovering what people actually did with sudo.

Sudoers tells you what is *permitted*.  The auth log tells you what was
*used* -- and the gap between the two is the single most useful column in an
access review: a grant that has never been exercised in 90 days is a grant you
can take away without an argument.

Sources, in the order the CLI tries them:

* ``journalctl`` (systemd hosts) -- authoritative and correctly year-stamped.
* ``/var/log/secure*`` (RHEL family) and ``/var/log/auth.log*`` (Debian family),
  including rotated ``.gz`` files.
* Any file you name explicitly with ``--log``.

All reads are read-only; ``journalctl`` is invoked without a shell.
"""

import collections
import datetime
import gzip
import os
import re

from .models import SudoEvent
from .safety import run_readonly

# --- timestamp forms -------------------------------------------------------

_SYSLOG_TS = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+")
_ISO_TS = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:[.,]\d+)?"
    r"(Z|[+-]\d{2}:?\d{2})?\s+")

_MONTHS = {m: i + 1 for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}

# --- message forms ---------------------------------------------------------

_TAG = re.compile(r"^(?P<host>\S+)\s+(?P<prog>[\w./\-]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$")

_SUDO_FIELDS = re.compile(
    r"^(?P<user>[^:]+?)\s*:\s*(?P<body>.*)$")

_KV = re.compile(r"(TTY|PWD|USER|GROUP|COMMAND|ENV|APPARMOR)=([^;]*)")

_DENIED_PATTERNS = (
    (re.compile(r"user NOT in sudoers", re.I), "denied"),
    (re.compile(r"command not allowed", re.I), "denied"),
    (re.compile(r"not allowed to (execute|run)", re.I), "denied"),
    (re.compile(r"sorry, user .* is not allowed", re.I), "denied"),
    (re.compile(r"incorrect password attempt", re.I), "auth-failure"),
    (re.compile(r"a password is required", re.I), "auth-failure"),
    (re.compile(r"authentication failure", re.I), "auth-failure"),
    (re.compile(r"user not allowed to (change|set)", re.I), "denied"),
)

_PAM_SESSION = re.compile(
    r"pam_unix\(sudo:session\):\s+session (opened|closed) for user (\S+?)(?:\(uid=\d+\))?"
    r"(?:\s+by\s+(\S*?)\(uid=\d+\))?", re.I)

_PAM_AUTHFAIL = re.compile(
    r"pam_unix\(sudo:auth\):\s+authentication failure;.*?\bruser=(\S*).*?\buser=(\S*)", re.I)


class LogSource(object):
    __slots__ = ("name", "kind", "lines_read", "events", "error", "oldest", "newest")

    def __init__(self, name, kind):
        self.name = name
        self.kind = kind          # "journal" | "file"
        self.lines_read = 0
        self.events = 0
        self.error = None
        self.oldest = None
        self.newest = None

    def to_dict(self):
        return {"name": self.name, "kind": self.kind,
                "lines_read": self.lines_read, "events": self.events,
                "error": self.error,
                "oldest": self.oldest.isoformat() if self.oldest else None,
                "newest": self.newest.isoformat() if self.newest else None}


def _parse_timestamp(line, default_year):
    """Return ``(datetime|None, rest_of_line)``."""
    iso = _ISO_TS.match(line)
    if iso:
        try:
            stamp = datetime.datetime(
                int(iso.group(1)), int(iso.group(2)), int(iso.group(3)),
                int(iso.group(4)), int(iso.group(5)), int(iso.group(6)))
        except ValueError:
            return None, line
        return stamp, line[iso.end():]
    syslog = _SYSLOG_TS.match(line)
    if syslog:
        month = _MONTHS.get(syslog.group(1))
        if not month:
            return None, line
        try:
            stamp = datetime.datetime(
                default_year, month, int(syslog.group(2)),
                int(syslog.group(3)), int(syslog.group(4)), int(syslog.group(5)))
        except ValueError:
            return None, line
        return stamp, line[syslog.end():]
    return None, line


def parse_line(line, default_year, source_name):
    """Turn one log line into a :class:`SudoEvent`, or ``None``."""
    stamp, rest = _parse_timestamp(line, default_year)
    if stamp is None:
        return None
    tag = _TAG.match(rest)
    if not tag:
        return None
    program = tag.group("prog")
    if not program.startswith("sudo"):
        return None
    host = tag.group("host")
    message = tag.group("msg").strip()

    session = _PAM_SESSION.search(message)
    if session:
        action, target, by_user = session.group(1), session.group(2), session.group(3)
        if action.lower() != "opened":
            return None
        return SudoEvent(stamp, by_user or target, None, "session",
                         runas_user=target, host=host, source=source_name,
                         raw=line.rstrip())

    authfail = _PAM_AUTHFAIL.search(message)
    if authfail:
        return SudoEvent(stamp, authfail.group(1) or authfail.group(2), None,
                         "auth-failure", host=host, source=source_name,
                         raw=line.rstrip())

    fields = _SUDO_FIELDS.match(message)
    if not fields:
        return None
    user = fields.group("user").strip()
    if not user or " " in user.strip() and "=" in user:
        return None
    body = fields.group("body")

    values = dict((k.upper(), v.strip()) for k, v in _KV.findall(body))
    outcome = "accepted"
    for pattern, label in _DENIED_PATTERNS:
        if pattern.search(body):
            outcome = label
            break

    command = values.get("COMMAND")
    if command is None and outcome == "accepted":
        return None

    return SudoEvent(stamp, user, command, outcome,
                     runas_user=values.get("USER"),
                     runas_group=values.get("GROUP"),
                     tty=values.get("TTY"), pwd=values.get("PWD"),
                     host=host, source=source_name, raw=line.rstrip())


def _open_log(path):
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, "r", encoding="utf-8", errors="replace")


def read_log_file(path, since=None):
    """Yield events from one (optionally gzipped) log file."""
    source = LogSource(path, "file")
    try:
        default_year = datetime.datetime.fromtimestamp(os.path.getmtime(path)).year
    except OSError as exc:
        source.error = str(exc)
        return source, []
    events = []
    try:
        handle = _open_log(path)
    except (OSError, IOError) as exc:
        source.error = str(exc)
        return source, []
    previous = None
    try:
        with handle:
            for line in handle:
                source.lines_read += 1
                event = parse_line(line, default_year, path)
                if event is None:
                    continue
                # Syslog lines carry no year; a backwards jump means the log
                # crossed a new-year boundary, so walk the year back.
                if previous and event.timestamp > previous + datetime.timedelta(days=1):
                    pass
                if previous and event.timestamp < previous - datetime.timedelta(days=200):
                    event.timestamp = event.timestamp.replace(
                        year=event.timestamp.year + 1)
                previous = event.timestamp
                if since and event.timestamp < since:
                    continue
                events.append(event)
    except (OSError, IOError) as exc:
        source.error = str(exc)
    source.events = len(events)
    if events:
        source.oldest = min(e.timestamp for e in events)
        source.newest = max(e.timestamp for e in events)
    return source, events


def read_journal(days=90, extra_args=None):
    """Read sudo activity from the systemd journal."""
    source = LogSource("journalctl", "journal")
    argv = ["journalctl", "--no-pager", "-o", "short-iso",
            "--since", "-%dd" % days, "SYSLOG_IDENTIFIER=sudo"]
    if extra_args:
        argv.extend(extra_args)
    code, out, err = run_readonly(argv, timeout=180)
    if code != 0:
        source.error = err.strip() or "journalctl exited %s" % code
        return source, []
    events = []
    year = datetime.date.today().year
    for line in out.splitlines():
        source.lines_read += 1
        event = parse_line(line, year, "journalctl")
        if event is not None:
            events.append(event)
    source.events = len(events)
    if events:
        source.oldest = min(e.timestamp for e in events)
        source.newest = max(e.timestamp for e in events)
    return source, events


DEFAULT_LOG_GLOBS = (
    "/var/log/secure", "/var/log/secure.*",
    "/var/log/auth.log", "/var/log/auth.log.*",
)


def discover_logs(root="/"):
    import glob
    found = []
    for pattern in DEFAULT_LOG_GLOBS:
        disk = pattern if root == "/" else os.path.join(root, pattern.lstrip("/"))
        for path in sorted(glob.glob(disk)):
            if os.path.isfile(path):
                found.append(path)
    return found


class Activity(object):
    """Aggregated sudo usage, ready for the report."""

    def __init__(self, events, sources, window_days):
        self.events = sorted(events, key=lambda e: e.timestamp or datetime.datetime.min)
        self.sources = sources
        self.window_days = window_days
        self.by_user = collections.OrderedDict()
        self.daily = collections.OrderedDict()
        self.top_commands = []
        self.failures = []
        self._build()

    def _build(self):
        per_user = {}
        daily = collections.Counter()
        commands = collections.Counter()
        for event in self.events:
            entry = per_user.setdefault(event.user, {
                "user": event.user, "accepted": 0, "denied": 0,
                "auth_failures": 0, "sessions": 0, "first": None, "last": None,
                "commands": collections.Counter(), "runas": collections.Counter(),
            })
            if event.outcome == "accepted":
                entry["accepted"] += 1
                if event.command:
                    commands[normalise_command(event.command)] += 1
                    entry["commands"][normalise_command(event.command)] += 1
                entry["runas"][event.runas_user or "root"] += 1
            elif event.outcome == "denied":
                entry["denied"] += 1
                self.failures.append(event)
            elif event.outcome == "auth-failure":
                entry["auth_failures"] += 1
                self.failures.append(event)
            else:
                entry["sessions"] += 1
            if event.timestamp:
                day = event.timestamp.date()
                daily[day] += 1
                if entry["first"] is None or event.timestamp < entry["first"]:
                    entry["first"] = event.timestamp
                if entry["last"] is None or event.timestamp > entry["last"]:
                    entry["last"] = event.timestamp

        for name in sorted(per_user, key=lambda u: (-per_user[u]["accepted"], u)):
            self.by_user[name] = per_user[name]
        for day in sorted(daily):
            self.daily[day] = daily[day]
        self.top_commands = commands.most_common(25)

    def last_use(self, user):
        entry = self.by_user.get(user)
        return entry["last"] if entry else None

    def total(self, outcome=None):
        if outcome is None:
            return len(self.events)
        return sum(1 for e in self.events if e.outcome == outcome)

    def to_dict(self):
        return {
            "window_days": self.window_days,
            "sources": [s.to_dict() for s in self.sources],
            "totals": {
                "events": len(self.events),
                "accepted": self.total("accepted"),
                "denied": self.total("denied"),
                "auth_failures": self.total("auth-failure"),
            },
            "by_user": [
                {"user": v["user"], "accepted": v["accepted"],
                 "denied": v["denied"], "auth_failures": v["auth_failures"],
                 "sessions": v["sessions"],
                 "first": v["first"].isoformat() if v["first"] else None,
                 "last": v["last"].isoformat() if v["last"] else None,
                 "top_commands": v["commands"].most_common(10),
                 "runas": v["runas"].most_common(5)}
                for v in self.by_user.values()
            ],
            "daily": [{"date": d.isoformat(), "count": c}
                      for d, c in self.daily.items()],
            "top_commands": [{"command": c, "count": n} for c, n in self.top_commands],
        }


_ARG_NOISE = re.compile(r"\s+")


def normalise_command(command):
    """Collapse a logged command to ``binary + first argument``.

    Full argument vectors explode the cardinality (every ``systemctl restart``
    of a different unit becomes its own row) and frequently contain secrets.
    Keeping the binary plus one argument preserves the intent while staying
    readable and non-sensitive.
    """
    text = _ARG_NOISE.sub(" ", (command or "").strip())
    if not text:
        return "(none)"
    parts = text.split(" ")
    if len(parts) == 1:
        return parts[0]
    return "%s %s" % (parts[0], parts[1])


def collect(root="/", days=90, log_paths=None, use_journal=True):
    """Gather sudo activity from every available source."""
    since = datetime.datetime.now() - datetime.timedelta(days=days)
    sources = []
    events = []
    seen = set()

    if use_journal and root == "/":
        source, journal_events = read_journal(days=days)
        sources.append(source)
        for event in journal_events:
            key = (event.timestamp, event.user, event.command, event.outcome)
            if key not in seen:
                seen.add(key)
                events.append(event)

    paths = list(log_paths) if log_paths else discover_logs(root)
    for path in paths:
        source, file_events = read_log_file(path, since=since)
        sources.append(source)
        for event in file_events:
            key = (event.timestamp, event.user, event.command, event.outcome)
            if key not in seen:
                seen.add(key)
                events.append(event)

    return Activity(events, sources, days)
