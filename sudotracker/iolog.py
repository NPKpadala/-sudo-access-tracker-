"""sudo I/O session recordings -- the only source that shows what was *done*.

The auth log records the command sudo was asked to run. That is not the same
as what happened: ``sudo su -`` produces exactly one log line, and every
command typed in the resulting root shell is invisible. Same for ``sudo vim``
(and its ``:!bash``), ``sudo -i``, ``sudo docker exec``, and anything else that
hands the caller an interactive context.

sudo can close that gap itself with ``log_output`` / the ``LOG_OUTPUT`` tag,
which records the full terminal session under ``/var/log/sudo-io``, replayable
with ``sudoreplay``. This module finds those recordings, reads their metadata,
and links each one to its replay command.

It reads the small ``log`` / ``log.json`` metadata file per session and, where
cheap, the ``timing`` file to derive a duration. **It never reads the captured
terminal streams** (``ttyin``, ``ttyout``, ``stdin`` ...): those contain typed
passwords verbatim, and an audit index has no business copying them into a
report that gets emailed around.
"""

import datetime
import gzip
import json
import os

from .safety import read_text

DEFAULT_IOLOG_DIR = "/var/log/sudo-io"

# The terminal capture streams. Named here so it is explicit that we know they
# exist and deliberately do not open them.
CAPTURE_STREAMS = ("ttyin", "ttyout", "stdin", "stdout", "stderr")

_MAX_TIMING_BYTES = 4 * 1024 * 1024


class IoSession(object):
    """One recorded sudo session."""

    __slots__ = ("session_id", "path", "timestamp", "user", "runas_user",
                 "runas_group", "tty", "cwd", "command", "rows", "cols",
                 "duration", "bytes_captured", "has_output", "fmt")

    def __init__(self, session_id, path):
        self.session_id = session_id
        self.path = path
        self.timestamp = None
        self.user = None
        self.runas_user = None
        self.runas_group = None
        self.tty = None
        self.cwd = None
        self.command = None
        self.rows = None
        self.cols = None
        self.duration = None          # seconds, from the timing file
        self.bytes_captured = 0
        self.has_output = False
        self.fmt = None               # "json" | "legacy"

    @property
    def replay_command(self):
        return "sudoreplay %s" % self.session_id

    def to_dict(self):
        return {
            "session_id": self.session_id,
            "path": self.path,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "user": self.user,
            "runas_user": self.runas_user,
            "runas_group": self.runas_group,
            "tty": self.tty,
            "cwd": self.cwd,
            "command": self.command,
            "duration": self.duration,
            "has_output": self.has_output,
            "replay_command": self.replay_command,
            "format": self.fmt,
        }


class IoLogStatus(object):
    """What session recording looks like on this host."""

    def __init__(self, directory):
        self.directory = directory
        self.exists = False
        self.readable = False
        self.sessions = []
        self.errors = []
        self.scanned = 0
        self.window_days = None

    @property
    def enabled(self):
        """Recording is demonstrably in use if any session was found."""
        return bool(self.sessions)

    def by_user(self):
        out = {}
        for session in self.sessions:
            out.setdefault(session.user, []).append(session)
        return out

    def to_dict(self):
        return {
            "directory": self.directory,
            "exists": self.exists,
            "readable": self.readable,
            "enabled": self.enabled,
            "scanned": self.scanned,
            "session_count": len(self.sessions),
            "errors": list(self.errors),
            "sessions": [s.to_dict() for s in self.sessions],
        }


def _open_maybe_gz(path):
    """sudo compresses I/O logs with zlib when compress_io is on."""
    try:
        handle = gzip.open(path, "rb")
        handle.read(1)
        handle.close()
        return gzip.open(path, "rb")
    except (OSError, IOError):
        return open(path, "rb")


def parse_legacy_log(text):
    """Parse the classic three-line ``log`` file.

        1490298954:millert:wheel::/dev/ttypa:24:80
        /home/millert
        /usr/bin/id

    Line 1 is ``timestamp:user:runas_user:runas_group:tty:rows:cols``, line 2
    the working directory, line 3 the command with its arguments.
    """
    fields = {}
    lines = text.splitlines()
    if not lines:
        return fields
    head = lines[0].split(":")
    if head and head[0].strip().isdigit():
        fields["timestamp"] = datetime.datetime.fromtimestamp(int(head[0]))
    for index, key in ((1, "user"), (2, "runas_user"), (3, "runas_group"),
                       (4, "tty")):
        if len(head) > index and head[index].strip():
            fields[key] = head[index].strip()
    for index, key in ((5, "rows"), (6, "cols")):
        if len(head) > index and head[index].strip().isdigit():
            fields[key] = int(head[index].strip())
    if len(lines) > 1:
        fields["cwd"] = lines[1].strip()
    if len(lines) > 2:
        fields["command"] = lines[2].strip()
    return fields


def parse_json_log(text):
    """Parse the sudo 1.9+ ``log.json`` metadata file."""
    fields = {}
    try:
        data = json.loads(text)
    except ValueError:
        return fields
    stamp = data.get("timestamp")
    if isinstance(stamp, dict) and "seconds" in stamp:
        try:
            fields["timestamp"] = datetime.datetime.fromtimestamp(
                int(stamp["seconds"]))
        except (ValueError, OSError):
            pass
    mapping = {
        "user": ("submituser", "submit_user", "user"),
        "runas_user": ("runuser", "run_user", "runas_user"),
        "runas_group": ("rungroup", "run_group", "runas_group"),
        "tty": ("ttyname", "tty"),
        "cwd": ("submitcwd", "cwd", "runcwd"),
        "rows": ("lines", "rows"),
        "cols": ("columns", "cols"),
    }
    for key, candidates in mapping.items():
        for candidate in candidates:
            if data.get(candidate) not in (None, ""):
                fields[key] = data[candidate]
                break
    command = data.get("command")
    argv = data.get("runargv")
    if isinstance(argv, list) and argv:
        # runargv[0] repeats the binary; join the rest as the argument vector.
        fields["command"] = " ".join(str(a) for a in argv)
    elif command:
        fields["command"] = str(command)
    return fields


def read_duration(path):
    """Sum the delays in a ``timing`` file to get the session length.

    Cheap and bounded: a long session produces a large timing file, so it is
    skipped past a size cap rather than pulled into memory.
    """
    try:
        if os.path.getsize(path) > _MAX_TIMING_BYTES:
            return None
    except OSError:
        return None
    total = 0.0
    try:
        with _open_maybe_gz(path) as handle:
            for raw in handle:
                parts = raw.decode("utf-8", "replace").split()
                if not parts:
                    continue
                # Newer sudo: "<type> <delay> <bytes>"; older: "<delay> <bytes>".
                candidate = parts[1] if len(parts) >= 3 else parts[0]
                try:
                    total += float(candidate)
                except ValueError:
                    continue
    except (OSError, IOError):
        return None
    return round(total, 1)


def _session_id(relative_parts):
    """sudo splits the base-36 session id across nested directories."""
    return "".join(relative_parts).upper()


def collect(root="/", iolog_dir=DEFAULT_IOLOG_DIR, days=90, limit=5000):
    """Discover recorded sessions under *iolog_dir*."""
    status = IoLogStatus(iolog_dir)
    status.window_days = days
    disk_dir = iolog_dir if root == "/" else os.path.join(root, iolog_dir.lstrip("/"))

    if not os.path.isdir(disk_dir):
        return status
    status.exists = True

    cutoff = datetime.datetime.now() - datetime.timedelta(days=days)

    try:
        walker = os.walk(disk_dir)
    except OSError as exc:
        status.errors.append(str(exc))
        return status

    for dirpath, _dirnames, filenames in walker:
        if status.scanned >= limit:
            status.errors.append(
                "stopped after %d sessions; use --iolog-limit to raise the cap"
                % limit)
            break
        meta_name = None
        if "log.json" in filenames:
            meta_name = "log.json"
        elif "log" in filenames:
            meta_name = "log"
        if meta_name is None:
            continue

        status.scanned += 1
        relative = os.path.relpath(dirpath, disk_dir)
        parts = [p for p in relative.split(os.sep) if p not in (".", "")]
        session = IoSession(_session_id(parts), os.path.join(iolog_dir, relative))

        text, error = read_text(os.path.join(dirpath, meta_name), max_bytes=1 << 20)
        if error is not None:
            status.errors.append("%s: %s" % (session.path, error))
            continue
        status.readable = True

        fields = (parse_json_log(text) if meta_name == "log.json"
                  else parse_legacy_log(text))
        session.fmt = "json" if meta_name == "log.json" else "legacy"
        for key, value in fields.items():
            setattr(session, key, value)

        if session.timestamp is None:
            try:
                session.timestamp = datetime.datetime.fromtimestamp(
                    os.path.getmtime(os.path.join(dirpath, meta_name)))
            except OSError:
                pass
        if session.timestamp is not None and session.timestamp < cutoff:
            continue

        session.has_output = any(
            name.split(".")[0] in CAPTURE_STREAMS for name in filenames)
        for name in filenames:
            try:
                session.bytes_captured += os.path.getsize(
                    os.path.join(dirpath, name))
            except OSError:
                pass
        if "timing" in filenames:
            session.duration = read_duration(os.path.join(dirpath, "timing"))

        status.sessions.append(session)

    status.sessions.sort(
        key=lambda s: s.timestamp or datetime.datetime.min, reverse=True)
    return status
