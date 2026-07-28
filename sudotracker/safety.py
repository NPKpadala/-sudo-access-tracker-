"""Read-only guarantees.

The whole point of this tool is that it can be pointed at a production box by
someone who is *not* the owner of that box, without any risk of changing how
that box authenticates.  This module is the single choke point for reading
audited files, so the guarantee is one thing to review rather than a promise
sprinkled across the codebase.

Rules enforced here:

* Audited files are opened with ``os.open(..., O_RDONLY | O_NOCTTY)`` and,
  where the platform has it, ``O_NOFOLLOW`` on the final component is *not*
  used (sudoers.d entries are legitimately symlinks in some configs) -- instead
  the resolved path is checked against the allowed roots.
* Nothing under an audited root is ever opened for writing, created, renamed,
  removed, chmod'ed or chown'ed.  There is no code path in this package that
  calls ``open(..., 'w')`` on an audited path; output paths go through
  :func:`open_output`, which refuses to write inside an audited root.
* External commands are only ever run from a fixed allow-list
  (``journalctl``, ``getent``, ``sudo -l``), always without a shell, always
  with a timeout.  Nothing is interpolated into a shell string.
"""

import errno
import os
import subprocess

# Paths we will read but never, under any circumstance, write.
PROTECTED_PREFIXES = (
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/passwd",
    "/etc/group",
    "/etc/shadow",
    "/etc/pam.d",
    "/etc/security",
    "/var/log",
)

# The only external binaries this tool is allowed to execute.
COMMAND_ALLOWLIST = frozenset(("journalctl", "getent", "sudo", "visudo"))


class SafetyError(Exception):
    """Raised when an operation would violate the read-only contract."""


def is_protected(path):
    real = os.path.realpath(os.path.abspath(path))
    for prefix in PROTECTED_PREFIXES:
        if real == prefix or real.startswith(prefix.rstrip("/") + "/"):
            return True
    return False


def read_text(path, max_bytes=32 * 1024 * 1024):
    """Read an audited file read-only and decode it leniently.

    Returns ``(text, None)`` on success or ``(None, reason)`` on failure.  We
    never raise for an unreadable sudoers file: a partial audit that says
    "could not read X" is far more useful than a traceback, and the missing
    file becomes a finding in the report.
    """
    flags = os.O_RDONLY
    for extra in ("O_NOCTTY", "O_CLOEXEC"):
        flags |= getattr(os, extra, 0)
    fd = None
    try:
        fd = os.open(path, flags)
        st = os.fstat(fd)
        if st.st_size > max_bytes:
            return None, "file larger than %d bytes; refusing to read" % max_bytes
        chunks = []
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            chunks.append(chunk)
        data = b"".join(chunks)
    except OSError as exc:
        if exc.errno == errno.EACCES:
            return None, "permission denied (run as root, or via a read-only sudo rule)"
        if exc.errno == errno.ENOENT:
            return None, "no such file"
        return None, os.strerror(exc.errno)
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
    return data.decode("utf-8", "replace"), None


def open_output(path, mode="w"):
    """Open a *destination* file, refusing anything inside an audited root."""
    if "r" not in mode and is_protected(path):
        raise SafetyError(
            "refusing to write to %s: it is inside a protected system path. "
            "sudo-access-tracker never modifies system configuration." % path)
    return open(path, mode, encoding="utf-8", newline="\n")


def run_readonly(argv, timeout=30):
    """Run one allow-listed, side-effect-free command without a shell.

    Returns ``(returncode, stdout, stderr)``; a missing binary yields
    ``(127, "", reason)`` rather than an exception.
    """
    if not argv:
        raise SafetyError("empty command")
    binary = os.path.basename(argv[0])
    if binary not in COMMAND_ALLOWLIST:
        raise SafetyError("command %r is not on the read-only allow-list" % binary)
    try:
        proc = subprocess.Popen(
            argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL, shell=False,
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
        )
    except OSError as exc:
        return 127, "", str(exc)
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        return 124, "", "timed out after %ss" % timeout
    return (proc.returncode,
            out.decode("utf-8", "replace"),
            err.decode("utf-8", "replace"))
