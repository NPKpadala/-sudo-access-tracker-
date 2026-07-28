"""Plain data containers shared by the parser, analyzer and reporter.

Deliberately written without ``dataclasses`` so the tool runs on the
system Python of older enterprise distributions (RHEL 8 ships 3.6).
"""

TAG_NAMES = (
    "NOPASSWD", "PASSWD", "NOEXEC", "EXEC", "SETENV", "NOSETENV",
    "LOG_INPUT", "NOLOG_INPUT", "LOG_OUTPUT", "NOLOG_OUTPUT",
    "FOLLOW", "NOFOLLOW", "MAIL", "NOMAIL", "INTERCEPT", "NOINTERCEPT",
)

ALIAS_KINDS = ("User_Alias", "Runas_Alias", "Host_Alias", "Cmnd_Alias")

# Severity ladder, low to high.  Maps onto the report's status palette.
SEVERITIES = ("info", "low", "medium", "high", "critical")


def severity_rank(name):
    try:
        return SEVERITIES.index(name)
    except ValueError:
        return 0


class SourceRef(object):
    """Where something came from: file + 1-based line number."""

    __slots__ = ("path", "line", "end_line")

    def __init__(self, path, line, end_line=None):
        self.path = path
        self.line = line
        self.end_line = end_line if end_line is not None else line

    def __str__(self):
        if self.end_line != self.line:
            return "%s:%d-%d" % (self.path, self.line, self.end_line)
        return "%s:%d" % (self.path, self.line)

    def to_dict(self):
        return {"path": self.path, "line": self.line, "end_line": self.end_line}


class Alias(object):
    """A User_Alias / Runas_Alias / Host_Alias / Cmnd_Alias definition."""

    __slots__ = ("kind", "name", "members", "source")

    def __init__(self, kind, name, members, source):
        self.kind = kind
        self.name = name
        self.members = members
        self.source = source

    def to_dict(self):
        return {
            "kind": self.kind,
            "name": self.name,
            "members": list(self.members),
            "source": self.source.to_dict(),
        }


class Defaults(object):
    """A ``Defaults`` line, optionally bound to a user/host/runas/command."""

    __slots__ = ("scope", "binding", "settings", "source", "raw")

    def __init__(self, scope, binding, settings, source, raw):
        self.scope = scope          # "global" | "user" | "host" | "runas" | "command"
        self.binding = binding      # list of names the scope applies to
        self.settings = settings    # list of (name, op, value); op in {"", "=", "+=", "-="}
        self.source = source
        self.raw = raw

    def to_dict(self):
        return {
            "scope": self.scope,
            "binding": list(self.binding),
            "settings": [{"name": n, "op": o, "value": v} for n, o, v in self.settings],
            "source": self.source.to_dict(),
            "raw": self.raw,
        }


class CommandSpec(object):
    """One command entry inside a rule: optional runas, tags, and the command."""

    __slots__ = ("runas_users", "runas_groups", "tags", "command", "negated", "options")

    def __init__(self, runas_users, runas_groups, tags, command, negated, options=None):
        self.runas_users = runas_users
        self.runas_groups = runas_groups
        self.tags = tags                    # e.g. {"NOPASSWD": True}
        self.command = command              # raw command text, may include args/wildcards
        self.negated = negated              # leading '!' -> explicitly denied
        self.options = options or {}        # CWD=, CHROOT=, ...

    @property
    def nopasswd(self):
        return bool(self.tags.get("NOPASSWD"))

    def runas_label(self):
        users = ", ".join(self.runas_users) if self.runas_users else "root"
        if self.runas_groups:
            return "%s : %s" % (users, ", ".join(self.runas_groups))
        return users

    def to_dict(self):
        return {
            "runas_users": list(self.runas_users),
            "runas_groups": list(self.runas_groups),
            "tags": dict(self.tags),
            "command": self.command,
            "negated": self.negated,
            "options": dict(self.options),
        }


class Rule(object):
    """A user specification: who, on which hosts, may run which commands."""

    __slots__ = ("principals", "hosts", "commands", "source", "raw", "annotations")

    def __init__(self, principals, hosts, commands, source, raw, annotations=None):
        self.principals = principals        # raw 'who' entries: user, %group, +netgroup, alias
        self.hosts = hosts
        self.commands = commands            # list[CommandSpec]
        self.source = source
        self.raw = raw
        self.annotations = annotations or Annotations()

    def to_dict(self):
        return {
            "principals": list(self.principals),
            "hosts": list(self.hosts),
            "commands": [c.to_dict() for c in self.commands],
            "source": self.source.to_dict(),
            "raw": self.raw,
            "annotations": self.annotations.to_dict(),
        }


class Annotations(object):
    """Grant metadata scraped from ``# @key: value`` comments around a rule.

    /etc/sudoers has no native notion of "who approved this" or "when does it
    expire", so the convention lives in comments.  See docs/ANNOTATIONS.md.
    """

    __slots__ = ("granted_by", "approver", "granted_on", "expires", "ticket",
                 "reason", "owner", "reviewed_on", "permanent", "extra",
                 "errors", "inherited")

    def __init__(self):
        self.granted_by = None       # who edited sudoers
        self.approver = None         # who authorised the change
        self.granted_on = None       # datetime.date
        self.expires = None          # datetime.date
        self.ticket = None
        self.reason = None
        self.owner = None
        self.reviewed_on = None      # datetime.date
        # True when '@expires: never' was written explicitly.  "Permanent by
        # decision" and "temporary, then forgotten" look identical in sudoers;
        # this is the only thing that tells them apart.
        self.permanent = False
        self.extra = {}
        self.errors = []             # malformed annotation text, kept for the report
        self.inherited = set()       # keys that came from file-level defaults

    def is_empty(self):
        return not any((self.granted_by, self.approver, self.granted_on,
                        self.expires, self.ticket, self.reason, self.owner,
                        self.reviewed_on, self.permanent, self.extra))

    def merged_with_defaults(self, defaults):
        """Return a copy where unset fields fall back to file-level defaults."""
        out = Annotations()
        for slot in ("granted_by", "approver", "granted_on", "expires",
                     "ticket", "reason", "owner", "reviewed_on"):
            mine = getattr(self, slot)
            if mine is None:
                inherited = getattr(defaults, slot)
                if inherited is not None:
                    out.inherited.add(slot)
                setattr(out, slot, inherited)
            else:
                setattr(out, slot, mine)
        out.permanent = self.permanent or defaults.permanent
        out.extra = dict(defaults.extra)
        out.extra.update(self.extra)
        out.errors = list(defaults.errors) + list(self.errors)
        return out

    def to_dict(self):
        def d(value):
            return value.isoformat() if value is not None else None
        return {
            "granted_by": self.granted_by,
            "approver": self.approver,
            "granted_on": d(self.granted_on),
            "expires": d(self.expires),
            "ticket": self.ticket,
            "reason": self.reason,
            "owner": self.owner,
            "reviewed_on": d(self.reviewed_on),
            "permanent": self.permanent,
            "extra": dict(self.extra),
            "errors": list(self.errors),
            "inherited": sorted(self.inherited),
        }


class ParsedSudoers(object):
    """Everything read out of the sudoers tree."""

    def __init__(self):
        self.rules = []
        self.aliases = {}            # (kind, name) -> Alias
        self.defaults = []
        self.files = []              # list of FileInfo
        self.problems = []           # list[ParseProblem]

    def alias(self, kind, name):
        return self.aliases.get((kind, name))

    def to_dict(self):
        return {
            "rules": [r.to_dict() for r in self.rules],
            "aliases": [a.to_dict() for a in self.aliases.values()],
            "defaults": [d.to_dict() for d in self.defaults],
            "files": [f.to_dict() for f in self.files],
            "problems": [p.to_dict() for p in self.problems],
        }


class FileInfo(object):
    """Provenance for one parsed sudoers file."""

    __slots__ = ("path", "mode", "owner", "group", "mtime", "size", "sha256",
                 "included_by", "rule_count", "unreadable")

    def __init__(self, path):
        self.path = path
        self.mode = None
        self.owner = None
        self.group = None
        self.mtime = None
        self.size = None
        self.sha256 = None
        self.included_by = None
        self.rule_count = 0
        self.unreadable = None

    def to_dict(self):
        return {
            "path": self.path,
            "mode": self.mode,
            "owner": self.owner,
            "group": self.group,
            "mtime": self.mtime.isoformat() if self.mtime else None,
            "size": self.size,
            "sha256": self.sha256,
            "included_by": self.included_by,
            "rule_count": self.rule_count,
            "unreadable": self.unreadable,
        }


class ParseProblem(object):
    __slots__ = ("source", "message", "severity", "text")

    def __init__(self, source, message, severity="medium", text=""):
        self.source = source
        self.message = message
        self.severity = severity
        self.text = text

    def to_dict(self):
        return {
            "source": self.source.to_dict() if self.source else None,
            "message": self.message,
            "severity": self.severity,
            "text": self.text,
        }


class Grant(object):
    """A rule resolved down to one concrete principal.

    One rule listing three users yields three grants, so the report can be
    pivoted per-person -- which is how access reviews are actually run.
    """

    def __init__(self, principal, kind, rule, via=None):
        self.principal = principal      # login name, or group/netgroup name
        self.kind = kind                # "user" | "group" | "netgroup" | "uid" | "gid" | "unknown"
        self.rule = rule
        self.via = via or []            # expansion trail, e.g. ["ADMINS (User_Alias)", "%wheel"]
        self.members = []               # for group-ish principals: resolved logins
        self.findings = []              # list[Finding] attached to this grant
        self.risk = "info"

    @property
    def annotations(self):
        return self.rule.annotations

    def to_dict(self):
        return {
            "principal": self.principal,
            "kind": self.kind,
            "via": list(self.via),
            "members": list(self.members),
            "risk": self.risk,
            "rule": self.rule.to_dict(),
            "findings": [f.to_dict() for f in self.findings],
        }


class Finding(object):
    """A single audit observation."""

    def __init__(self, code, severity, title, detail, source=None,
                 principal=None, remediation=None):
        self.code = code
        self.severity = severity
        self.title = title
        self.detail = detail
        self.source = source
        self.principal = principal
        self.remediation = remediation

    def to_dict(self):
        return {
            "code": self.code,
            "severity": self.severity,
            "title": self.title,
            "detail": self.detail,
            "source": self.source.to_dict() if self.source else None,
            "principal": self.principal,
            "remediation": self.remediation,
        }


class SudoEvent(object):
    """One sudo invocation (or failure) recovered from the auth logs."""

    __slots__ = ("timestamp", "user", "runas_user", "runas_group", "tty",
                 "pwd", "command", "outcome", "host", "source", "raw")

    def __init__(self, timestamp, user, command, outcome, **kw):
        self.timestamp = timestamp
        self.user = user
        self.command = command
        self.outcome = outcome          # "accepted" | "denied" | "auth-failure" | "session"
        self.runas_user = kw.get("runas_user")
        self.runas_group = kw.get("runas_group")
        self.tty = kw.get("tty")
        self.pwd = kw.get("pwd")
        self.host = kw.get("host")
        self.source = kw.get("source")
        self.raw = kw.get("raw")

    def to_dict(self):
        return {
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "user": self.user,
            "runas_user": self.runas_user,
            "runas_group": self.runas_group,
            "tty": self.tty,
            "pwd": self.pwd,
            "command": self.command,
            "outcome": self.outcome,
            "host": self.host,
            "source": self.source,
        }
