"""Resolving principals to real accounts.

A rule granting ``%dba`` privileges is only meaningful once you know who is
in ``dba`` today.  This module answers that from ``/etc/passwd`` and
``/etc/group``, optionally topped up from ``getent`` so that LDAP/SSSD/AD
members show up too -- that gap is where "we removed his sudo access" quietly
turns out to be false.
"""

import re

from .safety import run_readonly

_PASSWD_FIELDS = 7
_GROUP_FIELDS = 4

# Shells that mean "this account cannot log in interactively".
NOLOGIN_SHELLS = frozenset((
    "/sbin/nologin", "/usr/sbin/nologin", "/bin/false", "/usr/bin/false",
    "/bin/sync", "/dev/null", "",
))


class Account(object):
    __slots__ = ("name", "uid", "gid", "gecos", "home", "shell", "source")

    def __init__(self, name, uid, gid, gecos, home, shell, source="passwd"):
        self.name = name
        self.uid = uid
        self.gid = gid
        self.gecos = gecos
        self.home = home
        self.shell = shell
        self.source = source

    @property
    def is_system(self):
        return self.uid is not None and self.uid < 1000

    @property
    def can_login(self):
        return self.shell not in NOLOGIN_SHELLS

    def to_dict(self):
        return {"name": self.name, "uid": self.uid, "gid": self.gid,
                "gecos": self.gecos, "shell": self.shell,
                "is_system": self.is_system, "can_login": self.can_login,
                "source": self.source}


class NameService(object):
    """Local (and optionally directory-backed) user/group lookups."""

    def __init__(self, root="/", use_getent=False):
        self.root = root.rstrip("/") or "/"
        self.accounts = {}          # login -> Account
        self.by_uid = {}
        self.groups = {}            # group name -> set(login)
        self.group_gid = {}         # group name -> gid
        self.gid_to_group = {}
        self.netgroups = {}         # netgroup -> set(login)
        self.use_getent = use_getent
        self.notes = []

    # -- loading ----------------------------------------------------------

    def _path(self, logical):
        if self.root == "/":
            return logical
        import os
        return os.path.join(self.root, logical.lstrip("/"))

    def load(self):
        self._load_passwd()
        self._load_group()
        if self.use_getent:
            self._load_getent()
        return self

    def _read_lines(self, logical_path):
        from .safety import read_text
        content, error = read_text(self._path(logical_path))
        if error is not None:
            self.notes.append("%s: %s" % (logical_path, error))
            return []
        return content.splitlines()

    def _load_passwd(self):
        for line in self._read_lines("/etc/passwd"):
            if not line.strip() or line.startswith("#"):
                continue
            fields = line.split(":")
            if len(fields) < _PASSWD_FIELDS:
                continue
            try:
                uid = int(fields[2])
                gid = int(fields[3])
            except ValueError:
                continue
            account = Account(fields[0], uid, gid, fields[4], fields[5], fields[6])
            self.accounts[account.name] = account
            self.by_uid[uid] = account

    def _load_group(self):
        for line in self._read_lines("/etc/group"):
            if not line.strip() or line.startswith("#"):
                continue
            fields = line.split(":")
            if len(fields) < _GROUP_FIELDS:
                continue
            name = fields[0]
            try:
                gid = int(fields[2])
            except ValueError:
                continue
            members = set(m for m in fields[3].split(",") if m)
            self.groups.setdefault(name, set()).update(members)
            self.group_gid[name] = gid
            self.gid_to_group[gid] = name
        # Primary-group membership is implied by passwd, not listed in group.
        for account in self.accounts.values():
            group_name = self.gid_to_group.get(account.gid)
            if group_name:
                self.groups.setdefault(group_name, set()).add(account.name)

    def _load_getent(self):
        """Top up group membership from NSS (LDAP/SSSD/AD)."""
        if self.root != "/":
            self.notes.append("getent skipped: analysing an offline root")
            return
        code, out, err = run_readonly(["getent", "group"], timeout=60)
        if code != 0:
            self.notes.append("getent group failed (%s): %s" % (code, err.strip()))
            return
        added = 0
        for line in out.splitlines():
            fields = line.split(":")
            if len(fields) < _GROUP_FIELDS:
                continue
            name = fields[0]
            members = set(m for m in fields[3].split(",") if m)
            before = len(self.groups.get(name, set()))
            self.groups.setdefault(name, set()).update(members)
            added += len(self.groups[name]) - before
            try:
                self.group_gid.setdefault(name, int(fields[2]))
            except ValueError:
                pass
        code, out, _err = run_readonly(["getent", "passwd"], timeout=60)
        if code == 0:
            for line in out.splitlines():
                fields = line.split(":")
                if len(fields) < _PASSWD_FIELDS or fields[0] in self.accounts:
                    continue
                try:
                    uid, gid = int(fields[2]), int(fields[3])
                except ValueError:
                    continue
                account = Account(fields[0], uid, gid, fields[4], fields[5],
                                  fields[6], source="nss")
                self.accounts[account.name] = account
                self.by_uid.setdefault(uid, account)
        self.notes.append("getent added %d directory group membership(s)" % added)

    # -- queries ----------------------------------------------------------

    def classify(self, principal):
        """Classify a raw sudoers 'who' entry.

        Returns ``(kind, name)`` where kind is one of ``user``, ``group``,
        ``gid``, ``uid``, ``netgroup``, ``nonunix-group``, ``all``.
        """
        text = principal.strip()
        if text == "ALL":
            return "all", "ALL"
        if text.startswith("%:"):
            return "nonunix-group", text[2:]
        if text.startswith("%#"):
            return "gid", text[2:]
        if text.startswith("%"):
            return "group", text[1:]
        if text.startswith("+"):
            return "netgroup", text[1:]
        if text.startswith("#"):
            return "uid", text[1:]
        return "user", text

    def members_of(self, kind, name):
        if kind == "group":
            return sorted(self.groups.get(name, ()))
        if kind == "gid":
            try:
                group = self.gid_to_group.get(int(name))
            except ValueError:
                return []
            return sorted(self.groups.get(group, ())) if group else []
        if kind == "uid":
            try:
                account = self.by_uid.get(int(name))
            except ValueError:
                return []
            return [account.name] if account else []
        if kind == "user":
            return [name] if name in self.accounts else []
        return []

    def exists(self, kind, name):
        if kind == "user":
            return name in self.accounts
        if kind == "group":
            return name in self.groups or name in self.group_gid
        if kind == "gid":
            try:
                return int(name) in self.gid_to_group
            except ValueError:
                return False
        if kind == "uid":
            try:
                return int(name) in self.by_uid
            except ValueError:
                return False
        return None  # unknowable locally (netgroups, non-unix groups)

    def account(self, name):
        return self.accounts.get(name)


_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9_.\-*?\[\]/]+$")


def looks_like_hostname(text):
    return bool(_HOSTNAME_RE.match(text))
