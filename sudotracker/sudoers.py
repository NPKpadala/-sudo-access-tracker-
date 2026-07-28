"""A read-only parser for the sudoers file format.

This implements the parts of the grammar that matter for auditing: alias
definitions, ``Defaults`` lines, user specifications (with runas specs, tags
and per-command options), and the ``@include`` / ``@includedir`` directives
(plus their legacy ``#include`` spellings).

It is deliberately *tolerant*: an unparseable line becomes a recorded problem
rather than an exception, because an audit of 40 hosts must not die on one
hand-edited file.  It is not a validator -- use ``visudo -c`` for that; the CLI
can invoke it for you with ``--visudo-check``.
"""

import hashlib
import os
import re
import socket
import stat

from . import annotations as ann_mod
from .models import (ALIAS_KINDS, TAG_NAMES, Alias, CommandSpec, Defaults,
                     FileInfo, ParseProblem, ParsedSudoers, Rule, SourceRef)
from .safety import read_text

_TAG_SET = frozenset(TAG_NAMES)
_ALIAS_KIND_SET = frozenset(ALIAS_KINDS)
_INCLUDE_RE = re.compile(r"^[@#]include(dir)?\s+(.+?)\s*$", re.IGNORECASE)
_OPTION_RE = re.compile(r"^(CWD|CHROOT|TIMEOUT|NOTBEFORE|NOTAFTER)=(\S+)$", re.IGNORECASE)
_MAX_INCLUDE_DEPTH = 16


# --------------------------------------------------------------------------
# low-level splitting helpers
# --------------------------------------------------------------------------

def split_top_level(text, separators=","):
    """Split on *separators* that sit outside quotes, parens and escapes."""
    parts = []
    buf = []
    depth = 0
    quote = None
    i = 0
    n = len(text)
    while i < n:
        char = text[i]
        if quote:
            buf.append(char)
            if char == "\\" and i + 1 < n:
                buf.append(text[i + 1])
                i += 2
                continue
            if char == quote:
                quote = None
            i += 1
            continue
        if char == "\\" and i + 1 < n:
            buf.append(char)
            buf.append(text[i + 1])
            i += 2
            continue
        if char in "\"'":
            quote = char
            buf.append(char)
        elif char == "(":
            depth += 1
            buf.append(char)
        elif char == ")":
            depth = max(0, depth - 1)
            buf.append(char)
        elif depth == 0 and char in separators:
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(char)
        i += 1
    parts.append("".join(buf))
    return [p.strip() for p in parts]


def split_who_host(text):
    """Split ``"alice, bob  host1,host2"`` into the who-list and the host-list.

    The boundary is the first top-level whitespace run not adjacent to a comma:
    commas bind list members together, whitespace separates the two lists.
    """
    depth = 0
    i = 0
    n = len(text)
    while i < n:
        char = text[i]
        if char == "(":
            depth += 1
        elif char == ")":
            depth = max(0, depth - 1)
        elif char.isspace() and depth == 0:
            j = i
            while j < n and text[j].isspace():
                j += 1
            prev = text[i - 1] if i > 0 else ""
            nxt = text[j] if j < n else ""
            if prev != "," and nxt not in (",", ""):
                return text[:i].strip(), text[j:].strip()
            i = j
            continue
        i += 1
    return text.strip(), ""


def strip_trailing_comment(line):
    """Remove a trailing ``# comment`` while preserving ``#uid`` principals.

    A ``#`` only opens a comment when it follows whitespace and is not
    immediately followed by a digit -- ``#1000`` and ``%#1000`` are the uid and
    gid forms.  Returns ``(code, comment_or_None)``.
    """
    quote = None
    i = 0
    n = len(line)
    while i < n:
        char = line[i]
        if quote:
            if char == "\\":
                i += 2
                continue
            if char == quote:
                quote = None
            i += 1
            continue
        if char == "\\":
            i += 2
            continue
        if char in "\"'":
            quote = char
        elif char == "#":
            after = line[i + 1] if i + 1 < n else ""
            before = line[i - 1] if i > 0 else " "
            if before.isspace() and not after.isdigit():
                return line[:i].rstrip(), line[i:]
        i += 1
    return line.rstrip(), None


# --------------------------------------------------------------------------
# logical lines
# --------------------------------------------------------------------------

class LogicalLine(object):
    """A statement, with backslash continuations already joined."""

    __slots__ = ("text", "start", "end", "comments", "raw")

    def __init__(self, text, start, end, comments, raw):
        self.text = text
        self.start = start
        self.end = end
        self.comments = comments   # contiguous comment lines directly above
        self.raw = raw


def logical_lines(content):
    """Yield :class:`LogicalLine` objects for a sudoers file's text.

    A comment block attaches to the whole *paragraph* of statements that
    follows it, not just the first line.  Authors write one annotation header
    above a run of related rules and reasonably expect it to cover all of
    them; a blank line ends the paragraph.
    """
    physical = content.splitlines()
    pending_comments = []
    paragraph_comments = []
    buf = []
    raw_buf = []
    start = None
    index = 0

    def attach():
        if pending_comments:
            return list(pending_comments)
        return list(paragraph_comments)

    while index < len(physical):
        line = physical[index]
        lineno = index + 1
        index += 1
        stripped = line.strip()

        if not buf:
            if not stripped:
                pending_comments = []
                paragraph_comments = []
                continue
            if _INCLUDE_RE.match(stripped):
                # Both the legacy '#include' and the modern '@include'
                # spellings start with a comment character, so they have to be
                # recognised before any comment handling.
                comments = attach()
                yield LogicalLine(stripped, lineno, lineno, comments, line)
                if pending_comments:
                    paragraph_comments = list(pending_comments)
                    pending_comments = []
                continue
            if stripped.startswith("#"):
                pending_comments.append(stripped)
                continue

        code, _comment = strip_trailing_comment(line)
        raw_buf.append(line)
        if start is None:
            start = lineno
        if code.endswith("\\"):
            buf.append(code[:-1])
            continue
        buf.append(code)
        text = " ".join(part.strip() for part in buf).strip()
        if text:
            yield LogicalLine(text, start, lineno, attach(), "\n".join(raw_buf))
            if pending_comments:
                paragraph_comments = list(pending_comments)
        pending_comments = []
        buf = []
        raw_buf = []
        start = None

    if buf:
        text = " ".join(part.strip() for part in buf).strip()
        if text:
            yield LogicalLine(text, start or 1, len(physical), attach(),
                              "\n".join(raw_buf))


def leading_annotations(content):
    """Annotations in the header region of a file, before the first statement.

    ``/etc/sudoers.d`` encourages one file per access request, so the natural
    place to record who approved it is a header block at the top -- separated
    from the rule by a blank line, which is exactly what paragraph scoping
    would otherwise discard.  These become defaults for every rule in the file.
    """
    header = []
    for line in content.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#") and not _INCLUDE_RE.match(stripped):
            header.append(stripped)
            continue
        break
    return ann_mod.parse_block(header)


# --------------------------------------------------------------------------
# statement parsing
# --------------------------------------------------------------------------

def parse_runas(text):
    """Parse ``(user : group)`` -> ``(users, groups, rest)``."""
    if not text.startswith("("):
        return [], [], text
    depth = 0
    for i, char in enumerate(text):
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                inner = text[1:i]
                rest = text[i + 1:].strip()
                if ":" in inner:
                    user_part, group_part = inner.split(":", 1)
                else:
                    user_part, group_part = inner, ""
                users = [u.strip() for u in user_part.split(",") if u.strip()]
                groups = [g.strip() for g in group_part.split(",") if g.strip()]
                return users, groups, rest
    return [], [], text


def parse_command_spec_list(text):
    """Parse the right-hand side of a rule into :class:`CommandSpec` objects.

    Runas specs and tags are *sticky*: once set they apply to every following
    command in the same list until overridden.  Getting this wrong is the
    classic way to under-report NOPASSWD, so it is modelled explicitly.
    """
    specs = []
    cur_users, cur_groups = [], []
    cur_tags = {}
    for item in split_top_level(text, ","):
        if not item:
            continue
        rest = item
        users, groups, remainder = parse_runas(rest)
        if remainder != rest:
            cur_users, cur_groups = users, groups
            rest = remainder

        options = {}
        # Consume any number of leading TAG: / OPTION= tokens.
        while True:
            match = re.match(r"^([A-Za-z_]+)\s*:\s*(.*)$", rest)
            if match and match.group(1).upper() in _TAG_SET:
                name = match.group(1).upper()
                if name.startswith("NO") and name[2:] in _TAG_SET:
                    cur_tags[name[2:]] = False
                    cur_tags[name] = True
                else:
                    cur_tags[name] = True
                    negative = "NO" + name
                    if negative in _TAG_SET:
                        cur_tags[negative] = False
                rest = match.group(2).strip()
                continue
            head = rest.split(None, 1)
            if head:
                opt = _OPTION_RE.match(head[0])
                if opt:
                    options[opt.group(1).upper()] = opt.group(2)
                    rest = head[1].strip() if len(head) > 1 else ""
                    continue
            break

        negated = False
        while rest.startswith("!"):
            negated = not negated
            rest = rest[1:].strip()

        if not rest:
            continue
        specs.append(CommandSpec(list(cur_users), list(cur_groups),
                                 dict(cur_tags), rest, negated, options))
    return specs


def _split_host_specs(text):
    """Split ``h1 = cmds : h2 = cmds`` while leaving ``TAG:`` colons alone."""
    chunks = split_top_level(text, ":")
    if len(chunks) == 1:
        return chunks
    merged = [chunks[0]]
    for chunk in chunks[1:]:
        previous = merged[-1]
        last_token = previous.split()[-1].upper() if previous.split() else ""
        starts_new = ("=" in chunk
                      and last_token not in _TAG_SET
                      and re.match(r"^[A-Za-z0-9_.,\-+%*\s]+=", chunk) is not None)
        if starts_new:
            merged.append(chunk)
        else:
            merged[-1] = previous + ":" + chunk
    return merged


def parse_defaults(text, source):
    """Parse a ``Defaults``/``Defaults@host``/``Defaults:user`` line."""
    match = re.match(r"^Defaults\s*([@:!>])?\s*([^\s]*)?\s*(.*)$", text, re.DOTALL)
    if not match:
        return None
    marker, binding_text, settings_text = match.group(1), match.group(2), match.group(3)
    scope = {"@": "host", ":": "user", "!": "command", ">": "runas"}.get(marker, "global")
    if marker is None:
        # No marker: everything after "Defaults" is the settings list.
        settings_text = (binding_text or "") + " " + (settings_text or "")
        binding = []
    else:
        binding = [b for b in (binding_text or "").split(",") if b]
    settings = []
    for item in split_top_level(settings_text.strip(), ","):
        if not item:
            continue
        op_match = re.match(r"^([!\w]+)\s*(\+=|-=|=)\s*(.*)$", item, re.DOTALL)
        if op_match:
            settings.append((op_match.group(1), op_match.group(2),
                             op_match.group(3).strip().strip('"')))
        else:
            settings.append((item, "", ""))
    return Defaults(scope, binding, settings, source, text)


# --------------------------------------------------------------------------
# the file walker
# --------------------------------------------------------------------------

class SudoersParser(object):
    """Walks a sudoers tree and produces a :class:`ParsedSudoers`."""

    def __init__(self, root="/", hostname=None):
        self.root = root.rstrip("/") or "/"
        self.hostname = hostname or socket.gethostname().split(".")[0]
        self.result = ParsedSudoers()
        self._seen = set()

    # -- path plumbing ----------------------------------------------------

    def _on_disk(self, logical_path):
        """Map an audited path into the (possibly offline) root."""
        if self.root == "/":
            return logical_path
        return os.path.join(self.root, logical_path.lstrip("/"))

    def _expand(self, path):
        return path.replace("%h", self.hostname)

    # -- entry point ------------------------------------------------------

    def parse(self, entry_path="/etc/sudoers"):
        self._parse_file(entry_path, depth=0, included_by=None)
        return self.result

    # -- one file ---------------------------------------------------------

    def _stat_file(self, info, disk_path, content):
        try:
            st = os.stat(disk_path)
        except OSError:
            return
        info.mode = stat.filemode(st.st_mode)
        info.size = st.st_size
        import datetime
        info.mtime = datetime.datetime.fromtimestamp(st.st_mtime)
        try:
            import pwd
            import grp
            info.owner = pwd.getpwuid(st.st_uid).pw_name
            info.group = grp.getgrgid(st.st_gid).gr_name
        except Exception:
            info.owner = str(st.st_uid)
            info.group = str(st.st_gid)
        if content is not None:
            info.sha256 = hashlib.sha256(content.encode("utf-8", "replace")).hexdigest()

    def _parse_file(self, logical_path, depth, included_by):
        if depth > _MAX_INCLUDE_DEPTH:
            self.result.problems.append(ParseProblem(
                SourceRef(logical_path, 0),
                "include depth limit reached; possible include loop",
                "high"))
            return
        disk_path = self._on_disk(logical_path)
        real = os.path.realpath(disk_path)
        if real in self._seen:
            self.result.problems.append(ParseProblem(
                SourceRef(logical_path, 0),
                "file included more than once; skipping the repeat", "low"))
            return
        self._seen.add(real)

        info = FileInfo(logical_path)
        info.included_by = included_by
        self.result.files.append(info)

        content, error = read_text(disk_path)
        if error is not None:
            info.unreadable = error
            self.result.problems.append(ParseProblem(
                SourceRef(logical_path, 0),
                "could not read sudoers file: %s" % error,
                "high" if depth == 0 else "medium"))
            self._stat_file(info, disk_path, None)
            return
        self._stat_file(info, disk_path, content)

        file_defaults = leading_annotations(content)

        for line in logical_lines(content):
            source = SourceRef(logical_path, line.start, line.end)
            text = line.text

            include = _INCLUDE_RE.match(text)
            if include:
                self._handle_include(include, source, depth, logical_path)
                continue

            block = ann_mod.parse_block(line.comments)
            first = text.split(None, 1)[0] if text.split() else ""
            if first in _ALIAS_KIND_SET:
                self._handle_alias(first, text, source)
                continue
            if first.startswith("Defaults"):
                parsed = parse_defaults(text, source)
                if parsed is None:
                    self.result.problems.append(ParseProblem(
                        source, "unparseable Defaults line", "low", text))
                else:
                    self.result.defaults.append(parsed)
                continue

            rules = self._handle_rule(text, source, block, file_defaults)
            info.rule_count += len(rules)

    # -- statement handlers ------------------------------------------------

    def _handle_include(self, match, source, depth, logical_path):
        is_dir = bool(match.group(1))
        target = self._expand(match.group(2).strip().strip('"'))
        if not os.path.isabs(target):
            target = os.path.join(os.path.dirname(logical_path), target)
        if not is_dir:
            self._parse_file(target, depth + 1, logical_path)
            return
        disk_dir = self._on_disk(target)
        try:
            names = sorted(os.listdir(disk_dir))
        except OSError as exc:
            self.result.problems.append(ParseProblem(
                source, "could not list include directory %s: %s" % (target, exc),
                "high"))
            return
        for name in names:
            # sudo skips backup/package files: anything with a dot or a tilde.
            if "." in name or name.endswith("~"):
                continue
            child = os.path.join(target, name)
            if os.path.isdir(self._on_disk(child)):
                continue
            self._parse_file(child, depth + 1, logical_path)

    def _handle_alias(self, kind, text, source):
        body = text[len(kind):].strip()
        # One line may define several aliases separated by ':'.
        for definition in split_top_level(body, ":"):
            if "=" not in definition:
                if definition.strip():
                    self.result.problems.append(ParseProblem(
                        source, "alias definition without '='", "low", definition))
                continue
            name, members_text = definition.split("=", 1)
            name = name.strip()
            members = [m for m in split_top_level(members_text, ",") if m]
            if not name:
                continue
            key = (kind, name)
            if key in self.result.aliases:
                self.result.problems.append(ParseProblem(
                    source, "%s %s redefined; the later definition wins"
                    % (kind, name), "medium", definition))
            self.result.aliases[key] = Alias(kind, name, members, source)

    def _handle_rule(self, text, source, block, file_defaults):
        if "=" not in text:
            self.result.problems.append(ParseProblem(
                source, "line is neither an alias, a Defaults nor a user "
                        "specification", "medium", text))
            return []
        who_host, _sep, remainder = text.partition("=")
        who_text, host_text = split_who_host(who_host)
        if not who_text:
            self.result.problems.append(ParseProblem(
                source, "user specification with an empty user list", "medium", text))
            return []
        if not host_text:
            # "alice = /bin/ls" is invalid but common in hand-edited files.
            self.result.problems.append(ParseProblem(
                source, "user specification without a host list; assuming ALL",
                "low", text))
            host_text = "ALL"

        principals = [p for p in split_top_level(who_text, ",") if p]
        hosts = [h for h in split_top_level(host_text, ",") if h]
        merged = block.merged_with_defaults(file_defaults)

        rules = []
        segments = _split_host_specs(remainder)
        first = True
        for segment in segments:
            if first:
                spec_text, seg_hosts = segment, hosts
                first = False
            else:
                if "=" not in segment:
                    continue
                host_part, _s, spec_text = segment.partition("=")
                seg_hosts = [h for h in split_top_level(host_part, ",") if h]
            commands = parse_command_spec_list(spec_text)
            if not commands:
                self.result.problems.append(ParseProblem(
                    source, "user specification with no commands", "low", text))
                continue
            rule = Rule(principals, seg_hosts, commands, source, text, merged)
            self.result.rules.append(rule)
            rules.append(rule)
        return rules


def parse_tree(root="/", entry="/etc/sudoers", hostname=None):
    """Convenience wrapper: parse a whole sudoers tree."""
    return SudoersParser(root=root, hostname=hostname).parse(entry)
