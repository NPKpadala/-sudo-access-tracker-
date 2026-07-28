"""Grant metadata carried in sudoers comments.

``/etc/sudoers`` records *what* a principal may do.  It has no field for who
approved it, why, or when it should go away -- which is exactly the
information an access review needs.  The convention this tool reads is a block
of ``# @key: value`` comments directly above a rule:

    # @granted-to:  payments-app team
    # @granted-by:  r.iyer
    # @approver:    change-board
    # @granted-on:  2026-06-01
    # @expires:     2026-09-01
    # @ticket:      CHG-4471
    # @reason:      restart the payments service during the migration window
    %payments ALL=(root) NOPASSWD: /bin/systemctl restart payments

Annotations placed *before any rule* in a file act as file-level defaults for
every rule in that file, which suits the one-file-per-request layout that
``/etc/sudoers.d`` encourages.

Comments are inert to sudo itself, so adding them cannot change behaviour --
the property that makes this convention safe to roll out on a live estate.
"""

import datetime
import re

from .models import Annotations

# "# @key: value", "#@key value", "# @key=value" all accepted.
_ANNOTATION_RE = re.compile(r"^#+\s*@([A-Za-z][A-Za-z0-9_-]*)\s*[:=]?\s*(.*?)\s*$")

# Canonical key -> accepted spellings.
_ALIASES = {
    # Who made the change to sudoers ...
    "granted_by": ("granted-by", "granted_by", "grantedby", "grantor",
                   "implemented-by", "added-by", "changed-by"),
    # ... and who authorised it. In a change-managed estate these are
    # different people, and conflating them destroys the audit trail.
    "approver": ("approver", "approved-by", "authorised-by", "authorized-by",
                 "approval", "approved", "change-board", "sign-off"),
    "granted_to": ("granted-to", "granted_to", "requester", "requested-by",
                   "requestor"),
    "granted_on": ("granted-on", "granted_on", "granted", "start", "starts",
                   "valid-from", "since"),
    "expires": ("expires", "expiry", "expires-on", "expiry-date", "valid-until",
                "until", "end", "ends", "revoke-on", "review-by"),
    "ticket": ("ticket", "change", "change-request", "chg", "incident", "inc",
               "jira", "rfc", "req"),
    "reason": ("reason", "purpose", "justification", "why", "description"),
    "owner": ("owner", "team", "owning-team", "service-owner", "responsible"),
    "reviewed_on": ("reviewed-on", "reviewed", "last-review", "reviewed_on",
                    "last-reviewed"),
}

_KEY_LOOKUP = {}
for _canon, _spellings in _ALIASES.items():
    for _s in _spellings:
        _KEY_LOOKUP[_s] = _canon

_DATE_FORMATS = (
    "%Y-%m-%d", "%Y/%m/%d", "%d-%m-%Y", "%d/%m/%Y",
    "%d-%b-%Y", "%d %b %Y", "%b %d %Y", "%b %d, %Y",
    "%Y%m%d",
)

_NEVER = frozenset(("never", "permanent", "none", "n/a", "na", "-", "indefinite"))


def parse_date(text):
    """Parse a human-written date.  Returns ``(date|None, error|None)``."""
    value = (text or "").strip().rstrip(".")
    if not value:
        return None, None
    if value.lower() in _NEVER:
        return None, None
    for fmt in _DATE_FORMATS:
        try:
            return datetime.datetime.strptime(value, fmt).date(), None
        except ValueError:
            continue
    # ISO 8601 with a time component, e.g. 2026-09-01T00:00:00Z
    iso = re.match(r"^(\d{4})-(\d{2})-(\d{2})[T ]", value)
    if iso:
        try:
            return datetime.date(int(iso.group(1)), int(iso.group(2)),
                                 int(iso.group(3))), None
        except ValueError:
            pass
    return None, "unrecognised date %r (use YYYY-MM-DD)" % text


def is_annotation_line(line):
    match = _ANNOTATION_RE.match(line.strip())
    if not match:
        return False
    return match.group(1).lower() in _KEY_LOOKUP


def parse_block(lines):
    """Build an :class:`Annotations` from a contiguous run of comment lines."""
    ann = Annotations()
    for line in lines:
        match = _ANNOTATION_RE.match(line.strip())
        if not match:
            continue
        raw_key = match.group(1).lower()
        value = match.group(2).strip()
        if not value:
            continue
        canon = _KEY_LOOKUP.get(raw_key)
        if canon is None:
            ann.extra[raw_key] = value
            continue
        if canon in ("granted_on", "expires", "reviewed_on"):
            if canon == "expires" and value.strip().lower() in _NEVER:
                ann.permanent = True
                continue
            parsed, err = parse_date(value)
            if err:
                ann.errors.append("@%s: %s" % (raw_key, err))
            elif parsed is not None:
                setattr(ann, canon, parsed)
        elif canon == "granted_to":
            # Kept as free text; the principal itself comes from the rule.
            ann.extra["granted-to"] = value
        else:
            setattr(ann, canon, value)
    return ann


def status(ann, today, warn_within_days=30):
    """Classify a grant's lifecycle state.

    Returns one of ``"expired"``, ``"expiring"``, ``"active"``, ``"permanent"``
    (declared permanent with ``@expires: never``) or ``"undated"`` (no expiry
    recorded at all), plus the day delta -- ``None`` when there is no date.
    """
    if ann is None or ann.expires is None:
        if getattr(ann, "permanent", False):
            return "permanent", None
        return "undated", None
    delta = (ann.expires - today).days
    if delta < 0:
        return "expired", delta
    if delta <= warn_within_days:
        return "expiring", delta
    return "active", delta
