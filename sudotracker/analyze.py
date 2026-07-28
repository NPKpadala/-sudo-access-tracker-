"""Turning parsed sudoers into an access review.

Three things happen here:

1. **Expansion** -- each rule is fanned out into one :class:`Grant` per
   principal, with ``User_Alias`` chains and group membership resolved, so the
   report can be read person-by-person rather than line-by-line.
2. **Correlation** -- grants are matched against observed sudo usage, which is
   what turns "who has access" into "who has access and never uses it".
3. **Findings** -- the risk rules in :mod:`sudotracker.risk`, the annotation
   lifecycle, and the hygiene of the sudoers files themselves.
"""

import datetime
import re

from . import annotations as ann_mod
from . import risk as risk_mod
from .models import Finding, Grant, SourceRef, severity_rank

_MAX_ALIAS_DEPTH = 12
SAFE_FILE_MODES = ("-r--r-----", "-r--------", "-r--r--r--")


class Analysis(object):
    def __init__(self):
        self.grants = []
        self.findings = []
        self.people = {}            # login -> {"grants": [...], ...}
        self.stats = {}
        self.today = datetime.date.today()

    def add_finding(self, finding):
        self.findings.append(finding)
        return finding

    def to_dict(self):
        return {
            "generated_for_date": self.today.isoformat(),
            "stats": dict(self.stats),
            "grants": [g.to_dict() for g in self.grants],
            "findings": [f.to_dict() for f in self.findings],
            "people": [
                {
                    "login": login,
                    "grant_count": len(entry["grants"]),
                    "risk": entry["risk"],
                    "direct": entry["direct"],
                    "via_groups": sorted(entry["via_groups"]),
                    "expires": entry["expires"].isoformat() if entry["expires"] else None,
                    "status": entry["status"],
                    "last_used": entry["last_used"].isoformat() if entry["last_used"] else None,
                    "uses": entry["uses"],
                }
                for login, entry in sorted(self.people.items())
            ],
        }


# --------------------------------------------------------------------------
# alias expansion
# --------------------------------------------------------------------------

def expand_user_alias(parsed, entry, depth=0, trail=None):
    """Expand a ``User_Alias`` (recursively) into its leaf members."""
    trail = trail or []
    alias = parsed.alias("User_Alias", entry)
    if alias is None or depth > _MAX_ALIAS_DEPTH:
        return [(entry, list(trail))]
    out = []
    for member in alias.members:
        member = member.strip()
        if not member:
            continue
        negated = member.startswith("!")
        clean = member.lstrip("!").strip()
        if negated:
            # An excluded member of an alias: not a grant, but worth surfacing.
            continue
        out.extend(expand_user_alias(parsed, clean, depth + 1,
                                     trail + ["%s (User_Alias)" % entry]))
    return out or [(entry, list(trail))]


def expand_cmnd_alias(parsed, command, depth=0):
    """Expand a ``Cmnd_Alias`` into the commands it stands for."""
    alias = parsed.alias("Cmnd_Alias", command.strip())
    if alias is None or depth > _MAX_ALIAS_DEPTH:
        return [command]
    out = []
    for member in alias.members:
        member = member.strip()
        if not member:
            continue
        out.extend(expand_cmnd_alias(parsed, member.lstrip("!").strip(), depth + 1))
    return out or [command]


def expand_runas_alias(parsed, name, depth=0):
    alias = parsed.alias("Runas_Alias", name.strip())
    if alias is None or depth > _MAX_ALIAS_DEPTH:
        return [name]
    out = []
    for member in alias.members:
        out.extend(expand_runas_alias(parsed, member.strip(), depth + 1))
    return out or [name]


# --------------------------------------------------------------------------
# main entry point
# --------------------------------------------------------------------------

def analyze(parsed, nameservice, activity=None, today=None,
            expiry_warn_days=30, stale_days=90, iolog=None):
    analysis = Analysis()
    analysis.today = today or datetime.date.today()

    _build_grants(parsed, nameservice, analysis)
    _grant_findings(parsed, nameservice, analysis, expiry_warn_days)
    _defaults_findings(parsed, analysis)
    _file_findings(parsed, analysis)
    _parse_problem_findings(parsed, analysis)
    _recording_findings(parsed, analysis, iolog)
    _build_people(analysis, activity, stale_days)
    if activity is not None:
        _activity_findings(analysis, activity, nameservice, stale_days)
    _summarise(parsed, analysis, activity, iolog)
    analysis.findings.sort(
        key=lambda f: (-severity_rank(f.severity), f.code, f.principal or ""))
    return analysis


def _build_grants(parsed, nameservice, analysis):
    for rule in parsed.rules:
        for raw_principal in rule.principals:
            entry = raw_principal.strip()
            if not entry:
                continue
            negated = entry.startswith("!")
            clean = entry.lstrip("!").strip()
            if negated:
                continue  # an exclusion, not a grant
            for leaf, trail in expand_user_alias(parsed, clean):
                kind, name = nameservice.classify(leaf)
                grant = Grant(name, kind, rule, via=trail)
                if kind in ("group", "gid", "netgroup", "nonunix-group"):
                    grant.members = nameservice.members_of(kind, name)
                elif kind == "uid":
                    grant.members = nameservice.members_of(kind, name)
                elif kind == "user":
                    grant.members = [name]
                analysis.grants.append(grant)


def _worst(current, candidate):
    return candidate if severity_rank(candidate) > severity_rank(current) else current


def _grant_findings(parsed, nameservice, analysis, expiry_warn_days):
    today = analysis.today
    for grant in analysis.grants:
        rule = grant.rule
        label = _principal_label(grant)

        # --- lifecycle -------------------------------------------------
        state, days = ann_mod.status(rule.annotations, today, expiry_warn_days)
        if state == "expired":
            grant.findings.append(analysis.add_finding(Finding(
                "GRANT_EXPIRED", "high",
                "Expired sudo grant is still active",
                "%s still has sudo on this host, but the recorded expiry was "
                "%s (%d day%s ago). sudo does not enforce @expires -- the rule "
                "keeps working until someone removes it."
                % (label, rule.annotations.expires, -days,
                   "" if days == -1 else "s"),
                rule.source, label,
                "Remove the rule, or extend @expires with a new approval.")))
            grant.risk = _worst(grant.risk, "high")
        elif state == "expiring":
            grant.findings.append(analysis.add_finding(Finding(
                "GRANT_EXPIRING", "medium",
                "Sudo grant expires soon",
                "%s loses this grant on %s (%d day%s away) unless it is renewed."
                % (label, rule.annotations.expires, days,
                   "" if days == 1 else "s"),
                rule.source, label,
                "Confirm with the owner whether it is still needed.")))
            grant.risk = _worst(grant.risk, "medium")
        elif state == "undated":
            grant.findings.append(analysis.add_finding(Finding(
                "GRANT_NO_EXPIRY", "low",
                "Sudo grant has no recorded expiry",
                "%s holds this grant indefinitely. Nothing records when it "
                "should be reviewed or removed, so there is no way to tell it "
                "apart from a temporary grant somebody forgot." % label,
                rule.source, label,
                "Add '# @expires: YYYY-MM-DD' above the rule, or declare it "
                "permanent on purpose with '# @expires: never'.")))
            grant.risk = _worst(grant.risk, "low")

        if rule.annotations.approver is None and rule.annotations.granted_by is None:
            grant.findings.append(analysis.add_finding(Finding(
                "GRANT_NO_APPROVER", "low",
                "Sudo grant has no recorded authority",
                "Nothing in the sudoers tree records who authorised sudo for "
                "%s, or who added it. When the access is questioned there is "
                "nobody to ask." % label,
                rule.source, label,
                "Add '# @approver:', '# @granted-by:' and '# @ticket:' above "
                "the rule.")))
        if rule.annotations.errors:
            analysis.add_finding(Finding(
                "ANNOTATION_MALFORMED", "low",
                "Grant annotation could not be parsed",
                "; ".join(rule.annotations.errors), rule.source, label,
                "Use ISO dates (YYYY-MM-DD)."))

        # --- principal hygiene -----------------------------------------
        exists = nameservice.exists(grant.kind, grant.principal)
        if exists is False:
            grant.findings.append(analysis.add_finding(Finding(
                "PRINCIPAL_MISSING", "medium",
                "Sudo rule references an account that does not exist",
                "The %s '%s' is not present on this host. The rule is dead "
                "weight now, but it silently becomes live again the moment "
                "someone creates that name." % (grant.kind, grant.principal),
                rule.source, label,
                "Delete the rule, or recreate the account deliberately.")))
            grant.risk = _worst(grant.risk, "medium")
        elif grant.kind in ("group", "gid") and exists and not grant.members:
            grant.findings.append(analysis.add_finding(Finding(
                "GROUP_EMPTY", "low",
                "Sudo is granted to an empty group",
                "Group '%s' currently has no members, so this rule grants "
                "nothing today -- but anyone added to the group inherits sudo "
                "immediately, with no further approval." % grant.principal,
                rule.source, label,
                "Remove the rule if the group is retired.")))

        if grant.kind == "netgroup":
            analysis.add_finding(Finding(
                "PRINCIPAL_UNRESOLVED", "info",
                "Netgroup membership could not be resolved locally",
                "'+%s' is resolved through NIS/LDAP at sudo time. This report "
                "cannot show who is in it, so the effective access is larger "
                "than what is listed here." % grant.principal,
                rule.source, label,
                "Resolve it in your directory and attach the membership to "
                "the review."))

        for member in grant.members:
            account = nameservice.account(member)
            if account is not None and not account.can_login:
                analysis.add_finding(Finding(
                    "SERVICE_ACCOUNT_SUDO", "medium",
                    "Sudo granted to a non-login account",
                    "'%s' has shell %s, so it cannot log in interactively -- "
                    "but it can still be reached via cron, a service, or a "
                    "compromised application, and this grant would apply."
                    % (member, account.shell or "(none)"),
                    rule.source, member,
                    "Confirm the automation genuinely needs it, and scope it "
                    "to specific commands."))

        # --- what the commands actually allow ---------------------------
        _command_findings(parsed, analysis, grant, label)

        if any(s.negated for s in rule.commands) and \
                any(s.command == "ALL" for s in rule.commands if not s.negated):
            grant.findings.append(analysis.add_finding(Finding(
                "BLACKLIST_BYPASS", "high",
                "Command blacklist used with ALL",
                "The rule for %s grants ALL and then subtracts individual "
                "commands with '!'. sudo's own manual warns this cannot be "
                "made safe: the caller can copy, rename, or symlink the "
                "excluded binary and run it under another path." % label,
                rule.source, label,
                "Invert the rule: list the commands that are allowed instead "
                "of the ones that are not.")))
            grant.risk = _worst(grant.risk, "high")

        if "ALL" in rule.hosts and len(parsed.files) and grant.risk == "info":
            pass  # host ALL is normal on a single-host sudoers; not a finding


def _quote_list(commands, limit=6):
    """Render a command list compactly: reviewers skim, they do not scroll."""
    shown = ["'%s'" % c for c in commands[:limit]]
    text = ", ".join(shown)
    if len(commands) > limit:
        text += " and %d more" % (len(commands) - limit)
    return text


def _command_findings(parsed, analysis, grant, label):
    """Emit one finding per *reason*, not one per command.

    A rule listing eight systemctl commands has one problem, not eight. Fanning
    them out buries the ten findings that matter under a hundred that repeat.
    """
    rule = grant.rule
    full_root = {}         # nopasswd -> runas label
    escalation = {}        # (category, why, nopasswd) -> [commands]
    loose = {}             # (title, detail, nopasswd) -> [commands]
    plain_nopasswd = []
    setenv = []

    for spec in rule.commands:
        if spec.negated:
            continue
        for command in expand_cmnd_alias(parsed, spec.command):
            category, why = risk_mod.classify_command(command)
            if spec.tags.get("SETENV"):
                setenv.append(command)
            if category == "all":
                full_root.setdefault(spec.nopasswd, spec.runas_label())
                continue
            if category is not None:
                escalation.setdefault((category, why, spec.nopasswd), []).append(command)
            for title, detail in risk_mod.argument_risks(command):
                loose.setdefault((title, detail, spec.nopasswd), []).append(command)
            if spec.nopasswd and category is None:
                plain_nopasswd.append(command)

    for nopasswd, runas in sorted(full_root.items()):
        severity = "critical" if nopasswd else "high"
        analysis.add_finding(Finding(
            "FULL_ROOT_NOPASSWD" if nopasswd else "FULL_ROOT", severity,
            "Unrestricted root" + (" without a password" if nopasswd else ""),
            "%s may run any command as %s%s. This is complete administrative "
            "control of the host."
            % (label, runas, " with no password prompt" if nopasswd else ""),
            rule.source, label,
            "Replace ALL with the specific commands the role needs."))
        grant.risk = _worst(grant.risk, severity)

    for (category, why, nopasswd), commands in sorted(escalation.items()):
        severity = "critical" if nopasswd else "high"
        analysis.add_finding(Finding(
            "PRIVILEGE_ESCALATION", severity,
            "Permitted command is equivalent to full root",
            "%s may run %s as %s%s. Each of these %s (%s), so this rule is "
            "not the narrow grant it looks like."
            % (label, _quote_list(sorted(set(commands))),
               rule.commands[0].runas_label(),
               " without a password" if nopasswd else "", why, category),
            rule.source, label,
            "Wrap the intended action in a purpose-built script owned by "
            "root and grant that instead."))
        grant.risk = _worst(grant.risk, severity)

    for (title, detail, nopasswd), commands in sorted(loose.items()):
        severity = "high" if title in ("relative path", "trailing wildcard") else "medium"
        if nopasswd and severity == "high":
            severity = "critical"
        analysis.add_finding(Finding(
            "COMMAND_%s" % title.upper().replace(" ", "_"), severity,
            "Permitted command is too loosely scoped (%s)" % title,
            "%s: %s -- %s" % (label, _quote_list(sorted(set(commands))), detail),
            rule.source, label,
            "Pin the full argument list, or move the logic into a root-owned "
            "wrapper script."))
        grant.risk = _worst(grant.risk, severity)

    if plain_nopasswd:
        analysis.add_finding(Finding(
            "NOPASSWD", "medium",
            "Commands run without re-authentication",
            "%s may run %s with no password prompt. Anyone who obtains that "
            "session -- an unlocked laptop, a hijacked SSH agent, a web shell "
            "running as that user -- inherits the privilege silently."
            % (label, _quote_list(sorted(set(plain_nopasswd)))),
            rule.source, label,
            "Drop NOPASSWD unless the command is invoked by automation that "
            "genuinely cannot answer a prompt."))
        grant.risk = _worst(grant.risk, "medium")

    if setenv:
        analysis.add_finding(Finding(
            "SETENV", "high",
            "Caller may set the environment for a root command",
            "%s can pass arbitrary environment variables into %s. LD_PRELOAD, "
            "PYTHONPATH, PERL5LIB and friends turn that into arbitrary code "
            "execution as root."
            % (label, _quote_list(sorted(set(setenv)))),
            rule.source, label,
            "Remove SETENV and add the specific variables to env_keep."))
        grant.risk = _worst(grant.risk, "high")


def _defaults_findings(parsed, analysis):
    for default in parsed.defaults:
        for name, op, value in default.settings:
            key = name.lstrip("!").lower()
            negated = name.startswith("!")
            scope = ("globally" if default.scope == "global"
                     else "for %s %s" % (default.scope, ",".join(default.binding)))

            if key == "authenticate" and negated:
                analysis.add_finding(Finding(
                    "DEFAULTS_NO_AUTH", "critical",
                    "Password checking is disabled for sudo",
                    "'Defaults !authenticate' is set %s. Every sudo command in "
                    "scope runs without asking for a password, regardless of "
                    "what the individual rules say." % scope,
                    default.source, None,
                    "Remove it and use NOPASSWD on the specific commands that "
                    "need it."))
            elif key in ("syslog", "logfile") and (negated or value in ("", "none")):
                analysis.add_finding(Finding(
                    "DEFAULTS_NO_LOG", "high",
                    "Sudo logging is disabled",
                    "'%s' is set %s, so sudo invocations are not recorded. "
                    "The 'what did they run' half of this report cannot be "
                    "produced for this host." % (default.raw, scope),
                    default.source, None,
                    "Restore syslog logging; consider log_input/log_output "
                    "for high-risk rules."))
            elif key == "requiretty" and not negated:
                analysis.add_finding(Finding(
                    "DEFAULTS_REQUIRETTY", "info",
                    "requiretty is enabled",
                    "sudo will refuse to run without a TTY %s, which breaks "
                    "cron jobs and remote automation." % scope,
                    default.source, None, None))
            elif key == "targetpw" and not negated:
                analysis.add_finding(Finding(
                    "DEFAULTS_TARGETPW", "medium",
                    "targetpw is enabled",
                    "Users must enter the *target* account's password %s. If "
                    "that target is root, the root password is shared among "
                    "everyone who uses sudo." % scope,
                    default.source, None,
                    "Prefer per-user authentication (the default)."))
            elif key == "env_reset" and negated:
                analysis.add_finding(Finding(
                    "DEFAULTS_NO_ENV_RESET", "high",
                    "Environment is not reset for sudo commands",
                    "'Defaults !env_reset' is set %s, so the caller's "
                    "environment is passed into root commands. This is a "
                    "direct route to root via LD_PRELOAD." % scope,
                    default.source, None,
                    "Remove it; whitelist specific variables with env_keep."))
            elif key == "env_keep" and op in ("=", "+="):
                risky = [v for v in re.split(r"[\s,\"]+", value)
                         if v.upper() in ("LD_PRELOAD", "LD_LIBRARY_PATH",
                                          "PYTHONPATH", "PERL5LIB", "RUBYLIB",
                                          "BASH_ENV", "IFS", "PATH")]
                if risky:
                    analysis.add_finding(Finding(
                        "DEFAULTS_ENV_KEEP_RISKY", "high",
                        "Dangerous variables survive into root commands",
                        "env_keep %s preserves %s. Any of these lets the "
                        "caller load their own code into a root process."
                        % (scope, ", ".join(sorted(set(risky)))),
                        default.source, None,
                        "Remove them from env_keep."))
            elif key == "timestamp_timeout" and op == "=":
                try:
                    minutes = float(value)
                except ValueError:
                    continue
                if minutes < 0:
                    analysis.add_finding(Finding(
                        "DEFAULTS_TIMESTAMP_NEVER", "high",
                        "Sudo credentials never expire",
                        "timestamp_timeout is negative %s, so one successful "
                        "password entry authorises sudo for the rest of the "
                        "login session, indefinitely." % scope,
                        default.source, None, "Set a bounded timeout."))
                elif minutes > 60:
                    analysis.add_finding(Finding(
                        "DEFAULTS_TIMESTAMP_LONG", "medium",
                        "Sudo credential cache is very long",
                        "timestamp_timeout is %s minutes %s." % (value, scope),
                        default.source, None, "15 minutes is the usual ceiling."))


def _file_findings(parsed, analysis):
    for info in parsed.files:
        source = SourceRef(info.path, 0)
        if info.unreadable:
            continue
        if info.owner not in (None, "root"):
            analysis.add_finding(Finding(
                "FILE_OWNER", "critical",
                "Sudoers file is not owned by root",
                "%s is owned by '%s'. That account can grant itself root by "
                "editing this file." % (info.path, info.owner),
                source, None, "chown root:root the file (via visudo)."))
        if info.mode and info.mode not in SAFE_FILE_MODES:
            writable_by_others = info.mode[5] == "w" or info.mode[8] == "w"
            analysis.add_finding(Finding(
                "FILE_MODE", "critical" if writable_by_others else "medium",
                "Sudoers file has unexpected permissions",
                "%s is %s; sudo expects 0440. %s"
                % (info.path, info.mode,
                   "It is writable by a non-owner, which is a direct path to "
                   "root." if writable_by_others else
                   "sudo may refuse to load it."),
                source, None, "chmod 0440 and verify with 'visudo -c'."))


def global_log_output(parsed):
    """True when ``Defaults log_output`` is on for everything.

    Returns ``(enabled, scoped)`` -- *scoped* lists any ``Defaults!CMND``
    bindings that turn recording on for particular commands only.
    """
    enabled = False
    scoped = []
    for default in parsed.defaults:
        for name, _op, _value in default.settings:
            key = name.lstrip("!").lower()
            if key != "log_output":
                continue
            if name.startswith("!"):
                if default.scope == "global":
                    enabled = False
                continue
            if default.scope in ("global", "user"):
                enabled = True
            else:
                scoped.append(default)
    return enabled, scoped


def _recording_findings(parsed, analysis, iolog):
    """Flag grants whose use cannot be reconstructed from the auth log alone.

    This is the blind spot people are most often surprised by: `sudo su -`
    writes a single log line and everything done in the resulting root shell
    is invisible. sudo can record the whole session (log_output /
    LOG_OUTPUT), so the finding is actionable rather than merely gloomy.
    """
    enabled, scoped = global_log_output(parsed)

    for grant in analysis.grants:
        rule = grant.rule
        label = _principal_label(grant)
        opaque = []
        for spec in rule.commands:
            if spec.negated or spec.tags.get("LOG_OUTPUT"):
                continue
            for command in expand_cmnd_alias(parsed, spec.command):
                category, _why = risk_mod.classify_command(command)
                if category in risk_mod.OPAQUE_CATEGORIES:
                    opaque.append(command)
        if not opaque or enabled:
            continue

        commands = sorted(set(opaque))
        shell_like = any(risk_mod.classify_command(c)[0] in ("all", "shell")
                         for c in commands)
        analysis.add_finding(Finding(
            "NO_SESSION_RECORDING", "high" if shell_like else "medium",
            "Permitted commands leave no usable audit trail",
            "%s may run %s, and sudo records only the command name. A root "
            "shell writes one log line no matter what is typed in it, and an "
            "editor logs the filename but not the edit -- so for these grants "
            "the question \"what did they actually do\" currently has no "
            "answer." % (label, _quote_list(commands)),
            rule.source, label,
            "Add the LOG_OUTPUT tag to these commands (or 'Defaults log_output' "
            "for the rule) so the session is recorded and replayable with "
            "sudoreplay."))
        grant.risk = _worst(grant.risk, "medium")

    if iolog is None:
        return

    if enabled and iolog.exists and not iolog.sessions:
        analysis.add_finding(Finding(
            "RECORDING_CONFIGURED_BUT_EMPTY", "high",
            "Session recording is enabled but nothing has been recorded",
            "'Defaults log_output' is set, yet %s contains no session records "
            "for the audited window. Either recording is broken, the logs are "
            "being rotated away, or somebody has removed them."
            % iolog.directory,
            None, None,
            "Run a test command through sudo and confirm a new session appears "
            "under the I/O log directory."))
    elif enabled and not iolog.exists:
        analysis.add_finding(Finding(
            "RECORDING_DIRECTORY_MISSING", "high",
            "Session recording is enabled but the log directory is absent",
            "'Defaults log_output' is set but %s does not exist, so sessions "
            "are not being kept." % iolog.directory,
            None, None,
            "Create the directory (or set iolog_dir) and verify with sudoreplay -l."))

    if scoped and not enabled:
        analysis.add_finding(Finding(
            "RECORDING_PARTIAL", "info",
            "Session recording is configured for some commands only",
            "%d command-scoped 'Defaults log_output' setting(s) are present. "
            "Recording applies to those commands; everything else is covered "
            "by the command name alone." % len(scoped),
            scoped[0].source, None,
            "Confirm the scoped set matches the grants flagged as "
            "NO_SESSION_RECORDING."))


def _parse_problem_findings(parsed, analysis):
    for problem in parsed.problems:
        analysis.add_finding(Finding(
            "PARSE_PROBLEM", problem.severity,
            "Sudoers content could not be interpreted",
            "%s%s" % (problem.message,
                      (": %s" % problem.text) if problem.text else ""),
            problem.source, None,
            "Verify the file with 'visudo -c'. Anything this tool cannot read "
            "is access it cannot report on."))


def _principal_label(grant):
    prefix = {"group": "%", "netgroup": "+", "uid": "#", "gid": "%#",
              "nonunix-group": "%:"}.get(grant.kind, "")
    return "%s%s" % (prefix, grant.principal)


def _build_people(analysis, activity, stale_days):
    """Pivot grants onto the humans they land on."""
    people = {}
    for grant in analysis.grants:
        members = grant.members if grant.members else [grant.principal]
        direct = grant.kind == "user"
        for login in members:
            entry = people.setdefault(login, {
                "grants": [], "risk": "info", "direct": False,
                "via_groups": set(), "expires": None, "status": "permanent",
                "last_used": None, "uses": 0,
            })
            entry["grants"].append(grant)
            entry["risk"] = _worst(entry["risk"], grant.risk)
            if direct:
                if not grant.via:
                    entry["direct"] = True
            else:
                entry["via_groups"].add(_principal_label(grant))
            # The alias chain matters as much as the group: "ravi is in
            # PLATFORM" is the fact a reviewer needs, not "there is a rule
            # mentioning ravi".
            for step in grant.via:
                entry["via_groups"].add(step)
            expires = grant.rule.annotations.expires
            if expires is not None:
                if entry["expires"] is None or expires > entry["expires"]:
                    entry["expires"] = expires

    for login, entry in people.items():
        # A person's effective status is the *longest-lived* grant they hold:
        # revoking one rule does not help if another still applies.
        undated = [g for g in entry["grants"]
                   if g.rule.annotations.expires is None
                   and not g.rule.annotations.permanent]
        declared_permanent = [g for g in entry["grants"]
                              if g.rule.annotations.permanent]
        if undated:
            entry["status"] = "undated"
        elif declared_permanent:
            entry["status"] = "permanent"
        else:
            entry["status"], _days = ann_mod.status(
                _fake_ann(entry["expires"]), analysis.today)
        if activity is not None:
            entry["last_used"] = activity.last_use(login)
            usage = activity.by_user.get(login)
            entry["uses"] = usage["accepted"] if usage else 0
    analysis.people = people


class _fake_ann(object):
    __slots__ = ("expires",)

    def __init__(self, expires):
        self.expires = expires


def _activity_findings(analysis, activity, nameservice, stale_days):
    cutoff = datetime.datetime.now() - datetime.timedelta(days=stale_days)

    for login, entry in sorted(analysis.people.items()):
        last = entry["last_used"]
        if last is None:
            analysis.add_finding(Finding(
                "GRANT_UNUSED", "low",
                "Sudo access has not been used",
                "'%s' holds sudo but has not run a single sudo command in the "
                "%d-day log window. Unused privilege is the cheapest kind to "
                "remove -- nobody will notice." % (login, activity.window_days),
                None, login,
                "Confirm with the owner, then remove the grant."))
        elif last < cutoff:
            analysis.add_finding(Finding(
                "GRANT_STALE", "low",
                "Sudo access last used a long time ago",
                "'%s' last used sudo on %s."
                % (login, last.strftime("%Y-%m-%d")),
                None, login, "Consider removing the grant."))

    for user, usage in activity.by_user.items():
        if usage["accepted"] and user not in analysis.people:
            analysis.add_finding(Finding(
                "USE_WITHOUT_VISIBLE_GRANT", "medium",
                "Sudo was used by someone with no grant in this sudoers tree",
                "'%s' ran %d sudo command(s) successfully, but no rule in the "
                "parsed sudoers files grants it. The access most likely comes "
                "from an LDAP sudoers backend, a netgroup, or a file this run "
                "could not read." % (user, usage["accepted"]),
                None, user,
                "Check sssd/ldap sudoers sources and re-run as root."))
        if usage["denied"] >= 3:
            analysis.add_finding(Finding(
                "REPEATED_DENIALS", "medium",
                "Repeated denied sudo attempts",
                "'%s' was denied sudo %d time(s). Either someone needs access "
                "they do not have, or someone is probing."
                % (user, usage["denied"]),
                None, user, "Review the denied commands in the activity table."))
        if usage["auth_failures"] >= 5:
            analysis.add_finding(Finding(
                "REPEATED_AUTH_FAILURES", "medium",
                "Repeated sudo authentication failures",
                "'%s' failed sudo authentication %d time(s)."
                % (user, usage["auth_failures"]),
                None, user, "Correlate with the login source."))


def _summarise(parsed, analysis, activity, iolog=None):
    counts = {}
    for finding in analysis.findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1

    risky_people = sum(1 for e in analysis.people.values()
                       if severity_rank(e["risk"]) >= severity_rank("high"))
    full_root = sum(1 for g in analysis.grants
                    if any(c.command == "ALL" and not c.negated
                           for c in g.rule.commands))
    nopasswd = sum(1 for g in analysis.grants
                   if any(c.nopasswd and not c.negated for c in g.rule.commands))
    expired = sum(1 for g in analysis.grants
                  if g.rule.annotations.expires is not None
                  and g.rule.annotations.expires < analysis.today)
    expiring = sum(1 for g in analysis.grants
                   if g.rule.annotations.expires is not None
                   and 0 <= (g.rule.annotations.expires - analysis.today).days <= 30)
    unannotated = sum(1 for g in analysis.grants if g.rule.annotations.is_empty())
    unrecorded = len(set(
        f.principal for f in analysis.findings
        if f.code == "NO_SESSION_RECORDING"))
    recording_on, _scoped = global_log_output(parsed)

    analysis.stats = {
        "files": len(parsed.files),
        "rules": len(parsed.rules),
        "grants": len(analysis.grants),
        "people": len(analysis.people),
        "people_at_risk": risky_people,
        "full_root_grants": full_root,
        "nopasswd_grants": nopasswd,
        "expired_grants": expired,
        "expiring_grants": expiring,
        "unannotated_grants": unannotated,
        "aliases": len(parsed.aliases),
        "defaults": len(parsed.defaults),
        "findings": len(analysis.findings),
        "findings_by_severity": counts,
        "unrecorded_grants": unrecorded,
        "recording_enabled": recording_on,
        "sessions_recorded": len(iolog.sessions) if iolog else 0,
        "sudo_events": activity.total() if activity else 0,
        "sudo_denied": activity.total("denied") if activity else 0,
        "active_users": len([u for u, v in (activity.by_user.items() if activity else [])
                             if v["accepted"]]),
    }
