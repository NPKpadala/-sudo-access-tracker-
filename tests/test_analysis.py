"""Annotation, activity, risk and end-to-end analysis tests."""

import datetime
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sudotracker import activity as activity_mod
from sudotracker import annotations as ann_mod
from sudotracker import risk as risk_mod
from sudotracker.analyze import analyze
from sudotracker.nameservice import NameService
from sudotracker.report import build_json, build_report
from sudotracker.safety import SafetyError, open_output
from sudotracker.sudoers import SudoersParser

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.join(REPO, "examples", "sample-host")


def ensure_sample_log():
    """The sample log is generated, not committed, so it always lands inside
    the default 90-day activity window whenever the repo is cloned."""
    log = os.path.join(ROOT, "var", "log", "secure")
    if not os.path.exists(log):
        import subprocess
        subprocess.check_call(
            [sys.executable, os.path.join(REPO, "examples",
                                          "generate_sample_log.py")],
            stderr=subprocess.DEVNULL)
    return log


class AnnotationTests(unittest.TestCase):
    def test_iso_date(self):
        value, error = ann_mod.parse_date("2026-08-10")
        self.assertEqual(value, datetime.date(2026, 8, 10))
        self.assertIsNone(error)

    def test_human_date(self):
        value, _ = ann_mod.parse_date("10 Aug 2026")
        self.assertEqual(value, datetime.date(2026, 8, 10))

    def test_bad_date_reports_an_error_rather_than_guessing(self):
        value, error = ann_mod.parse_date("next Tuesday")
        self.assertIsNone(value)
        self.assertIn("unrecognised date", error)

    def test_key_synonyms(self):
        block = ann_mod.parse_block([
            "# @granted-by: ravi", "# @valid-until: 2026-12-01",
            "# @chg: CHG-1", "# @justification: migration"])
        self.assertEqual(block.granted_by, "ravi")
        self.assertEqual(block.expires, datetime.date(2026, 12, 1))
        self.assertEqual(block.ticket, "CHG-1")
        self.assertEqual(block.reason, "migration")

    def test_approver_is_distinct_from_the_person_who_edited_sudoers(self):
        block = ann_mod.parse_block([
            "# @granted-by: s.kulkarni", "# @approver: change-board"])
        self.assertEqual(block.granted_by, "s.kulkarni")
        self.assertEqual(block.approver, "change-board")

    def test_expires_never_sets_permanent_not_a_date(self):
        block = ann_mod.parse_block(["# @expires: never"])
        self.assertTrue(block.permanent)
        self.assertIsNone(block.expires)

    def test_unknown_keys_are_kept_not_dropped(self):
        block = ann_mod.parse_block(["# @cost-centre: 4471"])
        self.assertEqual(block.extra.get("cost-centre"), "4471")

    def test_status_distinguishes_undated_from_permanent(self):
        today = datetime.date(2026, 7, 27)
        undated = ann_mod.parse_block(["# @granted-by: x"])
        permanent = ann_mod.parse_block(["# @expires: never"])
        expired = ann_mod.parse_block(["# @expires: 2026-05-01"])
        expiring = ann_mod.parse_block(["# @expires: 2026-08-10"])
        active = ann_mod.parse_block(["# @expires: 2027-01-01"])
        self.assertEqual(ann_mod.status(undated, today)[0], "undated")
        self.assertEqual(ann_mod.status(permanent, today)[0], "permanent")
        self.assertEqual(ann_mod.status(expired, today)[0], "expired")
        self.assertEqual(ann_mod.status(expiring, today)[0], "expiring")
        self.assertEqual(ann_mod.status(active, today)[0], "active")


class RiskTests(unittest.TestCase):
    def test_all_is_full_root(self):
        self.assertEqual(risk_mod.classify_command("ALL")[0], "all")

    def test_shell_escape_binary_is_detected_through_its_path(self):
        category, _why = risk_mod.classify_command("/usr/bin/vim /etc/hosts")
        self.assertEqual(category, "editor")

    def test_ordinary_binary_is_not_flagged(self):
        self.assertIsNone(
            risk_mod.classify_command("/usr/lib/nagios/plugins/check_disk")[0])

    def test_wildcard_in_the_binary_itself(self):
        category, _ = risk_mod.classify_command("/opt/scripts/*")
        self.assertEqual(category, "wildcard-binary")

    def test_relative_path_is_flagged(self):
        titles = [t for t, _d in risk_mod.argument_risks("systemctl restart x")]
        self.assertIn("relative path", titles)

    def test_trailing_wildcard_is_flagged(self):
        titles = [t for t, _d in risk_mod.argument_risks("/opt/ci/deploy.sh *")]
        self.assertIn("trailing wildcard", titles)

    def test_pinned_arguments_are_clean(self):
        self.assertEqual(
            risk_mod.argument_risks("/bin/systemctl restart nginx"), [])


class LogParsingTests(unittest.TestCase):
    def test_traditional_syslog_line(self):
        line = ("Jul 27 09:14:02 web01 sudo[1234]:    alice : TTY=pts/0 ; "
                "PWD=/home/alice ; USER=root ; COMMAND=/bin/systemctl restart nginx")
        event = activity_mod.parse_line(line, 2026, "test")
        self.assertIsNotNone(event)
        self.assertEqual(event.user, "alice")
        self.assertEqual(event.runas_user, "root")
        self.assertEqual(event.command, "/bin/systemctl restart nginx")
        self.assertEqual(event.outcome, "accepted")
        self.assertEqual(event.timestamp,
                         datetime.datetime(2026, 7, 27, 9, 14, 2))

    def test_iso_timestamp_from_journalctl(self):
        line = ("2026-07-27T09:14:02+0000 web01 sudo[12]:  bob : TTY=pts/1 ; "
                "PWD=/ ; USER=root ; COMMAND=/bin/ls")
        event = activity_mod.parse_line(line, 2026, "test")
        self.assertEqual(event.user, "bob")
        self.assertEqual(event.timestamp.hour, 9)

    def test_denied_command(self):
        line = ("Jul 27 09:14:02 web01 sudo[1]:    carol : command not allowed ; "
                "TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/su -")
        event = activity_mod.parse_line(line, 2026, "test")
        self.assertEqual(event.outcome, "denied")

    def test_not_in_sudoers(self):
        line = ("Jul 27 09:14:02 web01 sudo[1]:    dave : user NOT in sudoers ; "
                "TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls")
        self.assertEqual(activity_mod.parse_line(line, 2026, "t").outcome, "denied")

    def test_pam_auth_failure(self):
        line = ("Jul 27 09:14:02 web01 sudo[1]: pam_unix(sudo:auth): "
                "authentication failure; logname=eve uid=1 euid=0 tty=/dev/pts/2 "
                "ruser=eve rhost=  user=eve")
        event = activity_mod.parse_line(line, 2026, "t")
        self.assertEqual(event.outcome, "auth-failure")
        self.assertEqual(event.user, "eve")

    def test_non_sudo_lines_are_ignored(self):
        line = "Jul 27 09:14:02 web01 sshd[1]: Accepted publickey for alice"
        self.assertIsNone(activity_mod.parse_line(line, 2026, "t"))

    def test_command_normalisation_keeps_intent_drops_secrets(self):
        self.assertEqual(
            activity_mod.normalise_command("/usr/bin/mysql -u root -phunter2"),
            "/usr/bin/mysql -u")


class NameServiceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ns = NameService(root=ROOT).load()

    def test_group_members(self):
        self.assertEqual(self.ns.members_of("group", "payments"),
                         ["kavya", "tarun"])

    def test_primary_group_membership_is_included(self):
        self.assertIn("ravi", self.ns.members_of("group", "ravi"))

    def test_classification(self):
        self.assertEqual(self.ns.classify("%wheel"), ("group", "wheel"))
        self.assertEqual(self.ns.classify("+admins"), ("netgroup", "admins"))
        self.assertEqual(self.ns.classify("#1000"), ("uid", "1000"))
        self.assertEqual(self.ns.classify("%#1500"), ("gid", "1500"))
        self.assertEqual(self.ns.classify("alice"), ("user", "alice"))

    def test_missing_account_is_reported(self):
        self.assertFalse(self.ns.exists("user", "oldadmin"))
        self.assertTrue(self.ns.exists("user", "ravi"))

    def test_nologin_shell_detected(self):
        self.assertFalse(self.ns.account("nagios").can_login)
        self.assertTrue(self.ns.account("ravi").can_login)


class EndToEndTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.parsed = SudoersParser(root=ROOT, hostname="test").parse("/etc/sudoers")
        cls.ns = NameService(root=ROOT).load()
        ensure_sample_log()
        cls.activity = activity_mod.collect(root=ROOT, days=90, use_journal=False)
        cls.analysis = analyze(cls.parsed, cls.ns, cls.activity,
                               today=datetime.date(2026, 7, 27))

    def codes(self, principal=None):
        return set(f.code for f in self.analysis.findings
                   if principal is None or f.principal == principal)

    def test_group_membership_is_expanded_to_people(self):
        self.assertIn("kavya", self.analysis.people)
        self.assertIn("tarun", self.analysis.people)
        self.assertIn("%payments", self.analysis.people["kavya"]["via_groups"])

    def test_user_alias_is_expanded_to_people(self):
        self.assertIn("dmitri", self.analysis.people)
        self.assertIn("PLATFORM (User_Alias)",
                      self.analysis.people["dmitri"]["via_groups"])

    def test_expired_grant_is_flagged(self):
        self.assertIn("GRANT_EXPIRED", self.codes("vendor_eng"))
        self.assertEqual(self.analysis.people["vendor_eng"]["status"], "expired")

    def test_expiring_grant_is_flagged(self):
        self.assertIn("GRANT_EXPIRING", self.codes("%payments"))

    def test_declared_permanent_grant_is_not_flagged_as_undated(self):
        self.assertNotIn("GRANT_NO_EXPIRY", self.codes("nagios"))

    def test_blacklist_bypass_is_flagged(self):
        self.assertIn("BLACKLIST_BYPASS", self.codes("deploy"))

    def test_missing_account_is_flagged(self):
        self.assertIn("PRINCIPAL_MISSING", self.codes("oldadmin"))

    def test_service_account_with_sudo_is_flagged(self):
        self.assertIn("SERVICE_ACCOUNT_SUDO", self.codes("nagios"))

    def test_setenv_is_flagged(self):
        self.assertIn("SETENV", self.codes("buildbot"))

    def test_risky_env_keep_is_flagged(self):
        self.assertIn("DEFAULTS_ENV_KEEP_RISKY", self.codes())

    def test_unused_grant_is_flagged(self):
        self.assertIn("GRANT_UNUSED", self.codes("dmitri"))

    def test_used_grants_are_not_flagged_as_unused(self):
        self.assertNotIn("GRANT_UNUSED", self.codes("ravi"))

    def test_repeated_denials_are_flagged(self):
        self.assertIn("REPEATED_DENIALS", self.codes("tarun"))

    def test_activity_is_correlated_with_grants(self):
        self.assertIsNotNone(self.analysis.people["ravi"]["last_used"])
        self.assertIsNone(self.analysis.people["meera"]["last_used"])

    def test_findings_are_grouped_not_one_per_command(self):
        payments = [f for f in self.analysis.findings
                    if f.principal == "%payments"
                    and f.code == "PRIVILEGE_ESCALATION"]
        self.assertEqual(len(payments), 1,
                         "three systemctl commands are one problem, not three")

    def test_findings_are_ordered_worst_first(self):
        severities = [f.severity for f in self.analysis.findings]
        self.assertEqual(severities[0], "critical")


class ReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        parsed = SudoersParser(root=ROOT, hostname="test").parse("/etc/sudoers")
        ns = NameService(root=ROOT).load()
        ensure_sample_log()
        act = activity_mod.collect(root=ROOT, days=90, use_journal=False)
        analysis = analyze(parsed, ns, act, today=datetime.date(2026, 7, 27))
        cls.context = {
            "parsed": parsed, "analysis": analysis, "activity": act,
            "hostname": "test-host", "generated": datetime.datetime(2026, 7, 27),
            "root": ROOT, "activity_days": 90, "nameservice_notes": [],
            "visudo": None,
        }
        cls.html = build_report(cls.context)

    def test_report_is_self_contained(self):
        for needle in ("http://", "https://", "//cdn", "<link ", "src="):
            self.assertNotIn(needle, self.html,
                             "the report must make no external requests: %r" % needle)

    def test_report_has_both_themes(self):
        self.assertIn("prefers-color-scheme: dark", self.html)
        self.assertIn('[data-theme="dark"]', self.html)

    def test_report_mentions_the_read_only_guarantee(self):
        self.assertIn("Nothing on this host was modified", self.html)

    def test_report_contains_the_people(self):
        self.assertIn("kavya", self.html)
        self.assertIn("vendor_eng", self.html)

    def test_severity_is_never_colour_alone(self):
        # Every severity chip pairs its colour with a glyph and the word.
        self.assertIn('<span class="dot" aria-hidden="true">◆</span>Critical',
                      self.html)

    def test_html_is_escaped(self):
        self.assertNotIn("<script>alert", self.html)

    def test_json_twin_is_valid(self):
        import json
        payload = json.loads(build_json(self.context))
        self.assertEqual(payload["schema"], "sudo-access-tracker/1")
        self.assertIn("analysis", payload)
        self.assertTrue(payload["analysis"]["people"])


class SafetyTests(unittest.TestCase):
    def test_writing_into_etc_is_refused(self):
        with self.assertRaises(SafetyError):
            open_output("/etc/sudoers.d/evil", "w")

    def test_writing_into_var_log_is_refused(self):
        with self.assertRaises(SafetyError):
            open_output("/var/log/report.html", "w")

    def test_ordinary_paths_are_allowed(self):
        import tempfile
        path = os.path.join(tempfile.mkdtemp(), "report.html")
        with open_output(path, "w") as handle:
            handle.write("ok")
        self.assertTrue(os.path.exists(path))

    def test_only_allowlisted_commands_run(self):
        from sudotracker.safety import run_readonly
        with self.assertRaises(SafetyError):
            run_readonly(["rm", "-rf", "/"])

    def test_no_write_mode_open_on_audited_paths(self):
        """Guard against a future edit reintroducing a write path."""
        import re
        package = os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), "sudotracker")
        offenders = []
        for name in sorted(os.listdir(package)):
            if not name.endswith(".py") or name in ("safety.py", "cli.py"):
                continue
            with open(os.path.join(package, name), encoding="utf-8") as handle:
                body = handle.read()
            for match in re.finditer(r"\bopen\s*\(([^)]*)\)", body):
                args = match.group(1)
                if '"w"' in args or "'w'" in args or '"a"' in args:
                    offenders.append("%s: %s" % (name, match.group(0)))
        self.assertEqual(offenders, [],
                         "audited files must only ever be opened read-only")


if __name__ == "__main__":
    unittest.main()
