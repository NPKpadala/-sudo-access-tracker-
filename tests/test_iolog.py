"""Session-recording discovery, redaction, and the audit-trail findings."""

import datetime
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sudotracker import iolog as iolog_mod
from sudotracker import risk as risk_mod
from sudotracker.analyze import analyze, global_log_output
from sudotracker.nameservice import NameService
from sudotracker.report import build_json, build_report, redact_command
from sudotracker.sudoers import SudoersParser

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.join(REPO, "examples", "sample-host")


def ensure_fixtures():
    log = os.path.join(ROOT, "var", "log", "secure")
    sessions = os.path.join(ROOT, "var", "log", "sudo-io")
    if not os.path.exists(log) or not os.path.isdir(sessions):
        import subprocess
        subprocess.check_call(
            [sys.executable, os.path.join(REPO, "examples",
                                          "generate_sample_log.py")],
            stderr=subprocess.DEVNULL)


class LegacyLogParsingTests(unittest.TestCase):
    def test_three_line_format(self):
        text = ("1490298954:millert:root::/dev/ttypa:24:80\n"
                "/home/millert\n"
                "/usr/bin/id\n")
        fields = iolog_mod.parse_legacy_log(text)
        self.assertEqual(fields["user"], "millert")
        self.assertEqual(fields["runas_user"], "root")
        self.assertEqual(fields["tty"], "/dev/ttypa")
        self.assertEqual(fields["cwd"], "/home/millert")
        self.assertEqual(fields["command"], "/usr/bin/id")
        self.assertEqual(fields["rows"], 24)
        self.assertEqual(fields["cols"], 80)

    def test_empty_input_does_not_raise(self):
        self.assertEqual(iolog_mod.parse_legacy_log(""), {})

    def test_malformed_first_line_is_tolerated(self):
        fields = iolog_mod.parse_legacy_log("garbage\n/tmp\n/bin/ls\n")
        self.assertNotIn("timestamp", fields)
        self.assertEqual(fields["command"], "/bin/ls")


class JsonLogParsingTests(unittest.TestCase):
    def test_sudo_19_json_format(self):
        text = ("""{"timestamp": {"seconds": 1590000000, "nanoseconds": 0},"""
                """ "columns": 80, "lines": 24, "command": "/usr/bin/id","""
                """ "runuser": "root", "submituser": "alice","""
                """ "submitcwd": "/home/alice", "ttyname": "/dev/pts/0"}""")
        fields = iolog_mod.parse_json_log(text)
        self.assertEqual(fields["user"], "alice")
        self.assertEqual(fields["runas_user"], "root")
        self.assertEqual(fields["cwd"], "/home/alice")
        self.assertEqual(fields["command"], "/usr/bin/id")

    def test_runargv_wins_over_command(self):
        text = """{"command": "/bin/ls", "runargv": ["/bin/ls", "-la", "/root"]}"""
        self.assertEqual(iolog_mod.parse_json_log(text)["command"],
                         "/bin/ls -la /root")

    def test_invalid_json_is_tolerated(self):
        self.assertEqual(iolog_mod.parse_json_log("{not json"), {})


class DiscoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ensure_fixtures()
        cls.status = iolog_mod.collect(root=ROOT, days=90)

    def test_sessions_are_found(self):
        self.assertTrue(self.status.exists)
        self.assertTrue(self.status.enabled)
        self.assertEqual(len(self.status.sessions), 3)

    def test_session_id_matches_the_directory_layout(self):
        ids = sorted(s.session_id for s in self.status.sessions)
        self.assertEqual(ids, ["000001", "000002", "000003"])

    def test_replay_command_is_offered(self):
        session = self.status.sessions[0]
        self.assertEqual(session.replay_command,
                         "sudoreplay %s" % session.session_id)

    def test_metadata_is_read(self):
        by_id = dict((s.session_id, s) for s in self.status.sessions)
        first = by_id["000001"]
        self.assertEqual(first.user, "ravi")
        self.assertEqual(first.runas_user, "root")
        self.assertEqual(first.command, "/bin/su -")

    def test_duration_comes_from_the_timing_file(self):
        by_id = dict((s.session_id, s) for s in self.status.sessions)
        self.assertAlmostEqual(by_id["000001"].duration, 842.5, places=0)

    def test_capture_streams_are_detected_but_never_read(self):
        # has_output proves we saw them; the module must not open them.
        self.assertTrue(all(s.has_output for s in self.status.sessions))
        with open(os.path.join(REPO, "sudotracker", "iolog.py"),
                  encoding="utf-8") as handle:
            source = handle.read()
        for stream in ("ttyin", "ttyout"):
            self.assertNotIn('open(os.path.join(dirpath, "%s")' % stream, source,
                             "terminal captures contain typed passwords and "
                             "must never be opened")

    def test_missing_directory_is_not_an_error(self):
        status = iolog_mod.collect(root="/nonexistent-root-for-tests")
        self.assertFalse(status.exists)
        self.assertFalse(status.enabled)
        self.assertEqual(status.sessions, [])

    def test_window_excludes_old_sessions(self):
        status = iolog_mod.collect(root=ROOT, days=1)
        self.assertEqual(status.sessions, [],
                         "all fixture sessions are older than one day")


class RedactionTests(unittest.TestCase):
    def test_secrets_in_arguments_are_withheld_by_default(self):
        self.assertEqual(
            redact_command("/usr/bin/mysql -u root -phunter2"),
            "/usr/bin/mysql -u …")

    def test_full_command_available_on_request(self):
        self.assertEqual(
            redact_command("/usr/bin/mysql -u root -phunter2", redact=False),
            "/usr/bin/mysql -u root -phunter2")

    def test_short_commands_gain_no_ellipsis(self):
        self.assertEqual(redact_command("/bin/su -"), "/bin/su -")
        self.assertEqual(redact_command("/bin/bash"), "/bin/bash")

    def test_empty_command(self):
        self.assertEqual(redact_command(None), "—")


class OpaqueCommandTests(unittest.TestCase):
    def test_shells_and_editors_are_opaque(self):
        for command in ("ALL", "/bin/su", "/bin/bash", "/usr/bin/vim",
                        "/usr/bin/less", "/bin/systemctl", "/usr/bin/docker"):
            self.assertTrue(risk_mod.is_opaque(command), command)

    def test_a_pinned_command_is_not_opaque(self):
        for command in ("/usr/lib/nagios/plugins/check_disk",
                        "/usr/bin/passwd"):
            self.assertFalse(risk_mod.is_opaque(command), command)


class RecordingFindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ensure_fixtures()
        cls.parsed = SudoersParser(root=ROOT, hostname="test").parse("/etc/sudoers")
        cls.ns = NameService(root=ROOT).load()
        cls.iolog = iolog_mod.collect(root=ROOT, days=90)
        cls.analysis = analyze(cls.parsed, cls.ns, None,
                               today=datetime.date(2026, 7, 27),
                               iolog=cls.iolog)

    def unrecorded(self):
        return set(f.principal for f in self.analysis.findings
                   if f.code == "NO_SESSION_RECORDING")

    def test_root_shell_grant_without_recording_is_flagged(self):
        self.assertIn("deploy", self.unrecorded())
        self.assertIn("oldadmin", self.unrecorded())

    def test_grant_with_log_output_is_not_flagged(self):
        self.assertNotIn("%wheel", self.unrecorded(),
                         "%wheel carries LOG_OUTPUT, so its sessions are "
                         "recorded and there is no gap to report")

    def test_pinned_commands_are_not_flagged(self):
        self.assertNotIn("nagios", self.unrecorded(),
                         "check_disk does exactly what its name says")

    def test_shell_grants_score_higher_than_other_opaque_commands(self):
        by_principal = dict(
            (f.principal, f.severity) for f in self.analysis.findings
            if f.code == "NO_SESSION_RECORDING")
        self.assertEqual(by_principal.get("oldadmin"), "high")

    def test_global_log_output_detection(self):
        enabled, _scoped = global_log_output(self.parsed)
        self.assertFalse(enabled, "the sample enables it per-rule, not globally")

    def test_stats_report_the_gap(self):
        self.assertGreater(self.analysis.stats["unrecorded_grants"], 0)
        self.assertEqual(self.analysis.stats["sessions_recorded"], 3)


class RecordingReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ensure_fixtures()
        parsed = SudoersParser(root=ROOT, hostname="test").parse("/etc/sudoers")
        ns = NameService(root=ROOT).load()
        sessions = iolog_mod.collect(root=ROOT, days=90)
        analysis = analyze(parsed, ns, None, today=datetime.date(2026, 7, 27),
                           iolog=sessions)
        cls.context = {
            "parsed": parsed, "analysis": analysis, "activity": None,
            "iolog": sessions, "redact_commands": True,
            "hostname": "test-host", "generated": datetime.datetime(2026, 7, 27),
            "root": ROOT, "activity_days": 90, "nameservice_notes": [],
            "visudo": None,
        }
        cls.html = build_report(cls.context)

    def test_recordings_tab_exists(self):
        self.assertIn('data-tab="recordings"', self.html)
        self.assertIn('id="panel-recordings"', self.html)

    def test_replay_commands_are_shown(self):
        self.assertIn("sudoreplay 000001", self.html)

    def test_the_blind_spot_is_explained(self):
        self.assertIn("one log line no matter", self.html)

    def test_report_is_still_self_contained(self):
        for needle in ("http://", "https://", "<link ", "src="):
            self.assertNotIn(needle, self.html)

    def test_json_marks_whether_commands_were_redacted(self):
        import json
        payload = json.loads(build_json(self.context))
        self.assertTrue(payload["commands_redacted"])
        self.assertEqual(payload["session_recording"]["session_count"], 3)


if __name__ == "__main__":
    unittest.main()
