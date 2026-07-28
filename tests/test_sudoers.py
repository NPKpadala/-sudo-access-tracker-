"""Parser tests: the grammar corners that change who has root."""

import datetime
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sudotracker.sudoers import (logical_lines, parse_command_spec_list,
                                 parse_defaults, split_top_level,
                                 split_who_host, strip_trailing_comment,
                                 SudoersParser)
from sudotracker.models import SourceRef


class SplitTests(unittest.TestCase):
    def test_top_level_ignores_parens(self):
        self.assertEqual(
            split_top_level("(root, adm) /bin/ls, /bin/cat"),
            ["(root, adm) /bin/ls", "/bin/cat"])

    def test_top_level_ignores_quotes(self):
        self.assertEqual(
            split_top_level('/bin/echo "a,b", /bin/ls'),
            ['/bin/echo "a,b"', "/bin/ls"])

    def test_who_host_boundary_after_comma_list(self):
        self.assertEqual(split_who_host("alice, bob ALL"), ("alice, bob", "ALL"))
        self.assertEqual(split_who_host("alice ,bob ALL"), ("alice ,bob", "ALL"))
        self.assertEqual(split_who_host("alice , bob ALL"), ("alice , bob", "ALL"))

    def test_who_host_multiple_hosts(self):
        self.assertEqual(split_who_host("alice web1,web2"), ("alice", "web1,web2"))

    def test_who_host_single_user(self):
        self.assertEqual(split_who_host("%wheel ALL"), ("%wheel", "ALL"))


class CommentTests(unittest.TestCase):
    def test_trailing_comment_removed(self):
        code, comment = strip_trailing_comment("alice ALL=(ALL) ALL # temporary")
        self.assertEqual(code, "alice ALL=(ALL) ALL")
        self.assertEqual(comment, "# temporary")

    def test_uid_principal_is_not_a_comment(self):
        code, comment = strip_trailing_comment("#1000 ALL=(ALL) ALL")
        self.assertEqual(code, "#1000 ALL=(ALL) ALL")
        self.assertIsNone(comment)

    def test_gid_principal_is_not_a_comment(self):
        code, _ = strip_trailing_comment("%#1000 ALL=(ALL) NOPASSWD: /bin/ls")
        self.assertEqual(code, "%#1000 ALL=(ALL) NOPASSWD: /bin/ls")


class LogicalLineTests(unittest.TestCase):
    def test_continuation_lines_are_joined(self):
        text = "alice ALL=(root) /bin/a, \\\n      /bin/b\n"
        lines = list(logical_lines(text))
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0].text, "alice ALL=(root) /bin/a, /bin/b")
        self.assertEqual((lines[0].start, lines[0].end), (1, 2))

    def test_comment_block_covers_the_whole_paragraph(self):
        text = ("# @expires: 2026-01-01\n"
                "alice ALL=(ALL) ALL\n"
                "bob   ALL=(ALL) ALL\n"
                "\n"
                "carol ALL=(ALL) ALL\n")
        lines = list(logical_lines(text))
        self.assertEqual(len(lines), 3)
        self.assertEqual(lines[0].comments, ["# @expires: 2026-01-01"])
        self.assertEqual(lines[1].comments, ["# @expires: 2026-01-01"],
                         "a blank line, not the next rule, ends a paragraph")
        self.assertEqual(lines[2].comments, [],
                         "the blank line must reset the annotation block")

    def test_include_directive_survives_comment_stripping(self):
        lines = list(logical_lines("#includedir /etc/sudoers.d\n"))
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0].text, "#includedir /etc/sudoers.d")


class CommandSpecTests(unittest.TestCase):
    def test_tags_are_sticky_across_the_command_list(self):
        specs = parse_command_spec_list("NOPASSWD: /bin/a, /bin/b")
        self.assertEqual(len(specs), 2)
        self.assertTrue(all(s.nopasswd for s in specs),
                        "NOPASSWD applies to every following command")

    def test_passwd_tag_cancels_nopasswd(self):
        specs = parse_command_spec_list("NOPASSWD: /bin/a, PASSWD: /bin/b")
        self.assertTrue(specs[0].nopasswd)
        self.assertFalse(specs[1].nopasswd)

    def test_runas_is_sticky(self):
        specs = parse_command_spec_list("(postgres) /bin/a, /bin/b")
        self.assertEqual(specs[0].runas_users, ["postgres"])
        self.assertEqual(specs[1].runas_users, ["postgres"])

    def test_runas_group(self):
        specs = parse_command_spec_list("(root : adm) /bin/a")
        self.assertEqual(specs[0].runas_users, ["root"])
        self.assertEqual(specs[0].runas_groups, ["adm"])

    def test_negated_command(self):
        specs = parse_command_spec_list("ALL, !/bin/su")
        self.assertFalse(specs[0].negated)
        self.assertTrue(specs[1].negated)
        self.assertEqual(specs[1].command, "/bin/su")

    def test_multiple_tags(self):
        specs = parse_command_spec_list("SETENV: NOPASSWD: /usr/bin/make")
        self.assertTrue(specs[0].nopasswd)
        self.assertTrue(specs[0].tags.get("SETENV"))

    def test_command_options(self):
        specs = parse_command_spec_list("CWD=/srv NOPASSWD: /bin/ls")
        self.assertEqual(specs[0].options.get("CWD"), "/srv")
        self.assertEqual(specs[0].command, "/bin/ls")

    def test_command_keeps_its_arguments(self):
        specs = parse_command_spec_list("/bin/systemctl restart nginx")
        self.assertEqual(specs[0].command, "/bin/systemctl restart nginx")


class DefaultsTests(unittest.TestCase):
    def setUp(self):
        self.source = SourceRef("/etc/sudoers", 1)

    def test_global_defaults(self):
        parsed = parse_defaults("Defaults env_reset, timestamp_timeout=15", self.source)
        self.assertEqual(parsed.scope, "global")
        names = [name for name, _op, _value in parsed.settings]
        self.assertIn("env_reset", names)
        self.assertIn(("timestamp_timeout", "=", "15"), parsed.settings)

    def test_user_scoped_defaults(self):
        parsed = parse_defaults("Defaults:jenkins !requiretty", self.source)
        self.assertEqual(parsed.scope, "user")
        self.assertEqual(parsed.binding, ["jenkins"])
        self.assertEqual(parsed.settings[0][0], "!requiretty")

    def test_env_keep_append(self):
        parsed = parse_defaults('Defaults env_keep += "LD_PRELOAD"', self.source)
        self.assertEqual(parsed.settings[0], ("env_keep", "+=", "LD_PRELOAD"))


class TreeTests(unittest.TestCase):
    """Parse the bundled sample host end to end."""

    @classmethod
    def setUpClass(cls):
        root = os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), "examples", "sample-host")
        cls.parsed = SudoersParser(root=root, hostname="test").parse("/etc/sudoers")

    def test_includedir_was_followed(self):
        paths = [f.path for f in self.parsed.files]
        self.assertIn("/etc/sudoers", paths)
        self.assertIn("/etc/sudoers.d/10-payments-app", paths)
        self.assertIn("/etc/sudoers.d/40-deploy-legacy", paths)

    def test_dotted_files_are_skipped_like_sudo_does(self):
        for info in self.parsed.files:
            self.assertNotIn(".bak", info.path)

    def test_aliases_parsed(self):
        alias = self.parsed.alias("User_Alias", "PLATFORM")
        self.assertIsNotNone(alias)
        self.assertEqual(alias.members, ["ravi", "sneha", "dmitri"])
        cmnd = self.parsed.alias("Cmnd_Alias", "SERVICES")
        self.assertEqual(len(cmnd.members), 3)

    def test_file_level_annotations_reach_the_rule(self):
        rule = self._rule_for("%payments")
        self.assertEqual(rule.annotations.granted_by, "s.kulkarni")
        self.assertEqual(rule.annotations.ticket, "CHG-4471")
        self.assertEqual(rule.annotations.expires, datetime.date(2026, 8, 10))

    def test_expires_never_is_recorded_as_deliberate(self):
        rule = self._rule_for("nagios")
        self.assertTrue(rule.annotations.permanent)
        self.assertIsNone(rule.annotations.expires)

    def test_paragraph_annotation_covers_the_second_rule(self):
        rule = self._rule_for("PLATFORM")
        self.assertEqual(rule.annotations.ticket, "CHG-0001")

    def test_no_parse_problems_on_a_valid_tree(self):
        self.assertEqual([p.message for p in self.parsed.problems], [])

    def _rule_for(self, principal):
        for rule in self.parsed.rules:
            if principal in rule.principals:
                return rule
        self.fail("no rule found for %s" % principal)


if __name__ == "__main__":
    unittest.main()
