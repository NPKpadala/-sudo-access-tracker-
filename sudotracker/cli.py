"""Command-line entry point."""

import argparse
import datetime
import os
import socket
import sys

from . import __version__, activity as activity_mod, iolog as iolog_mod
from .analyze import analyze
from .models import SEVERITIES, severity_rank
from .nameservice import NameService
from .report import build_json, build_report
from .safety import SafetyError, open_output, run_readonly
from .sudoers import parse_tree

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_FINDINGS = 2

_BANNER = """sudo-access-tracker %s

Read-only. This tool never modifies sudoers, never reloads sudo, and never
writes anything outside the report paths you give it.
""" % __version__


def build_parser():
    parser = argparse.ArgumentParser(
        prog="sudo-access-tracker",
        description="Audit who holds sudo, on whose authority, until when, "
                    "and what they have actually run. Read-only.",
        epilog="Typical use:\n"
               "  sudo sudo-access-tracker -o /var/tmp/sudo-report.html\n"
               "  sudo-access-tracker --root ./collected/web01 -o web01.html\n",
        formatter_class=argparse.RawDescriptionHelpFormatter)

    source = parser.add_argument_group("what to audit")
    source.add_argument("--root", default="/", metavar="DIR",
                        help="analyse a copied filesystem tree instead of the "
                             "live host (offline review of a collected bundle)")
    source.add_argument("--sudoers", default="/etc/sudoers", metavar="PATH",
                        help="entry sudoers file (default: /etc/sudoers)")
    source.add_argument("--hostname", default=None,
                        help="hostname to record in the report "
                             "(default: this machine's)")

    logs = parser.add_argument_group("sudo usage")
    logs.add_argument("--days", type=int, default=90, metavar="N",
                      help="activity window in days (default: 90)")
    logs.add_argument("--log", action="append", default=[], metavar="PATH",
                      help="explicit auth log to read; repeatable. "
                           "Plain or .gz. Overrides auto-discovery")
    logs.add_argument("--no-journal", action="store_true",
                      help="do not query journalctl")
    logs.add_argument("--no-activity", action="store_true",
                      help="skip log analysis entirely (sudoers only)")

    recording = parser.add_argument_group("session recording")
    recording.add_argument("--iolog-dir", default=iolog_mod.DEFAULT_IOLOG_DIR,
                           metavar="DIR",
                           help="sudo I/O log directory (default: %s)"
                                % iolog_mod.DEFAULT_IOLOG_DIR)
    recording.add_argument("--no-iolog", action="store_true",
                           help="do not look for recorded sudo sessions")
    recording.add_argument("--iolog-limit", type=int, default=5000, metavar="N",
                           help="stop after N session records (default: 5000)")

    lookups = parser.add_argument_group("identity resolution")
    lookups.add_argument("--getent", action="store_true",
                         help="also resolve group membership through NSS "
                              "(LDAP/SSSD/AD), not just /etc/group")

    review = parser.add_argument_group("review thresholds")
    review.add_argument("--expiry-warn-days", type=int, default=30, metavar="N",
                        help="flag grants expiring within N days (default: 30)")
    review.add_argument("--stale-days", type=int, default=90, metavar="N",
                        help="call a grant stale after N days unused (default: 90)")

    output = parser.add_argument_group("output")
    output.add_argument("-o", "--output", default="sudo-access-report.html",
                        metavar="PATH", help="HTML report path "
                                             "(default: sudo-access-report.html)")
    output.add_argument("--json", default=None, metavar="PATH",
                        help="also write the findings as JSON for pipelines")
    output.add_argument("--stdout", action="store_true",
                        help="write the HTML report to stdout instead of a file")
    output.add_argument("-q", "--quiet", action="store_true",
                        help="suppress the terminal summary")
    output.add_argument("--redact-commands", dest="redact", action="store_true",
                        default=True,
                        help="shorten logged commands to binary + first "
                             "argument (the default)")
    output.add_argument("--no-redact-commands", dest="redact",
                        action="store_false",
                        help="show full logged command lines. These can "
                             "contain passwords typed as arguments -- use only "
                             "when the arguments are what you are investigating, "
                             "and handle the report accordingly")

    checks = parser.add_argument_group("checks")
    checks.add_argument("--visudo-check", action="store_true",
                        help="also run 'visudo -c' (read-only syntax check) "
                             "and include the result")
    checks.add_argument("--fail-on", default="none",
                        choices=("none",) + SEVERITIES,
                        help="exit %d when a finding of this severity or "
                             "worse is present (for CI gates)" % EXIT_FINDINGS)

    parser.add_argument("--version", action="version",
                        version="sudo-access-tracker %s" % __version__)
    return parser


def _hostname(args):
    if args.hostname:
        return args.hostname
    if args.root != "/":
        return os.path.basename(os.path.abspath(args.root)) or "collected-host"
    return socket.gethostname()


def _run_visudo(root):
    if root != "/":
        return "skipped: analysing an offline root"
    code, out, err = run_readonly(["visudo", "-c"], timeout=60)
    if code == 127:
        return "visudo not available: %s" % err.strip()
    return (out + err).strip() or ("visudo -c exited %d" % code)


def _summary(analysis, activity, host, output_path, sessions=None):
    stats = analysis.stats
    by_sev = stats.get("findings_by_severity", {})
    lines = [
        "",
        "sudo access report for %s" % host,
        "-" * (25 + len(host)),
        "  people with sudo      : %d" % stats.get("people", 0),
        "  rules / grants        : %d / %d" % (stats.get("rules", 0),
                                               stats.get("grants", 0)),
        "  full-root grants      : %d" % stats.get("full_root_grants", 0),
        "  passwordless grants   : %d" % stats.get("nopasswd_grants", 0),
        "  expired, still active : %d" % stats.get("expired_grants", 0),
        "  expiring <= 30 days   : %d" % stats.get("expiring_grants", 0),
        "  no approver/expiry    : %d" % stats.get("unannotated_grants", 0),
    ]
    if activity is not None:
        lines.append("  sudo commands seen    : %d (%d denied) over %d days"
                     % (stats.get("sudo_events", 0), stats.get("sudo_denied", 0),
                        activity.window_days))
    if sessions is not None:
        lines.append("  no audit trail        : %d grant(s) permit commands "
                     "whose log entry" % stats.get("unrecorded_grants", 0))
        lines.append("                          does not show what was done")
        lines.append("  sessions recorded     : %d%s"
                     % (stats.get("sessions_recorded", 0),
                        "" if stats.get("recording_enabled")
                        else "  (log_output is not enabled)"))
    lines.append("  findings              : " + (", ".join(
        "%s %d" % (level, by_sev[level])
        for level in reversed(SEVERITIES) if by_sev.get(level)) or "none"))
    lines.append("")
    lines.append("  report written to     : %s" % output_path)
    lines.append("")
    return "\n".join(lines)


def main(argv=None):
    args = build_parser().parse_args(argv)

    if args.root != "/" and not os.path.isdir(args.root):
        sys.stderr.write("error: --root %s is not a directory\n" % args.root)
        return EXIT_ERROR

    host = _hostname(args)
    generated = datetime.datetime.now()

    parsed = parse_tree(root=args.root, entry=args.sudoers, hostname=host)

    nameservice = NameService(root=args.root, use_getent=args.getent).load()

    collected = None
    if not args.no_activity:
        collected = activity_mod.collect(
            root=args.root, days=args.days,
            log_paths=args.log or None,
            use_journal=not args.no_journal)

    sessions = None
    if not args.no_iolog:
        sessions = iolog_mod.collect(root=args.root, iolog_dir=args.iolog_dir,
                                     days=args.days, limit=args.iolog_limit)

    analysis = analyze(parsed, nameservice, collected,
                       expiry_warn_days=args.expiry_warn_days,
                       stale_days=args.stale_days, iolog=sessions)

    context = {
        "parsed": parsed,
        "analysis": analysis,
        "activity": collected,
        "iolog": sessions,
        "redact_commands": args.redact,
        "hostname": host,
        "generated": generated,
        "root": args.root,
        "activity_days": args.days if collected is not None else 0,
        "nameservice_notes": nameservice.notes,
        "visudo": _run_visudo(args.root) if args.visudo_check else None,
    }

    html = build_report(context)

    try:
        if args.stdout:
            sys.stdout.write(html)
            output_path = "(stdout)"
        else:
            output_path = os.path.abspath(args.output)
            directory = os.path.dirname(output_path)
            if directory and not os.path.isdir(directory):
                os.makedirs(directory)
            with open_output(output_path, "w") as handle:
                handle.write(html)
            os.chmod(output_path, 0o600)

        if args.json:
            json_path = os.path.abspath(args.json)
            with open_output(json_path, "w") as handle:
                handle.write(build_json(context))
            os.chmod(json_path, 0o600)
    except SafetyError as exc:
        sys.stderr.write("error: %s\n" % exc)
        return EXIT_ERROR
    except (OSError, IOError) as exc:
        sys.stderr.write("error: could not write report: %s\n" % exc)
        return EXIT_ERROR

    if not args.quiet and not args.stdout:
        sys.stderr.write(_summary(analysis, collected, host, output_path,
                                  sessions))

    if args.fail_on != "none":
        threshold = severity_rank(args.fail_on)
        if any(severity_rank(f.severity) >= threshold for f in analysis.findings):
            return EXIT_FINDINGS
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
