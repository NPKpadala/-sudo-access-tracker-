#!/usr/bin/env python3
"""Generate a realistic /var/log/secure for the bundled sample host.

The sample log is generated rather than committed as a fixed file so that it
always falls inside the tool's default 90-day activity window, whenever you
happen to clone the repository.

    python3 examples/generate_sample_log.py

Writes examples/sample-host/var/log/secure.
"""

import datetime
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TARGET = os.path.join(HERE, "sample-host", "var", "log", "secure")

# (user, weight, [(runas, command), ...])
PROFILE = [
    ("ravi", 34, [
        ("root", "/bin/systemctl restart nginx"),
        ("root", "/usr/bin/tail /var/log/app/error.log"),
        ("root", "/bin/journalctl -u nginx"),
        ("root", "/usr/bin/vim /etc/nginx/nginx.conf"),
    ]),
    ("sneha", 22, [
        ("root", "/bin/systemctl status nginx"),
        ("root", "/usr/bin/apt-get update"),
        ("root", "/bin/systemctl reload nginx"),
    ]),
    ("priya", 18, [
        ("root", "/usr/bin/less /var/log/syslog"),
        ("root", "/bin/systemctl restart node-exporter"),
    ]),
    ("arun", 12, [
        ("postgres", "/usr/bin/psql -c VACUUM ANALYZE"),
        ("postgres", "/usr/bin/pg_dump ledger"),
    ]),
    ("kavya", 9, [
        ("root", "/bin/systemctl restart payments"),
        ("root", "/usr/bin/journalctl -u payments"),
    ]),
    ("jenkins", 26, [
        ("root", "/opt/ci/deploy.sh app-4.11.2"),
        ("root", "/opt/ci/deploy.sh app-4.11.3"),
    ]),
    ("nagios", 40, [
        ("root", "/usr/lib/nagios/plugins/check_disk -w 20% -c 10%"),
        ("root", "/usr/lib/nagios/plugins/check_procs -w 250 -c 400"),
    ]),
    ("buildbot", 6, [("root", "/usr/bin/make release")]),
]

# Accounts that hold sudo but never use it -- the interesting empty rows.
DORMANT = ("dmitri", "meera", "tarun", "vendor_eng", "deploy")


def main():
    random.seed(20260727)
    now = datetime.datetime.now().replace(microsecond=0)
    start = now - datetime.timedelta(days=88)
    host = "app-prod-web01"
    lines = []

    day = start
    while day <= now:
        # Weekends are quiet; that texture makes the daily chart readable.
        weekday = day.weekday()
        activity_scale = 0.25 if weekday >= 5 else 1.0
        for user, weight, commands in PROFILE:
            count = int(round(weight * activity_scale * random.uniform(0.0, 0.35)))
            for _ in range(count):
                stamp = day.replace(
                    hour=random.randint(6, 21),
                    minute=random.randint(0, 59),
                    second=random.randint(0, 59))
                runas, command = random.choice(commands)
                pid = random.randint(1000, 65000)
                tty = "pts/%d" % random.randint(0, 4)
                lines.append((stamp,
                              "%s %s sudo[%d]:    %s : TTY=%s ; PWD=/home/%s ; "
                              "USER=%s ; COMMAND=%s"
                              % (_syslog_ts(stamp), host, pid, user, tty, user,
                                 runas, command)))
                lines.append((stamp + datetime.timedelta(seconds=1),
                              "%s %s sudo[%d]: pam_unix(sudo:session): session "
                              "opened for user %s(uid=0) by %s(uid=1001)"
                              % (_syslog_ts(stamp + datetime.timedelta(seconds=1)),
                                 host, pid, runas, user)))
        day += datetime.timedelta(days=1)

    # A handful of denials and auth failures, clustered like real ones are.
    for offset, user, command in (
            (11, "tarun", "/bin/systemctl restart payments"),
            (11, "tarun", "/bin/systemctl restart payments"),
            (11, "tarun", "/usr/bin/journalctl -u payments"),
            (11, "tarun", "/bin/su -"),
            (4, "priya", "/usr/sbin/visudo"),
            (2, "kavya", "/bin/cat /etc/shadow")):
        stamp = (now - datetime.timedelta(days=offset)).replace(
            hour=random.randint(9, 18), minute=random.randint(0, 59), second=0)
        lines.append((stamp,
                      "%s %s sudo[%d]:    %s : command not allowed ; TTY=pts/1 ; "
                      "PWD=/home/%s ; USER=root ; COMMAND=%s"
                      % (_syslog_ts(stamp), host, random.randint(1000, 65000),
                         user, user, command)))

    for offset in (3, 3, 3, 6, 6, 9):
        stamp = (now - datetime.timedelta(days=offset)).replace(
            hour=random.randint(9, 18), minute=random.randint(0, 59), second=0)
        lines.append((stamp,
                      "%s %s sudo[%d]: pam_unix(sudo:auth): authentication "
                      "failure; logname=deploy uid=1009 euid=0 tty=/dev/pts/2 "
                      "ruser=deploy rhost=  user=deploy"
                      % (_syslog_ts(stamp), host, random.randint(1000, 65000))))

    lines.sort(key=lambda pair: pair[0])
    os.makedirs(os.path.dirname(TARGET), exist_ok=True)
    with open(TARGET, "w", encoding="utf-8", newline="\n") as handle:
        for _stamp, text in lines:
            handle.write(text + "\n")

    dormant = ", ".join(DORMANT)
    sys.stderr.write(
        "wrote %d lines to %s\n(accounts deliberately left with no activity: %s)\n"
        % (len(lines), TARGET, dormant))


def _syslog_ts(stamp):
    # Traditional syslog: "Jul  4 09:12:01" -- no year, day space-padded.
    return "%s %2d %02d:%02d:%02d" % (
        stamp.strftime("%b"), stamp.day, stamp.hour, stamp.minute, stamp.second)


if __name__ == "__main__":
    main()
