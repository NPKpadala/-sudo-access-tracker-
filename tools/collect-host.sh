#!/bin/sh
# Collect the read-only inputs sudo-access-tracker needs from a remote host,
# so the analysis can run somewhere else.
#
#   ./tools/collect-host.sh web01.prod.internal [outdir]
#
# Nothing from this project runs on the audited machine: the remote side is a
# single 'tar' and a 'grep'. That makes this the easiest pattern to get
# approved for a host you have no standing access to, and the only one that
# works when the host has no Python.
#
# The tarball contains a map of who can become root on that machine.
# Treat it as confidential and delete it once the review is signed off.

set -eu

HOST="${1:-}"
OUTDIR="${2:-collected}"
DAYS="${COLLECT_DAYS:-90}"

if [ -z "$HOST" ]; then
    echo "usage: $0 <host> [outdir]" >&2
    exit 64
fi

STAGE="$OUTDIR/$HOST"
mkdir -p "$STAGE/etc/sudoers.d" "$STAGE/var/log"
chmod 700 "$OUTDIR" 2>/dev/null || true

echo "collecting sudoers configuration from $HOST ..." >&2

# --- configuration ---------------------------------------------------------
# 'tar -C / -cf -' reads; it never writes to the remote host.
ssh -o BatchMode=yes "$HOST" \
    "sudo tar -C / -cf - etc/sudoers etc/sudoers.d etc/passwd etc/group 2>/dev/null" \
    | tar -xf - -C "$STAGE"

# --- sudo activity ---------------------------------------------------------
# Only sudo lines are copied. The rest of the auth log is somebody else's
# business and is not needed for this report.
echo "collecting sudo activity ($DAYS days) ..." >&2

if ssh -o BatchMode=yes "$HOST" "command -v journalctl >/dev/null 2>&1"; then
    ssh -o BatchMode=yes "$HOST" \
        "sudo journalctl --no-pager -o short-iso --since '-${DAYS}d' \
             SYSLOG_IDENTIFIER=sudo 2>/dev/null" \
        > "$STAGE/var/log/secure" || true
fi

if [ ! -s "$STAGE/var/log/secure" ]; then
    ssh -o BatchMode=yes "$HOST" \
        "sudo sh -c 'cat /var/log/secure /var/log/auth.log 2>/dev/null;
                     zcat /var/log/secure-*.gz /var/log/auth.log.*.gz 2>/dev/null' \
         | grep -a sudo" \
        > "$STAGE/var/log/secure" || true
fi

# --- provenance ------------------------------------------------------------
{
    echo "collected_from: $HOST"
    echo "collected_at:   $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "collected_by:   $(id -un)@$(hostname)"
    echo "window_days:    $DAYS"
} > "$STAGE/COLLECTION"

chmod -R go-rwx "$STAGE"
tar -czf "$OUTDIR/$HOST.tar.gz" -C "$OUTDIR" "$HOST"
chmod 600 "$OUTDIR/$HOST.tar.gz"

cat >&2 <<EOF

collected: $OUTDIR/$HOST.tar.gz

analyse it with:
  python3 -m sudotracker --root $STAGE --hostname $HOST -o $HOST.html
EOF
