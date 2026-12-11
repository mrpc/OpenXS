#!/usr/bin/env python3
"""Single periodic entry point for OpenXS's own lightweight bookkeeping
jobs (stats caching, history recording) - one cron entry
(`*/5 * * * *`, see install.sh), one process, one place to add the next
such job, instead of a new /etc/cron.d file per feature.

Deliberately NOT for the actual exploit/virus scan itself
(run_scheduled_scan.sh) - that's a separate, much heavier, differently
-scheduled (daily) job with its own process lifecycle, dashboard
widget, and log. This is only for small, fast, "keep a cache/stat
fresh" work - a job here should reliably finish in well under the
5-minute interval.

Each job is a zero-argument callable returning a short status string.
One job's exception is reported and skipped, not allowed to stop the
others - a bug in one shouldn't silently also stop the rest from
running."""
import fcntl
import os
import sys

import openxs_modsec_record
import sasl_watch
import webmin_watch

JOBS = [
    ("modsec", openxs_modsec_record.run),
    ("sasl", sasl_watch.run),
    ("webmin", webmin_watch.run),
]


# Same non-blocking mutex as run_scheduled_scan.sh. Found 2026-12-11 on a
# server whose disk was saturated by a backup plus the nightly scan: the
# modsec job's grep over every vhost error log stalled for over an hour,
# cron kept starting a new collector every 5 minutes, and 18 of them ran
# at once - racing on the same fixed "<file>.tmp" names (hundreds of
# "No such file or directory: '...json.tmp'" failures in cron.log) and
# piling still more I/O onto the already-contended disk. A run that
# finds the previous one still going just skips this tick.
LOCK_FILE = os.environ.get("OPENXS_COLLECTOR_LOCK", "/var/lock/openxs-collector.lock")


def _acquire_lock():
    """Return the open lock file (keep it referenced for the process'
    lifetime), or None if another collector already holds it."""
    f = open(LOCK_FILE, "w")
    try:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        f.close()
        return None
    return f


def main():
    lock = _acquire_lock()
    if lock is None:
        print("[collector] previous run still in progress - skipping this tick")
        return 0
    failed = False
    for name, job in JOBS:
        try:
            print(f"[{name}] {job()}")
        except Exception as e:
            failed = True
            print(f"[{name}] FAILED: {e}", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
