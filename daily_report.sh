#!/bin/sh
# daily_report.sh - daily anomaly report, one folder per cluster and day.
#
# The window ends today at SYSMON_REPORT_AT (07:00) and is SYSMON_REPORT_HOURS long
# (24): run it from cron a few minutes after the end, for example
#
#   10 7 * * * postgres /opt/system_monitoring_next/daily_report.sh
#
# Output: $SYSMON_REPORTS/<cluster>/<date>/report.html, report.md, incidents.json ...
# Reports older than SYSMON_KEEP_DAYS are removed. A fixed end time (not --last 24h)
# lets each run reuse the earlier days that the previous runs cached.
#
# Settings, from the environment (or change the defaults here):
#   SYSMON_HOME        folder of sysmon_anomaly.py        the folder of this script
#   SYSMON_LOGDIR      log directory of the daemon        /data/system_monitoring_next_logs
#   SYSMON_CLUSTERS    clusters, separated by spaces      main
#   SYSMON_REPORTS     where reports go                   /data/sysmon_reports
#   SYSMON_REPORT_AT   end of the window, logs' time      07:00
#   SYSMON_REPORT_HOURS length of the window, hours       24 (22:00 to 08:00: AT=08:00, HOURS=10)
#   SYSMON_KEEP_DAYS   days of reports to keep            30
#   SYSMON_PYTHON      python with pandas and numpy       python3
#   SYSMON_OPTIONS     more sysmon_anomaly.py options     (none), e.g. "--min-score 12 --max-incidents 20"
#   SYSMON_REPORT_DATE the day the window ends            today; set it to redo a past day
#
# Exit status 1 if the report of any cluster failed (cron mails the output).
# Memory: under 1 GB for 24 hours with a week of history (earlier days one at a time).
set -u

LOGDIR=${SYSMON_LOGDIR:-/data/system_monitoring_next_logs}
CLUSTERS=${SYSMON_CLUSTERS:-main}
OUT=${SYSMON_REPORTS:-/data/sysmon_reports}
AT=${SYSMON_REPORT_AT:-07:00}
HOURS=${SYSMON_REPORT_HOURS:-24}
KEEP_DAYS=${SYSMON_KEEP_DAYS:-30}
PYTHON=${SYSMON_PYTHON:-python3}
OPTIONS=${SYSMON_OPTIONS:-}
DAY=${SYSMON_REPORT_DATE:-$(date +%F)}
HERE=${SYSMON_HOME:-$(cd "$(dirname "$0")" && pwd)}

if [ ! -f "$HERE/sysmon_anomaly.py" ]; then
    echo "daily_report: no sysmon_anomaly.py in $HERE (set SYSMON_HOME to the folder of the tools)" >&2
    exit 2
fi

case $DAY in
    [0-9][0-9][0-9][0-9]-[0-1][0-9]-[0-3][0-9]) ;;
    *) echo "daily_report: bad SYSMON_REPORT_DATE '$DAY' (use YYYY-MM-DD)" >&2; exit 2 ;;
esac
case $AT in
    [0-2][0-9]:[0-5][0-9]) ;;
    *) echo "daily_report: bad SYSMON_REPORT_AT '$AT' (use HH:MM)" >&2; exit 2 ;;
esac
case $HOURS in
    ''|*[!0-9]*|0) echo "daily_report: bad SYSMON_REPORT_HOURS '$HOURS' (a whole number of hours, 1 or more)" >&2
                   exit 2 ;;
esac

# low priority: the database comes first. If memory runs out, the OOM killer takes
# this report, not PostgreSQL (raising one's own oom_score_adj needs no privilege).
LOW="nice -n 19"
command -v ionice >/dev/null 2>&1 && LOW="$LOW ionice -c3"
[ -w /proc/$$/oom_score_adj ] && echo 1000 >/proc/$$/oom_score_adj 2>/dev/null
# one thread for numpy's math libraries (they start one per core by default)
export OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 MKL_NUM_THREADS=1

status=0
for cluster in $CLUSTERS; do
    dir="$OUT/$cluster/$DAY"
    mkdir -p "$dir" || { status=1; continue; }
    # shellcheck disable=SC2086
    if ! $LOW "$PYTHON" "$HERE/sysmon_anomaly.py" -l "$LOGDIR" -c "$cluster" \
            --to "$DAY $AT" --last "${HOURS}h" -o "$dir" --html \
            --cache "$OUT/.cache" $OPTIONS >"$dir/run.log" 2>&1; then
        echo "daily_report: $cluster: failed, see $dir/run.log:" >&2
        tail -5 "$dir/run.log" >&2
        status=1
    fi
    find "$OUT/$cluster" -mindepth 1 -maxdepth 1 -type d -mtime +"$KEEP_DAYS" -exec rm -rf {} +
done
# earlier days are reused for --history-days (7): older cache files are no longer needed
find "$OUT/.cache" -type f -name '*.pkl' -mtime +9 -delete 2>/dev/null
exit $status
