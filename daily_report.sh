#!/bin/sh
# daily_report.sh - anomaly report of the last 24 hours, one folder per cluster and day.
#
# The 24 hours end today at SYSMON_REPORT_AT (07:00): run it from cron a few minutes
# later, for example
#
#   10 7 * * * postgres /opt/system_monitoring_next/daily_report.sh
#
# Output: $SYSMON_REPORTS/<cluster>/<date>/report.html, report.md, incidents.json ...
# Reports older than SYSMON_KEEP_DAYS are removed. A fixed end time (not --last 24h)
# lets each run reuse the earlier days that the previous runs cached.
#
# Settings, from the environment (or change the defaults here):
#   SYSMON_LOGDIR      log directory of the daemon        /data/system_monitoring_next_logs
#   SYSMON_CLUSTERS    clusters, separated by spaces      main
#   SYSMON_REPORTS     where reports go                   /data/sysmon_reports
#   SYSMON_REPORT_AT   end of the 24 hours, logs' time    07:00
#   SYSMON_KEEP_DAYS   days of reports to keep            30
#   SYSMON_PYTHON      python with pandas and numpy       python3
#   SYSMON_OPTIONS     more sysmon_anomaly.py options     (none), e.g. "--min-score 12 --max-incidents 20"
#   SYSMON_REPORT_DATE the day the 24 hours end           today; set it to redo a past day
#
# Exit status 1 if the report of any cluster failed (cron mails the output).
set -u

LOGDIR=${SYSMON_LOGDIR:-/data/system_monitoring_next_logs}
CLUSTERS=${SYSMON_CLUSTERS:-main}
OUT=${SYSMON_REPORTS:-/data/sysmon_reports}
AT=${SYSMON_REPORT_AT:-07:00}
KEEP_DAYS=${SYSMON_KEEP_DAYS:-30}
PYTHON=${SYSMON_PYTHON:-python3}
OPTIONS=${SYSMON_OPTIONS:-}
DAY=${SYSMON_REPORT_DATE:-$(date +%F)}
HERE=$(cd "$(dirname "$0")" && pwd)

# the day before DAY: GNU date, else BSD date
PREV=$(date -d "$DAY - 1 day" +%F 2>/dev/null || date -j -v-1d -f %F "$DAY" +%F 2>/dev/null)
if [ -z "$PREV" ]; then
    echo "daily_report: bad SYSMON_REPORT_DATE '$DAY' (use YYYY-MM-DD)" >&2
    exit 2
fi

# low priority: the database comes first
LOW="nice -n 19"
command -v ionice >/dev/null 2>&1 && LOW="$LOW ionice -c3"

status=0
for cluster in $CLUSTERS; do
    dir="$OUT/$cluster/$DAY"
    mkdir -p "$dir" || { status=1; continue; }
    # shellcheck disable=SC2086
    if ! $LOW "$PYTHON" "$HERE/sysmon_anomaly.py" -l "$LOGDIR" -c "$cluster" \
            --from "$PREV $AT" --to "$DAY $AT" -o "$dir" --html \
            --cache "$OUT/.cache" -j 2 $OPTIONS >"$dir/run.log" 2>&1; then
        echo "daily_report: $cluster: failed, see $dir/run.log:" >&2
        tail -5 "$dir/run.log" >&2
        status=1
    fi
    find "$OUT/$cluster" -mindepth 1 -maxdepth 1 -type d -mtime +"$KEEP_DAYS" -exec rm -rf {} +
done
# earlier days are reused for --history-days (7): older cache files are no longer needed
find "$OUT/.cache" -type f -name '*.pkl' -mtime +9 -delete 2>/dev/null
exit $status
