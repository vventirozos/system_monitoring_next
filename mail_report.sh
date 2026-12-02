#!/bin/sh
# mail_report.sh - mail the day's report of each cluster, report.html attached (swaks).
#
# Run it after daily_report.sh, with the same settings, only when that succeeded:
#
#   10 7 * * * postgres SYSMON_MAIL_TO=first.person@example.com,second.person@example.com /opt/system_monitoring_next/daily_report.sh && SYSMON_MAIL_TO=first.person@example.com,second.person@example.com /opt/system_monitoring_next/mail_report.sh
#
# (or set the variables once at the top of the cron file).
#
# Settings, from the environment (or change the defaults here):
#   SYSMON_MAIL_TO      recipients, separated by commas    first.person@example.com,second.person@example.com
#   SYSMON_MAIL_FROM    sender                             sysmon@<this host>
#   SYSMON_MAIL_SERVER  SMTP server[:port]                 (none: swaks looks up the recipients' MX)
#   SYSMON_REPORTS, SYSMON_CLUSTERS, SYSMON_REPORT_AT, SYSMON_REPORT_HOURS, SYSMON_REPORT_DATE:
#                       as in daily_report.sh (where the reports are, and which day)
#
# The report draws its tabs and charts with JavaScript: open the attachment in a browser
# (mail clients' attachment previews do not run scripts).
# Exit status 1 if a report is missing or a mail failed; 2 if no recipient is set.
set -u

TO=${SYSMON_MAIL_TO:-first.person@example.com,second.person@example.com}
FROM=${SYSMON_MAIL_FROM:-sysmon@$(hostname -f 2>/dev/null || hostname)}
SERVER=${SYSMON_MAIL_SERVER:-}
OUT=${SYSMON_REPORTS:-/data/sysmon_reports}
CLUSTERS=${SYSMON_CLUSTERS:-main}
AT=${SYSMON_REPORT_AT:-07:00}
HOURS=${SYSMON_REPORT_HOURS:-24}
DAY=${SYSMON_REPORT_DATE:-$(date +%F)}

case ",$TO," in
    *@example.com,*)
        echo "mail_report: set SYSMON_MAIL_TO to the recipients (or change the default in $0)" >&2
        exit 2 ;;
esac
if ! command -v swaks >/dev/null 2>&1; then
    echo "mail_report: swaks is not installed" >&2
    exit 1
fi
# swaks 20240103 and later read a file given as @path; older ones take the bare path
AT_FILE=@
case $(swaks --version 2>/dev/null) in
    *20[01][0-9][0-9][0-9][0-9][0-9]*|*202[0-3][0-9][0-9][0-9][0-9]*) AT_FILE= ;;
esac

status=0
for cluster in $CLUSTERS; do
    file="$OUT/$cluster/$DAY/report.html"
    if [ ! -s "$file" ]; then
        echo "mail_report: $cluster: no report at $file" >&2
        status=1
        continue
    fi
    # shellcheck disable=SC2086
    if ! swaks ${SERVER:+--server "$SERVER"} --from "$FROM" --to "$TO" \
            --header "Subject: $cluster anomaly report $DAY" \
            --body "Anomaly report for $cluster, the $HOURS hours to $DAY $AT. Open the attachment in a browser." \
            --attach-type text/html --attach-name "$cluster-$DAY.html" --attach "$AT_FILE$file" \
            >/dev/null; then
        echo "mail_report: $cluster: sending failed" >&2
        status=1
    fi
done
exit $status
