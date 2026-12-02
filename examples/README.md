# Example reports

Made by `sysmon_anomaly.py` from synthetic logs (`tests/make_example_logs.py`):
a fictional cluster `main` (database `shop`, application `shop-api`), five nights
of 00:00 to 08:00 UTC. Nothing in them comes from a real server.

What happens in the logs, and what the reports should find:

- every night at 03:30 a batch job (`nightly-rollup`) reads `orders`: a routine
  incident, as big on earlier nights too;
- on the last night, 2026-11-30 at 02:46, someone runs a bulk `UPDATE orders`
  from psql (121,004 rows, 140 s) and blocks the application's own updates for
  two minutes: the incident not seen on the earlier nights, with the statement
  flagged *new*;
- all night a `report-exporter` session sits idle in transaction, and the
  dba.state check "Streaming standbys connected" fails: standing conditions.

| file | made with |
|---|---|
| `report.md`, `report.html` | the last night against the four earlier ones: `--from '2026-11-30 00:00' --to '2026-11-30 08:00' --html` |
| `report-no-history.md`, `report-no-history.html` | two hours without earlier days, on a 15 s grid: `--from '2026-11-30 02:00' --to '2026-11-30 04:00' --history-days 0 --step 15s --html` |

To make them again:

    python3 tests/make_example_logs.py /tmp/example_logs
    ./sysmon_anomaly.py -l /tmp/example_logs -c main --from '2026-11-30 00:00' --to '2026-11-30 08:00' --no-cache -o /tmp/ex --html
    python3 tests/validate_report.py /tmp/example_logs main /tmp/ex/incidents.json

Open the `.html` files in a browser (they work offline). GitHub shows the `.md`
files directly but shows `.html` as source: download it to view it.
