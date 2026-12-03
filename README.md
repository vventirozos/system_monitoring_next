# system_monitoring_next

Collects system and PostgreSQL data into plain log files. Python 3.6+ standard
library and `psql` 12+; nothing to install. Linux.

| file | what |
|---|---|
| `system_monitoring_next.py` | the daemon |
| `sysmon_export.py` | reads the logs, exports csv / tsv / json / table |
| `sysmon_anomaly.py` | finds what was unusual overnight and writes a report (markdown, json, csv; `--html`). Needs pandas and numpy |
| `sysmon_report_html.py` | the self-contained HTML page of `sysmon_anomaly.py --html` |
| `daily_report.sh` | runs `sysmon_anomaly.py` from cron: a report of the last 24 hours every day |
| `mail_report.sh` | mails that day's `report.html` as an attachment (swaks) |
| `config.sample` | sample config, copy it to `config.cfg`: complete config: the existing checks, the dba views, and more |
| `system_monitoring_next.service` | systemd unit with kernel enforced ceilings |
| `dba_schema.v3.sql` | the dba views some checks use (lock views fixed) |
| `tests/` | unit tests, `validate_report.py` (checks an anomaly report against the raw logs), and fault injection scripts (throwaway container ONLY) |

## Install

As root, from a checkout. Assumes that PostgreSQL runs as OS user `postgres`; for another
user change `User=` and `Group=` in the unit, and the owners below.

Packages, Ubuntu / Debian:

    apt update && apt install -y python3 sysstat procps

Rocky / RHEL:

    dnf install -y python3 sysstat procps-ng

Program, config and log directory (mount `/data` first if it is a filesystem of its own, and
keep logdir a directory on it, not the mount point):

    mkdir -p /opt/system_monitoring_next
    cp system_monitoring_next.py sysmon_export.py /opt/system_monitoring_next/
    chown -R root:root /opt/system_monitoring_next
    chmod 755 /opt/system_monitoring_next /opt/system_monitoring_next/*.py
    cp config.sample /etc/system_monitoring_next.cfg
    chown root:postgres /etc/system_monitoring_next.cfg
    chmod 640 /etc/system_monitoring_next.cfg
    mkdir -p /data/system_monitoring_next_logs
    chown postgres:postgres /data/system_monitoring_next_logs
    chmod 750 /data/system_monitoring_next_logs

Edit `/etc/system_monitoring_next.cfg`: `database`, `port`, `logdir`, and `PATH` (where psql is).

Database objects. The `dba` checks need the schema, the `pgss_*` checks need `pg_stat_statements`
in `shared_preload_libraries` (restart). Running the schema again resets its alert thresholds and
silences. Without them set `enabled = off` on these checks.

    sudo -u postgres psql -d YOUR_DATABASE < dba_schema.v3.sql

Test as the service user. `--once` runs each check once and exits 1 if any fails or cannot be logged:

    cd /
    sudo -u postgres /opt/system_monitoring_next/system_monitoring_next.py -t     /etc/system_monitoring_next.cfg
    sudo -u postgres /opt/system_monitoring_next/system_monitoring_next.py --once /etc/system_monitoring_next.cfg

Start now and at boot (from the checkout again):

    cp system_monitoring_next.service /etc/systemd/system/
    systemctl daemon-reload
    systemctl enable --now system_monitoring_next

Rocky / RHEL with SELinux, before starting: `restorecon -R /opt/system_monitoring_next
/etc/systemd/system/system_monitoring_next.service`. The `psi` check has no rows there unless the
kernel is booted with `psi=1`: `grubby --update-kernel=ALL --args="psi=1"` and reboot.

Check:

    systemctl status system_monitoring_next
    journalctl -u system_monitoring_next -n 50 --no-pager
    /opt/system_monitoring_next/sysmon_export.py -l /data/system_monitoring_next_logs list

It does not need PostgreSQL or the log filesystem to be up first: it retries. Config changes need
`systemctl restart system_monitoring_next`; SIGHUP is ignored. One daemon per logdir and per
cluster logdir (enforced). Without systemd: `system_monitoring_next.py -d CONFIG` detaches.

If the unit keeps restarting with status 2, the journal says why. Usually:

| message | fix |
|---|---|
| another daemon is already running | one was started by hand: `pgrep -af system_monitoring_next.py`, then stop it |
| logdir ... does not exist | create or mount it |
| cannot lock ... | `.lock` belongs to another user: fix the owner of the log directory |
| cannot read the config, or it is writable by others | owner and mode as above |

## What it guarantees, and how

| risk | protection |
|---|---|
| connections pile up | one psql session per cluster, reused. If it stops answering its stdin is closed and we wait until it is really gone; psql is not killed and replaced (unless it is itself stopped or hung), because the backend would stay. Before connecting we look in /proc for our own psql and for backends of ours blocked in startup; after connecting, if a session with our application_name is already there, we leave and back off (5s up to 60s). At most: one session, plus a momentary probe |
| our query keeps locks because we do not read its result | a backend blocked on sending ignores statement_timeout. So the main loop does no file I/O (each target has a writer thread; data is dropped when it cannot keep up), and a watchdog process kills psql if the main loop is silent for 5s. A psql that is itself stopped or hung (T or D state) is killed once its query should be over |
| slow query | server side `statement_timeout` / `lock_timeout` (0 is rejected), also active while connecting; `DISCARD ALL` before every query, so a check cannot change them for the next one; no parallel query, no JIT, read only, small work_mem |
| a check that crashes its backend | disabled for 1h (doubling up to 24h) after the second time in a row |
| checks pile up | a check never overlaps itself; missed runs are skipped; failing checks back off (max 60s) |
| hung command | deadline, then TERM/KILL of every process in its session. Never signalled: anything named postgres, anything below one, and anything whose working directory is not `/`, `/proc` or `/sys` (a server runs in its data directory, whatever its binary is called). What leaves its session (`setsid`, `sudo` with a pty) is not touched either: it is reported and counted. While anything of a check cannot be killed (D state, sudo, changed directory) it is not started again; with 8 such processes no command is started until some are gone |
| too many processes | `max_parallel_commands` |
| huge output | `max_output`, `max_rows`; a flooding persistent check is blocked, not read |
| full disk | pauses below `min_free_space` (or 1000 free inodes); `max_file_size` per check and hour; `max_size_per_target` removes the oldest logs of that target |
| memory | RLIMIT_AS (`max_memory`), oom_score_adj 1000: the OOM killer takes us before PostgreSQL |
| cleanup deletes something else | only regular files with our exact name in our exact directory; never follows symlinks; only empty directories are removed; nothing expires for a day after the clock jumps by more than an hour |
| internal bug | isolated per check; never spins; exits after 20 errors in 2 minutes, systemd restarts after 30s |

Good to know:

* Connect directly, not through pgbouncer (startup options are used).
* The persistent session makes `pg_ctl stop -m smart` wait, and blocks
  `DROP DATABASE` of the database it is in. Fast/immediate stop is unaffected.
* While a session is stuck or down, the checks of that cluster are skipped. The
  first skipped run leaves a `#!` line; `_daemon/runs` has all of them. Other
  clusters and system checks continue. Queries of one cluster run one at a time.
* What a command leaves in the background is killed when it ends. **Never start a
  service, above all PostgreSQL, from a check**: it is not signalled, but it would live in
  our cgroup (memory limit) and with our oom_score_adj of 1000.
* A check that changes directory (other than below /proc or /sys) cannot be killed when it
  hangs: use absolute paths instead.
* Do not run the daemon as pid 1 of a container that also runs PostgreSQL: its exit ends
  the container.
* `psql` must be psql itself or a script that execs it.
* Not seen before connecting: our own backends stuck in startup on servers with
  `update_process_title = off`. If psql is killed and the daemon restarted during such a
  hang, each restart can add one.
* If the whole machine or cgroup is frozen while a query sends a large result,
  the watchdog is frozen too: do not freeze this service alone.
* If a filesystem should be mounted but is not, a cluster's own `logdir` is not
  created; the default directories below the global logdir are.
* Passwords: `~/.pgpass` (or `PGPASSFILE` in `[env]`), never in the config.
* As extra insurance use a dedicated role with `pg_monitor` and
  `ALTER ROLE ... CONNECTION LIMIT 3`.
* `max_memory` and `nice` are inherited by the commands it runs.
* Logs contain query texts (pg_stat_activity); files are 0640, directories 0750.

## Configuration

`[section]` / `key = value`. Long queries continue on indented lines. Comments are
lines starting with `#`. `@name` is replaced from `[vars]`. Unknown keys are
errors. Durations: `500ms 2s 5min 1h 2d 1w`; sizes: `500MB 20GB`.

    [global]     logdir, nice (10)
    [env]        environment of commands and psql
    [vars]       NAME = text
    [retention]  compress_after (1h), keep (2d), max_size_per_target (10GB), max_file_size (512MB),
                 min_free_space (2GB)
    [limits]     max_parallel_commands (4), command_timeout (10s), max_output (8MB),
                 max_rows (100000), max_memory (1GB)
    [postgres]   statement_timeout (2s), lock_timeout (200ms), answer_grace (3s),
                 session_max_age (1h), psql (psql)
    [cluster X]  port, host, user, database, logdir (<logdir>/X), read_only (on), enabled
    [check X]    exactly one of
                   query = SQL                      on every cluster, or clusters = a, b
                   exec  = shell command            type = persistent if it never ends
                   file  = /proc/...
                   type  = pg_processes             backends per state and port
                 interval, timeout, statement_timeout, lock_timeout, keep, enabled,
                 format = raw|table|kv|free|loadavg|procstat|iostat|vmstat|mpstat
                          (how the exporter parses raw output; the log keeps it as is)

### Role

The shipped config connects as `postgres`. `pg_monitor` plus the `dba` schema is enough
for all of its checks:

    CREATE ROLE sysmon LOGIN CONNECTION LIMIT 3;
    GRANT pg_monitor TO sysmon;
    GRANT USAGE ON SCHEMA dba TO sysmon;
    GRANT SELECT ON ALL TABLES IN SCHEMA dba TO sysmon;
    ALTER ROLE sysmon SET pg_stat_statements.track = 'none';

and `user = sysmon` in `[cluster]`. With peer authentication the OS user `postgres`
needs a pg_ident.conf map to log in as `sysmon`. The grants on `dba` must be repeated
after re-running dba_schema.v3.sql (or rely on its grants to pg_monitor).

Not carried over from the perl version: per check `env`, `header` (automatic
now), `minwait`, `logduration` (always in `_daemon/runs`), `ignore`, `-s/-t` (use
the exporter). Use `iostat -y` and plain `vmstat` (not `-y`): the exporter
leaves out vmstat's first, since-boot report. `iostat -h` is not supported.

Retention is per file age, always whole hours. `keep` in a check overrides the
global one. `max_size_per_target` wins over any `keep`.

`pg_processes` can tell ports apart only when running as the cluster owner (or
root); otherwise the port is `?`.

## Logs

`<logdir>/<target>/YYYY/MM/DD/<check>-YYYY-MM-DD-HH.tsv[.gz]`, target = `os`,
a cluster name, or `_daemon`. Tab separated, one record per line:

    # check=conn_count target=main type=query format=columns interval=5
    #ts	run	application_name	client_addr	count
    2026-11-25 13:02:03 +0000	1795611723.27	pgbench	\N	4
    #!	2026-11-25 13:02:08 +0000	1795611728.31	ERROR: canceling statement due to lock timeout

Lines of one run share `run` (start epoch, counter). `\N` is NULL; tab, newline
and backslash are escaped as in COPY. `#!` is a failed run. The header is
repeated when columns change. `_daemon/runs` has status and duration of every
run: monitor the monitor with it.

## Export

    export SYSMON_LOGDIR=/data/system_monitoring_next_logs
    ./sysmon_export.py list
    ./sysmon_export.py errors main --last 1d
    ./sysmon_export.py export os loadavg --last 2h
    ./sysmon_export.py export os iostat -w device=sda -c r/s,w/s,%util --from '2026-11-25 10:00' --to '2026-11-25 11:00'
    ./sysmon_export.py export os pg_processes -w port=5432 --pivot state:count -o states.csv
    ./sysmon_export.py export main full_activity -n x_age,q_age -f json
    ./sysmon_export.py export /data2/monitoring_main conn_count -f table     # cluster with its own logdir

First column is always the time of the record, `datetime` (`log_datetime` if the check has a
column of that name, `log_datetime_2` if it has both), as in the log: `2026-11-25 13:02:03 +0000`. `--time iso|plain|utc|epoch`
changes it. `-n col1,col2` (or `-n all`) turns intervals into seconds, `1.5Gi`
into bytes, `12%` into 12. Duplicate column names become `x`, `x_2`. An unknown
column is an error (exit 2). Damaged logs give a warning and exit 1; with `-o` exit 2 and no file.
Lines cut short by a crash only give a warning. `--pivot` fails when a key appears twice in a run.
`-w col='\N'` selects NULL. `--from`/`--to` without offset are in the time zone of your shell.
`-f tsv` and `table` turn white space inside values into one space; csv and json keep it.
`-n all` also converts text that looks like a size (`10M`): name the columns. Counters are exported as they are (no rates).
NULL is empty unless `--null TEXT`.
`list` and `errors` without target cover the global logdir; give the path for a cluster with
its own logdir. On RHEL 8 (sysstat 11.7) the first avg-cpu row after a start of iostat is all zeros.

## Anomaly report

`sysmon_anomaly.py` reads the logs of one cluster plus `os` (and `_daemon/runs`), and
writes what was unusual in a window, with what was running at the time. It runs on any
machine with a copy of the logs; it needs pandas 1.5 or newer and numpy (the distribution's
`python3-pandas` on Debian 12 / Ubuntu 24.04, or `pip install pandas numpy` in a virtualenv),
and `sysmon_export.py` and `sysmon_report_html.py` next to it.

    ./sysmon_anomaly.py -l /data/system_monitoring_next_logs -c main --from '2026-11-30 00:00' --to '2026-11-30 08:00' --html
    ./sysmon_anomaly.py -l /data/system_monitoring_next_logs -c main --last 8h -o last_night
    ./sysmon_anomaly.py -l ./copied_logs -c main --step 15s           # a short window: a finer grid

The window: `--from`, `--to`, `--last`. Times without an offset are in the time zone of the
logs (not of your shell); `YYYY-MM-DD` alone is midnight; an offset (`+08:00`, `-0800`, `Z`) is
taken as given. `--last` takes `s`, `m`/`min`, `h`, `d`, `w`.

Each line goes after `./sysmon_anomaly.py -l /data/system_monitoring_next_logs`:

    -c main                                                   # the last 12 hours of data
    -c main --last 8h                                         # the last 8 hours, ending at the newest data
    -c main --from '2026-11-30 00:00' --to '2026-11-30 08:00' # last night
    -c main --from 2026-11-30 --to '2026-11-30 08:00'         # the same: a date alone is 00:00
    -c main --from '2026-11-30 06:00'                         # from 06:00 to the newest data
    -c main --from '2026-11-30 02:30' --last 45min            # 02:30 to 03:15
    -c main --to '2026-11-30 04:00' --last 3h                 # 01:00 to 04:00
    -c main --from '2026-11-30 10:00 +08:00' --last 2h        # in another time zone: 02:00 to 04:00 UTC
    -c main --from '2026-11-30 02:00Z' --to '2026-11-30 03:00Z'
    -c main --from '2026-11-30T02:00:30' --last 1h            # seconds and a T are fine

`--to` before `--from` is an error. For a window of an hour or less use `--step 15s`. History
needs logs for the same hours on earlier days: `--history-days N` (default 7) looks back up to
N days and uses those that have data; `--history-days 0` compares within the window only.

    -c main --from '2026-11-30 02:00' --to '2026-11-30 04:00' --history-days 0 --step 15s --html
    -c main --last 8h --history-days 14 -o /tmp/last_night --html report-main.html   # -> /tmp/last_night/report-main.html
    -c main --last 8h --html /srv/www/reports/main.html                             # a path: written there
    -c main --last 8h --z 6 --min-areas 4                                           # fewer, bigger incidents

Output in `-o DIR` (default `sysmon_report`):

| file | what |
|---|---|
| `report.md` | incidents, standing conditions, drift, data quality ([example](examples/report.md)) |
| `report.html` | with `--html`: one file, no network; a tab per incident with charts against the usual range, and a guide to reading it ([example](examples/report.html)) |
| `incidents.json` | everything the report says, as data |
| `metrics.csv` | one column per metric on the analysis grid; counters as per second rates |
| `zscores.csv` | the score of every metric at every point |

How it decides:

- **Baseline.** With 2+ earlier days of logs for the same hours, each point is compared with the
  same time of day (±`--pool`, 15 min) on those days, and with tonight's own surroundings
  (±1 h): unusual means unusual against both, so a level that held all night is *drift*, not an
  incident. With 3+ earlier days every metric is calibrated on them (bursty metrics need a bigger
  jump), and each earlier day is scored the same way and its incidents compared with this
  window's: the same kind (at least half of the areas shared) about as big, or at the same time
  of day, means routine; none means *not seen on the 4 earlier days*. Without earlier days (`--history-days 0`, or a fresh install) it
  compares with tonight's own ±1 h only.
- **Unusual.** A score of `--z` (5) robust spreads or more, *and* a change big enough to matter
  (`MIN_CHANGE` in the script: 2 ms disk latency, 1 MB/s, one waiting session, 1M xid age ...).
- **Incident.** `--min-areas` (3) areas unusual at once (disk, cpu, memory, network, sessions,
  locks, WAL, checkpointer ...), or fewer with a metric past `--z-strong` (12). Checks that see
  one event from different sides are one area (`AREAS` in the script: a burst of writes shows in
  iostat, vmstat and the kernel counters, and counts once). Scored by breadth and strength, not
  duration; below `--min-score` (8) it is a minor blip.
- **Recurring.** Incidents and blips at the same minute of the hour, in at least 40% of the
  hours of the window, are listed once as *every hour at :31*: something scheduled.
- **Context.** Statements seen running (`full_activity`; *new* = pg_stat_statements first saw it
  during the incident), active sessions (`ash`), pg_stat_statements differences, lock waits, open
  transactions, table counter differences, vacuums, temp files, D state processes, failed
  monitoring queries.
- **Standing conditions.** True for the whole window, so no score sees them: transactions open
  for more than 10 minutes, swap in use, subtransaction overflow, slots holding WAL, dba.state
  checks failing in most samples, settings waiting for a restart.

Earlier days are cached in `~/.cache/sysmon_anomaly` (`--no-cache` to skip).

Cost, measured on a server that logs about 700 MB a day (24 hours, a week of history, no cache):
about 2 minutes and 730 MB of memory at most; with the earlier days cached, today's logs only.
It holds one check of one day in memory at a time: the earlier days are read one after another
(`-j N` reads N in parallel processes, each with a day in memory: faster, N times the memory),
the context of an incident is read for that incident only, and the standing conditions keep only
the rows that matter. The disks see a sequential read of the logs of the window (plus the earlier
days on the first run): the analysis is in memory, and only the report is written.

Limits: pg_stat_statements adds a call's time when it ends, so a long call counts in the
window it finished in; session samples miss statements shorter than their interval; values are
per `--step` averages, so a 5 second spike looks lower than its raw sample.

Examples, made from synthetic logs (see [examples/README.md](examples/README.md)):
[report.md](examples/report.md) and [report.html](examples/report.html) (a night against four
earlier ones), [report-no-history.md](examples/report-no-history.md) and
[report-no-history.html](examples/report-no-history.html) (two hours, no history, 15 s grid).

### Daily report

`daily_report.sh` writes a report of the 24 hours that end today at 07:00 (both settable), for each cluster,
into `/data/sysmon_reports/<cluster>/<date>/` (`report.html`, `report.md`, ... and `run.log`),
and removes reports older than 30 days. It is meant for the database server itself: it runs at
low priority (`nice 19`; `ionice` idle class, which only counts with the bfq scheduler: NVMe
devices usually have none), with one numpy thread, and it offers itself to the OOM killer first
(`oom_score_adj` 1000), like the daemon. Peak memory is under 1 GB (see above).

Install, next to `sysmon_export.py` (pandas and numpy in a virtualenv, so the system Python
stays untouched):

    python3 -m venv /opt/sysmon-venv
    /opt/sysmon-venv/bin/pip install pandas numpy
    cp sysmon_anomaly.py sysmon_report_html.py daily_report.sh mail_report.sh /opt/system_monitoring_next/
    chmod 755 /opt/system_monitoring_next/daily_report.sh /opt/system_monitoring_next/mail_report.sh
    mkdir -p /data/sysmon_reports
    chown postgres:postgres /data/sysmon_reports

`/etc/cron.d/sysmon-report` (run a few minutes after the end time, so its data is written):

    SYSMON_PYTHON=/opt/sysmon-venv/bin/python
    SYSMON_CLUSTERS="main"
    10 7 * * * postgres /opt/system_monitoring_next/daily_report.sh

Settings are environment variables, set in the cron file:

| variable | default | |
|---|---|---|
| `SYSMON_HOME` | the script's folder | folder of `sysmon_anomaly.py`, `sysmon_report_html.py` and `sysmon_export.py` |
| `SYSMON_LOGDIR` | `/data/system_monitoring_next_logs` | the daemon's log directory |
| `SYSMON_CLUSTERS` | `main` | clusters, separated by spaces |
| `SYSMON_REPORTS` | `/data/sysmon_reports` | where reports go |
| `SYSMON_REPORT_AT` | `07:00` | end of the window, `HH:MM` in the logs' time zone |
| `SYSMON_REPORT_HOURS` | `24` | length of the window, whole hours |
| `SYSMON_KEEP_DAYS` | `30` | days of reports to keep |
| `SYSMON_PYTHON` | `python3` | a python with pandas and numpy (an absolute path: cron's `PATH` is short) |
| `SYSMON_OPTIONS` | | more options, e.g. `--min-score 12 --max-incidents 20` |
| `SYSMON_REPORT_DATE` | today | the day the window ends: to make a past day's report again |

Windows, as `SYSMON_REPORT_AT` / `SYSMON_REPORT_HOURS` (the cron time goes a few minutes after the end):

| window | AT | HOURS | cron |
|---|---|---|---|
| 07:00 to 07:00 (the default) | `07:00` | `24` | `10 7 * * *` |
| midnight to midnight | `00:00` | `24` | `10 0 * * *` |
| the night, 22:00 to 08:00 | `08:00` | `10` | `10 8 * * *` |
| business hours, 08:00 to 18:00 | `18:00` | `10` | `10 18 * * 1-5` |

    SYSMON_REPORT_DATE=2026-11-30 /opt/system_monitoring_next/daily_report.sh    # redo the report of Nov 30

Use absolute paths: cron starts in the user's home directory. Without `SYSMON_HOME` the script
must sit next to `sysmon_anomaly.py` (a symlink to it elsewhere does not count); with it, it
can be anywhere:

    10 7 * * * postgres SYSMON_HOME=/opt/system_monitoring_next /usr/local/bin/daily_report.sh

Every run of a cron file shares its settings: for two windows (a night and a business-day
report) use two cron lines that set the variables on the command line, and different
`SYSMON_REPORTS` folders:

    10 8 * * *    postgres SYSMON_REPORT_AT=08:00 SYSMON_REPORT_HOURS=10 SYSMON_REPORTS=/data/sysmon_reports/night /opt/system_monitoring_next/daily_report.sh
    10 18 * * 1-5 postgres SYSMON_REPORT_AT=18:00 SYSMON_REPORT_HOURS=10 SYSMON_REPORTS=/data/sysmon_reports/day /opt/system_monitoring_next/daily_report.sh

The end time is fixed (not `--last 24h`) so that each run reuses the earlier days the previous
runs processed (cached in `/data/sysmon_reports/.cache`). If a cluster's report fails the script
prints the end of its `run.log` and exits 1, so cron mails it; the other clusters still run.
Comparisons with earlier days start once there are logs for the same hours on 2 of them; the
first days of a fresh install are compared with the day itself.

To mail each report, `report.html` attached: `mail_report.sh`, with `swaks` installed. It
reads the same settings, so it finds the report of the same day, plus:

| variable | default | what |
|---|---|---|
| `SYSMON_MAIL_TO` | (must be set) | recipients, separated by commas: `first.person@example.com,second.person@example.com` |
| `SYSMON_MAIL_FROM` | `sysmon@<host>` | sender |
| `SYSMON_MAIL_SERVER` | | SMTP server[:port]; without it swaks delivers to the recipients' MX |

Run it after the report, only when that succeeded; settings at the top of the cron file apply
to both:

    SYSMON_REPORTS=/data/sysmon_reports
    SYSMON_CLUSTERS=main
    SYSMON_MAIL_TO=first.person@example.com,second.person@example.com
    10 7 * * * postgres /opt/system_monitoring_next/daily_report.sh && /opt/system_monitoring_next/mail_report.sh

One mail per cluster, subject `<cluster> anomaly report <date>`. A missing report or a failed
send exits 1 (cron mails the message), no recipient set exits 2. The report draws its charts
with JavaScript: open the attachment in a browser, not in the mail client's preview. To resend
a day: `SYSMON_REPORT_DATE=2026-11-30 mail_report.sh`.

To check a report against the raw logs (independent code, no pandas):

    python3 tests/validate_report.py /data/system_monitoring_next_logs main sysmon_report/incidents.json [--step 15]

It recomputes the metric values and usual levels, table and pg_stat_statements differences,
running statements and standing conditions of the report, and prints OK / DIFF per figure.

## License

PostgreSQL License, see [LICENSE](LICENSE).
