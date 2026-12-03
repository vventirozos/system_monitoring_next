# What happened on main: 2026-11-30 00:00 to 2026-11-30 08:00

- Baseline: the same time of day (±15min) on 4 earlier days (windows ending Sun Nov 29, Sat Nov 28, Fri Nov 27, Thu Nov 26), each metric calibrated on those days, and this window's own ±1h.
- 77 metrics, a point every 1min. A metric is unusual at score >= 5 and when the change is big enough to matter; an incident needs 3+ areas unusual at once (or fewer, with extreme values).

## Incidents

**1 incident unlike anything on the 4 earlier days: #1 at 02:46.**

| # | from | min | score | at peak | seen before |  | strongest |
|---|---|---|---|---|---|---|---|
| 1 | 02:46 | 3 | 42 | 23 metrics, 6 areas | **not seen on the 4 earlier days** |  | checkpointer.buffers_alloc/s 3082/s, wal.wal_records/s 15.7k/s, iostat[nvme*].wkB/s 5.8 MB/s |
| 2 | 03:30 | 2 | 15 | 3 metrics, 2 areas | at this time on 3 of 4 earlier days |  | database_stats[shop].blks_read/s 25.3k/s, iostat[nvme*].r/s 941/s, iostat[nvme*].rkB/s 62.1 MB/s |

Score: per area, its three most unusual metrics, each 1 to 3; it grows with breadth and strength, not with duration. An area is one part of the system (disk, cpu, memory, sessions, locks, WAL ...): a burst of writes seen by iostat, vmstat and the kernel counters is one area. *Seen before*: the earlier days are scored the same way; an incident of theirs is the same kind when it shares at least half of the areas, and counts when it was about as big (80% of the score) at any time, or at least half as big at the same time of day.

## Standing conditions

- **Transactions open for more than 10 minutes: 1 session(s).** Longest per application: report-exporter / reports: 1 session(s), up to 510 min. An open transaction holds back vacuum for every table.
- **dba.state check 17 "Streaming standbys connected" is ALERT.** In 1920 of 1920 samples (100%); last value 0.
- **Idle in transaction for more than 10 minutes without a statement: 1 session(s).** Per application: report-exporter / reports: 1 session(s), up to 520 min.

## Incident 1: 02:46 to 02:49

Areas: checkpointer, database_stats, disk, locks, sessions, wal. Seen before: **not seen on the 4 earlier days**.

### Unusual metrics

| metric | peak at | value | usual | score |
|---|---|---|---|---|
| checkpointer.buffers_alloc/s | 02:48 | 3082/s | 80.7/s | +50 |
| wal.wal_records/s | 02:47 | 15.7k/s | 85.0/s | +50 |
| iostat[nvme*].wkB/s | 02:48 | 5.8 MB/s | 717.5 kB/s | +50 |
| iostat[nvme*].rkB/s | 02:48 | 9.8 MB/s | 612.6 kB/s | +50 |
| iostat[nvme*].r/s | 02:48 | 340/s | 39.9/s | +50 |
| ash.max_query_s | 02:48 | 103 s | 0.01 s | +50 |
| wal.wal_bytes/s | 02:48 | 4.5 MB/s | 11.0 kB/s | +50 |
| wal.wal_fpi/s | 02:47 | 720/s | 0.29/s | +50 |
| database_stats[shop].active_time/s | 02:47 | 7928 ms/s | 903 ms/s | +50 |
| database_stats[shop].tup_updated/s | 02:48 | 868/s | 4/s | +50 |
| database_stats[shop].blks_read/s | 02:48 | 9306/s | 300/s | +50 |
| instance.oldest_query_s | 02:48 | 105 s | 0.16 s | +50 |
| ash.busy | 02:48 | 8.50 | 0.75 | +20 |
| instance.waiting_lock | 02:47 | 7 | 0 | +5 |
| ash.wait[Lock] | 02:47 | 7 | 0 | +5 |

### Statements seen running (full_activity)

_new_ = pg_stat_statements first saw this statement during the incident (its entry's stats_since).

| new | user | app | sessions | samples | first | longest | query |
|---|---|---|---|---|---|---|---|
| new | postgres | psql | 1 | 9 | 02:46 | 125 s | UPDATE orders SET status = 'archived', updated_at = now() WHERE created_at < '2026-01-01'; |
|  | reports | report-exporter | 1 | 17 | 02:45 | 12.5k s | SELECT * FROM orders WHERE created_at >= $1 |
|  | app | shop-api | 3 | 8 | 02:47 | 105 s | UPDATE orders SET status = $1 WHERE id = $2 |

### Where the database time went (ash)

| avg sessions | session-s | backend | user | wait | query_id |
|---|---|---|---|---|---|
| 3.29 | 840 | client backend | app | Lock:transactionid | 771 |
| 0.88 | 225 | client backend | app | CPU | 771 |
| 0.53 | 135 | client backend | postgres | IO:DataFileRead | 990 |

### pg_stat_statements: difference over the incident

_Time is added when a call ends: a long call counts in full here if it ended here._

| exec time | calls | rows | blks read | WAL | queryid | query |
|---|---|---|---|---|---|---|
| 140.0k ms | 1 | 121.0k | 58.1k | 970.0 MB | 990 | UPDATE orders SET status = $1, updated_at = now() WHERE created_at < $2 |
| 144 ms | 288 | 288 | 0 | 0 B | 771 | UPDATE orders SET status = $1 WHERE id = $2 |

### Longest open transactions

| xact_min | sessions | pid | user | app | state | wait | query |
|---|---|---|---|---|---|---|---|
| 199 | 1 | 4411 | reports | report-exporter | idle in transaction | Client:ClientRead | SELECT * FROM orders WHERE created_at >= $1 |
| 2.10 | 1 | 70231 | postgres | psql | active | IO:DataFileRead | UPDATE orders SET status = 'archived', updated_at = now() WHERE created_at < '2026-01-01'; |
| 1.80 | 3 | 5102,5101,5100 | app | shop-api | active | Lock:transactionid | UPDATE orders SET status = $1 WHERE id = $2 |

### Tables: most rows written

| table | written | inserted | updated | deleted | dead tuples +/- | dead tuples now | last autovacuum |
|---|---|---|---|---|---|---|---|
| orders | 121459 | 0 | 121459 | 0 | 121254 | 142208 | 2026-11-02 04:10:11+00 |
| order_events | 7304 | 7304 | 0 | 0 | 0 | 900 | 2026-11-29 05:00:31+00 |

## Incident 2: 03:30 to 03:32

Areas: database_stats, disk. Seen before: at this time on 3 of 4 earlier days.

### Unusual metrics

| metric | peak at | value | usual | score |
|---|---|---|---|---|
| database_stats[shop].blks_read/s | 03:31 | 25.3k/s | 300/s | +50 |
| iostat[nvme*].r/s | 03:30 | 941/s | 40.1/s | +50 |
| iostat[nvme*].rkB/s | 03:31 | 62.1 MB/s | 614.1 kB/s | +50 |
| iostat[nvme*].%util | 03:30 | 59.1% | 4.01% | +50 |
| database_stats[shop].tup_returned/s | 03:31 | 1.01M/s | 399.9k/s | +30 |

### Statements seen running (full_activity)

_new_ = pg_stat_statements first saw this statement during the incident (its entry's stats_since).

| new | user | app | sessions | samples | first | longest | query |
|---|---|---|---|---|---|---|---|
|  | reports | report-exporter | 1 | 13 | 03:29 | 15.1k s | SELECT * FROM orders WHERE created_at >= $1 |
|  | batch | nightly-rollup | 1 | 9 | 03:30 | 60 s | INSERT INTO daily_totals SELECT date_trunc('day', created_at), sum(amount) FROM orders GROUP BY 1 |

### Where the database time went (ash)

| avg sessions | session-s | backend | user | wait | query_id |
|---|---|---|---|---|---|
| 1.38 | 270 | client backend | batch | IO:DataFileRead | 552 |
| 0.85 | 165 | client backend | app | CPU | 771 |

### pg_stat_statements: difference over the incident

_Time is added when a call ends: a long call counts in full here if it ended here._

| exec time | calls | rows | blks read | WAL | queryid | query |
|---|---|---|---|---|---|---|
| 108 ms | 216 | 216 | 0 | 0 B | 771 | UPDATE orders SET status = $1 WHERE id = $2 |

### Longest open transactions

| xact_min | sessions | pid | user | app | state | wait | query |
|---|---|---|---|---|---|---|---|
| 242 | 1 | 4411 | reports | report-exporter | idle in transaction | Client:ClientRead | SELECT * FROM orders WHERE created_at >= $1 |
| 1 | 1 | 8800 | batch | nightly-rollup | active | IO:DataFileRead | INSERT INTO daily_totals SELECT date_trunc('day', created_at), sum(amount) FROM orders GROUP BY 1 |

### Tables: most rows written

| table | written | inserted | updated | deleted | dead tuples +/- | dead tuples now | last autovacuum |
|---|---|---|---|---|---|---|---|
| order_events | 5363 | 5363 | 0 | 0 | 0 | 900 | 2026-11-29 05:00:31+00 |
| orders | 371 | 0 | 371 | 0 | 169 | 144795 | 2026-11-02 04:10:11+00 |

## Data quality

No _daemon/runs logs: failed runs are only known from #! lines.

No gaps in instance / loadavg.
