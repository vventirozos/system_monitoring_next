# What happened on main: 2026-11-30 02:00 to 2026-11-30 04:00

- Baseline: this window's own ±1h (no earlier days in the logs). A condition that lasted the whole window looks normal: see *Standing conditions*.
- 77 metrics, a point every 15s. A metric is unusual at score >= 5 and when the change is big enough to matter; an incident needs 3+ areas unusual at once (or fewer, with extreme values).

## Incidents

| # | from | min | score | at peak |  | strongest |
|---|---|---|---|---|---|---|
| 1 | 02:46 | 2 | 44 | 23 metrics, 7 areas |  | ash.max_query_s 125 s, instance.oldest_query_s 130 s, wal.wal_fpi/s 721/s |
| 2 | 03:30 | 3 | 21 | 9 metrics, 4 areas |  | iostat[nvme*].rkB/s 62.1 MB/s, database_stats[shop].blks_read/s 25.3k/s, checkpointer.buffers_alloc/s 3086/s |

Score: per area, its three most unusual metrics, each 1 to 3; it grows with breadth and strength, not with duration. An area is one part of the system (disk, cpu, memory, sessions, locks, WAL ...): a burst of writes seen by iostat, vmstat and the kernel counters is one area.

## Standing conditions

- **Transactions open for more than 10 minutes: 1 session(s).** Longest per application: report-exporter / reports: 1 session(s), up to 270 min. An open transaction holds back vacuum for every table.
- **dba.state check 17 "Streaming standbys connected" is ALERT.** In 488 of 488 samples (100%); last value 0.
- **Idle in transaction for more than 10 minutes without a statement: 1 session(s).** Per application: report-exporter / reports: 1 session(s), up to 280 min.

## Incident 1: 02:46 to 02:49

### Unusual metrics

| metric | peak at | value | usual | score |
|---|---|---|---|---|
| ash.max_query_s | 02:48 | 125 s | 0.01 s | +50 |
| instance.oldest_query_s | 02:48 | 130 s | 0.15 s | +50 |
| wal.wal_fpi/s | 02:47 | 721/s | 0.33/s | +50 |
| instance.lsn_bytes/s | 02:47 | 4.6 MB/s | 9.1 kB/s | +50 |
| wal.wal_bytes/s | 02:48 | 4.5 MB/s | 11.1 kB/s | +50 |
| database_stats[shop].tup_updated/s | 02:47 | 868/s | 4/s | +50 |
| checkpointer.buffers_alloc/s | 02:47 | 3086/s | 80.5/s | +49 |
| database_stats[shop].active_time/s | 02:48 | 7955 ms/s | 902 ms/s | +45 |
| iostat[nvme*].wkB/s | 02:48 | 5.9 MB/s | 714.7 kB/s | +44 |
| iostat[nvme*].w/s | 02:47 | 194/s | 60.0/s | +35 |
| iostat[nvme*].%util | 02:48 | 29.2% | 3.99% | +21 |
| database_stats[shop].blks_read/s | 02:48 | 9323/s | 302/s | +18 |
| loadavg.load1 | 02:47 | 5.70 | 1.61 | +15 |
| instance.active | 02:47 | 10 | 2 | +11 |
| ash.event[Lock:transactionid] | 02:47 | 7 | 0 | +5 |

### Statements seen running (full_activity)

_new_ = pg_stat_statements first saw this statement during the incident (its entry's stats_since).

| new | user | app | sessions | samples | first | longest | query |
|---|---|---|---|---|---|---|---|
| new | postgres | psql | 1 | 9 | 02:46 | 125 s | UPDATE orders SET status = 'archived', updated_at = now() WHERE created_at < '2026-01-01'; |
|  | reports | report-exporter | 1 | 12 | 02:46 | 12.5k s | SELECT * FROM orders WHERE created_at >= $1 |
|  | app | shop-api | 3 | 8 | 02:47 | 105 s | UPDATE orders SET status = $1 WHERE id = $2 |

### Where the database time went (ash)

| avg sessions | session-s | backend | user | wait | query_id |
|---|---|---|---|---|---|
| 4.67 | 840 | client backend | app | Lock:transactionid | 771 |
| 0.92 | 165 | client backend | app | CPU | 771 |
| 0.75 | 135 | client backend | postgres | IO:DataFileRead | 990 |

### pg_stat_statements: difference over the incident

_Time is added when a call ends: a long call counts in full here if it ended here._

| exec time | calls | rows | blks read | WAL | queryid | query |
|---|---|---|---|---|---|---|
| 140.0k ms | 1 | 121.0k | 58.1k | 970.0 MB | 990 | UPDATE orders SET status = $1, updated_at = now() WHERE created_at < $2 |
| 108 ms | 216 | 216 | 0 | 0 B | 771 | UPDATE orders SET status = $1 WHERE id = $2 |

### Longest open transactions

| xact_min | sessions | pid | user | app | state | wait | query |
|---|---|---|---|---|---|---|---|
| 199 | 1 | 4411 | reports | report-exporter | idle in transaction | Client:ClientRead | SELECT * FROM orders WHERE created_at >= $1 |
| 2.10 | 1 | 70231 | postgres | psql | active | IO:DataFileRead | UPDATE orders SET status = 'archived', updated_at = now() WHERE created_at < '2026-01-01'; |
| 1.80 | 3 | 5102,5101,5100 | app | shop-api | active | Lock:transactionid | UPDATE orders SET status = $1 WHERE id = $2 |

### Tables: most rows written

| table | written | inserted | updated | deleted | dead tuples +/- | dead tuples now | last autovacuum |
|---|---|---|---|---|---|---|---|
| orders | 121341 | 0 | 121341 | 0 | 121193 | 142208 | 2026-11-02 04:10:11+00 |
| order_events | 5443 | 5443 | 0 | 0 | 0 | 900 | 2026-11-29 05:00:31+00 |

## Incident 2: 03:30 to 03:33

### Unusual metrics

| metric | peak at | value | usual | score |
|---|---|---|---|---|
| iostat[nvme*].rkB/s | 03:30 | 62.1 MB/s | 614.8 kB/s | +50 |
| database_stats[shop].blks_read/s | 03:31 | 25.3k/s | 300/s | +49 |
| checkpointer.buffers_alloc/s | 03:32 | 3086/s | 80.3/s | +49 |
| iostat[nvme*].r/s | 03:32 | 942/s | 40.1/s | +48 |
| iostat[nvme*].%util | 03:30 | 59.1% | 4% | +47 |
| database_stats[shop].tup_returned/s | 03:32 | 1.02M/s | 397.9k/s | +31 |
| checkpointer.num_timed/s | 03:30 | 0.03/s | 0/s | +5 |
| ash.wait[IO] | 03:30 | 2 | 0 | +5 |
| ash.event[IO:DataFileRead] | 03:30 | 2 | 0 | +5 |

### Statements seen running (full_activity)

_new_ = pg_stat_statements first saw this statement during the incident (its entry's stats_since).

| new | user | app | sessions | samples | first | longest | query |
|---|---|---|---|---|---|---|---|
|  | reports | report-exporter | 1 | 14 | 03:29 | 15.2k s | SELECT * FROM orders WHERE created_at >= $1 |
|  | batch | nightly-rollup | 1 | 12 | 03:30 | 60 s | INSERT INTO daily_totals SELECT date_trunc('day', created_at), sum(amount) FROM orders GROUP BY 1 |

### Where the database time went (ash)

| avg sessions | session-s | backend | user | wait | query_id |
|---|---|---|---|---|---|
| 1.71 | 360 | client backend | batch | IO:DataFileRead | 552 |
| 0.71 | 150 | client backend | app | CPU | 771 |

### pg_stat_statements: difference over the incident

_Time is added when a call ends: a long call counts in full here if it ended here._

| exec time | calls | rows | blks read | WAL | queryid | query |
|---|---|---|---|---|---|---|
| 180.0k ms | 1 | 0 | 0 | 0 B | 552 | INSERT INTO daily_totals SELECT date_trunc($1, created_at), sum(amount) FROM orders GROUP BY 1 |
| 144 ms | 288 | 288 | 0 | 0 B | 771 | UPDATE orders SET status = $1 WHERE id = $2 |

### Longest open transactions

| xact_min | sessions | pid | user | app | state | wait | query |
|---|---|---|---|---|---|---|---|
| 243 | 1 | 4411 | reports | report-exporter | idle in transaction | Client:ClientRead | SELECT * FROM orders WHERE created_at >= $1 |
| 1 | 1 | 8800 | batch | nightly-rollup | active | IO:DataFileRead | INSERT INTO daily_totals SELECT date_trunc('day', created_at), sum(amount) FROM orders GROUP BY 1 |

### Tables: most rows written

| table | written | inserted | updated | deleted | dead tuples +/- | dead tuples now | last autovacuum |
|---|---|---|---|---|---|---|---|
| order_events | 7126 | 7126 | 0 | 0 | 0 | 900 | 2026-11-29 05:00:31+00 |
| orders | 492 | 0 | 492 | 0 | 226 | 144852 | 2026-11-02 04:10:11+00 |

## Data quality

No _daemon/runs logs: failed runs are only known from #! lines.

No gaps in instance / loadavg.
