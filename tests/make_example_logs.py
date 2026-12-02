#!/usr/bin/env python3
"""Synthetic system_monitoring_next logs, for the examples and the end-to-end test.

  python3 tests/make_example_logs.py OUTDIR

Writes 5 nights (2026-11-26 to 2026-11-30, 00:00 to 08:00 UTC) of a fictional
cluster 'main' (database 'shop', application 'shop-api') plus os, in the log
format of system_monitoring_next. Every night has the same routine: a nightly
batch job at 03:30 (reads, WAL). On the last night someone runs a bulk UPDATE
from psql at 02:46 that blocks the application for two minutes. All night a
session of 'report-exporter' sits idle in transaction (a standing condition),
and a dba.state check is failing (no standby connected).

Standard library only; the same OUTDIR content for every run (fixed seed).
"""
import datetime
import gzip
import os
import random
import sys

DAYS = ["2026-11-26", "2026-11-27", "2026-11-28", "2026-11-29", "2026-11-30"]
LAST = DAYS[-1]
HOURS = 8
rnd = random.Random(20261130)


def ts(epoch):
    return datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S +0000")


def pgts(epoch):
    return datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f+00")


def interval(sec):
    h, rem = divmod(max(sec, 0.0), 3600)
    m, s = divmod(rem, 60)
    return "%02d:%02d:%09.6f" % (h, m, s)


class Writer:
    """One file per target, check and hour, with the two header lines."""

    def __init__(self, root):
        self.root, self.files = root, {}

    def line(self, target, check, fmt, iv, cols, epoch, run, values):
        d = datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc)
        key = (target, check, d.strftime("%Y%m%d%H"))
        f = self.files.get(key)
        if f is None:
            path = os.path.join(self.root, target, d.strftime("%Y/%m/%d"),
                                "%s-%s.tsv.gz" % (check, d.strftime("%Y-%m-%d-%H")))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            f = self.files[key] = gzip.open(path, "wt", compresslevel=6)
            f.write("# check=%s target=%s type=query format=%s interval=%s\n" % (check, "main" if target != "os" else
                                                                                 "os", fmt, iv))
            f.write("#ts\trun\t" + "\t".join(cols) + "\n")
        f.write(ts(epoch) + "\t" + run + "\t" + "\t".join("\\N" if v is None else str(v) for v in values) + "\n")

    def close(self):
        for f in self.files.values():
            f.close()


def wiggle(x, rel=0.08):
    return x * (1 + rnd.uniform(-rel, rel))


def night(w, day, is_last):
    t0 = datetime.datetime.strptime(day, "%Y-%m-%d").replace(tzinfo=datetime.timezone.utc).timestamp()
    upd = (t0 + 2 * 3600 + 46 * 60 + 40, t0 + 2 * 3600 + 49 * 60) if is_last else None   # the bulk UPDATE
    batch = (t0 + 3 * 3600 + 30 * 60, t0 + 3 * 3600 + 33 * 60)                          # routine, every night
    exporter_start = t0 - 1800.0                                                         # idle in transaction

    def during(span, t):
        return span is not None and span[0] <= t < span[1]

    UPD_ROWS = 121004

    def done(t):
        """rows the bulk UPDATE has written by time t (it commits at the end; counters move as it goes)"""
        if upd is None or t < upd[0]:
            return 0.0
        return UPD_ROWS * min(1.0, (t - upd[0]) / (upd[1] - upd[0]))

    c = dict(lsn=9.1e11 + DAYS.index(day) * 4e9, xid=7.2e7 + DAYS.index(day) * 2e5, commit=4.1e8, rollback=2.1e5,
             read=8e7, hit=9e10, ret=5e11, fetch=3e10, ins=6e8, upd=2.4e8, dele=3e7, active=6e9,
             wrec=1.9e9, wfpi=7.8e7, wbytes=3.7e11, wwrite=6.4e7, ckw=3e9, ckbuf=3.1e7, alloc=4.4e8,
             ord_upd=4.2e6, ord_dead=11000.0, ev_ins=8.8e7)
    run = 0
    for step in range(int(HOURS * 3600 / 5)):
        t = t0 + step * 5 + 0.25
        run += 1
        rid = "%.6f" % t
        u, b = during(upd, t), during(batch, t)
        blocked = upd is not None and upd[0] + 20 <= t < upd[0] + 140
        if step % 2 == 0:                                       # every 10 s
            dt = 10.0
            c["lsn"] += dt * (wiggle(9e3) + (4.6e6 if u else 0) + (6e5 if b else 0))
            c["xid"] += dt * wiggle(35)
            w.line("main", "instance", "columns", 10,
                   ["clients", "active", "idle_in_xact", "waiting_lock", "waiting_lwlock", "waiting_io",
                    "parallel_workers", "autovacuum_workers", "new_clients", "oldest_xact_s", "oldest_query_s",
                    "longest_idle_in_xact_s", "max_xmin_age", "lsn_bytes", "next_xid"], t, rid,
                   [rnd.randint(38, 42), (rnd.randint(1, 3) + (7 if blocked else 1 if u else 0) + (2 if b else 0)),
                    1, 7 if blocked else 0, 0, 3 if u else rnd.choice([0, 0, 0, 1]), 0, 0, rnd.randint(0, 2),
                    "%.1f" % (t - exporter_start), "%.2f" % (t - upd[0] if u else rnd.uniform(0, 0.3)),
                    "%.1f" % (t - exporter_start), int(c["xid"] - 7.19e7), int(c["lsn"]), int(c["xid"])])
            c["commit"] += dt * wiggle(120)
            c["rollback"] += dt * wiggle(0.1, 1)
            c["read"] += dt * (wiggle(300) + (9000 if u else 0) + (25000 if b else 0))
            c["hit"] += dt * wiggle(2.5e5)
            c["ret"] += dt * (wiggle(4e5) + (6e5 if b else 0))
            c["fetch"] += dt * wiggle(9e4)
            c["ins"] += dt * wiggle(35)
            c["upd"] += dt * wiggle(4)
            c["dele"] += dt * wiggle(1, .5)
            c["active"] += dt * (wiggle(900) + (7000 if blocked else 0))
            w.line("main", "database_stats", "columns", 10,
                   ["datid", "datname", "numbackends", "xact_commit", "xact_rollback", "blks_read", "blks_hit",
                    "tup_returned", "tup_fetched", "tup_inserted", "tup_updated", "tup_deleted", "conflicts",
                    "temp_files", "temp_bytes", "deadlocks", "active_time", "sessions"], t, rid,
                   [16384, "shop", rnd.randint(38, 42), int(c["commit"]), int(c["rollback"]), int(c["read"]),
                    int(c["hit"]), int(c["ret"]), int(c["fetch"]), int(c["ins"]), int(c["upd"] + done(t)), int(c["dele"]),
                    0, 12, 6.4e8, 0, "%.3f" % c["active"], 91000])
            w.line("os", "loadavg", "loadavg", 10, ["line"], t, rid,
                   ["%.2f %.2f %.2f %d/812 %d" % (wiggle(1.6 + (3 if u else 0) + (2 if b else 0), .3), 1.5, 1.4,
                                                  rnd.randint(1, 4), 100000 + step)])
        if step % 3 == 0:                                       # every 15 s
            dt = 15.0
            c["wrec"] += dt * (wiggle(85) + (15600 if u else 0) + (1500 if b else 0))
            c["wfpi"] += dt * (wiggle(.3, .9) + (720 if u else 0) + (40 if b else 0))
            c["wbytes"] += dt * (wiggle(1.1e4) + (4.5e6 if u else 0) + (6e5 if b else 0))
            c["wwrite"] += dt * wiggle(4)
            w.line("main", "wal", "columns", 15, ["wal_records", "wal_fpi", "wal_bytes", "wal_buffers_full",
                                                  "wal_write", "wal_sync", "wal_write_time", "wal_sync_time"],
                   t, rid, [int(c["wrec"]), int(c["wfpi"]), int(c["wbytes"]), 7528, int(c["wwrite"]),
                            int(c["wwrite"]), 0, 0])
            rows = [("client backend", "shop", "app", "idle in transaction", "Client", "ClientRead", "-411", 1,
                     None, "%.1f" % (t - exporter_start))]
            if blocked:
                rows.append(("client backend", "shop", "app", "active", "Lock", "transactionid", "771", 7,
                             "%.1f" % (t - upd[0] - 20), "%.1f" % (t - upd[0] - 20)))
            if u:
                rows.append(("client backend", "shop", "postgres", "active", "IO", "DataFileRead", "990", 1,
                             "%.1f" % (t - upd[0]), "%.1f" % (t - upd[0])))
            if b:
                rows.append(("client backend", "shop", "batch", "active", "IO", "DataFileRead", "552", 2, "60", "60"))
            if rnd.random() < .6:
                rows.append(("client backend", "shop", "app", "active", None, None, "771", rnd.randint(1, 2),
                             "0.01", "0.01"))
            for r in rows:
                w.line("main", "ash", "columns", 5, ["backend_type", "datname", "usename", "state", "wait_event_type",
                                                     "wait_event", "query_id", "n", "max_query_s", "max_xact_s"],
                       t, rid, list(r))
            fa = [(interval(t - exporter_start), interval(t - exporter_start + 600), interval(t - exporter_start + 600),
                   "4411", "shop", "reports", "report-exporter", "client backend", "idle in transaction", "Client",
                   "ClientRead", "-411", "SELECT * FROM orders WHERE created_at >= $1")]
            if u:
                fa.append((interval(t - upd[0]), interval(t - upd[0]), interval(t - upd[0]), "70231", "shop",
                           "postgres", "psql", "client backend", "active", "IO", "DataFileRead", "990",
                           "UPDATE orders SET status = 'archived', updated_at = now() WHERE created_at < '2026-01-01';"))
            if blocked:
                for k in range(3):
                    fa.append((interval(t - upd[0] - 20), interval(t - upd[0] - 20), interval(1.0), str(5100 + k),
                               "shop", "app", "shop-api", "client backend", "active", "Lock", "transactionid", "771",
                               "UPDATE orders SET status = $1 WHERE id = $2"))
            if b:
                fa.append((interval(60), interval(60), interval(60), "8800", "shop", "batch", "nightly-rollup",
                           "client backend", "active", "IO", "DataFileRead", "552",
                           "INSERT INTO daily_totals SELECT date_trunc('day', created_at), sum(amount) FROM orders GROUP BY 1"))
            for r in fa:
                w.line("main", "full_activity", "columns", 15,
                       ["x_age", "q_age", "s_age", "pid", "datname", "usename", "application_name", "backend_type",
                        "state", "wait_event_type", "wait_event", "query_id", "query"], t, rid, list(r))
            w.line("main", "dbstate", "columns", 15, ["check_id", "description", "current_value", "state", "notes"],
                   t, rid, [1, "Connection count", rnd.randint(38, 42), "OK", None])
            w.line("main", "dbstate", "columns", 15, ["check_id", "description", "current_value", "state", "notes"],
                   t, rid, [17, "Streaming standbys connected", 0, "ALERT", None])
        if step % 6 == 0:                                       # every 30 s
            after = upd is not None and upd[1] + 600 <= t < upd[1] + 1500
            c["ckbuf"] += 30 * (wiggle(10) + (40 if after else 0))
            c["ckw"] += 30 * wiggle(900)
            c["alloc"] += 30 * (wiggle(80) + (3000 if b or u else 0))
            w.line("main", "checkpointer", "columns", 30,
                   ["num_timed", "num_requested", "write_time", "sync_time", "buffers_written", "buffers_clean",
                    "maxwritten_clean", "buffers_alloc"], t, rid,
                   [3900 + step // 180, 88, int(c["ckw"]), 168519, int(c["ckbuf"]), 112416807, 1426,
                    int(c["alloc"])])
        if step % 12 == 0:                                      # every 60 s
            c["ord_upd"] += 60 * wiggle(2)
            c["ord_dead"] += 60 * wiggle(1)
            c["ev_ins"] += 60 * wiggle(30)
            for name, ins, upd_, dead, last in (("orders", 9.1e7, c["ord_upd"] + done(t), c["ord_dead"] + done(t),
                                                 "2026-11-02 04:10:11+00"),
                                                ("order_events", c["ev_ins"], 0, 900, "2026-11-29 05:00:31+00")):
                w.line("main", "table_stats", "columns", 60,
                       ["relname", "seq_scan", "seq_tup_read", "idx_scan", "n_tup_ins", "n_tup_upd", "n_tup_del",
                        "n_dead_tup", "last_autovacuum", "autovacuum_count", "autoanalyze_count"], t, rid,
                       [name, 410 + (step // 720 if name == "orders" and b else 0), 8.2e8, 9e8, int(ins), int(upd_),
                        0, int(dead), last, 31, 40])
            old = pgts(datetime.datetime(2026, 10, 20, tzinfo=datetime.timezone.utc).timestamp())
            day_n = DAYS.index(day) * 1000
            pg = [("10", "16384", "771", "t", 4.2e7 + day_n + step * 6,
                   "%.1f" % (2.1e7 + day_n + step * 3 + (900 * (step % 7) if blocked else 0)),
                   4.2e7 + day_n + step * 6, 0, 0, old),
                  ("16401", "16384", "-411", "t", 30 + DAYS.index(day), "%.1f" % (1.9e5 + day_n), 9.1e6, 4.4e6, 0, old),
                  ("16402", "16384", "552", "t", 30 + DAYS.index(day) + (1 if t >= batch[1] else 0),
                   "%.1f" % (5.4e6 + day_n * 180 + (180000 if t >= batch[1] else 0)), 30, 9.9e7, 2e6, old)]
            if upd is not None and t >= upd[1]:
                pg.append(("10", "16384", "990", "t", 1, "%.1f" % ((upd[1] - upd[0]) * 1000), UPD_ROWS, 58113,
                           9.7e8, pgts(upd[0])))
            for r in pg:
                w.line("main", "pgss_top", "columns", 60,
                       ["userid", "dbid", "queryid", "toplevel", "calls", "total_exec_ms", "rows", "shared_blks_read",
                        "wal_bytes", "stats_since"], t, rid, list(r))
            if step % 720 == 0:
                texts = [("771", "UPDATE orders SET status = $1 WHERE id = $2"),
                               ("552", "INSERT INTO daily_totals SELECT date_trunc($1, created_at), sum(amount) FROM orders GROUP BY 1"),
                         ("-411", "SELECT * FROM orders WHERE created_at >= $1")]
                if upd is not None and t >= upd[1]:
                    texts.append(("990", "UPDATE orders SET status = $1, updated_at = now() WHERE created_at < $2"))
                for qid, q in texts:
                    w.line("main", "pgss_text", "columns", 3600, ["queryid", "dbid", "userid", "query"], t, rid,
                           [qid, "16384", "10", q])
        # iostat, every 5 s, persistent run
        dev = [("sda", wiggle(1.5, .5), wiggle(20), wiggle(.4), wiggle(30), wiggle(250), wiggle(1.2), .02, wiggle(3)),
               ("nvme0n1", wiggle(40) + (900 if b else 300 if u else 0), wiggle(600) + (60000 if b else 9000 if u else 0),
                wiggle(.2), wiggle(60) + (130 if u else 0), wiggle(700) + (5000 if u else 0), wiggle(.4),
                .1 + (2 if b else 0), wiggle(4) + (55 if b else 25 if u else 0))]
        lines = ["avg-cpu:  %user   %nice %system %iowait  %steal   %idle",
                 "          %.2f    0.00    %.2f    %.2f    0.00   %.2f" % (wiggle(9), wiggle(3), wiggle(.3), 87.0), "",
                 "Device            r/s     rkB/s r_await     w/s     wkB/s w_await  aqu-sz  %util"]
        lines += ["%-12s %8.2f %9.2f %7.2f %7.2f %9.2f %7.2f %7.2f %6.2f" % d for d in dev] + [""]
        for ln in lines:
            w.line("os", "iostat", "iostat", 0, ["line"], t, "1796000000.1", [ln])


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    w = Writer(sys.argv[1])
    for day in DAYS:
        night(w, day, day == LAST)
    w.close()


if __name__ == "__main__":
    main()
