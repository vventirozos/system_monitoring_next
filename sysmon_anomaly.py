#!/usr/bin/env python3
"""sysmon_anomaly - find what was unusual in system_monitoring_next logs and write a report.

  sysmon_anomaly.py -l LOGDIR -c CLUSTER [--from T] [--to T | --last 8h] [-o OUTDIR] [--html]

Reads the logs of one cluster plus os (and _daemon/runs when present), turns them
into one numeric series per metric (counters become rates) on a fixed grid, and
scores every point:

  history mode (2+ earlier days with logs for the same hours): against the same
    time of day on the earlier days, and against tonight's own surroundings (+-1h)
    at once, so that a level that held all night is reported as drift, not as an
    incident. With 3+ earlier days each metric is calibrated: the earlier days are
    scored the same way and bursty metrics (checkpoint fsyncs, page faults) are
    discounted. Each incident is compared with the incidents of every earlier
    day: the same kind (half of the areas shared), about as big or at the same
    time of day. None = not seen before. Incidents at the same minute of every
    hour are reported as one recurring pattern.
  self mode (no history): each point against tonight's own +-1h.

An incident is a moment when 3+ areas (disk, cpu, memory, sessions, locks, WAL,
checkpointer ...: see AREAS) are unusual at once, or 2 with one extreme metric, or
2 extreme metrics of one area. Checks that see one event from different sides
(iostat, vmstat bo, pgpgout) are one area.
A metric counts as unusual only when the change is also big enough to matter
(MIN_CHANGE: e.g. 2 ms of disk latency, 1 MB/s, one waiting session). Incidents
are scored by breadth and strength, not duration. For each, the report pulls what
was running: statements seen in full_activity (new ones flagged), ash,
pg_stat_statements differences, lock_tree, open transactions, table_stats,
vacuums, temp files, D state processes.

  OUTDIR/report.md      the report
  OUTDIR/metrics.csv    wide table: timestamp + one numeric column per metric
                        (input for any other detector, e.g. a time series model)
  OUTDIR/zscores.csv    the score of every point
  OUTDIR/incidents.json incidents, their top metrics and context
  OUTDIR/report.html    with --html: one self-contained page, a tab per incident
                        with charts against the usual range (sysmon_report_html.py)

Earlier days are cached (~/.cache/sysmon_anomaly) after their first use. Times
without an offset are in the logs' time zone; the window ends by default at the
newest data. Needs pandas and numpy; uses sysmon_export.py (same directory).
"""
import argparse
import concurrent.futures
import datetime
import gzip
import hashlib
import json
import math
import os
import re
import sys
import time
import zlib

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sysmon_export as sx  # noqa: E402

try:                                    # pandas 2.2+: no silent downcasting warnings; older ones lack it
    pd.set_option("future.no_silent_downcasting", True)
except (KeyError, pd.errors.OptionError):
    pass

TZ = None   # display time zone: the offset of the first log line read


# --------------------------------------------------------------------------
# Reading
# --------------------------------------------------------------------------
class Logs:
    def __init__(self, logdir, cluster):
        self.roots = {"db": os.path.join(logdir, cluster), "os": os.path.join(logdir, "os"),
                      "_daemon": os.path.join(logdir, "_daemon")}
        self.cluster = cluster
        self.cache = {}

    def read(self, target, check, start, end, keep=None, cols=None, cache=False):
        """DataFrame of one check, string values, plus _t (epoch) and _g (run).
        keep(row) -> bool drops rows while reading; cols keeps only those columns.
        Nothing is kept in memory after
        the call unless cache=True (for the small checks read more than once)."""
        global TZ
        key = (target, check, start, end)
        if key in self.cache:
            return self.cache[key]
        files = sx.find_files(self.roots[target], check, start, end)
        recs, parts = [], []
        for epoch, ts, row in sx.rows_of(files, start, end, None):
            if len(recs) >= 20000:      # a dict per row is several times the frame: convert as we go
                parts.append(pd.DataFrame.from_records(recs))
                recs = []
            if keep is not None and not keep(row):
                continue
            g = row.pop("_sysmon_group", None)
            if cols is not None:
                row = {k: row[k] for k in cols if k in row}
            else:
                row.pop("_sysmon_order", None)
            row["_t"] = epoch
            row["_g"] = g if isinstance(g, str) else repr(g)
            recs.append(row)
            if TZ is None:
                m = re.search(r"([+-])(\d\d):?(\d\d)$", ts)
                if m:
                    mins = int(m.group(2)) * 60 + int(m.group(3))
                    TZ = datetime.timezone(datetime.timedelta(minutes=-mins if m.group(1) == "-" else mins))
        if recs or not parts:
            parts.append(pd.DataFrame.from_records(recs))
        del recs
        df = parts[0] if len(parts) == 1 else pd.concat(parts, ignore_index=True, sort=False)
        del parts
        if cache:
            self.cache[key] = df
        return df

    def errors(self, target, start, end, checks=None):
        """Failed runs (#! lines) of the given checks (default all) of a target."""
        out = []
        seen = set()
        for check, path in sx.find_files(self.roots[target], None, start, end):
            if checks is not None and check not in checks:
                continue
            if path.endswith(".gz") and path[:-3] in seen:
                continue
            seen.add(path)
            try:       # a byte search, not a parse: the files of ps, relation_pages ... are big
                with (gzip.open if path.endswith(".gz") else open)(path, "rb") as f:
                    data = f.read()
            except (OSError, EOFError, zlib.error):
                continue
            for mt in ERROR_RE.finditer(data):
                ts = mt.group(1).decode("utf-8", "replace")
                epoch = sx.parse_ts(ts)
                if epoch is not None and start <= epoch < end:
                    out.append({"_t": epoch, "target": target, "check": check,
                                "message": sx.unescape(mt.group(2).decode("utf-8", "replace")) or ""})
        return pd.DataFrame(out)


ERROR_RE = re.compile(rb"(?m)^#!\t([^\t\n]*)\t[^\t\n]*\t([^\n]*)$")


def num(s):
    """Strings to floats; intervals ('00:00:01.5', '1 day ...') and sizes via the exporter."""
    if s is None:
        return None
    s = s.replace({"t": 1, "f": 0})
    out = pd.to_numeric(s, errors="coerce")
    bad = out.isna() & s.notna()
    if bad.any():
        out[bad] = pd.to_numeric(s[bad].map(lambda v: sx.numeric(v) if isinstance(v, str) else v),
                                 errors="coerce")
    return out.astype(float)


# --------------------------------------------------------------------------
# Metrics: one function per check, each returns {name: Series(index=epoch)}
# --------------------------------------------------------------------------
def by_run_time(df):
    """epoch of each run: the earliest line of it."""
    return df.groupby("_g")["_t"].min()


def keyed(df, check, keys, gauges=(), counters=(), where=None):
    """Generic: one series per key and column; counters as per second rates."""
    out = {}
    if df.empty:
        return out
    if where is not None:
        df = df[where(df)]
    df = df.assign(_rt=df["_g"].map(by_run_time(df)))
    groups = df.groupby(keys[0] if len(keys) == 1 else list(keys), dropna=False) if keys else [((), df)]
    for key, sub in groups:
        key = key if isinstance(key, tuple) else (key,)
        prefix = check + ("[" + ",".join(str(k) for k in key) + "]" if keys else "")
        sub = sub.sort_values("_rt")
        t = sub["_rt"].to_numpy()
        for c in gauges:
            if c in sub:
                out["%s.%s" % (prefix, c)] = pd.Series(num(sub[c]).to_numpy(), index=t)
        for c in counters:
            if c in sub:
                v = num(sub[c]).to_numpy()
                dv, dt = np.diff(v), np.diff(t)
                with np.errstate(invalid="ignore", divide="ignore"):
                    r = np.where((dv >= 0) & (dt > 0), dv / dt, np.nan)
                out["%s.%s/s" % (prefix, c)] = pd.Series(r, index=t[1:])
    return out


SPARSE = set()   # metrics of checks that print nothing when the value is 0
EXACT = set()    # sparse metrics already filled with 0 from _daemon/runs, only while their check ran


def per_run(frames, run_times):
    """{name: Series indexed by run id} -> {name: Series indexed by epoch}; runs that
    succeeded without rows (in run_times, from _daemon/runs) count as 0."""
    out = {}
    for name, s in frames.items():
        SPARSE.add(name)
        if run_times is not None and len(run_times):
            s = s.reindex(s.index.union(run_times.index)).fillna(0)
            t = run_times.reindex(s.index)
            t = t.fillna(pd.Series(np.nan, index=s.index))
            s = pd.Series(s.to_numpy(), index=t.to_numpy())
            s = s[~np.isnan(s.index.to_numpy(dtype=float))]
        out[name] = s.sort_index()
    return out


def group_sum(df, check, keys, value, fn="sum"):
    out = {}
    if df.empty:
        return out
    v = num(df[value])
    for key, sub in df.assign(_v=v).groupby(keys[0] if len(keys) == 1 else list(keys), dropna=False):
        key = key if isinstance(key, tuple) else (key,)
        out["%s[%s].%s" % (check, ",".join(str(k) for k in key), value)] = sub.groupby("_g")["_v"].agg(fn)
    return out


# ---- cluster checks ----
def m_instance(df, rt):
    return keyed(df, "instance", (), gauges=(
        "clients", "active", "idle_in_xact", "waiting_lock", "waiting_lwlock", "waiting_io", "parallel_workers",
        "autovacuum_workers", "new_clients", "oldest_xact_s", "oldest_query_s", "longest_idle_in_xact_s",
        "max_xmin_age"), counters=("lsn_bytes", "next_xid"))


def m_database_stats(df, rt):
    return keyed(df, "database_stats", ("datname",), gauges=("numbackends",), counters=(
        "xact_commit", "xact_rollback", "blks_read", "blks_hit", "tup_returned", "tup_fetched", "tup_inserted",
        "tup_updated", "tup_deleted", "conflicts", "temp_files", "temp_bytes", "deadlocks", "checksum_failures",
        "blk_read_time", "blk_write_time", "active_time", "idle_in_transaction_time", "sessions",
        "sessions_abandoned", "sessions_fatal", "sessions_killed"),
        where=lambda d: d["datname"].notna())


def m_wal(df, rt):
    return keyed(df, "wal", (), counters=("wal_records", "wal_fpi", "wal_bytes", "wal_buffers_full", "wal_write",
                                          "wal_sync", "wal_write_time", "wal_sync_time"))


def m_checkpointer(df, rt):
    return keyed(df, "checkpointer", (), counters=(
        "num_timed", "num_requested", "write_time", "sync_time", "buffers_written", "buffers_clean",
        "maxwritten_clean", "buffers_alloc"))


def m_io(df, rt):
    return keyed(df, "io", ("backend_type", "object", "context"), counters=(
        "reads", "read_time", "writes", "write_time", "extends", "hits", "evictions", "fsyncs"))


def m_archiver(df, rt):
    return keyed(df, "archiver", (), counters=("archived_count", "failed_count"))


def m_pgss_info(df, rt):
    return keyed(df, "pgss_info", (), counters=("dealloc",))


def m_slru(df, rt):
    return keyed(df, "slru", ("name",), counters=("blks_zeroed", "blks_read", "blks_written", "blks_exists",
                                                  "flushes", "truncates"))


def m_slots(df, rt):
    return keyed(df, "slots", ("slot_name",), gauges=("active", "retained_bytes", "unconfirmed_bytes",
                                                      "safe_wal_size"))


def m_slot_stats(df, rt):
    return keyed(df, "slot_stats", ("slot_name",), counters=("spill_txns", "spill_bytes", "stream_bytes",
                                                             "total_txns", "total_bytes"))


def m_replication(df, rt):
    return keyed(df, "replication", ("application_name",), gauges=(
        "sent_lag_bytes", "write_lag_bytes", "flush_lag_bytes", "replay_lag_bytes", "write_lag", "flush_lag",
        "replay_lag", "xmin_age"))


def m_wal_files(df, rt):
    return keyed(df, "wal_files", (), gauges=("files", "bytes", "archive_ready"))


def m_dbstate(df, rt):
    if df.empty:
        return {}
    # notes name a slot / standby (keep: one series each), or hold a pid (drop)
    ent = df["notes"].where(~df["notes"].fillna("").str.match(r"^pid: "), None).fillna("")
    df = df.assign(_k=df["check_id"].astype(str) + ":" + df["description"] + ent.map(lambda e: " " + e if e else ""))
    out = keyed(df, "dbstate", ("_k",), gauges=("current_value",))
    bad = df.assign(_v=(df["state"].fillna("OK") != "OK").astype(float))
    out.update(per_run({"dbstate.not_ok": bad.groupby("_g")["_v"].sum()}, rt))
    return out


def m_ash(df, rt):
    if df.empty:
        return per_run({"ash.busy": pd.Series(dtype=float)}, rt)
    n = num(df["n"])
    st = df["state"].fillna("")
    busy = ~st.str.startswith("idle") & (df["wait_event_type"].fillna("") != "Client")
    frames = {}
    d = df.assign(_n=n)
    frames["ash.busy"] = d[busy].groupby("_g")["_n"].sum()
    frames["ash.idle_in_xact"] = d[st.str.startswith("idle in transaction")].groupby("_g")["_n"].sum()
    w = d[busy].assign(_w=d["wait_event_type"].fillna("CPU"))
    for typ, g in w.groupby("_w"):
        frames["ash.wait[%s]" % typ] = g.groupby("_g")["_n"].sum()
    ev = w[w["_w"].isin(["Lock", "LWLock", "IO", "IPC", "BufferPin", "Timeout"])]
    for (typ, e), g in ev.groupby(["_w", "wait_event"]):
        frames["ash.event[%s:%s]" % (typ, e)] = g.groupby("_g")["_n"].sum()
    client = busy & (d["backend_type"] == "client backend")
    frames["ash.max_query_s"] = d[client].assign(_q=num(d["max_query_s"])).groupby("_g")["_q"].max()
    frames["ash.max_xact_s"] = d.assign(_q=num(d["max_xact_s"])).groupby("_g")["_q"].max()
    return per_run(frames, rt)


def m_lock_totals(df, rt):
    if df.empty:
        return per_run({"lock_totals.total": pd.Series(dtype=float)}, rt)
    d = df.assign(_n=num(df["n"]))
    f = {"lock_totals.total": d.groupby("_g")["_n"].sum(),
         "lock_totals.not_granted": d[d["granted"] == "f"].groupby("_g")["_n"].sum(),
         "lock_totals.not_fastpath": d[d["fastpath"] == "f"].groupby("_g")["_n"].sum(),
         "lock_totals.access_exclusive": d[d["mode"] == "AccessExclusiveLock"].groupby("_g")["_n"].sum()}
    return per_run(f, rt)


def m_lock_tree(df, rt):
    if df.empty:
        return per_run({"lock_tree.waiters": pd.Series(dtype=float)}, rt)
    d = df.assign(_w=num(df["waiting_s"]), _one=1.0)
    return per_run({"lock_tree.waiters": d.groupby("_g")["_one"].sum(),
                    "lock_tree.max_waiting_s": d.groupby("_g")["_w"].max()}, rt)


def m_temp_files(df, rt):
    if df.empty:
        return per_run({"temp_files.bytes": pd.Series(dtype=float)}, rt)
    d = df.assign(_b=num(df["bytes"]), _f=num(df["files"]))
    return per_run({"temp_files.bytes": d.groupby("_g")["_b"].sum(),
                    "temp_files.files": d.groupby("_g")["_f"].sum()}, rt)


def m_subxact(df, rt):
    if df.empty:
        return per_run({"subxact.overflowed": pd.Series(dtype=float)}, rt)
    d = df.assign(_o=(df["subxact_overflowed"] == "t").astype(float))
    return per_run({"subxact.overflowed": d.groupby("_g")["_o"].sum()}, rt)


def m_xmin_holders(df, rt):
    if df.empty:
        return {}
    d = df.assign(_x=num(df["xmin_age"]), _i=num(df["xid_age"]), _c=num(df["catalog_age"]))
    return per_run({"xmin_holders.max_xmin_age": d.groupby("_g")["_x"].max(),
                    "xmin_holders.max_xid_age": d.groupby("_g")["_i"].max(),
                    "xmin_holders.max_catalog_age": d.groupby("_g")["_c"].max()}, by_run_time(df))


def m_conn_count(df, rt):
    if df.empty:
        return {}
    return per_run({k.replace(".count", ""): v for k, v in group_sum(df, "conn_count", ("state",), "count").items()},
                   rt)


def m_vacuum_progress(df, rt):
    if df.empty:
        return per_run({"vacuum_progress.running": pd.Series(dtype=float)}, rt)
    d = df.assign(_one=1.0, _w=(df["wraparound"] == "t").astype(float))
    return per_run({"vacuum_progress.running": d.groupby("_g")["_one"].sum(),
                    "vacuum_progress.wraparound": d.groupby("_g")["_w"].sum()}, rt)


def m_progress(df, rt):
    if df.empty:
        return {}
    d = df.assign(_one=1.0)
    return per_run({"progress[%s].running" % w: g.groupby("_g")["_one"].sum() for w, g in d.groupby("what")}, rt)


def m_xid_age(df, rt):
    return keyed(df, "xid_age", ("datname",), gauges=("xid_age", "mxid_age"))


# ---- os checks ----
def m_loadavg(df, rt):
    return keyed(df, "loadavg", (), gauges=("load1", "running"))


def m_cpu(df, rt):
    if df.empty:
        return {}
    d = df[df["cpu"] == "cpu"]
    out = keyed(d, "cpu", (), gauges=("procs_running", "procs_blocked"),
                counters=("ctxt", "processes", "intr_total") + sx.CPU)
    cols = ["cpu.%s/s" % c for c in sx.CPU if "cpu.%s/s" % c in out]
    if cols:
        tot = sum(out[c] for c in cols)
        for c in cols:
            name = c.replace("/s", "_pct")
            out[name] = out.pop(c) / tot * 100
    return out


MEM = ("MemFree", "MemAvailable", "Cached", "Dirty", "Writeback", "AnonPages", "Shmem", "Slab", "SUnreclaim",
       "SwapFree", "SwapCached", "Committed_AS", "PageTables", "Mapped", "HugePages_Free")


def m_mem(df, rt):
    return keyed(df, "mem", (), gauges=MEM)


def m_psi(df, rt):
    return keyed(df, "psi", ("resource", "kind"), gauges=("avg10",), counters=("total",))


def m_vmstat_counters(df, rt):
    if df.empty:
        return {}
    gauges = ("nr_dirty", "nr_writeback")
    skip = ("nr_dirty_threshold", "nr_dirty_background_threshold") + gauges
    counters = tuple(c for c in df.columns if not c.startswith("_") and c not in skip)
    return keyed(df, "vmstat_counters", (), gauges=gauges, counters=counters)


def m_vmstat(df, rt):
    return keyed(df, "vmstat", (), gauges=("r", "b", "si", "so", "bi", "bo", "in", "cs", "us", "sy", "wa", "st"))


def m_iostat(df, rt):
    if df.empty:
        return {}
    d = df[df["device"] != "avg-cpu"][["_g", "_t", "device"] + [c for c in IOSTAT_COLS[1:] if c in df]]
    d = d[~d["device"].str.match(r"^(loop|ram|sr)\d")]
    # members of an array: one series for all of them (nvme0n1 .. nvme17n1 -> nvme*)
    d["device"] = d["device"].str.replace(r"^(nvme)\d+n\d+$", r"\1*", regex=True) \
                             .str.replace(r"^(sd[a-z]|vd[a-z]|xvd[a-z])$", r"\1", regex=True)
    rates = [c for c in ("r/s", "w/s", "rkB/s", "wkB/s") if c in d]
    maxes = [c for c in ("r_await", "w_await", "aqu-sz", "%util") if c in d]
    for c in rates + maxes:
        d[c] = num(d[c])
    agg = d.groupby(["_g", "device"]).agg({**{c: "sum" for c in rates}, **{c: "max" for c in maxes}, "_t": "min"})
    return keyed(agg.reset_index(), "iostat", ("device",), gauges=rates + maxes)


def m_netdev(df, rt):
    return keyed(df, "netdev", ("dev",), counters=("rx_bytes", "rx_packets", "rx_errs", "rx_drop", "tx_bytes",
                                                   "tx_packets", "tx_errs", "tx_drop"))


def m_tcp(df, rt):
    if df.empty:
        return {}
    cols = [c for c in df.columns if not c.startswith("_")]
    return keyed(df, "tcp", (), gauges=[c for c in cols if c == "Tcp.CurrEstab"],
                 counters=[c for c in cols if c != "Tcp.CurrEstab"])


def m_sockets(df, rt):
    return keyed(df, "sockets", (), gauges=("file_handles", "tcp_inuse", "tcp_orphan", "tcp_tw", "tcp_mem_pages"))


def m_pg_processes(df, rt):
    if df.empty:
        return {}
    return per_run({k.replace(".count", ""): v for k, v in
                    group_sum(df, "pg_processes", ("port", "state"), "count").items()}, rt)


def m_dstate(df, rt):
    d = df.assign(_one=1.0) if not df.empty else df
    return per_run({"dstate.processes": d.groupby("_g")["_one"].sum() if not d.empty else pd.Series(dtype=float)},
                   rt)


def m_df(df, rt):
    if df.empty:
        return {}
    d = df[~df["Mounted_on"].str.startswith(("/sys", "/run", "/boot", "/snap"))]
    return keyed(d, "df", ("Mounted_on",), gauges=("Used", "Capacity"))


def m_numa(df, rt):
    return keyed(df, "numa", ("node",), gauges=("free_kb", "file_kb"), counters=("numa_miss", "numa_foreign"))


def m_mem_private(df, rt):
    if df.empty:
        return {}
    d = df.assign(_a=num(df["rss_anon_kb"]), _s=num(df["swap_kb"]))
    return per_run({"mem_private.top25_anon_kb": d.groupby("_g")["_a"].sum(),
                    "mem_private.max_anon_kb": d.groupby("_g")["_a"].max(),
                    "mem_private.top25_swap_kb": d.groupby("_g")["_s"].sum()}, by_run_time(df))


OS_FAMILIES = {"loadavg", "cpu", "mem", "psi", "vmstat_counters", "vmstat", "iostat", "netdev", "tcp", "sockets",
               "pg_processes", "dstate", "df", "numa", "mem_private"}

METRICS = [
    ("db", "instance", m_instance), ("db", "database_stats", m_database_stats), ("db", "wal", m_wal),
    ("db", "checkpointer", m_checkpointer), ("db", "io", m_io), ("db", "archiver", m_archiver),
    ("db", "pgss_info", m_pgss_info), ("db", "slru", m_slru), ("db", "slots", m_slots),
    ("db", "slot_stats", m_slot_stats), ("db", "replication", m_replication), ("db", "wal_files", m_wal_files),
    ("db", "dbstate", m_dbstate), ("db", "ash", m_ash), ("db", "lock_totals", m_lock_totals),
    ("db", "lock_tree", m_lock_tree), ("db", "temp_files", m_temp_files), ("db", "subxact", m_subxact),
    ("db", "xmin_holders", m_xmin_holders), ("db", "conn_count", m_conn_count),
    ("db", "vacuum_progress", m_vacuum_progress), ("db", "progress", m_progress), ("db", "xid_age", m_xid_age),
    ("os", "loadavg", m_loadavg), ("os", "cpu", m_cpu), ("os", "mem", m_mem), ("os", "psi", m_psi),
    ("os", "vmstat_counters", m_vmstat_counters), ("os", "vmstat", m_vmstat), ("os", "iostat", m_iostat),
    ("os", "netdev", m_netdev), ("os", "tcp", m_tcp), ("os", "sockets", m_sockets),
    ("os", "pg_processes", m_pg_processes), ("os", "dstate", m_dstate), ("os", "df", m_df), ("os", "numa", m_numa),
    ("os", "mem_private", m_mem_private),
]


def ok_runs(runs, target, check):
    """run id -> epoch of the runs of a check that succeeded (rows = 0 included)."""
    if runs.empty:
        return None
    r = runs[(runs["target"] == target) & (runs["check"] == check) & (runs["status"] == "ok")]
    return r.set_index("_g")["_t"]


# rows and columns the metrics of a check need (the rest is dropped while reading)
IOSTAT_COLS = ("device", "r/s", "w/s", "rkB/s", "wkB/s", "r_await", "w_await", "aqu-sz", "%util")
READ = {
    "cpu": {"keep": lambda r: r.get("cpu") == "cpu"},                   # the machine total, not every core
    "iostat": {"keep": lambda r: r.get("device") != "avg-cpu", "cols": IOSTAT_COLS},
}


def load_matrix(logs, start, end, step, pad):
    """Wide DataFrame on a fixed grid [start, end) with one column per metric. One
    check at a time is in memory: read, turned into series, dropped."""
    runs = logs.read("_daemon", "runs", start - pad, end)
    target_name = {"db": logs.cluster, "os": "os"}
    series, intervals, spans = {}, {}, {}
    for target, check, fn in METRICS:
        df = logs.read(target, check, start - pad, end, **READ.get(check, {}))
        rt = ok_runs(runs, target_name[target], check)
        exact = rt is not None and len(rt) > 0
        if rt is None:                   # no _daemon/runs: map run ids with the check's own rows
            if df.empty:
                continue
            rt = by_run_time(df)
        if df.empty and rt.empty:
            continue
        try:
            got = fn(df, rt)
        except Exception as exc:       # one odd check must not lose the report
            sys.stderr.write("sysmon_anomaly: %s: %s: %s\n" % (check, type(exc).__name__, exc))
            continue
        finally:
            del df
        for name, s in got.items():
            s = s.dropna()
            s = s[~s.index.duplicated()]
            if len(s) < 2:
                continue
            series[name] = s
            intervals[name] = float(np.median(np.diff(s.index.to_numpy(dtype=float))))
            if exact and name in SPARSE:
                spans[name] = (float(rt.min()), float(rt.max()))
    grid = pd.date_range(pd.to_datetime(start, unit="s", utc=True).floor(step),
                         pd.to_datetime(end, unit="s", utc=True), freq=step, inclusive="left")
    cols = {}
    stepsec = pd.Timedelta(step).total_seconds()
    for name, s in series.items():
        idx = pd.to_datetime(s.index.to_numpy(dtype=float), unit="s", utc=True)
        r = pd.Series(s.to_numpy(dtype=float), index=idx).resample(step).mean().reindex(grid)
        lim = int(math.ceil(intervals[name] / stepsec)) - 1
        if lim > 0:
            r = r.ffill(limit=lim)
        if name in spans:
            # runs that found nothing are 0, but only while the check was running
            a, b = (pd.to_datetime(v, unit="s", utc=True) for v in spans[name])
            inside = (grid + step > a) & (grid <= b)
            r[inside & r.isna().to_numpy()] = 0.0
            EXACT.add(name)
        cols[name] = r
    m = pd.DataFrame(cols, index=grid)
    return m.loc[:, m.notna().any()], intervals


CACHE_VERSION = "3"


def load_day(logdir, cluster, start, end, step, pad, cache):
    """load_matrix in a fresh process (or from the cache): (matrix, intervals, sparse names)."""
    key = None
    if cache:
        src = inspect_source()
        key = hashlib.sha1(repr((CACHE_VERSION, src, os.path.abspath(logdir), cluster, start, end, step,
                                 pad)).encode()).hexdigest()[:20]
        path = os.path.join(cache, "%s-%s.pkl" % (cluster, key))
        if os.path.exists(path):
            try:
                return pd.read_pickle(path)
            except Exception:
                pass
    SPARSE.clear()
    m, intervals = load_matrix(Logs(logdir, cluster), start, end, pd.Timedelta(step), pad)
    result = (m, intervals, set(SPARSE))
    if key:
        os.makedirs(cache, exist_ok=True)
        tmp = path + ".tmp%d" % os.getpid()
        pd.to_pickle(result, tmp)
        os.replace(tmp, path)
    return result


_SRC = None


def inspect_source():
    """Changes to the metric code invalidate the cache."""
    global _SRC
    if _SRC is None:
        with open(os.path.abspath(__file__), "rb") as f:
            _SRC = hashlib.sha1(f.read()).hexdigest()
    return _SRC


def fill_sparse(m):
    """Checks such as lock_tree print no rows when nothing waits: while the target
    was monitored, a missing value of theirs is 0. (_daemon/runs says so exactly;
    without it, this is the best guess.)"""
    m = m.copy()
    alive = {"db": m["instance.clients"].notna() if "instance.clients" in m else None,
             "os": m["loadavg.load1"].notna() if "loadavg.load1" in m else None}
    for c in m.columns:
        if c in SPARSE and c not in EXACT:
            a = alive["os" if family(c) in OS_FAMILIES else "db"]
            if a is not None:
                m.loc[a & m[c].isna(), c] = 0.0
    return m


# --------------------------------------------------------------------------
# Scoring
# --------------------------------------------------------------------------
def resolution(a):
    """Smallest non-zero step between values: the noise floor of count-like metrics."""
    v = np.unique(a[~np.isnan(a)])
    if len(v) < 2:
        return 0.0
    return float(np.min(np.diff(v)))


def magnitude_floor(a):
    """2% of the metric's usual size (99th percentile of |value|): a change smaller
    than that is not news however flat the metric was (%util 0.00 -> 0.01)."""
    import warnings
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        return 0.02 * np.nan_to_num(np.nanpercentile(np.abs(a), 99, axis=0))


def baseline_self(m, window):
    """Tonight against itself: rolling median over +-window/2, one robust spread per
    metric from the residuals."""
    med = m.rolling(window, center=True, min_periods=1).median()
    resid = (m - med).to_numpy()
    a = m.to_numpy()
    import warnings
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        ar = np.abs(resid)
        mad = 1.4826 * np.nanmedian(ar, axis=0)
        # mean deviation without the top 10%: an incident must not widen its own yardstick
        cut = np.nanpercentile(ar, 90, axis=0)
        mean_ad = 1.2533 * np.nanmean(np.where(ar <= cut[None, :], ar, np.nan), axis=0)
    res = np.array([resolution(a[:, i]) for i in range(a.shape[1])])
    floor = np.maximum.reduce([np.nan_to_num(mad), 0.5 * np.nan_to_num(mean_ad), res, magnitude_floor(a),
                               np.full(a.shape[1], 1e-9)])
    scale = np.maximum(floor[None, :], 0.05 * np.abs(np.nan_to_num(med.to_numpy())))
    nonzero = pd.Series((np.nan_to_num(a) != 0).mean(axis=0), index=m.columns)
    return med, pd.DataFrame(scale, index=m.index, columns=m.columns), nonzero


def baseline_history(m, days, pool, block=64):
    """Per metric and time of day: median over earlier days (each smoothed over
    +-pool), scale from within-day and between-day spread, and the envelope: the
    median over days of each day's max / min within +-pool. A value inside the
    envelope is something most earlier nights also reached at this time.
    Every step is per metric: done in blocks of metrics, to keep memory low."""
    if len(m.columns) <= block:
        return _baseline_history(m, days, pool)
    parts = [_baseline_history(m[cols], [d[cols] for d in days], pool)
             for cols in (m.columns[i:i + block] for i in range(0, len(m.columns), block))]
    cat = lambda xs: pd.concat(xs, axis=1)
    return (cat([p[0] for p in parts]), cat([p[1] for p in parts]), pd.concat([p[2] for p in parts]),
            (cat([p[3][0] for p in parts]), cat([p[3][1] for p in parts])))


def _baseline_history(m, days, pool):
    meds, mads, nz, his, los = [], [], [], [], []
    for h in days:
        roll = h.rolling(2 * pool + 1, center=True, min_periods=1)
        md = roll.median()
        meds.append(md)
        his.append(roll.max().to_numpy())
        los.append(roll.min().to_numpy())
        mads.append((h - md).abs().rolling(2 * pool + 1, center=True, min_periods=1).median() * 1.4826)
        nz.append((h.fillna(0) != 0).mean())
    stack = np.stack([d.to_numpy() for d in meds])
    with np.errstate(all="ignore"):
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            med = np.nanmedian(stack, axis=0)
            between = 1.4826 * np.nanmedian(np.abs(stack - med), axis=0)
            within = np.nanmedian(np.stack([d.to_numpy() for d in mads]), axis=0)
            upper = np.nanmedian(np.stack(his), axis=0)
            lower = np.nanmedian(np.stack(los), axis=0)
    scale = np.sqrt(np.nan_to_num(between) ** 2 + np.nan_to_num(within) ** 2)
    allh = np.concatenate([d.to_numpy() for d in days])
    res = np.array([resolution(allh[:, i]) for i in range(allh.shape[1])])
    floor = np.maximum.reduce([res, magnitude_floor(allh), np.full(allh.shape[1], 1e-9)])
    scale = np.maximum(np.maximum(scale, 0.05 * np.abs(np.nan_to_num(med))), floor[None, :])
    have = np.sum(~np.isnan(stack), axis=0)        # days that had this metric at this time
    med[have < 2] = np.nan
    upper[have < 2] = np.nan
    lower[have < 2] = np.nan
    frame = lambda a: pd.DataFrame(a, index=m.index, columns=m.columns)
    return (frame(med), frame(scale), pd.concat(nz, axis=1).mean(axis=1).reindex(m.columns),
            (frame(lower), frame(upper)))



# --------------------------------------------------------------------------
# What is a real change? Per metric kind, the smallest difference from the
# baseline that matters in practice. A score only counts as unusual when the
# value is also this far from the baseline: an xid age of 66 against 0, or a
# read latency of 0.9 ms against 0.2 ms at one read per second, is not news.
# (first match wins; units as the metric is stored)
# --------------------------------------------------------------------------
MIN_CHANGE = [
    (r"(^|\.)(max_)?(xid|xmin|catalog|mxid)_age$", 1e6),
    (r"^iostat\[.*\]\.[rw]_await$", 2.0),                 # ms
    (r"^iostat\[.*\]\.%util$", 10.0),
    (r"^iostat\[.*\]\.aqu-sz$", 1.0),
    (r"^iostat\[.*\]\.[rw]kB/s$", 1024.0),                # 1 MB/s
    (r"^iostat\[.*\]\.[rw]/s$", 50.0),
    (r"^ash\.max_", 60.0),
    (r"^ash\.", 1.0),
    (r"^instance\.(oldest|longest)_", 60.0),
    (r"^instance\.lsn_bytes/s$", 1e6),
    (r"^instance\.next_xid/s$", 100.0),
    (r"^instance\.", 2.0),
    (r"bytes/s$", 1e6),
    (r"^wal\.wal_records/s$", 500.0),
    (r"^wal\.wal_fpi/s$", 100.0),
    (r"_time/s$", 100.0),                                 # ms per second
    (r"^wal\.wal_buffers_full/s$", 1.0),
    (r"^wal\.", 10.0),
    (r"^io\[.*\]\.hits/s$", 1000.0),
    (r"^io\[.*\]\.fsyncs/s$", 10.0),
    (r"^io\[.*\]\.\w+/s$", 100.0),                        # 100 buffers/s = 0.8 MB/s
    (r"^checkpointer\.(buffers_\w+|maxwritten_clean)/s$", 100.0),
    (r"^database_stats\[.*\]\.(tup_returned|tup_fetched|blks_hit)/s$", 10000.0),
    (r"^database_stats\[.*\]\.(tup_\w+|blks_read)/s$", 100.0),
    (r"^database_stats\[.*\]\.(xact_commit|xact_rollback)/s$", 10.0),
    (r"^database_stats\[.*\]\.(sessions|sessions_\w+)/s$", 1.0),
    (r"^database_stats\[.*\]\.numbackends$", 5.0),
    (r"^lock_totals\.(total|not_fastpath)$", 1000.0),
    (r"^lock_totals\.access_exclusive$", 5.0),
    (r"^lock_totals\.", 1.0),
    (r"^lock_tree\.max_waiting_s$", 5.0),
    (r"^lock_tree\.", 1.0),
    (r"^vmstat_counters\.(pswpin|pswpout|pgmajfault)/s$", 10.0),
    (r"^vmstat_counters\.(compact_\w+|allocstall_\w+|oom_kill|thp_\w+)/s$", 1.0),
    (r"^vmstat_counters\.workingset_refault_\w+/s$", 1000.0),
    (r"^vmstat_counters\.(nr_dirty|nr_writeback)$", 25600.0),   # pages: 100 MB
    (r"^vmstat_counters\.numa_\w+/s$", 10000.0),
    (r"^vmstat_counters\.", 10000.0),
    (r"^vmstat\.(si|so)$", 100.0),
    (r"^vmstat\.(r|b)$", 4.0),
    (r"^vmstat\.(bi|bo)$", 10000.0),
    (r"^vmstat\.(in|cs)$", 20000.0),
    (r"^vmstat\.", 5.0),
    (r"^cpu\..*_pct$", 5.0),
    (r"^cpu\.procs_", 4.0),
    (r"^cpu\.processes/s$", 50.0),
    (r"^cpu\.", 20000.0),
    (r"^mem\.", 102400.0),                                # kB: 100 MB
    (r"^mem_private\.", 1048576.0),                       # kB: 1 GB
    (r"^psi\[.*\]\.avg10$", 5.0),
    (r"^psi\[.*\]\.total/s$", 50000.0),                   # us/s: 5% of the time
    (r"^tcp\.Tcp\.(InSegs|OutSegs)/s$", 1000.0),
    (r"^tcp\.Tcp\.CurrEstab$", 50.0),
    (r"^tcp\.", 5.0),
    (r"^netdev\[.*\]\.(rx|tx)_packets/s$", 1000.0),
    (r"^netdev\[.*\]\.", 1.0),
    (r"^sockets\.", 100.0),
    (r"^loadavg\.", 4.0),
    (r"^slots\[.*\]\.safe_wal_size$", 1e9),
    (r"^slots\[.*\]\.\w+_bytes$", 1e8),
    (r"^replication\[.*\]\.\w+_bytes$", 1e7),
    (r"^replication\[.*\]\.\w+_lag$", 1.0),
    (r"^temp_files\.bytes$", 1e8),
    (r"^df\[.*\]\.Used$", 1048576.0),                     # kB: 1 GB
    (r"^df\[.*\]\.Capacity$", 2.0),
    (r"^numa\[.*\]\.\w+_kb$", 1048576.0),
    (r"^numa\[.*\]\.", 10000.0),
    (r"^slru\[.*\]\.", 100.0),
    (r"^slot_stats\[.*\]\.\w+_bytes/s$", 1e7),
    (r"^(conn_count|pg_processes)\[", 5.0),
    (r"^wal_files\.bytes$", 1e9),
    (r"^wal_files\.", 10.0),
    (r"^(dstate|subxact|vacuum_progress|progress|temp_files)", 1.0),
]
_MIN_RE = [(re.compile(p), v) for p, v in MIN_CHANGE]


def min_change(metric):
    for rx, v in _MIN_RE:
        if rx.search(metric):
            return v
    return 0.0


def unit(metric):
    """Display unit of a metric, from its name."""
    if re.search(r"_await$", metric) or re.search(r"_time/s$", metric):
        return "ms" if metric.endswith("await") else "ms/s"
    if re.search(r"kB/s$", metric):
        return "kB/s"
    if re.search(r"bytes/s$", metric):
        return "B/s"
    if re.search(r"(%util|_pct|Capacity)$", metric) or re.search(r"^psi\[.*avg10$", metric) or \
            re.search(r"^vmstat\.(us|sy|wa|st|id)$", metric):
        return "%"
    if re.search(r"(_s|_lag)$", metric):
        return "s"
    if re.search(r"^(mem|mem_private)\.|_kb$|^df\[.*Used$", metric):
        return "kB"
    if re.search(r"_bytes$|^(temp_files|wal_files)\.bytes$|safe_wal_size$", metric):
        return "B"
    if metric.endswith("/s"):
        return "/s"
    return ""


def score(m, med, scale, nonzero, zthr, envelope=None):
    z = (m - med) / scale
    cap = zthr - 1
    # metrics that are almost always 0 (deadlocks, errors, spills, oom): any non-zero is news
    rare = nonzero[nonzero <= 0.05].index
    for c in rare:
        hit = (m[c].fillna(0) != 0) & (z[c].abs() < zthr)
        z.loc[hit, c] = zthr
    if envelope is not None:
        # history: within what most earlier nights reached at this time is never unusual
        lower, upper = envelope
        inside = (m <= upper) & (m >= lower)
        z = z.where(~inside, z.clip(-cap, cap))
    # too small a change to matter, whatever the spread
    floors = pd.Series({c: min_change(c) for c in m.columns})
    small = (m - med).abs().lt(floors, axis=1)
    z = z.where(~small, z.clip(-cap, cap))
    return z.clip(-50, 50)


def combine(z_hist, z_self):
    """Unusual against earlier nights AND against tonight's own surroundings: the
    smaller of the two, when they agree in direction. A shift that lasted all night
    is drift (see drift()), not an incident."""
    a, b = z_hist.to_numpy(), z_self.to_numpy()
    same = np.sign(a) == np.sign(b)
    out = np.where(same, np.sign(a) * np.minimum(np.abs(a), np.abs(b)), 0.0)
    out = np.where(np.isnan(a), b, out)          # metric unknown to history: tonight only
    return pd.DataFrame(out, index=z_hist.index, columns=z_hist.columns)


def calibrate(days, pool, local, zthr, q=99.5):
    """How unusual is each metric on a normal night? Score every earlier day against
    the others the same way tonight is scored, and return per metric the factor that
    brings its q-th percentile score down to zthr (never below 1). Bursty metrics
    (checkpoint fsyncs, page faults, retransmits) get discounted, steady ones not."""
    if len(days) < 3:
        return None, []
    peaks, zcs = [], []
    for j, d in enumerate(days):
        others = days[:j] + days[j + 1:]
        med, scale, nz, env = baseline_history(d, others, pool)
        zh = score(d, med, scale, nz, zthr, env).where(med.notna())
        smed, sscale, snz = baseline_self(d, local)
        zc = combine(zh, score(d, smed, sscale, snz, zthr))
        peaks.append(zc.abs().where(d.notna()).to_numpy())
        zcs.append(zc)
    import warnings
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        p = np.nanpercentile(np.concatenate(peaks), q, axis=0)
    factor = pd.Series(np.maximum(1.0, np.nan_to_num(p, nan=0.0) / zthr), index=days[0].columns)
    return factor, [zc / factor for zc in zcs]


def incident_score(z, s, e, zthr):
    """How broad and how strong, not how long: per area the three most unusual
    metrics, each counted 1 (just unusual) to 3 (3x the threshold or more)."""
    peak = z.loc[s:e].abs().max()
    peak = peak[peak >= zthr]
    if peak.empty:
        return 0.0
    w = (peak / zthr).clip(upper=3)
    return float(w.groupby(areas_of(w.index)).apply(lambda x: x.nlargest(3).sum()).sum())


def drift(z_hist, m, med, zthr, n=20):
    """Metrics that sat beyond earlier nights for much of the window."""
    a = z_hist.to_numpy()
    rows = []
    for i, c in enumerate(z_hist.columns):
        col = a[:, i]
        ok = ~np.isnan(col)
        if ok.sum() < 10:
            continue
        up, down = np.mean(col[ok] >= zthr), np.mean(col[ok] <= -zthr)
        share, sign = (up, 1) if up >= down else (down, -1)
        if share < 0.3:
            continue
        hit = (col * sign >= zthr)
        best, cur, best_end = 0, 0, 0
        for j, h in enumerate(hit):
            cur = cur + 1 if h else 0
            if cur > best:
                best, best_end = cur, j
        tonight, base = float(np.nanmedian(m[c].to_numpy())), float(np.nanmedian(med[c].to_numpy()))
        rows.append({"metric": c, "area": area(c), "unit": unit(c), "direction": "higher" if sign > 0 else "lower",
                     "share": share, "tonight": tonight, "baseline": base,
                     "ratio": tonight / base if base else None,
                     "longest_from": z_hist.index[best_end - best + 1], "longest_to": z_hist.index[best_end],
                     "median_z": float(np.nanmedian(np.abs(col[hit])))})
    rows.sort(key=lambda r: -(r["share"] * min(r["median_z"], 20)))
    out, fam = [], {}
    for r in rows:                                # at most 3 per area
        f = r["area"]
        if fam.get(f, 0) < 3:
            fam[f] = fam.get(f, 0) + 1
            out.append(r)
    return out[:n]


def find_incidents(z, zthr, zstrong, min_areas, gap):
    """Moments where min_areas different areas (disk, checkpointer, sessions ...: see
    AREAS) were unusual at once, or one fewer when one metric was extreme, or two
    metrics of one area were extreme. Metrics of one area move together (a checkpoint
    is write_time, sync_time and fsyncs): counted once."""
    a = z.abs()
    fam = areas_of(z.columns)
    areas = (a >= zthr).T.groupby(fam).any().T.sum(axis=1)
    strong_in_one = (a >= zstrong).T.groupby(fam).sum().T.max(axis=1)     # e.g. waiting_lock and waiting_lwlock
    flagged = (areas >= min_areas) | ((areas >= max(1, min_areas - 1)) & (a.max(axis=1) >= zstrong)) \
        | (strong_in_one >= 2)
    times = list(z.index[flagged.to_numpy()])
    incidents = []
    for t in times:
        if incidents and t - incidents[-1][1] <= gap:
            incidents[-1][1] = t
        else:
            incidents.append([t, t])
    return incidents


def family(metric):
    """The check a metric comes from."""
    return re.split(r"[.\[]", metric, 1)[0]


# One physical event must count once. A burst of writes shows in iostat, vmstat (bo),
# the kernel counters (pgpgout) and the D state processes; a checkpoint in checkpointer
# and in pg_stat_io's checkpointer rows. An area is what an incident's breadth is
# counted in: the checks that see the same thing from different sides are one area.
# Database and operating system stay apart: both moving is two witnesses, not one.
# (first match wins; a metric that matches nothing is the area of its own check)
AREAS = [
    (r"^(iostat\[|dstate\.|psi\[io,|vmstat\.(bi|bo|wa|b)$|vmstat_counters\.pgpg(in|out)/s$"
     r"|cpu\.(iowait_pct|procs_blocked)$)", "disk"),
    (r"^(cpu\.|loadavg\.|psi\[cpu,|vmstat\.(r|us|sy|st|in|cs)$)", "cpu"),
    (r"^(mem\.|mem_private\.|numa\[|psi\[memory,|vmstat\.(si|so)$|vmstat_counters\.)", "memory"),
    (r"^(netdev\[|tcp\.|sockets\.)", "network"),
    (r"^(checkpointer\.|io\[(checkpointer|background writer),)", "checkpointer"),
    (r"^(wal\.|instance\.lsn_bytes/s$)", "wal"),
    (r"^(lock_totals\.|lock_tree\.|instance\.waiting_lock$|ash\.wait\[Lock\]$|ash\.event\[Lock:)", "locks"),
    (r"^(instance\.|ash\.|conn_count\[|pg_processes\[)", "sessions"),
    (r"^(slots\[|slot_stats\[|replication\[)", "replication"),
    (r"^(vacuum_progress\.|progress\[)", "maintenance"),
]
_AREA_RE = [(re.compile(p), a) for p, a in AREAS]
_area = {}


def area(metric):
    if metric not in _area:
        _area[metric] = next((a for rx, a in _AREA_RE if rx.search(metric)), family(metric))
    return _area[metric]


def areas_of(columns):
    return pd.Series([area(c) for c in columns], index=columns)


KEYED_RE = re.compile(r"^(\w+)\[(.*)\]\.(.+)$")


def same_signal(m, a, b, s, e, around=30):
    """The same measurement seen twice: one column of two keys of a check (wkB/s of
    dm-0 and of the disk under it) that moved together and reached the same value."""
    ka, kb = KEYED_RE.match(a), KEYED_RE.match(b)
    if not ka or not kb or ka.group(1, 3) != kb.group(1, 3):
        return False
    i, j = m.index.get_loc(s), m.index.get_loc(e)
    w = m.iloc[max(0, i - around):j + around + 1]
    x, y = w[a], w[b]
    hi = max(x.abs().max(), y.abs().max())
    if not hi or pd.isna(hi) or (x - y).abs().max() > 0.1 * hi:
        return False
    r = x.corr(y)
    return bool(r > 0.98)


def top_metrics(z, m, med, s, e, zthr, n=15, per_family=3):
    """The unusual metrics of an incident, strongest first, at most per_family per area.
    The same measurement on a second device (see same_signal) is not listed again: it
    is named in 'also' of the first."""
    w = z.loc[s:e]
    peak = w.abs().max()
    peak = peak[peak >= zthr].sort_values(ascending=False)
    out, fam = [], {}
    for c in peak.index:
        f = area(c)
        twin = next((o for o in out if o["area"] == f and same_signal(m, o["metric"], c, s, e)), None)
        if twin is not None:
            twin.setdefault("also", []).append(c)
            continue
        if fam.get(f, 0) >= per_family:
            continue
        fam[f] = fam.get(f, 0) + 1
        # the moment of the highest score; on a tie (scores are capped) the biggest change
        az = w[c].abs()
        cand = az[az >= az.max() - 1e-9].index
        t = (m.loc[cand, c] - med.loc[cand, c]).abs().idxmax() if len(cand) > 1 else cand[0]
        out.append({"metric": c, "area": f, "unit": unit(c), "z": round(float(z.at[t, c]), 1), "at": t,
                    "value": float(m.at[t, c]),
                    "baseline": float(med.at[t, c]) if not pd.isna(med.at[t, c]) else None})
        if len(out) >= n:
            break
    return out


# --------------------------------------------------------------------------
# Is it new? Each incident against the incidents of the earlier days
# --------------------------------------------------------------------------
AS_BIG = 0.8        # an earlier incident is "as big" from this share of the score
SAME_TIME = 0.5     # ... and at the same time of day from this share: the daily job


def describe(z, s, e, zthr):
    """An incident as the comparison needs it: when, how big, which areas."""
    peak = z.loc[s:e].abs().max()
    return {"start": s, "end": e, "score": incident_score(z, s, e, zthr),
            "areas": sorted(set(area(c) for c in peak[peak >= zthr].index))}


def same_kind(a, b):
    """At least half of the areas of both are shared."""
    a, b = set(a), set(b)
    return bool(a and b) and len(a & b) >= 0.5 * len(a | b)


def compare(x, earlier, near):
    """x against the incidents of each earlier day (on today's grid: the same time of
    day is the same index). Counts of days:
      nights      had this kind of incident: about as big at any time, or at least
                  half as big at the same time of day (+-near). 0 = not seen before
      same_time   ... the second of those: it comes back at this time
      other_kind  had an incident as big, but of another kind (other areas)"""
    out = {"nights": 0, "same_time": 0, "other_kind": 0}
    for day in earlier:
        kind = [y for y in day if same_kind(x["areas"], y["areas"])]
        at = any(y["score"] >= SAME_TIME * x["score"] and y["start"] <= x["end"] + near
                 and y["end"] >= x["start"] - near for y in kind)
        big = any(y["score"] >= AS_BIG * x["score"] for y in kind)
        out["same_time"] += at
        out["nights"] += at or big
        out["other_kind"] += not (at or big) and any(y["score"] >= AS_BIG * x["score"] for y in day)
    return out


def hourly(found, start, end, step):
    """Incidents that come at the same minute of the hour (+-1 step): a job from cron.
    A pattern needs 3 of them, in at least 40% of the hours of the window. Returns
    [{"minute", "count", "hours", "members": [incidents]}], the biggest pattern first;
    an incident belongs to one pattern."""
    hours = (end - start).total_seconds() / 3600
    need = max(3, int(math.ceil(0.4 * hours)))
    tol = max(60.0, step.total_seconds())
    left = [(x, (x["start"].timestamp() + (TZ.utcoffset(None).total_seconds() if TZ else 0)) % 3600)
            for x in found]
    out = []
    while len(left) >= need:
        best = []
        for _, p in left:
            got = [(x, q) for x, q in left if min(abs(q - p), 3600 - abs(q - p)) <= tol]
            if len(got) > len(best):
                best = got
        if len({int(x["start"].timestamp() // 3600) for x, _ in best}) < need:
            break
        ph = sorted(q for _, q in best)[len(best) // 2]              # the median minute
        best_ids = {id(x) for x, _ in best}
        left = [(x, q) for x, q in left if id(x) not in best_ids]
        out.append({"minute": int(round(ph / 60)) % 60, "count": len(best), "hours": int(round(hours)),
                    "members": sorted((x for x, _ in best), key=lambda x: x["start"])})
    return out


# --------------------------------------------------------------------------
# Context: what was running
# --------------------------------------------------------------------------
def window(df, s, e):
    if df.empty:
        return df
    return df[(df["_t"] >= s) & (df["_t"] <= e)]


def sample_interval(df, default):
    if df.empty:
        return default
    t = np.sort(df.groupby("_g")["_t"].min().to_numpy())
    return float(np.median(np.diff(t))) if len(t) > 2 else default


def ctx_ash(ash, s, e, interval):
    """Busy sessions by user, wait and query_id. avg_sessions = sum of n / samples;
    approx_s = sum of n x the sampling interval (session-seconds)."""
    w = window(ash, s, e)
    if w.empty:
        return []
    runs = max(w["_g"].nunique(), 1)
    w = w.assign(_n=num(w["n"]))
    st = w["state"].fillna("")
    w = w[~st.str.startswith("idle") & (w["wait_event_type"].fillna("") != "Client")]
    g = w.assign(_wait=(w["wait_event_type"].fillna("CPU") + ":" + w["wait_event"].fillna("")).str.rstrip(":"),
                 _q=w["query_id"].fillna("-"), _u=w["usename"].fillna("-")) \
        .groupby(["backend_type", "_u", "_wait", "_q"])["_n"].sum()
    g = g.sort_values(ascending=False).head(12)
    return [{"backend_type": k[0], "user": k[1], "wait": k[2], "query_id": k[3],
             "avg_sessions": round(v / runs, 2), "approx_s": int(round(v * interval))} for k, v in g.items()]


PGSS_KEY = ["userid", "dbid", "queryid", "toplevel"]
PGSS_VALS = ["calls", "total_exec_ms", "rows", "shared_blks_read", "temp_blks_written", "wal_bytes"]


def pg_ts(v):
    """epoch of a PostgreSQL timestamptz text ('2026-11-30 02:46:59.15-08'), or None."""
    if not isinstance(v, str) or not v:
        return None
    try:
        return pd.Timestamp(v).timestamp()
    except ValueError:
        return None


def ctx_pgss(pgss, s, e, texts, n=10):
    """Per statement: counter differences between the last snapshot at or before s and
    the last at or before e. Execution time is added when a call ends: a long call
    counts in full in the window it ended in."""
    if pgss.empty:
        return []
    p = pgss[pgss["_t"] <= e]
    if p.empty:
        return []
    for c in PGSS_VALS:
        p = p.assign(**{c: num(p[c])}) if c in p else p
    p = p.sort_values("_t")
    vals = [c for c in PGSS_VALS if c in p]
    end = p.groupby(PGSS_KEY).tail(1).set_index(PGSS_KEY)
    end = end[end["_t"] > s]                      # seen again inside the window
    before = p[p["_t"] <= s].groupby(PGSS_KEY).tail(1).set_index(PGSS_KEY)[vals]
    d = end[vals] - before.reindex(end.index)
    # not in the list before s: counted from 0 if the entry is new, else unknown
    new = d["total_exec_ms"].isna()
    if new.any():
        since = end.loc[new, "stats_since"].map(pg_ts)
        fresh = since.notna() & (since.astype(float) >= s - 60)
        d.loc[fresh[fresh].index, vals] = end.loc[fresh[fresh].index, vals]
    d = d[d["total_exec_ms"] > 0].sort_values("total_exec_ms", ascending=False).head(n)
    rows = []
    for k, r in d.iterrows():
        row = {c: float(r[c]) for c in vals}
        row["queryid"] = k[2]
        row["query"] = texts.get(k[2], "")
        rows.append(row)
    return rows


def ctx_running(fa, s, e, since, n=10):
    """Statements seen running in full_activity, grouped by user, application and
    text. 'new' = pg_stat_statements created its entry (stats_since) during the
    window: first-time or ad hoc SQL, often the cause. (Not 'missing from the
    snapshots': pgss_top only keeps the top statements.)"""
    w = window(fa, s, e)
    if w.empty:
        return []
    w = w[(w["backend_type"] == "client backend") & w["state"].fillna("").ne("idle")]
    if w.empty:
        return []
    w = w.assign(_q=w["query"].fillna("").str.replace(r"\s+", " ", regex=True).str.strip().str.slice(0, 400),
                 _age=num(w["q_age"]), _u=w["usename"].fillna(""), _a=w["application_name"].fillna(""))
    rows = []
    for (u, a, q), g in w.groupby(["_u", "_a", "_q"]):
        qid = g["query_id"].dropna()
        qid = qid.iloc[-1] if len(qid) else None
        rows.append({"user": u, "app": a, "query": q, "query_id": qid or "",
                     "new": bool(qid) and since.get(qid) is not None and since[qid] >= s - 60,
                     "sessions": int(g["pid"].nunique()), "samples": int(g["_g"].nunique()),
                     "longest_s": float(g["_age"].max()) if g["_age"].notna().any() else None,
                     "first": float(g["_t"].min()), "last": float(g["_t"].max()),
                     "states": ", ".join(sorted(g["state"].dropna().unique()))})
    new = sorted([r for r in rows if r["new"]], key=lambda r: -r["samples"])[:5]
    rest = sorted([r for r in rows if not r["new"]], key=lambda r: -r["samples"])
    return new + rest[:max(0, n - len(new))]


def ctx_lock_tree(lt, s, e):
    w = window(lt, s, e)
    if w.empty:
        return []
    w = w.assign(_w=num(w["waiting_s"]), _root=w["root_pids"].fillna("").str.extract(r"\{?(\d+)")[0])
    # a blocker without a query, user or state is NULL in the log (a prepared transaction,
    # a session that never ran a statement, one we may not see): NaN here, not text
    keys = ["_root", "root_user", "root_state", "root_query"]
    w = w.assign(**{k: (w[k] if k in w else pd.Series("", index=w.index)).fillna("").astype(str) for k in keys})
    g = w.groupby(keys).agg(
        waiters=("pid", "nunique"), max_wait_s=("_w", "max"), lock=("lock_type", "first"))
    g = g.sort_values("waiters", ascending=False).head(8)
    return [{"root_pid": k[0], "root_user": k[1], "root_state": k[2], "root_query": k[3][:200],
             "waiters": int(v["waiters"]), "max_wait_s": float(v["max_wait_s"]), "lock": v["lock"]}
            for k, v in g.to_dict("index").items()]


def ctx_long(fa, s, e, n=8):
    """Longest open transactions seen in the window (full_activity); sessions of one
    application in the same state and of about the same age are one row."""
    w = window(fa, s, e)
    if w.empty:
        return []
    w = w.assign(_x=num(w["x_age"]))
    w = w[(w["backend_type"] == "client backend") & w["_x"].notna()]
    w = w.sort_values("_x", ascending=False).drop_duplicates("pid")
    w = w.assign(_b=(w["_x"] / 60).round(0), _wait=(w["wait_event_type"].fillna("") + ":" +
                                                    w["wait_event"].fillna("")).str.strip(":"),
                 _q=w["query"].fillna("").str.slice(0, 200).str.replace(r"\s+", " ", regex=True))
    g = w.groupby(["_b", "usename", "application_name", "state", "_wait", "_q"], dropna=False, sort=False)
    rows = []
    for k, sub in g:
        rows.append({"xact_min": round(sub["_x"].max() / 60, 1), "sessions": len(sub),
                     "pid": ",".join(sub["pid"].head(3)) + ("..." if len(sub) > 3 else ""),
                     "user": k[1], "app": k[2] if isinstance(k[2], str) else "", "state": k[3], "wait": k[4],
                     "query": k[5].strip()})
    rows.sort(key=lambda r: -r["xact_min"])
    return rows[:n]


TABLE_VALS = ["seq_scan", "seq_tup_read", "idx_scan", "n_tup_ins", "n_tup_upd", "n_tup_del", "n_dead_tup",
              "autovacuum_count", "autoanalyze_count"]


def ctx_tables(ts_, s, e, n=8):
    """Table counters: difference between the last sample at or before s and the last
    at or before e. Two lists: most rows written, most rows read by sequential scans."""
    if ts_.empty:
        return {"written": [], "seqread": []}
    p = ts_[ts_["_t"] <= e].sort_values("_t")
    if p.empty:
        return {"written": [], "seqread": []}
    for c in TABLE_VALS:
        p = p.assign(**{c: num(p[c])})
    last = p.groupby("relname").tail(1).set_index("relname")
    first = p[p["_t"] <= s].groupby("relname").tail(1).set_index("relname")
    d = (last[TABLE_VALS] - first[TABLE_VALS].reindex(last.index)).dropna(how="all")
    if d.empty:
        return {"written": [], "seqread": []}
    d["rows_written"] = d["n_tup_ins"] + d["n_tup_upd"] + d["n_tup_del"]
    d = d.rename(columns={"n_dead_tup": "dead_tup_change"})
    d["dead_tup_now"] = last["n_dead_tup"].reindex(d.index)
    d["last_autovacuum"] = last["last_autovacuum"].reindex(d.index).fillna("never")

    def rows(frame):
        out = []
        for k, r in frame.iterrows():
            row = {"table": k}
            for c, v in r.items():
                row[c] = v if isinstance(v, str) else (None if pd.isna(v) else int(v))
            out.append(row)
        return out
    written = d[d["rows_written"] > 0].sort_values("rows_written", ascending=False).head(n)
    seqread = d[d["seq_tup_read"] > 0].sort_values("seq_tup_read", ascending=False).head(5)
    return {"written": rows(written), "seqread": rows(seqread)}


def ctx_rows(df, s, e, cols, dedupe=None, n=10):
    w = window(df, s, e)
    if w.empty:
        return []
    if dedupe:
        w = w.drop_duplicates(dedupe, keep="last")
    return w[[c for c in cols if c in w]].head(n).fillna("").to_dict("records")


def first_seen(logs, s0, e0):
    """{queryid: oldest stats_since} over the whole window: pg_stat_statements lists a
    statement when it ends, often after the incident it was part of. One pass, keeping
    each (queryid, stats_since) pair once."""
    seen = set()

    def first(r):
        k = (r.get("queryid"), r.get("stats_since"))
        if k in seen:
            return False
        seen.add(k)
        return True
    since = {}
    for check in ("pgss_all", "pgss_top"):
        df = logs.read("db", check, s0 - 3600, e0, keep=first, cols=("queryid", "stats_since"))
        if df.empty or "stats_since" not in df:
            continue
        for q, v in zip(df["queryid"], df["stats_since"].map(pg_ts)):
            if v is not None and (q not in since or v < since[q]):
                since[q] = v
    return since


def incident_context(logs, ss, ee, chronic, used, since):
    """What was running in [ss, ee]: each check read for this window only. pg_stat_statements
    and table_stats get an hour before ss, for a snapshot to take differences from."""
    rd = lambda check, a=ss, target="db", **kw: logs.read(target, check, a, ee + 1, **kw)   # [a, ee]: ee included
    fa = rd("full_activity")
    ash = rd("ash")
    ash_iv = sample_interval(ash, 5.0)
    pgss = pd.concat([rd("pgss_all", ss - 3600), rd("pgss_top", ss - 3600)], ignore_index=True)
    seen_text = {}
    if not fa.empty and "query_id" in fa:
        for q, t in zip(fa["query_id"], fa["query"]):
            if isinstance(q, str) and isinstance(t, str) and t and q not in seen_text:
                seen_text[q] = re.sub(r"\s+", " ", t).strip()
    dbst = rd("dbstate", keep=lambda r: (r.get("state") or "OK") != "OK" and r.get("check_id") not in chronic)
    errs = pd.concat([logs.errors("db", ss, ee + 1, used), logs.errors("os", ss, ee + 1, used)], ignore_index=True)
    return {
        "running": ctx_running(fa, ss, ee, since),
        "ash": ctx_ash(ash, ss, ee, ash_iv), "ash_interval": ash_iv,
        "pgss": ctx_pgss(pgss, ss, ee, {}), "locks": ctx_lock_tree(rd("lock_tree"), ss, ee),
        "long": ctx_long(fa, ss, ee), "tables": ctx_tables(rd("table_stats", ss - 3600), ss, ee),
        "vacuum": ctx_rows(rd("vacuum_progress"), ss, ee, ["pid", "relname", "phase", "wraparound", "wait_event"],
                           "pid"),
        "progress": ctx_rows(rd("progress"), ss, ee, ["what", "pid", "relid", "phase"], "pid"),
        "temp": ctx_rows(rd("temp_files"), ss, ee, ["pid", "usename", "application_name", "files", "bytes"], "pid"),
        "dstate": ctx_rows(rd("dstate", target="os"), ss, ee, ["STAT", "PID", "USER", "WCHAN", "COMMAND"], "PID"),
        "dbstate": ctx_rows(dbst, ss, ee, ["check_id", "description", "current_value", "state", "notes"],
                            ["check_id", "notes"]),
        "errors": ctx_rows(errs, ss, ee, ["target", "check", "message"], ["check", "message"]),
        "window": [iso(ss), iso(ee)], "_texts": seen_text}


# --------------------------------------------------------------------------
# Standing conditions: true for the whole window, so no score sees them
# --------------------------------------------------------------------------
def secs(v):
    """seconds of an interval text ('00:10:00.5', '1 day 02:00:00', '12.5'), 0 when empty"""
    try:
        return float(sx.numeric(v) or 0)
    except (TypeError, ValueError):
        return 0.0


def standing(logs, start, end, runs, cluster):
    """([{"severity": "warning"|"info", "title": ..., "detail": ...}], dba.state check ids that
    are not OK in most samples). Streams: only rows that matter are kept in memory."""
    notes = []
    recent = max(start, end - 6 * 3600)        # for the checks whose last value is what counts

    def add(sev, title, detail):
        notes.append({"severity": sev, "title": title, "detail": detail})

    def last(df):
        return df[df["_t"] == df["_t"].max()] if not df.empty else df

    def n_runs(check):
        if runs.empty:
            return None
        r = runs[(runs["target"] == cluster) & (runs["check"] == check) & (runs["status"] == "ok")]
        return int(r["_g"].nunique()) or None

    mem = last(logs.read("os", "mem", max(start, end - 3600), end))
    if not mem.empty and "SwapTotal" in mem:
        tot, free = num(mem["SwapTotal"]).iloc[0], num(mem["SwapFree"]).iloc[0]
        if tot and free / tot < 0.1:
            add("warning", "Swap is %.0f%% used" % (100 * (1 - free / tot)),
                "%.1f of %.1f GiB in use at the end of the window. Pages were pushed out under memory pressure at "
                "some point; mem_private shows who holds them." % ((tot - free) / 2 ** 20, tot / 2 ** 20))
    settings = logs.read("db", "settings", start - 3 * 3600, end)
    fmax = None
    if not settings.empty:
        st = settings.drop_duplicates("name", keep="last").set_index("name")["setting"]
        fmax = float(st["autovacuum_freeze_max_age"]) if "autovacuum_freeze_max_age" in st else None
        pend = settings.drop_duplicates("name", keep="last")
        pend = pend[pend["pending_restart"] == "t"]["name"].unique()
        if len(pend):
            add("info", "Settings waiting for a restart", ", ".join(pend))
    xid = last(logs.read("db", "xid_age", recent, end))
    if not xid.empty:
        x = xid.assign(_a=num(xid["xid_age"])).sort_values("_a", ascending=False).iloc[0]
        limit = fmax or 200000000
        if x["_a"] > limit:
            add("warning", "Transaction ID age above autovacuum_freeze_max_age",
                "Database %s: datfrozenxid age %.0fM, limit %.0fM. Anti-wraparound vacuums are due or not "
                "finishing; writes stop at about 2000M." % (x["datname"], x["_a"] / 1e6, limit / 1e6))
        elif x["_a"] > 1e9:
            add("info", "Transaction ID age past 1000M",
                "Database %s: datfrozenxid age %.0fM (writes stop at about 2000M)." % (x["datname"], x["_a"] / 1e6))
    fa = logs.read("db", "full_activity", start, end,
                   keep=lambda r: r.get("backend_type") == "client backend" and (
                       secs(r.get("x_age")) > 600 or ((r.get("state") or "").startswith("idle in transaction")
                                                      and secs(r.get("s_age")) > 600)),
                   cols=("pid", "x_age", "s_age", "state", "backend_type", "application_name", "usename"))
    if not fa.empty:
        cl = fa[fa["backend_type"] == "client backend"].assign(_x=num(fa["x_age"]), _s=num(fa["s_age"]))
        app = cl["application_name"].fillna("").replace("", "(no application_name)") + " / " + cl["usename"].fillna("")
        cl = cl.assign(_app=app)
        longx = cl[cl["_x"] > 600].sort_values("_x", ascending=False).drop_duplicates("pid")
        if len(longx):
            g = longx.groupby("_app")["_x"].agg(["count", "max"]).sort_values("max", ascending=False).head(5)
            add("warning" if longx["_x"].max() > 1800 else "info",
                "Transactions open for more than 10 minutes: %d session(s)" % len(longx),
                "Longest per application: " + "; ".join("%s: %d session(s), up to %.0f min" % (k, r["count"],
                                                                                              r["max"] / 60)
                                                        for k, r in g.iterrows())
                + ". An open transaction holds back vacuum for every table.")
        idle = cl[cl["state"].fillna("").str.startswith("idle in transaction") & (cl["_s"] > 600)]
        idle = idle.sort_values("_s", ascending=False).drop_duplicates("pid")
        if len(idle):
            g = idle.groupby("_app")["_s"].agg(["count", "max"]).sort_values("max", ascending=False).head(5)
            add("info", "Idle in transaction for more than 10 minutes without a statement: %d session(s)" % len(idle),
                "Per application: " + "; ".join("%s: %d session(s), up to %.0f min" % (k, r["count"],
                                                                                       r["max"] / 60)
                                                for k, r in g.iterrows()) + ".")
    sub = logs.read("db", "subxact", start, end, keep=lambda r: r.get("subxact_overflowed") == "t",
                    cols=("subxact_overflowed", "application_name"))
    if not sub.empty:
        ov = sub[sub["subxact_overflowed"] == "t"]
        if len(ov):
            apps = ov.groupby(ov["application_name"].fillna("?"))["_g"].nunique().sort_values(ascending=False).head(4)
            total = n_runs("subxact")
            share = (" in %d of %d samples" % (ov["_g"].nunique(), total)) if total else \
                (" in %d samples (no _daemon/runs: total unknown)" % ov["_g"].nunique())
            add("warning", "Subtransaction overflow" + share,
                "Sessions with 64+ subtransactions make snapshots slow for everybody. By application: %s."
                % ", ".join("%s (%d samples)" % kv for kv in apps.items()))
    slots = last(logs.read("db", "slots", recent, end))
    for _, r in slots.iterrows():
        rb = num(pd.Series([r.get("retained_bytes")])).iloc[0]
        if r.get("active") == "f":
            add("warning", "Replication slot %s is inactive" % r["slot_name"], "It retains %.1f GB of WAL." % (rb / 1e9))
        elif rb and rb > 1e9:
            add("info", "Replication slot %s retains %.1f GB of WAL" % (r["slot_name"], rb / 1e9), "")
    lt = logs.read("db", "lock_totals", start, end, cols=("n", "lock_slots", "fastpath", "locktype"))
    if not lt.empty:
        per = lt.assign(_n=num(lt["n"])).groupby("_g")["_n"].sum()
        slots_ = num(lt["lock_slots"]).max()
        if per.max() > 0.5 * slots_:
            add("warning", "Lock table more than half full",
                "Peak %d of %d slots (max_locks_per_transaction x connections)." % (per.max(), slots_))
        nf = lt[(lt["fastpath"] == "f") & (lt["locktype"] == "relation")]
        nfp = nf.assign(_n=num(nf["n"])).groupby("_g")["_n"].sum()
        if len(nfp) and nfp.median() > 5000:
            add("info", "Many relation locks outside the fast path",
                "Typically %d, peak %d: many partitions or indexes per transaction; lock manager contention risk."
                % (nfp.median(), nfp.max()))
    seq = last(logs.read("db", "sequence_exhaustion", start - 3 * 3600, end))
    if not seq.empty:
        for _, r in seq[num(seq["pct_used"]) > 50].iterrows():
            add("warning", "Sequence %s is %s%% used" % (r["sequencename"], r["pct_used"]), "")
    ds_runs = set()

    def not_ok(r):                              # counts every run, keeps only rows not OK
        g = r.get("_sysmon_group")
        ds_runs.add(g if isinstance(g, str) else repr(g))
        return (r.get("state") or "OK") != "OK"
    bad = logs.read("db", "dbstate", start, end, keep=not_ok)
    chronic = set()
    if not bad.empty:
        runs_ = len(ds_runs)
        for (cid, desc), g in bad.groupby(["check_id", "description"]):
            share = g["_g"].nunique() / runs_
            if share >= 0.5:
                chronic.add(cid)
                note = g["notes"].iloc[-1]
                add("warning", "dba.state check %s \"%s\" is %s" % (cid, desc, "/".join(g["state"].unique())),
                    "In %d of %d samples (%.0f%%); last value %s%s." % (g["_g"].nunique(), runs_, 100 * share,
                                                                       g["current_value"].iloc[-1],
                                                                       ", " + note if note else ""))
    am = logs.read("db", "alerts_missing", start, end)
    if not am.empty:
        add("info", "dba.alert_state checks that return nothing", ", ".join(am["description"].unique()))
    arch = logs.read("db", "archiver", start, end)
    if not arch.empty:
        f = num(arch["failed_count"])
        if f.max() > f.min():
            add("warning", "WAL archiving failed %d times" % (f.max() - f.min()),
                "Last failure: %s." % arch["last_failed_time"].iloc[-1])
    return notes, chronic


# --------------------------------------------------------------------------
# Formatting
# --------------------------------------------------------------------------
def fmt_t(t, with_date=False):
    if isinstance(t, (int, float)):
        t = pd.to_datetime(t, unit="s", utc=True)
    t = t.tz_convert(TZ) if TZ else t
    return t.strftime("%Y-%m-%d %H:%M:%S %z" if with_date else "%H:%M:%S")


def iso(t):
    if isinstance(t, (int, float)):
        t = pd.to_datetime(t, unit="s", utc=True)
    return (t.tz_convert(TZ) if TZ else t).isoformat()


def fmt_dur(td):
    s = int(pd.Timedelta(td).total_seconds())
    if s % 3600 == 0:
        return "%dh" % (s // 3600)
    if s >= 3600:
        return "%dh%02dmin" % (s // 3600, s % 3600 // 60)
    if s % 60 == 0:
        return "%dmin" % (s // 60)
    return "%ds" % s


def fmt_v(v, u=""):
    if v is None or (isinstance(v, float) and math.isnan(v)):
        return "-"
    if u in ("B", "B/s"):
        for k, f in (("GB", 1e9), ("MB", 1e6), ("kB", 1e3)):
            if abs(v) >= f:
                return "%.1f %s%s" % (v / f, k, "/s" if u == "B/s" else "")
        return "%.0f %s" % (v, u)
    if u in ("kB", "kB/s"):
        return fmt_v(v * 1024, "B" if u == "kB" else "B/s")
    a = abs(v)
    s = ("%.2fG" % (v / 1e9) if a >= 1e9 else "%.2fM" % (v / 1e6) if a >= 1e6 else "%.1fk" % (v / 1e3)
         if a >= 1e4 else "%.0f" % v if a >= 100 or v == int(v) else "%.1f" % v if a >= 10 else "%.2f" % v)
    return s + ({"ms": " ms", "ms/s": " ms/s", "%": "%", "s": " s", "/s": "/s"}.get(u, ""))


def md_table(rows, cols, headers=None):
    if not rows:
        return "_none_\n"
    headers = headers or cols
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(cols)]
    for r in rows:
        cells = []
        for c in cols:
            v = r.get(c, "")
            if isinstance(v, float):
                v = fmt_v(v)
            elif v is None:
                v = "-"
            cells.append(str(v).replace("|", "\\|").replace("\n", " "))
        out.append("| " + " | ".join(cells) + " |")
    return "\n".join(out) + "\n"


def newest_data(logs):
    """epoch and time zone offset ('-0800') of the newest instance record."""
    files = sx.find_files(logs.roots["db"], "instance", None, None)
    newest, offset = None, None
    for _, path in files[-2:]:
        for kind, epoch, ts, run, payload, fmt in sx.read_records([("instance", path)], None, None):
            if newest is None or epoch > newest:
                newest, offset = epoch, ts.split(" ")[-1]
    return newest, offset


def clean(x):
    """JSON-safe: NaN -> None, timestamps -> ISO strings, numpy -> python."""
    if isinstance(x, dict):
        return {k: clean(v) for k, v in x.items()}
    if isinstance(x, (list, tuple)):
        return [clean(v) for v in x]
    if isinstance(x, pd.Timestamp):
        return iso(x)
    if isinstance(x, (np.integer,)):
        return int(x)
    if isinstance(x, (np.floating, float)):
        return None if math.isnan(x) or math.isinf(x) else float(x)
    if isinstance(x, (np.bool_,)):
        return bool(x)
    return x


# --------------------------------------------------------------------------
# Analysis: everything the report says, as data
# --------------------------------------------------------------------------
def analyse(args, logs, start, end):
    step = pd.Timedelta(args.step)
    stepsec = step.total_seconds()
    pad = max(120.0, 2 * stepsec)

    m, intervals = load_matrix(logs, start, end, step, pad)
    if m.empty:
        sx.die("no data between %s and %s" % (fmt_t(start, True), fmt_t(end, True)))
    first, lastt = m.dropna(how="all").index[[0, -1]]
    m = fill_sparse(m.loc[first:lastt])

    # history: the same window on earlier days, moved onto today's grid. Read in
    # parallel; finished days come from the cache after their first use.
    days, day_names = [], []
    cache = None if args.no_cache else args.cache
    wanted = [k for k in range(1, args.history_days + 1)
              if sx.find_files(logs.roots["db"], "instance", start - k * 86400, end - k * 86400)]
    loaded = {}
    if wanted and args.jobs <= 1:
        # one day at a time, in this process: the least memory. load_day changes the
        # module's SPARSE and EXACT, as it would in a worker: keep today's.
        keep = set(SPARSE), set(EXACT)
        for k in wanted:
            loaded[k] = load_day(args.logdir, args.cluster, start - k * 86400, end - k * 86400, args.step, pad, cache)
        SPARSE.clear(); SPARSE.update(keep[0])
        EXACT.clear(); EXACT.update(keep[1])
    elif wanted:
        with concurrent.futures.ProcessPoolExecutor(max_workers=args.jobs) as pool:
            futs = {k: pool.submit(load_day, args.logdir, args.cluster, start - k * 86400, end - k * 86400,
                                   args.step, pad, cache) for k in wanted}
            loaded = {k: f.result() for k, f in futs.items()}
    for k in wanted:
        h, _, sparse = loaded[k]
        SPARSE.update(sparse)
        if h.dropna(how="all").shape[0] < 0.5 * len(m):
            continue
        h.index = h.index + pd.Timedelta(days=k)
        # named after the day its window ends (a 07:00 to 07:00 window is that morning's day)
        last_s = end - k * 86400 - 1
        day_names.append(pd.Timestamp(last_s, unit="s", tz="UTC").tz_convert(TZ).strftime("%a %b %d")
                         if TZ else pd.Timestamp(last_s, unit="s").strftime("%a %b %d"))
        days.append(fill_sparse(h.reindex(index=m.index, columns=m.columns)))
    local = max(3, int(pd.Timedelta(args.local) / step) | 1)
    smed, sscale, snz = baseline_self(m, local)
    z_self = score(m, smed, sscale, snz, args.z)
    drifted, night_max, earlier, calibrated = [], [], [], False
    if len(days) >= 2:
        kind = "history"
        pool = max(1, int(pd.Timedelta(args.pool) / step))
        med, scale, nonzero, (lower, upper) = baseline_history(m, days, pool)
        z_hist = score(m, med, scale, nonzero, args.z, (lower, upper))
        z_hist = z_hist.where(med.notna())
        drifted = drift(z_hist, m, med, args.z)
        z = combine(z_hist, z_self)
        factor, day_z = calibrate(days, pool, local, args.z)
        if factor is not None:
            z = z / factor
            calibrated = True
            # the incidents of each earlier day, found and scored the same way
            for dz in day_z:
                earlier.append([describe(dz, a, b, args.z)
                                for a, b in find_incidents(dz, args.z, args.z_strong, args.min_areas, 2 * step)])
                night_max.append(max((y["score"] for y in earlier[-1]), default=0.0))
        missing = med.isna()
        band_lo = lower.where(~missing, smed - args.z * sscale)
        band_hi = upper.where(~missing, smed + args.z * sscale)
        med = med.where(~missing, smed)
    else:
        kind = "self"
        med, z = smed, z_self
        band_lo, band_hi = smed - args.z * sscale, smed + args.z * sscale

    # ---- incidents
    found = []
    fam = areas_of(z.columns)
    near = max(2 * pd.Timedelta(args.pool), pd.Timedelta(minutes=15))
    for s, e in find_incidents(z, args.z, args.z_strong, args.min_areas, 2 * step):
        unusual = z.loc[s:e].abs() >= args.z
        x = describe(z, s, e, args.z)
        x.update({"metrics": top_metrics(z, m, med, s, e, args.z),
                  "peak_metrics": int(unusual.sum(axis=1).max()),
                  "peak_areas": int(unusual.T.groupby(fam).any().T.sum(axis=1).max())})
        x.update(compare(x, earlier, near) if night_max else {"nights": None})
        found.append(x)
    # the same minute of every hour: said once, not once per hour
    recurring = []
    for k, pat in enumerate(hourly(found, m.index[0], m.index[-1] + step, step)):
        for x in pat["members"]:
            x["hourly"] = {"pattern": k, "minute": pat["minute"], "count": pat["count"]}
        recurring.append(pat)
    minor = [x for x in found if x["score"] < args.min_score]
    found = [x for x in found if x["score"] >= args.min_score]
    found.sort(key=lambda i: -i["score"])
    found = found[:args.max_incidents]
    for i, x in enumerate(found):
        x["id"] = i + 1
    # a smaller incident that starts soon after a bigger one ended: say so (often its aftermath)
    by_time = sorted(found, key=lambda x: x["start"])
    for a, b in zip(by_time, by_time[1:]):
        gap = (b["start"] - (a["end"] + step)).total_seconds() / 60
        if gap < args.follow_gap and b["score"] < a["score"]:
            b["follows"] = {"id": a["id"], "gap_min": round(gap)}

    # ---- context: read per incident, only its window (a day of full_activity or
    # pg_stat_statements does not fit comfortably in memory on a busy server)
    s0, e0 = m.index[0].timestamp() - pad, m.index[-1].timestamp() + stepsec
    runs = logs.read("_daemon", "runs", s0, e0, cache=True)
    st_notes, chronic = standing(logs, s0, e0, runs, args.cluster)
    st_notes.sort(key=lambda n: n["severity"] != "warning")          # what to act on first
    used = {c for _, c, _ in METRICS} | {"ash", "pgss_top", "pgss_all", "pgss_text", "lock_tree", "full_activity",
                                         "table_stats", "vacuum_progress", "progress", "temp_files", "dbstate",
                                         "dstate", "int_overflow", "sequence_exhaustion", "settings", "alerts_missing"}
    since = first_seen(logs, s0, e0)
    wanted_text = set()
    for x in found:
        ss, ee = x["start"].timestamp() - stepsec, x["end"].timestamp() + stepsec
        x["context"] = incident_context(logs, ss, ee, chronic, used, since)
        wanted_text |= {r["queryid"] for r in x["context"]["pgss"]}
    # statement texts: pgss_text (only the query ids shown), else what full_activity saw running
    texts = {}
    if wanted_text:
        tx = logs.read("db", "pgss_text", s0 - 6 * 3600, e0, keep=lambda r: r.get("queryid") in wanted_text,
                       cols=("queryid", "query"))
        if not tx.empty:
            texts = dict(zip(tx["queryid"], tx["query"]))
    for x in found:
        seen_running = x["context"].pop("_texts")
        for r in x["context"]["pgss"]:
            r["query"] = texts.get(r["queryid"]) or seen_running.get(r["queryid"], "")

    for x in found:
        # chart data: the strongest metrics, +-max(30 min, duration) around the incident
        span = max(pd.Timedelta(minutes=30), x["end"] - x["start"])
        cs, ce = max(m.index[0], x["start"] - span), min(m.index[-1], x["end"] + span)
        charts = []
        seen, first, rest = set(), [], []           # one chart per area first, then the strongest others
        for t in x["metrics"]:
            (rest if t["area"] in seen else first).append(t)
            seen.add(t["area"])
        for t in (first + rest)[:8]:
            c = t["metric"]
            sl = slice(cs, ce)
            charts.append({"metric": c, "unit": t["unit"],
                           "t": [iso(v) for v in m.loc[sl].index],
                           "v": m.loc[sl, c].tolist(), "med": med.loc[sl, c].tolist(),
                           "lo": band_lo.loc[sl, c].tolist(), "hi": band_hi.loc[sl, c].tolist()})
        x["charts"] = charts
        x["minutes"] = (x["end"] - x["start"] + step).total_seconds() / 60

    # ---- timeline: areas and metrics unusual per point
    unusual = z.abs() >= args.z
    tl = {"t": [iso(v) for v in z.index], "metrics": unusual.sum(axis=1).astype(int).tolist(),
          "areas": unusual.T.groupby(fam).any().T.sum(axis=1).astype(int).tolist()}

    # ---- data quality
    failed = []
    if not runs.empty:
        bad = runs[(runs["status"] != "ok") & runs["target"].isin([args.cluster, "os"])]
        failed = [{"target": k[0], "check": k[1], "status": k[2], "runs": int(v)}
                  for k, v in bad.groupby(["target", "check", "status"]).size().items()]
    gaps = []
    for c in ("instance.clients", "loadavg.load1"):
        if c in m:
            idx = m[c].dropna().index
            d = idx.to_series().diff()
            for t, g in d[d > pd.Timedelta(seconds=3 * max(intervals.get(c, 10), stepsec))].items():
                gaps.append({"source": family(c), "from": iso(t - g), "to": iso(t)})

    report = {
        "cluster": args.cluster, "from": iso(m.index[0]), "to": iso(m.index[-1] + step),
        "generated": iso(pd.Timestamp.now(tz="UTC")),
        "baseline": {"kind": kind, "days": day_names, "pool": fmt_dur(args.pool),
                     "local": fmt_dur(pd.Timedelta(args.local) / 2), "calibrated": calibrated,
                     "near": fmt_dur(near)},
        "settings": {"z": args.z, "z_strong": args.z_strong, "min_areas": args.min_areas, "step": fmt_dur(step),
                     "min_score": args.min_score},
        "n_metrics": int(m.shape[1]), "points": int(len(m)),
        "night_max": night_max,
        "incidents": found,
        "minor": [{"start": x["start"], "score": x["score"], "areas": x["areas"],
                   **({"hourly": x["hourly"]} if "hourly" in x else {})} for x in minor],
        "recurring": [{"minute": p["minute"], "count": p["count"], "hours": p["hours"],
                       "times": [x["start"] for x in p["members"]],
                       "incidents": [x["id"] for x in p["members"] if "id" in x]} for p in recurring],
        "timeline": tl, "drift": drifted,
        "standing": st_notes,
        "quality": {"failed": failed, "gaps": gaps, "daemon_runs": not runs.empty},
    }
    return clean(report), m, z


# --------------------------------------------------------------------------
# Markdown
# --------------------------------------------------------------------------
def plural(n, word):
    return "%d %s%s" % (n, word, "" if n == 1 else "s")


def hm(s):
    return s[11:16]


def seen_before(x, n):
    """The comparison with the earlier days, in words (the HTML report says the same)."""
    if x.get("nights") is None:
        return "-"
    if x.get("same_time"):
        s = "at this time on %d of %d earlier days" % (x["same_time"], n)
    elif x["nights"]:
        s = "this kind, as big, on %d of %d earlier days" % (x["nights"], n)
    else:
        s = "**not seen on the %d earlier days**" % n
        if x.get("other_kind"):
            s += " (%d had one as big, of another kind)" % x["other_kind"]
    if x.get("hourly"):
        s += "; every hour at :%02d" % x["hourly"]["minute"]
    return s


def write_markdown(r, path):
    L = []
    b = r["baseline"]
    L.append("# What happened on %s: %s to %s\n" % (r["cluster"], r["from"].replace("T", " ")[:16],
                                                    r["to"].replace("T", " ")[:16]))
    if b["kind"] == "history":
        L.append("- Baseline: the same time of day (±%s) on %d earlier days (windows ending %s)%s, and this "
                 "window's own ±%s."
                 % (b["pool"], len(b["days"]), ", ".join(b["days"]),
                    ", each metric calibrated on those days" if b["calibrated"] else "", b["local"]))
    else:
        L.append("- Baseline: this window's own ±%s (no earlier days in the logs). A condition that lasted the whole "
                 "window looks normal: see *Standing conditions*." % b["local"])
    st = r["settings"]
    L.append("- %d metrics, a point every %s. A metric is unusual at score >= %g and when the change is big enough "
             "to matter; an incident needs %d+ areas unusual at once (or fewer, with extreme values)."
             % (r["n_metrics"], st["step"], st["z"], st["min_areas"]))
    L.append("")
    L.append("## Incidents\n")
    inc = r["incidents"]
    if r["night_max"] and inc:
        new = [x for x in inc if x["nights"] == 0]
        L.append("**%s unlike anything on the %d earlier days%s.**\n" % (
            plural(len(new), "incident"), len(r["night_max"]),
            (": " + ", ".join("#%d at %s" % (x["id"], hm(x["start"])) for x in new)) if new else ""))
    if not inc:
        L.append("No incident.\n")
    else:
        rows = []
        for x in inc:
            rows.append({"#": x["id"], "from": hm(x["start"]), "min": "%.0f" % x["minutes"],
                         "score": "%.0f" % x["score"], "spread": "%s, %s" % (plural(x["peak_metrics"], "metric"),
                                                                           plural(x["peak_areas"], "area")),
                         "nights": seen_before(x, len(r["night_max"])),
                         "note": ("starts %d min after #%d ended" % (x["follows"]["gap_min"], x["follows"]["id"])
                                  if x.get("follows") else ""),
                         "top": ", ".join("%s %s" % (t["metric"], fmt_v(t["value"], t["unit"]))
                                          for t in x["metrics"][:3])})
        hist = bool(r["night_max"])
        L.append(md_table(rows, ["#", "from", "min", "score", "spread"] + (["nights"] if hist else []) + ["note", "top"],
                          ["#", "from", "min", "score", "at peak"] + (["seen before"] if hist else [])
                          + ["", "strongest"]))
        L.append("Score: per area, its three most unusual metrics, each 1 to 3; it grows with breadth and strength, "
                 "not with duration. An area is one part of the system (disk, cpu, memory, sessions, "
                 "locks, WAL ...): a burst of writes seen by iostat, vmstat and the kernel counters is one area."
                 + (" *Seen before*: the earlier days are scored the same way; an incident of theirs is the same "
                    "kind when it shares at least half of the areas, and counts when it was about as big "
                    "(%d%% of the score) at any time, or at least half as big at the same time of day."
                    % (100 * AS_BIG) if hist else "") + "\n")
    if r["minor"]:
        L.append("Also %d minor blip(s) below score %g: %s.\n" % (len(r["minor"]), st["min_score"],
                                                                 ", ".join(hm(x["start"]) for x in r["minor"])))
    for p in r.get("recurring", []):
        L.append("**Every hour at :%02d**: %d times in %d hours (%s)%s. Something scheduled: one cause, "
                 "not %d.\n" % (p["minute"], p["count"], p["hours"], ", ".join(hm(t) for t in p["times"]),
                                ", incidents " + ", ".join("#%d" % i for i in p["incidents"]) if p["incidents"]
                                else "", p["count"]))
    if r["drift"]:
        L.append("## Drift: different from earlier days for much of the window\n")
        L.append(md_table([{"metric": d["metric"], "dir": d["direction"], "share": "%.0f%%" % (100 * d["share"]),
                            "tonight": fmt_v(d["tonight"], d["unit"]), "base": fmt_v(d["baseline"], d["unit"]),
                            "longest": "%s-%s" % (hm(d["longest_from"]), hm(d["longest_to"]))} for d in r["drift"]],
                          ["metric", "dir", "share", "tonight", "base", "longest"],
                          ["metric", "", "of the time", "this window (median)", "earlier days", "longest stretch"]))
    L.append("## Standing conditions\n")
    L.extend(["- **%s.** %s" % (n["title"], n["detail"]) for n in r["standing"]] or ["_none found_"])
    L.append("")
    for x in inc:
        c = x["context"]
        L.append("## Incident %d: %s to %s\n" % (x["id"], hm(x["start"]), hm(c["window"][1])))
        if r["night_max"]:
            L.append("Areas: %s. Seen before: %s.\n" % (", ".join(x["areas"]), seen_before(x, len(r["night_max"]))))
        if x.get("follows"):
            L.append("_Starts %d min after incident %d ended: possibly its aftermath._\n" % (x["follows"]["gap_min"],
                                                                                          x["follows"]["id"]))
        L.append("### Unusual metrics\n")
        L.append(md_table([{"metric": t["metric"] + ("".join(" (same on %s)" % a.split(".")[0] for a in t["also"])
                                                     if t.get("also") else ""),
                            "at": hm(t["at"]), "value": fmt_v(t["value"], t["unit"]),
                            "baseline": fmt_v(t["baseline"], t["unit"]), "z": "%+.0f" % t["z"]}
                           for t in x["metrics"]], ["metric", "at", "value", "baseline", "z"],
                          ["metric", "peak at", "value", "usual", "score"]))
        L.append("### Statements seen running (full_activity)\n")
        L.append("_new_ = pg_stat_statements first saw this statement during the incident (its entry's stats_since).\n")
        L.append(md_table([{**q, "new": "new" if q["new"] else "", "first": fmt_t(q["first"])[:5],
                            "longest": fmt_v(q["longest_s"], "s"), "query": q["query"][:160]} for q in c["running"]],
                          ["new", "user", "app", "sessions", "samples", "first", "longest", "query"]))
        L.append("### Where the database time went (ash)\n")
        L.append(md_table(c["ash"], ["avg_sessions", "approx_s", "backend_type", "user", "wait", "query_id"],
                          ["avg sessions", "session-s", "backend", "user", "wait", "query_id"]))
        L.append("### pg_stat_statements: difference over the incident\n")
        L.append("_Time is added when a call ends: a long call counts in full here if it ended here._\n")
        L.append(md_table([{**q, "total_exec_ms": fmt_v(q["total_exec_ms"], "ms"), "wal_bytes":
                            fmt_v(q.get("wal_bytes"), "B"), "query": q["query"][:140]} for q in c["pgss"]],
                          ["total_exec_ms", "calls", "rows", "shared_blks_read", "wal_bytes", "queryid", "query"],
                          ["exec time", "calls", "rows", "blks read", "WAL", "queryid", "query"]))
        if c["locks"]:
            L.append("### Lock waits by root blocker\n")
            L.append(md_table(c["locks"], ["root_pid", "waiters", "max_wait_s", "lock", "root_user", "root_state",
                                           "root_query"]))
        L.append("### Longest open transactions\n")
        L.append(md_table(c["long"], ["xact_min", "sessions", "pid", "user", "app", "state", "wait", "query"]))
        L.append("### Tables: most rows written\n")
        L.append(md_table(c["tables"]["written"], ["table", "rows_written", "n_tup_ins", "n_tup_upd", "n_tup_del",
                                                   "dead_tup_change", "dead_tup_now", "last_autovacuum"],
                          ["table", "written", "inserted", "updated", "deleted", "dead tuples +/-", "dead tuples now",
                           "last autovacuum"]))
        if c["tables"]["seqread"]:
            L.append("### Tables: most rows read by sequential scans\n")
            L.append(md_table(c["tables"]["seqread"], ["table", "seq_scan", "seq_tup_read"],
                              ["table", "seq scans", "rows read"]))
        for key, title, cols in (("vacuum", "Vacuums running", ["pid", "relname", "phase", "wraparound",
                                                                 "wait_event"]),
                                 ("progress", "Other maintenance", ["what", "pid", "relid", "phase"]),
                                 ("temp", "Temp files", ["pid", "usename", "application_name", "files", "bytes"]),
                                 ("dstate", "Processes waiting on disk (D state)", ["STAT", "PID", "USER", "WCHAN",
                                                                                    "COMMAND"]),
                                 ("dbstate", "dba.state not OK", ["check_id", "description", "current_value",
                                                                  "state", "notes"]),
                                 ("errors", "Failed monitoring queries", ["target", "check", "message"])):
            if c[key]:
                L.append("### %s\n" % title)
                L.append(md_table(c[key], cols))
    L.append("## Data quality\n")
    q = r["quality"]
    if q["failed"]:
        L.append(md_table(q["failed"], ["target", "check", "status", "runs"]))
    elif q["daemon_runs"]:
        L.append("Every monitoring run succeeded.\n")
    else:
        L.append("No _daemon/runs logs: failed runs are only known from #! lines.\n")
    L.extend(["- %s: no data from %s to %s" % (g["source"], hm(g["from"]), hm(g["to"])) for g in q["gaps"]]
             or ["No gaps in instance / loadavg."])
    with open(path, "w") as f:
        f.write("\n".join(L) + "\n")


# --------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-l", "--logdir", default=os.environ.get("SYSMON_LOGDIR"), required=not os.environ.get(
        "SYSMON_LOGDIR"))
    ap.add_argument("-c", "--cluster", required=True, help="cluster name, a directory of the logdir")
    ap.add_argument("--from", dest="start", help="'YYYY-MM-DD HH:MM', in the logs' time zone unless it has an offset")
    ap.add_argument("--to", dest="end", help="default: the newest data in the logs")
    ap.add_argument("--last", type=sx.parse_span,
                    help="window length, e.g. 90min, 8h, 1d: ending at --to (or the newest data), or starting at "
                         "--from when there is no --to (default 12h)")
    ap.add_argument("--step", default="1min", help="grid of the analysis (default 1min; 15s for short windows)")
    ap.add_argument("--history-days", type=int, default=7, help="earlier days to learn 'normal' from (0: self mode)")
    ap.add_argument("--pool", default="15min", help="history: time of day tolerance (default 15min)")
    ap.add_argument("--local", default="2h", help="tonight's own baseline: rolling window (default 2h)")
    ap.add_argument("--z", type=float, default=5.0, help="a metric is unusual from this score (default 5)")
    ap.add_argument("--z-strong", type=float, default=12.0, help="an extreme metric (default 12)")
    ap.add_argument("--min-areas", type=int, default=3,
                    help="an incident needs this many areas (disk, sessions, checkpointer ...) unusual at once, or one "
                         "fewer with a metric >= --z-strong, or two extreme metrics of one area (default 3)")
    ap.add_argument("--min-score", type=float, default=8,
                    help="incidents scoring less are only counted (default 8)")
    ap.add_argument("--follow-gap", type=float, default=15,
                    help="minutes: an incident starting this soon after another is marked as following it")
    ap.add_argument("--max-incidents", type=int, default=10)
    ap.add_argument("-o", "--out", default="sysmon_report")
    ap.add_argument("--html", nargs="?", const="report.html", metavar="FILE",
                    help="also write a self-contained HTML report (default OUTDIR/report.html)")
    ap.add_argument("--cache", default=os.path.join(os.environ.get("XDG_CACHE_HOME") or
                                                    os.path.expanduser("~/.cache"), "sysmon_anomaly"),
                    help="processed earlier days are kept here (default ~/.cache/sysmon_anomaly)")
    ap.add_argument("--no-cache", action="store_true")
    ap.add_argument("-j", "--jobs", type=int, default=1,
                    help="earlier days read in parallel processes (default 1: one at a time, least memory; each "
                         "process holds one day)")
    args = ap.parse_args()

    logs = Logs(args.logdir, args.cluster)
    if not os.path.isdir(logs.roots["db"]):
        sx.die("no such cluster directory: %s" % logs.roots["db"])
    newest, offset = newest_data(logs)
    if newest is None:
        sx.die("no instance logs in %s" % logs.roots["db"])

    def when(text):
        if not re.search(r"(Z|[+-]\d\d:?\d\d)$", text.strip()):
            text = (text + " 00:00" if re.match(r"^\d{4}-\d\d-\d\d$", text.strip()) else text) + " " + offset
        try:
            return sx.parse_when(text)
        except argparse.ArgumentTypeError as exc:
            sx.die("%s: %s" % (text, exc))

    if args.start and args.last and not args.end:          # --from T --last 2h: two hours from T
        start = when(args.start)
        end = start + args.last
    else:
        end = when(args.end) if args.end else newest + 1
        start = when(args.start) if args.start else end - (args.last or 12 * 3600)
    if end <= start:
        sx.die("--to must be after --from")

    t0 = time.time()
    report, m, z = analyse(args, logs, start, end)
    report["runtime_s"] = round(time.time() - t0, 1)

    os.makedirs(args.out, exist_ok=True)
    loc = m.index.tz_convert(TZ) if TZ else m.index
    m.set_axis(loc).rename_axis("timestamp").to_csv(os.path.join(args.out, "metrics.csv"))
    z.set_axis(loc).rename_axis("timestamp").round(2).to_csv(os.path.join(args.out, "zscores.csv"))
    write_markdown(report, os.path.join(args.out, "report.md"))
    with open(os.path.join(args.out, "incidents.json"), "w") as f:
        json.dump(report, f, indent=1)
    written = [os.path.join(args.out, "report.md")]
    if args.html:
        import sysmon_report_html
        path = args.html if os.path.dirname(args.html) else os.path.join(args.out, args.html)
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        sysmon_report_html.write(report, path)
        written.append(path)
    sys.stdout.write("%s: %d metrics, %d points, %d incident(s), baseline %s\n"
                     % (", ".join(written), m.shape[1], len(m), len(report["incidents"]), report["baseline"]["kind"]))


if __name__ == "__main__":
    main()
