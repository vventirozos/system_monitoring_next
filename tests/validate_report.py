#!/usr/bin/env python3
"""Independent check of sysmon_anomaly's incidents.json against the raw logs.

Reads the .tsv[.gz] files directly (gzip + text only: no pandas, nothing from
sysmon_export or sysmon_anomaly), recomputes the figures the report states and
prints one line per check: OK / DIFF / SKIP. Exit status 1 when any DIFF.

usage: validate_report.py LOGDIR CLUSTER incidents.json [--step SECONDS] (default 60)
"""
import datetime
import glob
import gzip
import json
import os
import re
import statistics
import sys
from collections import defaultdict

LOGDIR, CLUSTER, REPORT = sys.argv[1:4]
STEP = int(sys.argv[sys.argv.index("--step") + 1]) if "--step" in sys.argv else 60
R = json.load(open(REPORT))
counts = defaultdict(int)


def say(status, what, detail=""):
    counts[status] += 1
    print("%-4s %s%s" % (status, what, ("  " + detail) if detail else ""))


def epoch(text):
    """'2026-11-30 02:00:06 -0800' or ISO '2026-11-30T02:00:00-08:00'."""
    text = text.strip()
    if "T" in text:
        return datetime.datetime.strptime(text.replace(":", "")[:17] + text[-6:].replace(":", ""),
                                          "%Y-%m-%dT%H%M%S%z").timestamp()
    return datetime.datetime.strptime(text, "%Y-%m-%d %H:%M:%S %z").timestamp()


def pgts(text):
    """PostgreSQL timestamptz text: '2026-11-30 02:46:19.73403-08' (fraction and offset minutes optional)."""
    m = re.match(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)(?:\.(\d+))?([+-]\d\d)(?::?(\d\d))?$", text)
    base = datetime.datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S")
    frac = float("0." + m.group(2)) if m.group(2) else 0.0
    off = int(m.group(3)) * 3600 + (1 if m.group(3)[0] == "+" else -1) * int(m.group(4) or 0) * 60
    return base.replace(tzinfo=datetime.timezone.utc).timestamp() - off + frac


_globs, _files, _ts = {}, {}, {}


def files(target, check, t0, t1):
    root = os.path.join(LOGDIR, CLUSTER if target == "db" else target)
    if (root, check) not in _globs:
        _globs[(root, check)] = sorted(glob.glob(os.path.join(root, "*", "*", "*", check + "-*.tsv*")))
    out = []
    for p in _globs[(root, check)]:
        m = re.search(r"-(\d{4})-(\d\d)-(\d\d)-(\d\d)\.tsv", p)
        start = datetime.datetime(*map(int, m.groups()), tzinfo=datetime.timezone.utc).timestamp()
        # file hour is local time; allow +-14h of zone slack
        if start <= t1 + 14 * 3600 and start + 3600 >= t0 - 14 * 3600:
            out.append(p)
    return out


def parse_file(p):
    """[(t, run, {col: text} or line)], parsed once per file"""
    if p in _files:
        return _files[p]
    out, cols = [], None
    op = gzip.open if p.endswith(".gz") else open
    try:
        with op(p, "rt", errors="replace") as f:
            for line in f:
                line = line.rstrip("\n")
                if line.startswith("#ts"):
                    cols = line.split("\t")[2:]
                    continue
                if line.startswith("#") or not line:
                    continue
                parts = line.split("\t")
                t = _ts.get(parts[0])
                if t is None:
                    t = _ts[parts[0]] = epoch(parts[0])
                if cols == ["line"]:
                    out.append((t, parts[1], parts[2] if len(parts) > 2 else ""))
                else:
                    out.append((t, parts[1], dict(zip(cols, parts[2:]))))
    except EOFError:
        pass                                       # file still being written
    _files[p] = out
    return out


def rows(target, check, t0, t1):
    """[(t, run, {col: text})] for 'columns' checks; [(t, run, line)] for line checks."""
    out = [r for p in files(target, check, t0, t1) for r in parse_file(p) if t0 <= r[0] <= t1]
    out.sort(key=lambda r: r[0])
    return out


def fnum(v):
    if v is None or v in ("\\N", ""):
        return None
    try:
        return float(v)
    except ValueError:
        pass
    m = re.match(r"^(?:(-?\d+) days? ?)?(-)?(\d+):(\d\d):(\d\d(?:\.\d+)?)$", v)   # interval
    if m:
        sec = int(m.group(3)) * 3600 + int(m.group(4)) * 60 + float(m.group(5))
        return int(m.group(1) or 0) * 86400 + (-sec if m.group(2) else sec)
    return None


def unesc(v):
    """the daemon writes \\n \\t \\r \\\\ inside fields"""
    return re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t", "r": "\r"}.get(m.group(1), m.group(1)), v)


# ---------------------------------------------------------------- metric samples
def samples(metric, t0, t1):
    """[(t, value)] for the metric kinds this validator knows; None if unknown."""
    m = re.match(r"^(\w+)(?:\[(.*)\])?\.(.+?)(/s)?$", metric)
    if not m:
        return None
    check, key, col, rate = m.groups()
    if check in ("instance", "wal", "checkpointer", "database_stats", "io"):
        keycols = {"database_stats": ["datname"], "io": ["backend_type", "object", "context"]}.get(check, [])
        series = defaultdict(list)
        runstart = {}
        rs = rows("db", check, t0, t1)
        for t, run, d in rs:
            runstart[run] = min(runstart.get(run, t), t)
        for t, run, d in rs:
            k = ",".join(d.get(c, "") for c in keycols)
            if keycols and k != key:
                continue
            v = fnum(d.get(col))
            if v is not None:
                series[k].append((runstart[run], v))
        pts = sorted(series[key or ""])
    elif check == "iostat":
        if key.startswith("nvme"):
            return None
        col, rate = col + (rate or ""), None
        pts, hdr = [], None
        for t, run, line in rows("os", "iostat", t0, t1):
            f = line.split()
            if not f:
                continue
            if f[0] == "Device":
                hdr = f
            elif hdr and f[0] == key and len(f) == len(hdr):
                pts.append((t, float(f[hdr.index(col)])))
    elif check in ("netdev", "tcp"):
        pts, hdr = [], None
        for t, run, line in rows("os", check, t0, t1):
            f = line.split()
            if not f:
                continue
            if check == "netdev":
                if f[0] == "dev":
                    hdr = f
                elif hdr and f[0] == key:
                    pts.append((t, float(f[hdr.index(col)])))
            else:
                if not re.match(r"^-?\d", f[0]):
                    hdr = f
                elif hdr and col in hdr:
                    pts.append((t, float(f[hdr.index(col)])))
    else:
        return None
    if rate:
        out = []
        for (ta, va), (tb, vb) in zip(pts, pts[1:]):
            if tb > ta and vb >= va:
                out.append((tb, (vb - va) / (tb - ta)))
        return out
    return pts


def at_grid(pts, t):
    """mean of the samples in [t, t + STEP); else the last earlier sample (forward fill)."""
    inside = [v for ts, v in pts if t <= ts < t + STEP]
    if inside:
        return sum(inside) / len(inside)
    before = [(ts, v) for ts, v in pts if ts < t]
    return before[-1][1] if before else None


def close(a, b, rel=0.01, absol=1e-6):
    return a is not None and b is not None and abs(a - b) <= max(absol, rel * max(abs(a), abs(b)))


# ---------------------------------------------------------------- checks
def check_metrics(inc):
    for mt in inc["metrics"]:
        t = epoch(mt["at"])
        pts = samples(mt["metric"], t - 600, t + 600)
        if pts is None:
            say("SKIP", "#%d %s: kind not covered" % (inc["id"], mt["metric"]))
            continue
        v = at_grid(pts, t)
        if close(v, mt["value"]):
            say("OK", "#%d %s at %s = %.4g" % (inc["id"], mt["metric"], mt["at"][11:19], v))
        else:
            say("DIFF", "#%d %s at %s" % (inc["id"], mt["metric"], mt["at"][11:19]),
                "report %s, raw %s" % (mt["value"], v))
        # 'usual': per earlier night, the median of its per-minute values within +-15 min of
        # the same time of day; then the median over the nights
        if R["baseline"]["kind"] == "history" and mt.get("baseline") is not None:
            per_night = []
            for k in range(1, 8):
                tk = t - k * 86400
                p = samples(mt["metric"], tk - 1200, tk + 1200) or []
                mins = [at_grid(p, tk + j * STEP) for j in range(-900 // STEP, 900 // STEP + 1)]
                mins = [v for v in mins if v is not None]
                if mins:
                    per_night.append(statistics.median(mins))
            if len(per_night) >= 2:
                med = statistics.median(per_night)
                ok = close(med, mt["baseline"], 0.25, max(1e-6, 0.02 * abs(mt["value"] - mt["baseline"])))
                say("OK" if ok else "DIFF", "#%d %s usual" % (inc["id"], mt["metric"]),
                    "report %.4g, raw %.4g (median over %d nights of per-minute medians +-15min)"
                    % (mt["baseline"], med, len(per_night)))


def last_at_or_before(rs, t, keyf, cols):
    out = {}
    for ts, run, d in rs:
        if ts <= t:
            out[keyf(d)] = {c: fnum(d.get(c)) for c in cols} | {"_t": ts, "_d": d}
    return out


def check_tables(inc):
    s, e = map(epoch, inc["context"]["window"])
    rs = rows("db", "table_stats", s - 7200, e)
    cols = ["n_tup_ins", "n_tup_upd", "n_tup_del", "n_dead_tup", "seq_tup_read", "seq_scan"]
    a = last_at_or_before(rs, s, lambda d: d["relname"], cols)
    b = last_at_or_before(rs, e, lambda d: d["relname"], cols)
    for r in inc["context"]["tables"]["written"][:3]:
        k = r["table"]
        if k not in a or k not in b:
            say("DIFF", "#%d table %s: not in table_stats before and after" % (inc["id"], k))
            continue
        got = {c: b[k][c] - a[k][c] for c in ("n_tup_ins", "n_tup_upd", "n_tup_del")}
        rep = {c: r[c] for c in got}
        dead_now = b[k]["n_dead_tup"]
        ok = all(close(got[c], rep[c], 0, 0.5) for c in got) and close(dead_now, r["dead_tup_now"], 0, 0.5)
        say("OK" if ok else "DIFF", "#%d table %s ins/upd/del/dead now" % (inc["id"], k),
            "report %s/%s/%s/%s raw %s/%s/%s/%s" % (rep["n_tup_ins"], rep["n_tup_upd"], rep["n_tup_del"],
                                                    r["dead_tup_now"], got["n_tup_ins"], got["n_tup_upd"],
                                                    got["n_tup_del"], dead_now))
    for r in inc["context"]["tables"]["seqread"][:2]:
        k = r["table"]
        got = b[k]["seq_tup_read"] - a[k]["seq_tup_read"] if k in a and k in b else None
        say("OK" if close(got, r["seq_tup_read"], 0, 0.5) else "DIFF",
            "#%d table %s seq_tup_read" % (inc["id"], k), "report %s raw %s" % (r["seq_tup_read"], got))


def check_pgss(inc):
    s, e = map(epoch, inc["context"]["window"])
    rs = rows("db", "pgss_all", s - 3600, e) + rows("db", "pgss_top", s - 3600, e)
    rs.sort(key=lambda r: r[0])
    key = lambda d: (d["userid"], d["dbid"], d["queryid"], d["toplevel"])
    cols = ["calls", "total_exec_ms", "rows"]
    a = last_at_or_before(rs, s, key, cols)
    b = last_at_or_before(rs, e, key, cols)
    for r in inc["context"]["pgss"][:5]:
        cand = [k for k in b if k[2] == r["queryid"] and b[k]["_t"] > s]
        got = None
        for k in cand:
            if k in a:
                d = {c: b[k][c] - a[k][c] for c in cols}
            else:
                since = b[k]["_d"].get("stats_since", "")
                fresh = since and pgts(since) >= s - 60
                d = {c: b[k][c] for c in cols} if fresh else None
            if d and close(d["total_exec_ms"], r["total_exec_ms"], 0.001, 0.01):
                got = d
        say("OK" if got and close(got["calls"], r["calls"], 0, 0.5) else "DIFF",
            "#%d pgss %s" % (inc["id"], r["queryid"]),
            "report %s ms / %s calls; raw %s" % (r["total_exec_ms"], r["calls"], got))
    # the statement that changed the most rows in the window must not be missing
    best = None
    for k, v in b.items():
        if v["_t"] <= s:
            continue
        base = a.get(k)
        dr = v["rows"] - base["rows"] if base else v["rows"]
        if base is None:
            since = v["_d"].get("stats_since", "")
            if not since or pgts(since) < s - 60:
                continue
        if dr and (best is None or dr > best[1]):
            best = (k[2], dr, v["total_exec_ms"] - (base["total_exec_ms"] if base else 0))
    if best:
        listed = {r["queryid"] for r in inc["context"]["pgss"]}
        say("OK" if best[0] in listed or best[2] < min((r["total_exec_ms"] for r in inc["context"]["pgss"]),
                                                       default=0) else "DIFF",
            "#%d pgss: most rows (%s, %d rows, %.0f ms) listed or below the cut" % (inc["id"], best[0], best[1],
                                                                                  best[2]))


def check_running(inc):
    s, e = map(epoch, inc["context"]["window"])
    rs = [r for r in rows("db", "full_activity", s, e)
          if r[2].get("backend_type") == "client backend" and r[2].get("state") not in ("idle", "\\N")]
    for q in inc["context"]["running"][:4]:
        norm = lambda x: re.sub(r"\s+", " ", unesc(x)).strip()[:400]
        hit = [r for r in rs if norm(r[2].get("query", "")) == q["query"]
               and r[2].get("usename", "") == q["user"] and r[2].get("application_name", "").replace("\\N", "") == q["app"]]
        pids, runs = {r[2]["pid"] for r in hit}, {r[1] for r in hit}
        ok = len(pids) == q["sessions"] and len(runs) == q["samples"]
        say("OK" if ok else "DIFF", "#%d running %s/%s %r" % (inc["id"], q["user"], q["app"], q["query"][:40]),
            "report %d sessions %d samples; raw %d / %d" % (q["sessions"], q["samples"], len(pids), len(runs)))


def check_standing():
    s, e = epoch(R["from"]) - 120, epoch(R["to"])
    fa = rows("db", "full_activity", s, e)
    longx = {}
    for t, run, d in fa:
        x = fnum(d.get("x_age"))
        if d.get("backend_type") == "client backend" and x and x > 600:
            longx[d["pid"]] = max(longx.get(d["pid"], 0), x)
    st = {n["title"]: n for n in R["standing"]}
    title = [k for k in st if k.startswith("Transactions open for more than 10 minutes")]
    if longx or title:
        rep = int(re.search(r"(\d+) session", title[0]).group(1)) if title else 0
        say("OK" if rep == len(longx) else "DIFF", "standing: transactions open > 10 min",
            "report %d sessions; raw %d, longest %.0f min" % (rep, len(longx), max(longx.values(), default=0) / 60))
    ds = rows("db", "dbstate", s, e)
    runs = {r[1] for r in ds}
    bad = defaultdict(set)
    for t, run, d in ds:
        if d.get("state") not in ("OK", "\\N", ""):
            bad[d["check_id"]].add(run)
    for cid, rr in bad.items():
        if len(rr) >= 0.5 * len(runs):
            hit = [n for n in R["standing"] if n["title"].startswith("dba.state check %s " % cid)]
            ok = hit and ("In %d of %d samples" % (len(rr), len(runs))) in hit[0]["detail"]
            say("OK" if ok else "DIFF", "standing: dba.state check %s" % cid,
                "raw %d of %d; report %s" % (len(rr), len(runs), hit[0]["detail"] if hit else "missing"))


def check_incident_window(inc):
    """the window holds at least one strongly unusual raw sample of its top metric"""
    mt = inc["metrics"][0]
    s, e = epoch(inc["start"]), epoch(inc["end"]) + STEP
    if not (s <= epoch(mt["at"]) < e):
        say("DIFF", "#%d peak of %s at %s is outside the incident" % (inc["id"], mt["metric"], mt["at"]))


for inc in R["incidents"]:
    check_incident_window(inc)
    check_metrics(inc)
    check_tables(inc)
    check_pgss(inc)
    check_running(inc)
check_standing()
print("\n%s" % ", ".join("%s %d" % kv for kv in sorted(counts.items())))
sys.exit(1 if counts["DIFF"] else 0)
