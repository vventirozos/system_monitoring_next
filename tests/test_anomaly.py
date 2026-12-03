"""python3 -m unittest discover tests   (skipped without pandas and numpy)"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.dont_write_bytecode = True
try:
    import pandas  # noqa: F401
    import numpy   # noqa: F401  (needed by sysmon_anomaly)
    import sysmon_anomaly as an
    HAVE = True
except ImportError:
    HAVE = False


@unittest.skipUnless(HAVE, "needs pandas and numpy")
class Helpers(unittest.TestCase):
    def test_pg_ts(self):
        self.assertEqual(an.pg_ts("2026-11-30 02:46:59.152448-08"), 1796035619.152448)
        self.assertEqual(an.pg_ts("2026-11-30 10:46:59.152448+00"), 1796035619.152448)
        self.assertIsNone(an.pg_ts("\\N"))
        self.assertIsNone(an.pg_ts(None))

    def test_min_change(self):
        self.assertEqual(an.min_change("iostat[sda].r_await"), 2.0)
        self.assertEqual(an.min_change("xmin_holders.max_xid_age"), 1e6)
        self.assertEqual(an.min_change("wal.wal_bytes/s"), 1e6)
        self.assertEqual(an.min_change("database_stats[x].deadlocks/s"), 0.0)   # rare: any is news

    def test_units_and_format(self):
        self.assertEqual(an.unit("iostat[sda].wkB/s"), "kB/s")
        self.assertEqual(an.fmt_v(4.6e6, "B/s"), "4.6 MB/s")
        self.assertEqual(an.fmt_v(66.26, "/s"), "66.3/s")
        self.assertEqual(an.fmt_dur("1h"), "1h")
        self.assertEqual(an.fmt_dur("15min"), "15min")

    def test_score_counts_breadth_not_duration(self):
        idx = pandas.date_range("2026-11-30", periods=60, freq="1min", tz="UTC")
        z = pandas.DataFrame(0.0, index=idx, columns=["wal.a", "iostat[x].b", "ash.c"])
        z.iloc[10:12] = 10.0                       # 2 minutes, three areas
        short = an.incident_score(z, idx[10], idx[11], 5.0)
        z.iloc[10:50] = 10.0                       # same strength for 40 minutes
        self.assertEqual(an.incident_score(z, idx[10], idx[49], 5.0), short)

    def test_lock_tree_blocker_without_query(self):
        """NULL root_query, root_user or root_state (a prepared transaction): no crash."""
        lt = pandas.DataFrame({"_t": [10.0, 10.0, 11.0], "_g": ["a", "a", "b"], "pid": ["7", "8", "7"],
                               "waiting_s": ["00:00:05", "00:00:03", "00:00:06"], "lock_type": ["transactionid"] * 3,
                               "root_pids": ["{42}", "{42}", None], "root_user": [None, None, "app"],
                               "root_state": [None, None, "active"], "root_query": [None, None, "UPDATE t"]})
        rows = an.ctx_lock_tree(lt, 0, 100)
        self.assertEqual([(r["root_pid"], r["waiters"], r["root_query"], r["max_wait_s"]) for r in rows],
                         [("42", 2, "", 5.0), ("", 1, "UPDATE t", 6.0)])
        json.dumps(an.clean(rows), allow_nan=False)


@unittest.skipUnless(HAVE, "needs pandas and numpy")
class EndToEnd(unittest.TestCase):
    """Synthetic logs (tests/make_example_logs.py): the report must find what was put in."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="sysmon_anomaly_test_")
        cls.logs = os.path.join(cls.tmp, "logs")
        subprocess.run([sys.executable, os.path.join(HERE, "make_example_logs.py"), cls.logs], check=True)
        cls.out = os.path.join(cls.tmp, "out")
        subprocess.run([sys.executable, os.path.join(ROOT, "sysmon_anomaly.py"), "-l", cls.logs, "-c", "main",
                        "--from", "2026-11-30 00:00", "--to", "2026-11-30 08:00", "--no-cache", "-o", cls.out,
                        "--html"], check=True, stdout=subprocess.DEVNULL)
        with open(os.path.join(cls.out, "incidents.json")) as f:
            cls.r = json.load(f)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_files(self):
        for name in ("report.md", "report.html", "incidents.json", "metrics.csv", "zscores.csv"):
            self.assertTrue(os.path.getsize(os.path.join(self.out, name)) > 0, name)

    def test_the_bulk_update_is_new(self):
        first = self.r["incidents"][0]
        self.assertEqual(first["start"][11:16], "02:46")
        self.assertEqual(first["nights"], 0)
        new = [q for q in first["context"]["running"] if q["new"]]
        self.assertEqual([(q["user"], q["app"]) for q in new], [("postgres", "psql")])
        orders = [t for t in first["context"]["tables"]["written"] if t["table"] == "orders"][0]
        self.assertAlmostEqual(orders["n_tup_upd"], 121004, delta=1000)
        pgss = {q["queryid"]: q for q in first["context"]["pgss"]}
        self.assertEqual(pgss["990"]["rows"], 121004)
        self.assertIn("UPDATE orders", pgss["990"]["query"])

    def test_the_batch_is_routine(self):
        batch = [x for x in self.r["incidents"] if x["start"][11:16] == "03:30"]
        self.assertTrue(batch)
        self.assertGreater(batch[0]["nights"], 0)
        self.assertFalse(any(q["new"] for q in batch[0]["context"]["running"]))

    def test_standing(self):
        titles = " ".join(n["title"] + n["detail"] for n in self.r["standing"])
        self.assertIn("report-exporter", titles)
        self.assertIn("Streaming standbys connected", titles)

    def test_against_raw_logs(self):
        p = subprocess.run([sys.executable, os.path.join(HERE, "validate_report.py"), self.logs, "main",
                            os.path.join(self.out, "incidents.json")], stdout=subprocess.PIPE, universal_newlines=True)
        self.assertEqual(p.returncode, 0, p.stdout)

    def test_html_is_self_contained(self):
        with open(os.path.join(self.out, "report.html")) as f:
            page = f.read()
        self.assertNotIn("http://", page.replace("http://www.w3.org/2000/svg", ""))
        self.assertNotIn("https://", page)
        self.assertEqual(page.count("</script>"), 2)    # the data cannot close its script element

    def test_window_from_and_last(self):
        out = os.path.join(self.tmp, "win")
        subprocess.run([sys.executable, os.path.join(ROOT, "sysmon_anomaly.py"), "-l", self.logs, "-c", "main",
                        "--from", "2026-11-30 10:30 +08:00", "--last", "45min", "--history-days", "0", "--no-cache",
                        "-o", out], check=True, stdout=subprocess.DEVNULL)
        with open(os.path.join(out, "incidents.json")) as f:
            r = json.load(f)
        self.assertEqual((r["from"][11:16], r["to"][11:16]), ("02:30", "03:15"))


if __name__ == "__main__":
    unittest.main()
