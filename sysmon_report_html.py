"""Self-contained HTML version of a sysmon_anomaly report.

write(report, path): report is the dict sysmon_anomaly builds (the same data as
incidents.json). One file, no network: CSS, script and data are inline.
"""
import html
import json

TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__</title>
<style>
:root {
  color-scheme: light;
  --surface: #f7f8fa;
  --panel: #ffffff;
  --ink: #182033;
  --ink-2: #5b6577;
  --ink-3: #8a93a3;
  --rule: #dfe3ea;
  --rule-strong: #c5ccd7;
  --wash: #eef1f5;
  --series: #257de0;
  --series-soft: rgba(37, 125, 224, .12);
  --band: rgba(91, 101, 119, .13);
  --window: rgba(220, 60, 61, .07);
  --strip: #9aa3b2;
  --good: #0aac23; --warning: #fbb315; --serious: #f18a59; --critical: #dc3c3d;
  --critical-ink: #b42526;
  --sans: "Avenir Next", "Segoe UI Variable Text", "Segoe UI", "Helvetica Neue", system-ui, sans-serif;
  --mono: ui-monospace, "SF Mono", "Cascadia Mono", Menlo, Consolas, monospace;
}
@media (prefers-color-scheme: dark) {
  :root:where(:not([data-theme="light"])) {
    color-scheme: dark;
    --surface: #191919; --panel: #212121; --ink: #efefef; --ink-2: #a9a9a9; --ink-3: #7d7d7d;
    --rule: #333333; --rule-strong: #474747; --wash: #2a2a2a;
    --series: #338ced; --series-soft: rgba(51, 140, 237, .18); --band: rgba(200, 200, 200, .12);
    --window: rgba(220, 60, 61, .14); --strip: #6d6d6d; --critical-ink: #f07a7b;
  }
}
:root[data-theme="dark"] {
  color-scheme: dark;
  --surface: #191919; --panel: #212121; --ink: #efefef; --ink-2: #a9a9a9; --ink-3: #7d7d7d;
  --rule: #333333; --rule-strong: #474747; --wash: #2a2a2a;
  --series: #338ced; --series-soft: rgba(51, 140, 237, .18); --band: rgba(200, 200, 200, .12);
  --window: rgba(220, 60, 61, .14); --strip: #6d6d6d; --critical-ink: #f07a7b;
}
* { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; }
body { margin: 0; background: var(--surface); color: var(--ink); font: 15px/1.5 var(--sans);
  font-variant-numeric: tabular-nums; }
a { color: var(--series); }
:focus-visible { outline: 2px solid var(--series); outline-offset: 2px; border-radius: 3px; }
.wrap { max-width: 1240px; margin: 0 auto; padding: 0 28px; }

/* header */
header.top { padding-top: 30px; padding-bottom: 8px; }
.toprow { display: flex; justify-content: space-between; align-items: baseline; gap: 16px; flex-wrap: wrap; }
.cluster { font-size: 15px; color: var(--ink-2); margin: 0; font-weight: 500; }
.cluster b { color: var(--ink); font-weight: 650; }
h1 { font-size: clamp(26px, 3.4vw, 38px); line-height: 1.15; margin: 6px 0 4px; font-weight: 650;
  letter-spacing: -.01em; max-width: 30ch; }
.sub { color: var(--ink-2); margin: 0; max-width: 78ch; }
.tools { display: flex; gap: 8px; }
button.ghost { font: inherit; font-size: 13px; color: var(--ink-2); background: transparent;
  border: 1px solid var(--rule-strong); border-radius: 6px; padding: 4px 10px; cursor: pointer; }
button.ghost:hover { color: var(--ink); border-color: var(--ink-3); }

/* night strip: the one bold element */
.strip { margin: 22px 0 0; }
.strip svg { display: block; width: 100%; overflow: visible; }
.strip .cap { display: flex; justify-content: space-between; gap: 12px; flex-wrap: wrap;
  font-size: 13px; color: var(--ink-2); margin-top: 6px; }
.key { display: inline-flex; align-items: center; gap: 6px; margin-right: 14px; }
.key i { display: inline-block; width: 10px; height: 10px; border-radius: 2px; }

/* tabs */
nav.tabs { position: sticky; top: 0; z-index: 5; background: var(--surface); margin-top: 22px;
  border-bottom: 1px solid var(--rule); }
.tablist { display: flex; gap: 2px; overflow-x: auto; scrollbar-width: thin; }
.tab { font: inherit; font-size: 14px; background: none; border: 0; border-bottom: 2px solid transparent;
  color: var(--ink-2); padding: 11px 14px 9px; cursor: pointer; white-space: nowrap; display: inline-flex;
  align-items: center; gap: 7px; }
.tab:hover { color: var(--ink); }
.tab[aria-selected="true"] { color: var(--ink); border-bottom-color: var(--ink); font-weight: 600; }
.tab .t { color: var(--ink-3); font-weight: 400; }
.tab[aria-selected="true"] .t { color: var(--ink-2); }
.newmark { width: 9px; height: 9px; background: var(--critical); transform: rotate(45deg); border-radius: 1px;
  flex: none; }
.tab.sep { margin-left: auto; }

main { padding: 26px 0 70px; }
[role="tabpanel"][hidden] { display: none; }
section.block { margin: 0 0 34px; }
h2 { font-size: 20px; margin: 0 0 4px; font-weight: 650; letter-spacing: -.005em; }
h3 { font-size: 16px; margin: 0 0 8px; font-weight: 650; }
.lede { color: var(--ink-2); margin: 0 0 14px; max-width: 80ch; }
.muted { color: var(--ink-2); }
.small { font-size: 13px; }

/* status */
.status { display: inline-flex; align-items: center; gap: 6px; font-size: 13px; font-weight: 600;
  white-space: nowrap; }
.status svg { flex: none; }
.status.critical { color: var(--critical-ink); }
.status.seen { color: var(--ink-2); font-weight: 500; }
.statusbox { display: inline-flex; flex-direction: column; gap: 1px; }
.status.sub { font-size: 12.5px; font-weight: 400; padding-left: 18px; }
.also { font-size: 12px; color: var(--ink-3); margin: -4px 0 6px; word-break: break-all; }

/* tables */
.tablewrap { overflow-x: auto; border: 1px solid var(--rule); border-radius: 8px; background: var(--panel); }
table { border-collapse: collapse; width: 100%; font-size: 13.5px; }
th, td { text-align: left; padding: 7px 12px; border-bottom: 1px solid var(--rule); vertical-align: top; }
th { font-weight: 600; color: var(--ink-2); font-size: 12.5px; background: var(--wash); white-space: nowrap; }
tr:last-child td { border-bottom: 0; }
td.num, th.num { text-align: right; white-space: nowrap; }
td.sql { font-family: var(--mono); font-size: 12px; color: var(--ink); min-width: 320px; max-width: 640px;
  white-space: pre-wrap; word-break: break-word; }
td.sql .more { font-family: var(--sans); font-size: 12px; margin-left: 6px; color: var(--series);
  background: none; border: 0; padding: 0; cursor: pointer; }
tr.link { cursor: pointer; }
tr.link:hover td { background: var(--wash); }
.tag { display: inline-block; font-size: 11.5px; font-weight: 650; padding: 1px 7px; border-radius: 10px;
  background: var(--critical); color: #fff; }
.tag.soft { background: var(--wash); color: var(--ink-2); font-weight: 500; }

/* overview */
.verdict { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 0;
  border: 1px solid var(--rule); border-radius: 8px; background: var(--panel); margin-bottom: 30px; }
.verdict div { padding: 14px 18px; border-right: 1px solid var(--rule); }
.verdict div:last-child { border-right: 0; }
.verdict dt { font-size: 13px; color: var(--ink-2); }
.verdict dd { margin: 2px 0 0; font-size: 24px; font-weight: 650; }
.verdict dd small { font-size: 13px; font-weight: 400; color: var(--ink-2); margin-left: 4px; }
ul.notes { list-style: none; padding: 0; margin: 0; border: 1px solid var(--rule); border-radius: 8px;
  background: var(--panel); }
ul.notes li { display: grid; grid-template-columns: 112px 1fr; gap: 14px; padding: 11px 16px;
  border-bottom: 1px solid var(--rule); }
ul.notes li:last-child { border-bottom: 0; }
ul.notes b { font-weight: 600; }
.sev { display: inline-flex; align-items: center; gap: 6px; font-size: 13px; font-weight: 600; }
.sev.warning { color: var(--ink); }
.sev.info { color: var(--ink-2); font-weight: 500; }

/* incident */
.ihead { display: flex; justify-content: space-between; gap: 20px; flex-wrap: wrap; align-items: flex-start;
  margin-bottom: 18px; }
.ihead h2 { font-size: 26px; }
.facts { display: flex; flex-wrap: wrap; gap: 8px 26px; margin: 8px 0 0; padding: 0; }
.facts div dt { font-size: 12.5px; color: var(--ink-2); }
.facts div dd { margin: 0; font-weight: 600; }
.callout { border-left: 3px solid var(--critical); background: var(--panel); padding: 10px 14px;
  border-radius: 0 6px 6px 0; margin: 0 0 22px; max-width: 90ch; }
.callout.plain { border-left-color: var(--rule-strong); }
.areas { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 10px; }
.areas span { font-size: 12.5px; padding: 2px 9px; border: 1px solid var(--rule-strong); border-radius: 12px;
  color: var(--ink-2); }
.grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(360px, 1fr)); gap: 14px; }
.chart { background: var(--panel); border: 1px solid var(--rule); border-radius: 8px; padding: 12px 14px 8px;
  position: relative; }
.chart h4 { margin: 0; font-size: 13.5px; font-weight: 600; word-break: break-all; }
.chart .peak { font-size: 13px; color: var(--ink-2); margin: 1px 0 6px; }
.chart .peak b { color: var(--ink); font-size: 15px; }
.chart svg { display: block; width: 100%; height: 150px; overflow: visible; touch-action: pan-y; }
.legend { display: flex; gap: 16px; font-size: 12.5px; color: var(--ink-2); margin: 0 0 12px; flex-wrap: wrap; }
.legend span { display: inline-flex; align-items: center; gap: 6px; }
details.ctx { border: 1px solid var(--rule); border-radius: 8px; background: var(--panel); margin: 0 0 12px; }
details.ctx > summary { cursor: pointer; padding: 12px 16px; display: flex; align-items: baseline; gap: 10px;
  list-style: none; }
details.ctx > summary::-webkit-details-marker { display: none; }
details.ctx > summary::before { content: ""; width: 7px; height: 7px; border-right: 2px solid var(--ink-3);
  border-bottom: 2px solid var(--ink-3); transform: rotate(-45deg); transition: transform .15s; flex: none;
  align-self: center; }
details.ctx[open] > summary::before { transform: rotate(45deg); }
details.ctx > summary h3 { margin: 0; font-size: 15px; }
details.ctx > summary .muted { font-size: 13px; }
details.ctx .body { padding: 0 16px 14px; }
details.ctx .body .tablewrap { border-radius: 6px; }
.note { font-size: 13px; color: var(--ink-2); margin: 0 0 10px; max-width: 90ch; }

/* tooltip */
.tip { position: fixed; pointer-events: none; z-index: 20; background: var(--panel); color: var(--ink);
  border: 1px solid var(--rule-strong); border-radius: 6px; padding: 7px 10px; font-size: 12.5px;
  box-shadow: 0 4px 14px rgba(0,0,0,.12); min-width: 150px; opacity: 0; transition: opacity .08s; }
.tip.on { opacity: 1; }
.tip .tt { color: var(--ink-2); margin-bottom: 3px; }
.tip .row { display: flex; align-items: center; gap: 8px; justify-content: space-between; }
.tip .row span:first-child { display: inline-flex; align-items: center; gap: 6px; color: var(--ink-2); }
.tip .row b { font-weight: 650; }
.tip i.k { display: inline-block; width: 12px; height: 0; border-top: 2px solid; }

/* guide */
.guide { max-width: 76ch; }
.guide h3 { margin-top: 26px; }
.guide p, .guide li { color: var(--ink); }
.guide ol, .guide ul { padding-left: 20px; }
.guide li { margin-bottom: 6px; }
.guide dl dt { font-weight: 600; margin-top: 10px; }
.guide dl dd { margin: 2px 0 0; color: var(--ink-2); }

footer { color: var(--ink-3); font-size: 12.5px; padding: 0 0 40px; }

@media (max-width: 720px) {
  .wrap { padding: 0 16px; }
  ul.notes li { grid-template-columns: 1fr; gap: 2px; }
  .grid { grid-template-columns: 1fr; }
  .verdict div { border-right: 0; border-bottom: 1px solid var(--rule); }
}
@media (prefers-reduced-motion: reduce) { * { transition: none !important; } }
@media print {
  nav.tabs, .tools, .tip { display: none !important; }
  [role="tabpanel"][hidden] { display: block !important; }
  [role="tabpanel"] { break-before: page; }
  details.ctx { break-inside: avoid; }
  body { background: #fff; }
}
</style>
</head>
<body>
<header class="top wrap">
  <div class="toprow">
    <p class="cluster" id="cluster"></p>
    <div class="tools">
      <button class="ghost" id="theme" type="button">Dark theme</button>
      <button class="ghost" id="print" type="button">Print</button>
    </div>
  </div>
  <h1 id="headline"></h1>
  <p class="sub" id="subline"></p>
  <div class="strip" id="strip" aria-label="Unusual areas through the window"></div>
</header>
<nav class="tabs" aria-label="Report sections"><div class="wrap"><div class="tablist" role="tablist" id="tablist"></div></div></nav>
<main class="wrap" id="panels"></main>
<footer class="wrap" id="foot"></footer>
<div class="tip" id="tip" role="tooltip"></div>
<script id="report-data" type="application/json">__DATA__</script>
<script>
(function () {
"use strict";
var R = JSON.parse(document.getElementById("report-data").textContent);
var SVGNS = "http://www.w3.org/2000/svg";

/* ---------- small helpers ---------- */
function el(tag, attrs, kids) {
  var e = document.createElement(tag);
  if (attrs) for (var k in attrs) {
    if (k === "text") e.textContent = attrs[k];
    else if (k === "cls") e.className = attrs[k];
    else if (k.slice(0, 2) === "on") e.addEventListener(k.slice(2), attrs[k]);
    else e.setAttribute(k, attrs[k]);
  }
  (kids || []).forEach(function (c) { if (c != null) e.appendChild(typeof c === "string" ? document.createTextNode(c) : c); });
  return e;
}
function sv(tag, attrs) {
  var e = document.createElementNS(SVGNS, tag);
  for (var k in attrs || {}) e.setAttribute(k, attrs[k]);
  return e;
}
function hm(iso) { return iso ? iso.slice(11, 16) : "-"; }
function hms(iso) { return iso ? iso.slice(11, 19) : "-"; }
function ms(iso) { return Date.parse(iso); }
function pad2(n) { return String(n).padStart(2, "0"); }
function plural(n, w) { return n + " " + w + (n === 1 ? "" : "s"); }
function offsetOf(iso) { var m = /(Z|[+-]\d\d:?\d\d)$/.exec(iso); return m ? m[1] : "Z"; }
function offsetMin(iso) { var o = offsetOf(iso); return o === "Z" ? 0 : (o[0] === "-" ? -1 : 1) * (+o.slice(1, 3) * 60 + +o.slice(-2)); }
function offsetLabel(iso) { var o = offsetOf(iso); return o === "Z" || /^[+-]00:?00$/.test(o) ? "UTC" : "UTC" + o.replace("-", "−"); }
function dayShort(iso) {
  var d = new Date(Date.UTC(+iso.slice(0, 4), +iso.slice(5, 7) - 1, +iso.slice(8, 10)));
  return d.toLocaleDateString("en-GB", { weekday: "short", day: "numeric", month: "short", timeZone: "UTC" });
}
function dateLabel(iso) {
  var d = new Date(Date.UTC(+iso.slice(0, 4), +iso.slice(5, 7) - 1, +iso.slice(8, 10)));
  return d.toLocaleDateString("en-GB", { weekday: "short", day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
}
function num(v, digits) {
  if (v == null || isNaN(v)) return "-";
  var a = Math.abs(v);
  if (a >= 1e9) return (v / 1e9).toFixed(2) + "G";
  if (a >= 1e6) return (v / 1e6).toFixed(2) + "M";
  if (a >= 1e4) return (v / 1e3).toFixed(1) + "k";
  if (a >= 100 || v === Math.round(v)) return Math.round(v).toLocaleString("en-US");
  return v.toFixed(digits != null ? digits : (a >= 10 ? 1 : 2));
}
function fmt(v, u) {
  if (v == null || isNaN(v)) return "-";
  if (u === "B" || u === "B/s") {
    var units = [["GB", 1e9], ["MB", 1e6], ["kB", 1e3]];
    for (var i = 0; i < units.length; i++) if (Math.abs(v) >= units[i][1])
      return (v / units[i][1]).toFixed(1) + " " + units[i][0] + (u === "B/s" ? "/s" : "");
    return Math.round(v) + " B" + (u === "B/s" ? "/s" : "");
  }
  if (u === "kB" || u === "kB/s") return fmt(v * 1024, u === "kB" ? "B" : "B/s");
  if (u === "s") {
    if (Math.abs(v) >= 3600) return (v / 3600).toFixed(1) + " h";
    if (Math.abs(v) >= 120) return (v / 60).toFixed(1) + " min";
    return num(v) + " s";
  }
  var suf = { "ms": " ms", "ms/s": " ms/s", "%": "%", "/s": "/s" }[u] || "";
  return num(v) + suf;
}
function ms2(v) { return v == null ? "-" : (v >= 60000 ? (v / 60000).toFixed(1) + " min" : v >= 1000 ? (v / 1000).toFixed(1) + " s" : Math.round(v) + " ms"); }
var NICE = {
  disk: "Disk I/O", memory: "Memory", network: "Network", sessions: "Sessions", locks: "Locks",
  maintenance: "Vacuum and maintenance", instance: "Sessions (instance)", wal: "WAL", checkpointer: "Checkpointer and background writer",
  io: "pg_stat_io", archiver: "Archiver", pgss_info: "pg_stat_statements info", slru: "SLRU caches", slots: "Replication slots",
  slot_stats: "Slot stats", replication: "Replication", wal_files: "WAL files", dbstate: "dba.state checks",
  ash: "Active sessions (ash)", lock_totals: "Locks held", lock_tree: "Lock waits", database_stats: "Database counters", temp_files: "Temp files",
  subxact: "Subtransactions", xmin_holders: "xmin holders", conn_count: "Connections", vacuum_progress: "Vacuum",
  progress: "Maintenance", xid_age: "Transaction ID age", loadavg: "Load average", cpu: "CPU and run queue", mem: "Memory",
  psi: "Pressure (PSI)", vmstat_counters: "Kernel VM counters", vmstat: "vmstat", iostat: "Disks (iostat)",
  netdev: "Network", tcp: "TCP", sockets: "Sockets", pg_processes: "Postgres processes", dstate: "D-state processes",
  df: "Disk space", numa: "NUMA", mem_private: "Process memory"
};
function areaName(a) { return NICE[a] || a; }

/* status icons: shape + label, never color alone */
function diamond(color) {
  var s = sv("svg", { width: 12, height: 12, viewBox: "0 0 12 12", "aria-hidden": "true" });
  s.appendChild(sv("rect", { x: 2.5, y: 2.5, width: 7, height: 7, transform: "rotate(45 6 6)", fill: color, rx: 1 }));
  return s;
}
function ring(color) {
  var s = sv("svg", { width: 12, height: 12, viewBox: "0 0 12 12", "aria-hidden": "true" });
  s.appendChild(sv("circle", { cx: 6, cy: 6, r: 4, fill: "none", stroke: color, "stroke-width": 2 }));
  return s;
}
function triangle(color) {
  var s = sv("svg", { width: 12, height: 12, viewBox: "0 0 12 12", "aria-hidden": "true" });
  s.appendChild(sv("path", { d: "M6 1.2 L11 10.5 L1 10.5 Z", fill: color }));
  return s;
}
function incidentStatus(x) {
  var n = R.night_max.length, box = el("span", { cls: "statusbox" }), line;
  if (x.nights === 0) line = el("span", { cls: "status critical" }, [diamond("var(--critical)"), "Not seen on the " + n + " earlier days"]);
  else if (x.same_time) line = el("span", { cls: "status seen" }, [ring("var(--ink-3)"), "At this time on " + x.same_time + " of " + n + " earlier days"]);
  else if (x.nights != null) line = el("span", { cls: "status seen" }, [ring("var(--ink-3)"), "This kind, as big, on " + x.nights + " of " + n + " earlier days"]);
  else line = el("span", { cls: "status seen" }, [ring("var(--ink-3)"), "No earlier days to compare"]);
  box.appendChild(line);
  if (x.nights === 0 && x.other_kind) box.appendChild(el("span", { cls: "status seen sub", text: x.other_kind + " had one as big, of another kind" }));
  if (x.hourly) box.appendChild(el("span", { cls: "status seen sub", text: "Every hour at :" + pad2(x.hourly.minute) + " (" + x.hourly.count + " times)" }));
  return box;
}

/* ---------- tooltip ---------- */
var tip = document.getElementById("tip");
function showTip(ev, title, rows) {
  tip.textContent = "";
  tip.appendChild(el("div", { cls: "tt", text: title }));
  rows.forEach(function (r) {
    var key = el("span", null, []);
    if (r.color) { var k = el("i", { cls: "k" }); k.style.borderColor = r.color; if (r.dash) k.style.borderTopStyle = "dashed"; key.appendChild(k); }
    key.appendChild(document.createTextNode(r.label));
    tip.appendChild(el("div", { cls: "row" }, [key, el("b", { text: r.value })]));
  });
  var x = ev.clientX + 14, y = ev.clientY + 14, w = tip.offsetWidth, h = tip.offsetHeight;
  if (x + w > window.innerWidth - 8) x = ev.clientX - w - 14;
  if (y + h > window.innerHeight - 8) y = ev.clientY - h - 14;
  tip.style.left = x + "px"; tip.style.top = y + "px";
  tip.classList.add("on");
}
function hideTip() { tip.classList.remove("on"); }

/* ---------- header ---------- */
var inc = R.incidents, n = R.night_max.length, hist = R.baseline.kind === "history";
var fresh = inc.filter(function (x) { return x.nights === 0; });
document.getElementById("cluster").appendChild(el("span", null, ["Anomaly report for ", el("b", { text: R.cluster })]));
var head;
if (!inc.length) head = hist ? "Quiet: nothing unusual compared with the " + n + " earlier days" : "No incident found";
else if (hist && fresh.length) head = plural(fresh.length, "incident") + " unlike anything on the " + n + " earlier days";
else if (hist) head = "Nothing new: " + plural(inc.length, "incident") + ", all of a kind seen on earlier days";
else head = plural(inc.length, "incident") + " found";
document.getElementById("headline").textContent = head;
/* the last moment of the window says which day it ends on (00:00 is still the day before) */
var lastDay = new Date(ms(R.to) - 1000 + offsetMin(R.to) * 60e3).toISOString().slice(0, 10);
var oneDay = lastDay === R.from.slice(0, 10);
var range = oneDay ? dateLabel(R.from) + ", " + hm(R.from) + " to " + hm(R.to)
  : dayShort(R.from) + " " + hm(R.from) + " to " + dateLabel(lastDay) + " " + hm(R.to);
/* earlier days are named after the day their window ends, as the report folders are */
document.getElementById("subline").textContent = range + " (" + offsetLabel(R.from) + "). " +
  (hist ? "Compared with the same hours " + (oneDay ? "on " : "of the windows ending ") + R.baseline.days.join(", ") + "."
  : "No earlier days in the logs: each moment is compared with the rest of the window.");
document.title = R.cluster + ": " + head;

/* ---------- night strip ---------- */
function drawStrip() {
  var box = document.getElementById("strip");
  box.textContent = "";
  var W = Math.max(320, box.clientWidth), H = 112, top = 34, base = 90;
  var t = R.timeline.t.map(ms), a = R.timeline.areas, m = R.timeline.metrics;
  if (!t.length) return;
  var t0 = ms(R.from), t1 = ms(R.to), span = t1 - t0 || 1;
  var x = function (v) { return (v - t0) / span * W; };
  var maxA = Math.max(4, Math.max.apply(null, a));
  var bw = Math.max(1, W / t.length - (W / t.length > 3 ? 1 : 0));
  var s = sv("svg", { viewBox: "0 0 " + W + " " + H, height: H, role: "img",
    "aria-label": "Number of unusual areas per " + R.settings.step + " through the window, incidents marked above" });
  // incident windows
  var inWin = new Array(t.length).fill(null);
  inc.forEach(function (x0) {
    var s0 = ms(x0.start), e0 = ms(x0.end);
    t.forEach(function (v, i) { if (v >= s0 && v <= e0) inWin[i] = x0; });
  });
  // baseline + hour ticks
  s.appendChild(sv("line", { x1: 0, x2: W, y1: base + .5, y2: base + .5, stroke: "var(--rule-strong)" }));
  var hour = 3600e3, first = Math.ceil(t0 / hour) * hour, every = span > 10 * hour ? 2 : 1;
  if (span < 2 * hour) { hour = 15 * 60e3; first = Math.ceil(t0 / hour) * hour; }
  var offMin = offsetMin(R.from);
  var k = 0;
  for (var v = first; v <= t1; v += hour, k++) {
    if (k % every) continue;
    var lt = new Date(v + offMin * 60e3), lab = String(lt.getUTCHours()).padStart(2, "0") + ":" + String(lt.getUTCMinutes()).padStart(2, "0");
    s.appendChild(sv("line", { x1: x(v), x2: x(v), y1: base, y2: base + 4, stroke: "var(--ink-3)" }));
    var tx = sv("text", { x: x(v), y: base + 17, "text-anchor": "middle", "font-size": 11.5, fill: "var(--ink-2)" });
    tx.textContent = lab; s.appendChild(tx);
  }
  // bars
  t.forEach(function (v, i) {
    if (!a[i]) return;
    var h = Math.max(2, a[i] / maxA * (base - top));
    var w = inWin[i], col = w ? (w.nights === 0 ? "var(--critical)" : "var(--series)") : "var(--strip)";
    s.appendChild(sv("rect", { x: x(v), y: base - h, width: bw, height: h, fill: col, rx: bw > 3 ? 1 : 0 }));
  });
  // incident brackets; labels on two rows, a label that still collides is left out (the bracket stays)
  var rowsEnd = [-1e9, -1e9];
  inc.slice().sort(function (p, q) { return ms(p.start) - ms(q.start); }).forEach(function (x0, j) {
    var xs = x(ms(x0.start)), xe = Math.max(xs + 3, x(ms(x0.end)) + bw);
    var lw = 10 + 7 * String(x0.id).length, cx = (xs + xe) / 2, row = -1;
    for (var rr = 0; rr < 2; rr++) if (cx - lw / 2 > rowsEnd[rr] + 3) { row = rr; break; }
    if (row >= 0) rowsEnd[row] = cx + lw / 2;
    var g = sv("g", { class: "bracket", tabindex: 0, role: "link", "aria-label": "Incident " + x0.id + " at " + hm(x0.start) });
    g.style.cursor = "pointer";
    var col = x0.nights === 0 ? "var(--critical)" : "var(--ink-2)";
    var yb = 22;
    g.appendChild(sv("path", { d: "M" + xs + " " + (yb + 5) + " V" + yb + " H" + xe + " V" + (yb + 5), fill: "none", stroke: col, "stroke-width": 1.5 }));
    if (row >= 0) {
      var ly = row === 0 ? yb - 5 : yb - 18;
      if (row === 1) g.appendChild(sv("line", { x1: cx, x2: cx, y1: ly + 2, y2: yb, stroke: col, "stroke-width": 1 }));
      var lab = sv("text", { x: cx, y: ly, "text-anchor": "middle", "font-size": 12, "font-weight": 650, fill: x0.nights === 0 ? "var(--critical-ink)" : "var(--ink)" });
      lab.textContent = "#" + x0.id; g.appendChild(lab);
    }
    g.appendChild(sv("rect", { x: xs - 8, y: 0, width: xe - xs + 16, height: base, fill: "transparent" }));
    g.addEventListener("click", function () { select("incident-" + x0.id); });
    g.addEventListener("keydown", function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); select("incident-" + x0.id); } });
    s.appendChild(g);
  });
  // hover: nearest point
  var hit = sv("rect", { x: 0, y: top - 2, width: W, height: base - top + 2, fill: "transparent" });
  var cross = sv("line", { y1: top - 2, y2: base, stroke: "var(--ink-3)", "stroke-dasharray": "2 2", visibility: "hidden" });
  s.insertBefore(hit, s.firstChild); s.appendChild(cross);
  s.addEventListener("pointermove", function (ev) {
    if (ev.target.closest && ev.target.closest(".bracket")) { cross.setAttribute("visibility", "hidden"); }
    var r = s.getBoundingClientRect(), px = (ev.clientX - r.left) / r.width * W;
    var i = Math.max(0, Math.min(t.length - 1, Math.round((px / W * span + t0 - t[0]) / ((t[t.length - 1] - t[0]) / Math.max(1, t.length - 1)))));
    cross.setAttribute("x1", x(t[i]) + bw / 2); cross.setAttribute("x2", x(t[i]) + bw / 2); cross.setAttribute("visibility", "visible");
    var rows = [{ label: "areas unusual", value: String(a[i]) }, { label: "metrics unusual", value: String(m[i]) }];
    if (inWin[i]) rows.push({ label: "incident", value: "#" + inWin[i].id });
    showTip(ev, hms(R.timeline.t[i]), rows);
  });
  s.addEventListener("pointerleave", function () { cross.setAttribute("visibility", "hidden"); hideTip(); });
  box.appendChild(s);
  var cap = el("div", { cls: "cap" });
  var keys = el("div");
  function key(color, text) { var i = el("i"); i.style.background = color; return el("span", { cls: "key" }, [i, text]); }
  keys.appendChild(key("var(--strip)", "unusual areas, no incident"));
  keys.appendChild(key("var(--series)", "incident of a kind seen on earlier days"));
  if (hist) keys.appendChild(key("var(--critical)", "incident not seen before"));
  cap.appendChild(keys);
  cap.appendChild(el("span", { text: "Bar height: areas unusual at once (tallest " + Math.max.apply(null, a) + "). Click a bracket to open it." }));
  box.appendChild(cap);
}

/* ---------- tables ---------- */
function table(rows, cols, opts) {
  opts = opts || {};
  if (!rows || !rows.length) return el("p", { cls: "muted small", text: opts.empty || "Nothing recorded." });
  var thead = el("tr", null, cols.map(function (c) { return el("th", { cls: c.num ? "num" : "", text: c.label, scope: "col" }); }));
  var body = el("tbody");
  rows.forEach(function (r) {
    var tr = el("tr");
    if (opts.onrow) { tr.className = "link"; tr.tabIndex = 0; tr.addEventListener("click", function () { opts.onrow(r); });
      tr.addEventListener("keydown", function (e) { if (e.key === "Enter") opts.onrow(r); }); }
    cols.forEach(function (c) {
      var v = c.get ? c.get(r) : r[c.key];
      var td = el("td", { cls: c.sql ? "sql" : c.num ? "num" : "" });
      if (v instanceof Node) td.appendChild(v);
      else if (c.sql) sqlCell(td, v == null ? "" : String(v));
      else td.textContent = v == null || v === "" ? (c.blank != null ? c.blank : "-") : String(v);
      tr.appendChild(td);
    });
    body.appendChild(tr);
  });
  return el("div", { cls: "tablewrap" }, [el("table", null, [el("thead", null, [thead]), body])]);
}
function sqlCell(td, text) {
  text = text.replace(/\s+/g, " ").trim();
  if (text.length <= 220) { td.textContent = text || "-"; return; }
  var span = el("span", { text: text.slice(0, 200) + "…" });
  var b = el("button", { cls: "more", type: "button", text: "show all" });
  b.addEventListener("click", function (e) {
    e.stopPropagation();
    var full = span.textContent.length > 205;
    span.textContent = full ? text.slice(0, 200) + "…" : text;
    b.textContent = full ? "show all" : "show less";
  });
  td.appendChild(span); td.appendChild(b);
}

/* ---------- line chart with usual range ---------- */
function lineChart(c, x0) {
  var wrap = el("div", { cls: "chart" });
  var peak = x0.metrics.filter(function (q) { return q.metric === c.metric; })[0];
  wrap.appendChild(el("h4", { text: c.metric }));
  if (peak.also && peak.also.length) wrap.appendChild(el("p", { cls: "also", text: "same on " + peak.also.join(", ") }));
  wrap.appendChild(el("p", { cls: "peak" }, [el("b", { text: fmt(peak.value, c.unit) }), " at " + hm(peak.at) + ", usual " + fmt(peak.baseline, c.unit)]));
  var holder = el("div");
  wrap.appendChild(holder);
  wrap._draw = function () {
    holder.textContent = "";
    var W = Math.max(260, holder.clientWidth), H = 150, L = 52, Rm = 8, T = 6, B = 22;
    var t = c.t.map(ms), pts = [];
    var vals = [];
    for (var i = 0; i < t.length; i++) [c.v[i], c.med[i], c.lo[i], c.hi[i]].forEach(function (v) { if (v != null && isFinite(v)) vals.push(v); });
    if (!vals.length) return;
    var lo = Math.min.apply(null, vals), hi = Math.max.apply(null, vals);
    if (lo > 0 && lo < hi * 0.35) lo = 0;
    if (hi === lo) { hi = lo + 1; }
    var pad = (hi - lo) * 0.06; hi += pad; if (lo !== 0) lo -= pad;
    var t0 = t[0], t1 = t[t.length - 1] || t0 + 1;
    var X = function (v) { return L + (v - t0) / (t1 - t0) * (W - L - Rm); };
    var Y = function (v) { return T + (hi - v) / (hi - lo) * (H - T - B); };
    var s = sv("svg", { viewBox: "0 0 " + W + " " + H, role: "img", "aria-label": c.metric + ": value and usual range around the incident" });
    // incident window
    var ws = X(Math.max(t0, ms(x0.start))), we = X(Math.min(t1, ms(x0.end) + stepMs()));
    s.appendChild(sv("rect", { x: ws, y: T, width: Math.max(2, we - ws), height: H - T - B, fill: "var(--window)" }));
    // grid + y labels
    [lo, (lo + hi) / 2, hi].forEach(function (v, j) {
      s.appendChild(sv("line", { x1: L, x2: W - Rm, y1: Y(v) + .5, y2: Y(v) + .5, stroke: "var(--rule)" }));
      var tx = sv("text", { x: L - 6, y: Y(v) + 4, "text-anchor": "end", "font-size": 11, fill: "var(--ink-3)" });
      tx.textContent = fmt(v, c.unit).replace(" ", " "); s.appendChild(tx);
    });
    // x labels
    [0, Math.floor((t.length - 1) / 2), t.length - 1].forEach(function (i, j) {
      var tx = sv("text", { x: X(t[i]), y: H - 6, "text-anchor": j === 0 ? "start" : j === 2 ? "end" : "middle", "font-size": 11, fill: "var(--ink-3)" });
      tx.textContent = hm(c.t[i]); s.appendChild(tx);
    });
    // band
    var up = [], dn = [];
    for (i = 0; i < t.length; i++) if (c.lo[i] != null && c.hi[i] != null) { up.push(X(t[i]) + "," + Y(c.hi[i])); dn.unshift(X(t[i]) + "," + Y(c.lo[i])); }
    if (up.length) s.appendChild(sv("polygon", { points: up.concat(dn).join(" "), fill: "var(--band)" }));
    // median
    function path(arr) {
      var d = "", pen = false;
      for (var i = 0; i < t.length; i++) {
        if (arr[i] == null || !isFinite(arr[i])) { pen = false; continue; }
        d += (pen ? "L" : "M") + X(t[i]).toFixed(1) + " " + Y(arr[i]).toFixed(1); pen = true;
      }
      return d;
    }
    s.appendChild(sv("path", { d: path(c.med), fill: "none", stroke: "var(--ink-2)", "stroke-width": 1.5, "stroke-dasharray": "4 3" }));
    s.appendChild(sv("path", { d: path(c.v), fill: "none", stroke: "var(--series)", "stroke-width": 2, "stroke-linejoin": "round", "stroke-linecap": "round" }));
    // peak marker
    var pi = c.t.indexOf(peak.at);
    if (pi >= 0 && c.v[pi] != null) s.appendChild(sv("circle", { cx: X(t[pi]), cy: Y(c.v[pi]), r: 4, fill: "var(--series)", stroke: "var(--panel)", "stroke-width": 2 }));
    // hover
    var cross = sv("line", { y1: T, y2: H - B, stroke: "var(--ink-3)", visibility: "hidden" });
    var dot = sv("circle", { r: 4, fill: "var(--series)", stroke: "var(--panel)", "stroke-width": 2, visibility: "hidden" });
    s.appendChild(cross); s.appendChild(dot);
    var hit = sv("rect", { x: L, y: 0, width: W - L - Rm, height: H - B, fill: "transparent" });
    s.appendChild(hit);
    function at(ev) {
      var r = s.getBoundingClientRect(), px = (ev.clientX - r.left) / r.width * W;
      var best = 0, bd = Infinity;
      for (var i = 0; i < t.length; i++) { var d = Math.abs(X(t[i]) - px); if (d < bd) { bd = d; best = i; } }
      return best;
    }
    hit.addEventListener("pointermove", function (ev) {
      var i = at(ev), xx = X(t[i]);
      cross.setAttribute("x1", xx); cross.setAttribute("x2", xx); cross.setAttribute("visibility", "visible");
      if (c.v[i] != null) { dot.setAttribute("cx", xx); dot.setAttribute("cy", Y(c.v[i])); dot.setAttribute("visibility", "visible"); }
      else dot.setAttribute("visibility", "hidden");
      showTip(ev, hms(c.t[i]), [
        { label: "value", value: fmt(c.v[i], c.unit), color: "var(--series)" },
        { label: "usual", value: fmt(c.med[i], c.unit), color: "var(--ink-2)", dash: true },
        { label: "usual range", value: fmt(c.lo[i], c.unit) + " to " + fmt(c.hi[i], c.unit) }]);
    });
    hit.addEventListener("pointerleave", function () { cross.setAttribute("visibility", "hidden"); dot.setAttribute("visibility", "hidden"); hideTip(); });
    holder.appendChild(s);
  };
  return wrap;
}
function stepMs() { var s = R.settings.step, m = /^(\d+)(h|min|s)$/.exec(s); if (!m) return 60e3; return +m[1] * { h: 3600e3, min: 60e3, s: 1e3 }[m[2]]; }

/* ---------- panels ---------- */
var tabs = [], panels = {};
function addTab(id, label, build, opts) {
  opts = opts || {};
  var b = el("button", { cls: "tab" + (opts.sep ? " sep" : ""), role: "tab", id: "tab-" + id, "aria-controls": "panel-" + id,
    "aria-selected": "false", tabindex: "-1", type: "button" });
  if (opts.mark) b.appendChild(el("span", { cls: "newmark", "aria-hidden": "true" }));
  b.appendChild(el("span", { text: label }));
  if (opts.time) b.appendChild(el("span", { cls: "t", text: opts.time }));
  if (opts.aria) b.setAttribute("aria-label", opts.aria);
  b.addEventListener("click", function () { select(id); });
  document.getElementById("tablist").appendChild(b);
  var p = el("section", { role: "tabpanel", id: "panel-" + id, "aria-labelledby": "tab-" + id, hidden: "", tabindex: "0" });
  document.getElementById("panels").appendChild(p);
  tabs.push(id); panels[id] = { el: p, build: build, built: false, tab: b };
}
function select(id, noHash) {
  if (!panels[id]) id = "overview";
  tabs.forEach(function (k) {
    var on = k === id, P = panels[k];
    P.tab.setAttribute("aria-selected", on ? "true" : "false"); P.tab.tabIndex = on ? 0 : -1;
    if (on) { P.el.removeAttribute("hidden"); if (!P.built) { P.build(P.el); P.built = true; } redraw(P.el); }
    else P.el.setAttribute("hidden", "");
  });
  if (!noHash) history.replaceState(null, "", "#" + id);
  panels[id].tab.scrollIntoView({ block: "nearest", inline: "nearest" });
  var nav = document.querySelector("nav.tabs");
  if (nav.getBoundingClientRect().top <= 0) window.scrollTo({ top: nav.offsetTop, behavior: "auto" });
}
document.getElementById("tablist").addEventListener("keydown", function (e) {
  var i = tabs.indexOf(location.hash.slice(1)); if (i < 0) i = 0;
  var j = e.key === "ArrowRight" ? i + 1 : e.key === "ArrowLeft" ? i - 1 : e.key === "Home" ? 0 : e.key === "End" ? tabs.length - 1 : null;
  if (j == null) return;
  e.preventDefault(); j = (j + tabs.length) % tabs.length; select(tabs[j]); panels[tabs[j]].tab.focus();
});
function redraw(root) { root.querySelectorAll(".chart").forEach(function (c) { if (c._draw) c._draw(); }); }
function section(parent, title, lede) {
  var s = el("section", { cls: "block" });
  s.appendChild(el("h2", { text: title }));
  if (lede) s.appendChild(el("p", { cls: "lede", text: lede }));
  parent.appendChild(s); return s;
}

/* overview */
addTab("overview", "Overview", function (p) {
  var dl = el("dl", { cls: "verdict" });
  function fact(label, value, small) { dl.appendChild(el("div", null, [el("dt", { text: label }), el("dd", null, [String(value), small ? el("small", { text: small }) : null])])); }
  fact("Incidents", inc.length, R.minor.length ? "+" + R.minor.length + " minor" : "");
  if (hist) fact("Not seen before", fresh.length, "of " + inc.length);
  fact("Standing conditions", R.standing.length, R.standing.filter(function (s) { return s.severity === "warning"; }).length + " to act on");
  fact("Drifted metrics", R.drift.length);
  fact("Metrics watched", R.n_metrics, "every " + R.settings.step);
  p.appendChild(dl);

  var s = section(p, "Incidents", "Moments when several parts of the system were unusual at the same time, biggest first. Open one for its charts and what was running.");
  s.appendChild(table(inc, [
    { label: "#", get: function (x) { return "#" + x.id; } },
    { label: "When", get: function (x) { return hm(x.start) + " to " + hm(x.context.window[1]); } },
    { label: "Minutes", num: true, get: function (x) { return Math.round(x.minutes); } },
    { label: "Score", num: true, get: function (x) { return Math.round(x.score); } },
    { label: "Compared with earlier days", get: function (x) { return incidentStatus(x); } },
    { label: "Areas at peak", num: true, get: function (x) { return x.peak_areas; } },
    { label: "Strongest signals", get: function (x) {
      var d = el("span"); x.metrics.slice(0, 3).forEach(function (q, i) { if (i) d.appendChild(el("br")); d.appendChild(document.createTextNode(q.metric + "  " + fmt(q.value, q.unit))); }); return d; } },
    { label: "", get: function (x) { return x.follows ? el("span", { cls: "tag soft", text: "after #" + x.follows.id }) : ""; }, blank: "" }
  ], { onrow: function (x) { select("incident-" + x.id); }, empty: "No incident: no moment where " + R.settings.min_areas + " or more areas were unusual together." }));
  if (R.minor.length) s.appendChild(el("p", { cls: "note", style: "margin-top:10px", text: "Also " + plural(R.minor.length, "minor blip") + " below score " + R.settings.min_score + ", not detailed: " + R.minor.map(function (m) { return hm(m.start); }).join(", ") + "." }));
  if ((R.recurring || []).length) {
    s = section(p, "Recurring", "Incidents and blips at the same minute of the hour: something scheduled (cron, a collector, a batch). One cause each, however many times it shows.");
    s.appendChild(table(R.recurring, [
      { label: "When", get: function (r) { return "Every hour at :" + pad2(r.minute); } },
      { label: "Times", num: true, get: function (r) { return r.count + " in " + r.hours + " h"; } },
      { label: "Seen at", get: function (r) { return r.times.map(hm).join(", "); } },
      { label: "Incidents", get: function (r) {
        var d = el("span"); r.incidents.forEach(function (id, i) { if (i) d.appendChild(document.createTextNode(", "));
          d.appendChild(el("a", { href: "#incident-" + id, text: "#" + id })); }); return r.incidents.length ? d : "only minor blips"; } }]));
  }

  s = section(p, "Standing conditions", "True for the whole window, so no incident shows them. Worth a look even when nothing else happened.");
  if (!R.standing.length) s.appendChild(el("p", { cls: "muted", text: "None found." }));
  else {
    var ul = el("ul", { cls: "notes" });
    R.standing.forEach(function (n) {
      var sev = n.severity === "warning" ? el("span", { cls: "sev warning" }, [triangle("var(--warning)"), "Act on it"]) : el("span", { cls: "sev info" }, [ring("var(--ink-3)"), "Good to know"]);
      ul.appendChild(el("li", null, [sev, el("div", null, [el("b", { text: n.title + ". " }), n.detail || ""])]));
    });
    s.appendChild(ul);
  }

  if (hist) {
    s = section(p, "Drift", "Metrics that sat away from earlier days for a large part of the window. Not incidents: often a different workload (weekday against weekend, a new job), sometimes a slow problem.");
    s.appendChild(table(R.drift, [
      { label: "Metric", key: "metric" },
      { label: "", key: "direction" },
      { label: "Of the time", num: true, get: function (d) { return Math.round(d.share * 100) + "%"; } },
      { label: "This window (median)", num: true, get: function (d) { return fmt(d.tonight, d.unit); } },
      { label: "Earlier days", num: true, get: function (d) { return fmt(d.baseline, d.unit); } },
      { label: "Longest stretch", get: function (d) { return hm(d.longest_from) + " to " + hm(d.longest_to); } }
    ], { empty: "No metric drifted." }));
  }

  s = section(p, "Data quality", "Gaps or failed monitoring runs make an hour look quieter than it was.");
  var q = R.quality, items = [];
  if (q.failed.length) s.appendChild(table(q.failed, [{ label: "Target", key: "target" }, { label: "Check", key: "check" }, { label: "Status", key: "status" }, { label: "Runs", key: "runs", num: true }]));
  else items.push(q.daemon_runs ? "Every monitoring run succeeded." : "No _daemon/runs logs: failed runs are only known from error lines.");
  q.gaps.forEach(function (g) { items.push(g.source + ": no data from " + hm(g.from) + " to " + hm(g.to) + "."); });
  if (!q.gaps.length) items.push("No gaps in the instance and load average samples.");
  items.forEach(function (t) { s.appendChild(el("p", { cls: "muted small", text: t })); });
});

/* incidents */
inc.forEach(function (x) {
  addTab("incident-" + x.id, "#" + x.id, function (p) { buildIncident(p, x); },
    { time: hm(x.start), mark: x.nights === 0, aria: "Incident " + x.id + " at " + hm(x.start) + (x.nights === 0 ? ", not seen before" : "") });
});
function buildIncident(p, x) {
  var c = x.context;
  var head = el("div", { cls: "ihead" });
  var left = el("div");
  left.appendChild(el("h2", { text: "Incident " + x.id + ": " + hm(x.start) + " to " + hm(c.window[1]) }));
  left.appendChild(incidentStatus(x));
  var facts = el("dl", { cls: "facts" });
  [["Duration", Math.round(x.minutes) + " min"], ["Score", Math.round(x.score)], ["Areas at peak", x.peak_areas],
   ["Metrics at peak", x.peak_metrics]].forEach(function (f) { facts.appendChild(el("div", null, [el("dt", { text: f[0] }), el("dd", { text: String(f[1]) })])); });
  left.appendChild(facts);
  var areas = el("div", { cls: "areas", "aria-label": "Areas unusual" });
  x.areas.forEach(function (a) { areas.appendChild(el("span", { text: areaName(a) })); });
  left.appendChild(areas);
  head.appendChild(left);
  p.appendChild(head);

  // lead: what stands out, in plain words
  var newRun = c.running.filter(function (r) { return r.new; });
  var lead = [];
  if (x.follows) lead.push("Starts " + x.follows.gap_min + " min after incident #" + x.follows.id + " ended: possibly its aftermath.");
  newRun.forEach(function (r) {
    lead.push("New statement from " + r.user + (r.app ? " (" + r.app + ")" : "") + ", first seen " + hms(new Date(r.first * 1000 + offMs()).toISOString().replace("Z", "")) +
      ", running up to " + fmt(r.longest_s, "s") + " in " + plural(r.sessions, "session") + ": " + r.query.slice(0, 160) + (r.query.length > 160 ? "\u2026" : ""));
  });
  if (newRun.length) lead.push("New means pg_stat_statements first saw it during the incident: ad hoc or first-time SQL is a common cause of a one-off incident.");
  if (c.locks.length) lead.push("Sessions waited on locks: see Lock waits.");
  if (c.errors.length) lead.push("Some monitoring queries failed in this window: see the last section.");
  if (lead.length) p.appendChild(el("div", { cls: "callout" + (newRun.length ? "" : " plain") }, lead.map(function (t) { return el("p", { text: t, style: "margin:2px 0" }); })));

  var s = section(p, "Signals", "The most unusual metrics, at most three per area. The shaded column is the incident; the grey band is what earlier days (or the rest of this window) usually reached at that time.");
  var lg = el("div", { cls: "legend" });
  function lkey(text, style) { var i = el("i", { cls: "k" }); i.style.cssText = "display:inline-block;width:16px;" + style; return el("span", null, [i, text]); }
  lg.appendChild(lkey("value", "border-top:2px solid var(--series)"));
  lg.appendChild(lkey("usual", "border-top:2px dashed var(--ink-2)"));
  lg.appendChild(lkey("usual range", "height:10px;background:var(--band)"));
  lg.appendChild(lkey("incident", "height:10px;background:var(--window)"));
  s.appendChild(lg);
  var grid = el("div", { cls: "grid" });
  x.charts.forEach(function (ch) { grid.appendChild(lineChart(ch, x)); });
  s.appendChild(grid);
  var more = el("details", { cls: "ctx", style: "margin-top:14px" });
  more.appendChild(el("summary", null, [el("h3", { text: "All unusual metrics" }), el("span", { cls: "muted", text: String(x.metrics.length) })]));
  var body = el("div", { cls: "body" });
  body.appendChild(table(x.metrics, [
    { label: "Metric", get: function (q) { return q.metric + (q.also && q.also.length ? " (same on " + q.also.join(", ") + ")" : ""); } },
    { label: "Area", get: function (q) { return areaName(q.area); } },
    { label: "Peak at", get: function (q) { return hms(q.at); } },
    { label: "Value", num: true, get: function (q) { return fmt(q.value, q.unit); } },
    { label: "Usual", num: true, get: function (q) { return fmt(q.baseline, q.unit); } },
    { label: "Score", num: true, get: function (q) { return (q.z > 0 ? "+" : "") + Math.round(q.z); } }]));
  more.appendChild(body); s.appendChild(more);

  s = section(p, "What was running", "From the session samples, pg_stat_statements and table counters around the incident (" + hms(c.window[0]) + " to " + hms(c.window[1]) + ").");
  function ctx(title, count, node, open, note) {
    var d = el("details", { cls: "ctx" });
    if (open) d.setAttribute("open", "");
    d.appendChild(el("summary", null, [el("h3", { text: title }), el("span", { cls: "muted", text: count }) ]));
    var b = el("div", { cls: "body" });
    if (note) b.appendChild(el("p", { cls: "note", text: note }));
    b.appendChild(node); d.appendChild(b); s.appendChild(d);
  }
  ctx("Statements seen running", plural(c.running.length, "statement") + (newRun.length ? ", " + newRun.length + " new" : ""),
    table(c.running, [
      { label: "", get: function (r) { return r.new ? el("span", { cls: "tag", text: "new" }) : ""; }, blank: "" },
      { label: "User", key: "user" }, { label: "Application", key: "app", blank: "" },
      { label: "Sessions", key: "sessions", num: true }, { label: "Samples", key: "samples", num: true },
      { label: "First seen", get: function (r) { return hms(new Date(r.first * 1000 + offMs()).toISOString().replace("Z", "")); } },
      { label: "Longest", num: true, get: function (r) { return fmt(r.longest_s, "s"); } },
      { label: "Query", key: "query", sql: true }], { empty: "No client session was active in the samples." }), true,
    "New: pg_stat_statements first saw this statement during the incident (stats_since of its entry). Samples are every few seconds: very short statements can be missed.");
  ctx("Where the database time went", plural(c.ash.length, "row"), table(c.ash, [
      { label: "Avg sessions", key: "avg_sessions", num: true }, { label: "Session-seconds", key: "approx_s", num: true },
      { label: "Backend", key: "backend_type" }, { label: "User", key: "user" }, { label: "Wait", key: "wait" },
      { label: "query_id", key: "query_id" }]), false,
    "Active session samples (one every " + Math.round(c.ash_interval) + " s), idle sessions left out. CPU means running, not waiting.");
  ctx("pg_stat_statements over the incident", plural(c.pgss.length, "statement"), table(c.pgss, [
      { label: "Exec time", num: true, get: function (r) { return ms2(r.total_exec_ms); } }, { label: "Calls", num: true, get: function (r) { return num(r.calls); } },
      { label: "Rows", num: true, get: function (r) { return num(r.rows); } }, { label: "Blocks read", num: true, get: function (r) { return num(r.shared_blks_read); } },
      { label: "WAL", num: true, get: function (r) { return fmt(r.wal_bytes, "B"); } }, { label: "queryid", key: "queryid" },
      { label: "Query", key: "query", sql: true }]), false,
    "Counter differences between the last snapshot before and the last one in the window. Time is added when a call ends, so a long call counts in full in the window it finished in.");
  if (c.locks.length) ctx("Lock waits", plural(c.locks.length, "blocker"), table(c.locks, [
      { label: "Root pid", key: "root_pid" }, { label: "Waiters", key: "waiters", num: true },
      { label: "Longest wait", num: true, get: function (r) { return fmt(r.max_wait_s, "s"); } }, { label: "Lock", key: "lock" },
      { label: "User", key: "root_user" }, { label: "State", key: "root_state" }, { label: "Blocker query", key: "root_query", sql: true }]), true);
  ctx("Longest open transactions", plural(c.long.length, "row"), table(c.long, [
      { label: "Open for", num: true, get: function (r) { return r.xact_min >= 1 ? r.xact_min.toFixed(1) + " min" : Math.round(r.xact_min * 60) + " s"; } },
      { label: "Sessions", key: "sessions", num: true }, { label: "pid", key: "pid" }, { label: "User", key: "user" },
      { label: "Application", key: "app", blank: "" }, { label: "State", key: "state" }, { label: "Wait", key: "wait", blank: "" },
      { label: "Query", key: "query", sql: true }]), false);
  var tw = c.tables.written, tr_ = c.tables.seqread;
  var tnode = el("div");
  tnode.appendChild(el("h3", { text: "Most rows written", style: "font-size:14px" }));
  tnode.appendChild(table(tw, [
      { label: "Table", key: "table" }, { label: "Written", num: true, get: function (r) { return num(r.rows_written); } },
      { label: "Inserted", num: true, get: function (r) { return num(r.n_tup_ins); } }, { label: "Updated", num: true, get: function (r) { return num(r.n_tup_upd); } },
      { label: "Deleted", num: true, get: function (r) { return num(r.n_tup_del); } },
      { label: "Dead tuples change", num: true, get: function (r) { return (r.dead_tup_change > 0 ? "+" : "") + num(r.dead_tup_change); } },
      { label: "Dead tuples now", num: true, get: function (r) { return num(r.dead_tup_now); } },
      { label: "Last autovacuum", get: function (r) { return r.last_autovacuum === "never" ? "never" : String(r.last_autovacuum).slice(0, 16); } }]));
  if (tr_.length) {
    tnode.appendChild(el("h3", { text: "Most rows read by sequential scans", style: "font-size:14px;margin-top:14px" }));
    tnode.appendChild(table(tr_, [{ label: "Table", key: "table" }, { label: "Seq scans", num: true, get: function (r) { return num(r.seq_scan); } },
      { label: "Rows read", num: true, get: function (r) { return num(r.seq_tup_read); } }]));
  }
  ctx("Tables", plural(tw.length, "table") + " written", tnode, false, "Differences of the table counters over the incident window.");
  [["vacuum", "Vacuums running", [["pid", "pid"], ["relname", "Table"], ["phase", "Phase"], ["wraparound", "Wraparound"], ["wait_event", "Wait"]]],
   ["progress", "Other maintenance", [["what", "What"], ["pid", "pid"], ["relid", "relid"], ["phase", "Phase"]]],
   ["temp", "Temp files", [["pid", "pid"], ["usename", "User"], ["application_name", "Application"], ["files", "Files"], ["bytes", "Bytes"]]],
   ["dstate", "Processes waiting on disk (D state)", [["STAT", "State"], ["PID", "pid"], ["USER", "User"], ["WCHAN", "Waiting in"], ["COMMAND", "Command"]]],
   ["dbstate", "dba.state checks not OK", [["check_id", "Check"], ["description", "Description"], ["current_value", "Value"], ["state", "State"], ["notes", "Notes"]]],
   ["errors", "Failed monitoring queries", [["target", "Target"], ["check", "Check"], ["message", "Message"]]]
  ].forEach(function (d) {
    if (!c[d[0]] || !c[d[0]].length) return;
    ctx(d[1], plural(c[d[0]].length, "row"), table(c[d[0]], d[2].map(function (k) { return { label: k[1], key: k[0], blank: "" }; })), false);
  });
}
function offMs() { return offsetMin(R.from) * 60e3; }

/* guide */
addTab("guide", "How to read this", function (p) {
  var g = el("div", { cls: "guide" });
  function h(t) { g.appendChild(el("h3", { text: t })); }
  function para(t) { g.appendChild(el("p", { text: t })); }
  function list(items, ordered) { var l = el(ordered ? "ol" : "ul"); items.forEach(function (t) { l.appendChild(el("li", { text: t })); }); g.appendChild(l); }
  g.appendChild(el("h2", { text: "How to read this report" }));
  para("This page compares the window's monitoring data with what is normal for this server, and points at the moments that were not. It does not know your application: it tells you where to look, and shows the evidence it found there.");
  h("Where to start");
  list([
    "Read the headline and the strip at the top. Red brackets are incidents of a kind and size not seen on the earlier days: start with those.",
    "Open the incident's tab. The charts show what moved and by how much against the usual range.",
    "Then read What was running. Statements marked new were first seen by pg_stat_statements during the incident: ad hoc or first-time SQL is the most common cause of a one-off incident.",
    "Check the tables section: a sudden burst of updated or deleted rows usually names the table and the job.",
    "Finally, read Standing conditions on the Overview. They don't show up as incidents because they lasted the whole window, but they are often the more important finding."
  ], true);
  h("Words used here");
  var dl = el("dl");
  [["Metric", "One measured number, for example WAL bytes per second or disk read latency. Counters are turned into per second rates."],
   ["Area", "One part of the system, for example Disk I/O, CPU and run queue, Memory, Sessions, Locks, WAL or Checkpointer. Checks that see the same event from different sides are one area: a burst of writes shows in iostat, in vmstat and in the kernel's page counters, and counts once. The same measurement on a stacked device (a volume and the disk under it) is shown once, with a “same on” note."],
   ["Usual and usual range", hist ? "For each time of day, what the same hours (±" + R.baseline.pool + ") on the earlier days reached: the median, and the range most days stayed inside. This window's own surroundings (±" + R.baseline.local + ") are checked too, so a level that held the whole window is reported as drift, not as an incident." : "The median of the surrounding ±" + R.baseline.local + " of this window. With no earlier days, a condition that lasted the whole window looks normal."],
   ["Unusual", "A metric is unusual when it is at least " + R.settings.z + " times its normal spread away from the usual value, and the change is big enough to matter (for example at least 2 ms of disk latency, 1 MB/s of writes, or one more waiting session)." + (R.baseline.calibrated ? " Each metric is calibrated on the earlier days, so metrics that are bursty every day need a bigger jump." : "")],
   ["Incident", "A moment when " + R.settings.min_areas + " or more areas were unusual together, or fewer with an extreme metric. Moments close together are joined."],
   ["Score", "How broad and how strong an incident was: for each area, its three most unusual metrics count 1 (just unusual) to 3 (three times the threshold or more). A long incident does not score higher just for lasting longer."],
   ["Earlier days", "Each earlier day is scored the same way against the others, and its incidents are compared with this one. Two incidents are the same kind when they share at least half of their areas. “At this time on 3 of 4 earlier days” means three of them had the same kind, at least half as big, within " + (R.baseline.near || "30min") + " of the same time of day: a daily job. “This kind, as big, on 2 of 4” means two had the same kind about as big at another time: probably routine. “Not seen before” means none had either, even if some had a bigger incident of another kind."],
   ["Recurring", "Incidents and minor blips at the same minute of the hour, in at least 40% of the hours of the window: one scheduled cause, listed once on the Overview."],
   ["Drift", "A metric that was away from earlier days for a large part of the window: a different workload or a slow change, not a moment."],
   ["Standing condition", "Something true for the whole window that is worth fixing whatever else happened: long open transactions, swap in use, replication slots holding WAL, failing dba.state checks."]
  ].forEach(function (d) { dl.appendChild(el("dt", { text: d[0] })); dl.appendChild(el("dd", { text: d[1] })); });
  g.appendChild(dl);
  h("Limits to keep in mind");
  list([
    "pg_stat_statements adds a statement's time when it finishes. A statement that ran for ten minutes appears in full in the window where it ended.",
    "Sessions are sampled every few seconds. A statement shorter than that can be missed in What was running, but it will still be in pg_stat_statements.",
    "Values on the charts are per " + R.settings.step + " averages of the raw samples, so a single 5-second spike looks lower than the raw sample.",
    "The monitoring daemon's own figures are shown as they are. For example a logical replication subscriber can report a negative replay lag.",
    hist ? "Earlier days used (named after the day their window ends): " + R.baseline.days.join(", ") + ". If one of them was itself unusual (a holiday, an outage), comparisons are weaker." : "With earlier days in the log directory, rerun with history to compare against normal days."
  ]);
  h("Settings of this run");
  para("Unusual at score " + R.settings.z + ", extreme at " + R.settings.z_strong + ", incident with " + R.settings.min_areas + " areas, grid of " + R.settings.step + ", minor below score " + R.settings.min_score + ". " + R.n_metrics + " metrics, " + R.points + " points. Generated in " + R.runtime_s + " s by sysmon_anomaly.py; the same data is in incidents.json, metrics.csv and zscores.csv next to this file.");
  p.appendChild(g);
}, { sep: true });

/* ---------- boot ---------- */
var themeBtn = document.getElementById("theme");
function effectiveDark() { var t = document.documentElement.getAttribute("data-theme"); return t ? t === "dark" : matchMedia("(prefers-color-scheme: dark)").matches; }
function syncTheme() { themeBtn.textContent = effectiveDark() ? "Light theme" : "Dark theme"; }
themeBtn.addEventListener("click", function () { document.documentElement.setAttribute("data-theme", effectiveDark() ? "light" : "dark"); syncTheme(); });
syncTheme();
document.getElementById("print").addEventListener("click", function () {
  tabs.forEach(function (k) { var P = panels[k]; if (!P.built) { P.el.removeAttribute("hidden"); P.build(P.el); P.built = true; redraw(P.el); P.el.setAttribute("hidden", ""); } });
  window.print();
});
document.getElementById("foot").textContent = "Generated " + R.generated.slice(0, 16).replace("T", " ") + " (" + offsetLabel(R.generated) + ") by sysmon_anomaly.py from the system_monitoring_next logs of " + R.cluster + ".";
drawStrip();
select(location.hash.slice(1) || "overview", true);
window.addEventListener("hashchange", function () { select(location.hash.slice(1), true); });
var rt;
window.addEventListener("resize", function () { clearTimeout(rt); rt = setTimeout(function () { drawStrip(); tabs.forEach(function (k) { if (!panels[k].el.hidden) redraw(panels[k].el); }); }, 120); });
})();
</script>
</body>
</html>
"""


def write(report, path):
    data = json.dumps(report, separators=(",", ":"), allow_nan=False)
    data = data.replace("</", "<\\/").replace("<!--", "<\\!--")
    title = html.escape("%s anomaly report" % report.get("cluster", ""))
    out = TEMPLATE.replace("__TITLE__", title).replace("__DATA__", data)
    with open(path, "w", encoding="utf-8") as f:
        f.write(out)
