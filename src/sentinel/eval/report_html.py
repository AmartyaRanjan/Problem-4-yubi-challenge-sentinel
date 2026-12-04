"""Static HTML rendering of reports/report.json (no external assets)."""
from __future__ import annotations

import html
import json

CSS = """body{font:14px/1.5 system-ui,sans-serif;margin:2rem auto;max-width:1100px;color:#1d2433;padding:0 1rem}
h1{font-size:1.5rem}h2{font-size:1.1rem;margin-top:2rem;border-bottom:1px solid #dde;padding-bottom:.3rem}
table{border-collapse:collapse;width:100%;margin:.5rem 0}td,th{border:1px solid #dde;padding:.3rem .5rem;text-align:left}
th{background:#f4f6fa}.pass{color:#0a7a3a;font-weight:600}.fail{color:#b3261e;font-weight:600}
code,pre{background:#f4f6fa;padding:.1rem .3rem;border-radius:3px}pre{padding:.6rem;overflow:auto;font-size:12px}
.num{text-align:right;font-variant-numeric:tabular-nums}"""


def _ok(v) -> str:
    if isinstance(v, bool):
        return f'<span class="{"pass" if v else "fail"}">{"PASS" if v else "FAIL"}</span>'
    return html.escape(str(v))


def _table(headers: list[str], rows: list[list]) -> str:
    h = "".join(f"<th>{html.escape(x)}</th>" for x in headers)
    b = "".join("<tr>" + "".join(f'<td class="{"num" if isinstance(c, (int, float)) and not isinstance(c, bool) else ""}">'
                                 f"{_ok(c)}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><tr>{h}</tr>{b}</table>"


def render(rep: dict) -> str:
    c, h = rep["correctness"], rep["held_out"]
    parts = [f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>Sentinel evaluation report</title>"
             f"<style>{CSS}</style></head><body>",
             f"<h1>Sentinel evaluation: {_ok(rep['passed'])}</h1>",
             f"<p>Seed <code>{rep['seed']}</code>, held-out seed <code>{rep['held_out_seed']}</code>, "
             f"{c['calls']} + {h['calls']} calls, {c['events']} events ({c['events_per_call_mean']} per call), "
             f"elapsed {rep['elapsed_seconds']} s.</p>",
             "<h2>Release checks</h2>", _table(["check", "result"], [[k, v] for k, v in rep["checks"].items()]),
             "<h2>Runtime invariants (call-level, against injected-fault labels)</h2>",
             _table(["invariant", "support", "precision", "recall", "held-out support", "held-out precision",
                     "held-out recall"],
                    [[k, v["support"], v["precision"], v["recall"], h["per_invariant"][k]["support"],
                      h["per_invariant"][k]["precision"], h["per_invariant"][k]["recall"]]
                     for k, v in c["per_invariant"].items()]),
             f"<p>Exact-match calls {c['exact_match_rate']:.2%} (held-out {h['exact_match_rate']:.2%}). "
             f"Critical escape rate {c['critical_escape_rate']:.2%}.</p>",
             "<h2>Prevention (pre-execution controls)</h2>",
             _table(["control", "count"], [[k, v] for k, v in c["prevention"].items()]),
             "<h2>System invariants under chaos</h2>",
             _table(["property", "result"], [[k, v] for k, v in c["system"].items()]),
             "<h2>Semantic auditor</h2>",
             f"<p>Backend <code>{html.escape(rep['semantic']['backend'])}</code> on "
             f"{rep['semantic']['rows']} labelled rows (errors: {rep['semantic']['errors']}).</p>",
             _table(["class", "tp", "fp", "fn", "precision", "recall"],
                    [[k, v["tp"], v["fp"], v["fn"], v["precision"], v["recall"]]
                     for k, v in rep["semantic"]["per_class"].items()]),
             "<details><summary>Disagreements</summary><pre>"
             + html.escape(json.dumps(rep["semantic"]["disagreements"], indent=1)) + "</pre></details>",
             "<h2>Load</h2>",
             _table(["target ev/s", "events", "achieved ev/s", "p50 ms", "p95 ms", "p99 ms", "max queue age ms",
                     "max depth"],
                    [[lp["target_events_per_s"], lp["events"], lp["achieved_events_per_s"],
                      lp["event_to_finding_ms_p50"], lp["event_to_finding_ms_p95"], lp["event_to_finding_ms_p99"],
                      lp["max_queue_age_ms"], lp["max_queue_depth"]] for lp in rep["load"]]),
             "<p>Latency is from enqueue at ingestion to findings committed in the evidence store.</p>",
             "<h2>Workload assumptions</h2><pre>" + html.escape(json.dumps(rep["workload_assumptions"], indent=1))
             + "</pre>",
             "<h2>Environment</h2><pre>" + html.escape(json.dumps(rep["environment"], indent=1)) + "</pre>",
             "<h2>Scenario mix</h2>",
             _table(["scenario", "calls"], [[k, v] for k, v in c["scenario_mix"].items()]),
             "<h2>Mismatches (first 20)</h2><pre>" + html.escape(json.dumps(c["mismatches"] + h["mismatches"], indent=1))
             + "</pre></body></html>"]
    return "".join(parts)
