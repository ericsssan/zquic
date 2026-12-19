#!/usr/bin/env python3
"""Merge per-client quic-interop-runner results and render them.

Usage: interop_report.py <results-dir> <summary-md-out> [README.md]

<results-dir> holds results-<client>.json files, each produced by
`run.py -s zquic -c <client> --json ...` (one server, one client, so
`results` is a single list of test dicts).

A client counts as "no result" when its file is missing (job timed out or
crashed), unreadable, malformed, or holds no test results. Each such client
gets a `::error` annotation and the script exits 1. Clients that are not in
INTEROP_CLIENTS but have a results file are added as extra columns.

Test failures (any status other than succeeded/unsupported) are reported
with a `::warning` but are deliberately non-fatal: zquic has known failing
interop tests, and the job should only go red when results are missing.
"""
import json
import os
import re
import sys

def safe(value):
    # Encode punctuation so Markdown, HTML and legacy runner commands stay text.
    text = str(value).replace("%", "").replace("\r", "").replace("\n", "")
    return "".join(c if c.isalnum() or c in " -:" else f"&#{ord(c)};"
                   for c in text)


results_dir, summary_out = sys.argv[1], sys.argv[2]
readme = sys.argv[3] if len(sys.argv) > 3 else None
expected = os.environ.get("INTEROP_CLIENTS", "").split()

per_client = {}
bad = {}  # client -> reason it has no usable result
for fn in sorted(os.listdir(results_dir)):
    m = re.fullmatch(r"results-(.+)\.json", fn)
    if not m:
        continue
    client = m.group(1)
    try:
        with open(os.path.join(results_dir, fn)) as f:
            data = json.load(f)
        rows = data.get("results") if isinstance(data, dict) else None
        tests = {}
        if isinstance(rows, list) and rows and isinstance(rows[0], list):
            for r in rows[0]:
                if isinstance(r, dict) and isinstance(r.get("name"), str):
                    tests[r["name"]] = str(r.get("result"))
    except (OSError, ValueError, UnicodeDecodeError) as e:
        bad[client] = f"unreadable results file ({e.__class__.__name__})"
        continue
    if not tests:
        bad[client] = "results file has no test results"
        continue
    per_client[client] = tests

clients = expected + sorted(
    c for c in set(per_client) | set(bad) if c not in expected
)
tests = sorted({t for r in per_client.values() for t in r})

OK = ("succeeded", "unsupported")
sym_md = {"succeeded": "pass", "unsupported": "n/a"}
sym_readme = {"succeeded": "✅", "unsupported": "—"}


def table(sym, fail, absent, missing):
    out = ["| Test | " + " | ".join(safe(c) for c in clients) + " |",
           "| --- |" + " :---: |" * len(clients)]
    for t in tests:
        cells = []
        for c in clients:
            if c not in per_client:
                cells.append(missing)
            elif t not in per_client[c]:
                cells.append(absent)
            else:
                cells.append(sym.get(per_client[c][t], fail))
        out.append(f"| {safe(t)} | " + " | ".join(cells) + " |")
    return "\n".join(out)


no_result = [c for c in clients if c not in per_client]
reasons = {c: bad.get(c, "no results file (job timed out or crashed)")
           for c in no_result}
failed = sorted(
    (c, t, v) for c, r in per_client.items() for t, v in r.items()
    if v not in OK
)

with open(summary_out, "w") as f:
    f.write("## Interop Results (zquic server)\n\n")
    if tests:
        f.write(table(sym_md, "FAIL", "?", "NO RESULT") + "\n\n")
        f.write("`?` = test missing from that client's results.\n\n")
    if no_result:
        f.write("**No result:** " + ", ".join(
            f"{safe(c)} ({safe(reasons[c])})" for c in no_result) + "\n\n")
    f.write(f"{len(failed)} failed test(s).\n")

for c, t, v in failed:
    print(f"FAILED: {safe(c)} / {safe(t)} ({safe(v)})")
for c in no_result:
    print(f"::error title=Interop no result::{safe(c)}: {safe(reasons[c])}")
if failed:
    print(f"::warning title=Interop failures::{len(failed)} failed test(s) "
          f"across {len({c for c, _, _ in failed})} client(s)")

if readme and tests:
    with open(readme) as f:
        text = f.read()
    new = re.sub(
        r"<!-- INTEROP_START -->.*?<!-- INTEROP_END -->",
        lambda _: "<!-- INTEROP_START -->\n"
        + table(sym_readme, "❌", "?", "⏱️") + "\n<!-- INTEROP_END -->",
        text,
        flags=re.DOTALL,
    )
    with open(readme, "w") as f:
        f.write(new)

sys.exit(1 if no_result else 0)
