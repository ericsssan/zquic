#!/usr/bin/env python3
"""Merge per-client quic-interop-runner results and render them.

Usage: interop_report.py <results-dir> <summary-md-out> [README.md]

<results-dir> holds results-<client>.json files, each produced by
`run.py -s zquic -c <client> --json ...` (one server, one client, so
`results` is a single list of test dicts). A client whose job timed out
or crashed has no file and is reported as "no result" instead of being
silently dropped.
"""
import json
import os
import re
import sys

results_dir, summary_out = sys.argv[1], sys.argv[2]
readme = sys.argv[3] if len(sys.argv) > 3 else None
expected = os.environ.get("INTEROP_CLIENTS", "").split()

per_client = {}
for fn in sorted(os.listdir(results_dir)):
    m = re.fullmatch(r"results-(.+)\.json", fn)
    if not m:
        continue
    with open(os.path.join(results_dir, fn)) as f:
        data = json.load(f)
    rows = data.get("results") or [[]]
    per_client[m.group(1)] = {r["name"]: r.get("result") for r in rows[0]}

clients = expected or sorted(per_client)
tests = sorted({t for r in per_client.values() for t in r})

sym_md = {"succeeded": "pass", "failed": "FAIL", "unsupported": "n/a"}
sym_readme = {"succeeded": "✅", "failed": "❌", "unsupported": "—"}


def table(sym, missing):
    out = ["| Test | " + " | ".join(clients) + " |",
           "| --- |" + " :---: |" * len(clients)]
    for t in tests:
        cells = []
        for c in clients:
            if c not in per_client:
                cells.append(missing)
            else:
                r = per_client[c].get(t)
                cells.append(sym.get(r, "—" if r is None else str(r)))
        out.append(f"| {t} | " + " | ".join(cells) + " |")
    return "\n".join(out)


no_result = [c for c in clients if c not in per_client]
failed = sorted(
    (c, t) for c, r in per_client.items() for t, v in r.items() if v == "failed"
)

with open(summary_out, "w") as f:
    f.write("## Interop Results (zquic server)\n\n")
    if tests:
        f.write(table(sym_md, "TIMEOUT") + "\n\n")
    if no_result:
        f.write("**No result (job timed out or crashed):** "
                + ", ".join(no_result) + "\n\n")
    f.write(f"{len(failed)} failed test(s).\n")

for c, t in failed:
    print(f"FAILED: {c} / {t}")
for c in no_result:
    print(f"NO RESULT: {c}")

if readme and tests:
    with open(readme) as f:
        text = f.read()
    new = re.sub(
        r"<!-- INTEROP_START -->.*?<!-- INTEROP_END -->",
        lambda _: "<!-- INTEROP_START -->\n" + table(sym_readme, "⏱️")
        + "\n<!-- INTEROP_END -->",
        text,
        flags=re.DOTALL,
    )
    with open(readme, "w") as f:
        f.write(new)
