"""Markdown comparison table. usage: python3 -I compare.py a.json b.json [...]
Columns: metric, unit, one per mode (median), then % change of each later mode vs the first.
(+) = better than first column, (-) = worse, (=) within 1%.
"""
import json, sys

docs = [json.load(open(p)) for p in sys.argv[1:]]
if not docs:
    sys.exit("usage: compare.py a.json [b.json ...]")
names = [d["mode"] for d in docs]
order = []
for d in docs:
    for k in d["metrics"]:
        if k not in order:
            order.append(k)
head = ["metric", "unit"] + names + ["%% vs %s: %s" % (names[0], n) for n in names[1:]]
print("| " + " | ".join(head) + " |")
print("|" + "|".join(["---"] * len(head)) + "|")


def fmt(x):
    return "-" if x is None else ("%.2f" % x if abs(x) < 100 else "%.0f" % x)


for k in order:
    ms = [d["metrics"].get(k) for d in docs]
    ref = next(m for m in ms if m)
    row = [k, ref["unit"]] + [fmt(m["median"]) if m else "-" for m in ms]
    base = ms[0]
    for m in ms[1:]:
        if not base or not m or base["median"] == 0:
            row.append("-")
            continue
        pct = (m["median"] - base["median"]) / base["median"] * 100
        better = (pct < 0) if ref["better"] == "lower" else (pct > 0)
        mark = "=" if abs(pct) < 1 else ("+" if better else "-")
        row.append("%+.1f%% (%s)" % (pct, mark))
    print("| " + " | ".join(row) + " |")
print("\nmedian of runs; (+) better, (-) worse than first column. Runs: " + ", ".join("%s=%s" % (d["mode"], d["runs"]) for d in docs))
