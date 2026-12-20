"""Aggregate raw run files (written by run.sh) into the result JSON contract.
usage: python3 -I agg.py <dir> <mode> <runs> "<gpu,driver,persistence>"
"""
import glob, json, os, sys, time

d, mode, runs, gpu = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]


def stat(vals):
    v = sorted(vals)
    if not v:
        return None
    return v[len(v) // 2], v[min(len(v) - 1, int(len(v) * 0.95))]


metrics = {}


def add(name, vals, unit, better):
    s = stat(vals)
    if s:
        metrics[name] = {"median": round(s[0], 3), "p95": round(s[1], 3), "unit": unit, "better": better}


def lines(f):
    p = os.path.join(d, f)
    return [json.loads(x) for x in open(p) if x.strip()] if os.path.exists(p) else []


main = lines("main")
UNITS = {
    "init_to_first_kernel_ms": ("ms", "lower"),
    "jit_first_launch_ms": ("ms", "lower"),
    "launch_latency_stream_us": ("us", "lower"),
    "launch_latency_graph_us": ("us", "lower"),
    "h2d_pageable_gbps": ("GB/s", "higher"),
    "h2d_pinned_gbps": ("GB/s", "higher"),
    "d2h_pinned_gbps": ("GB/s", "higher"),
    "sgemm_gflops": ("GFLOPS", "higher"),
    "resnet50_fp32_ips": ("img/s", "higher"),
    "resnet50_fp16_ips": ("img/s", "higher"),
    "resnet50_fp32_p95_ms": ("ms", "lower"),
    "resnet50_fp16_p95_ms": ("ms", "lower"),
}
for k, (u, b) in UNITS.items():
    add(k, [m[k] for m in main if k in m], u, b)
add("wall_cold_start_ms", [float(x) for x in open(os.path.join(d, "wall")).read().split()], "ms", "lower")
add("jit_relaunch_ms", [m["jit_cached_launch_ms"] for m in lines("relaunch")], "ms", "lower")

# multi-tenant: group files multi_<k>_<run>_<proc>
agg = {}
oom = {}
for f in glob.glob(os.path.join(d, "multi_*")):
    _, k, r, _j = os.path.basename(f).split("_")
    k, r = int(k), int(r)
    try:
        m = json.loads(open(f).read().strip().splitlines()[-1])
    except Exception:
        m = {"oom": 1, "gflops": 0, "p95_iter_ms": 0}  # crashed/empty counts as failure
    oom[r] = oom.get(r, 0) + m["oom"]
    agg.setdefault((k, r), []).append(m)
for k in (1, 2, 4):
    vals = [sum(m["gflops"] for m in agg[(kk, r)]) for (kk, r) in [x for x in agg if isinstance(x, tuple) and x[0] == k]]
    add("multi%d_agg_gflops" % k, vals, "GFLOPS", "higher")
    if k == 4:
        v = [max(m["p95_iter_ms"] for m in agg[x]) for x in agg if isinstance(x, tuple) and x[0] == 4]
        add("multi4_p95_iter_ms", v, "ms", "lower")
add("oom_failures", [float(v) for v in oom.values()], "count", "lower")
rj = os.path.join(d, "rejects")
if os.path.exists(rj):  # admission rejects per multi run (modes with admission only)
    cnt = {}
    for x in open(rj).read().split():
        cnt[x] = cnt.get(x, 0) + 1
    runs_seen = {r for r in oom} or {1}
    add("admission_rejects", [float(cnt.get(str(r), 0)) for r in runs_seen], "count", "higher")

g = [x.strip() for x in gpu.split(",")]
note = sys.argv[5] if len(sys.argv) > 5 else ""
print(json.dumps({
    "mode": mode,
    **({"note": note} if note else {}),
    "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    "host": {"gpu": g[0] if g else "", "driver": g[1] if len(g) > 1 else "", "persistence": g[2] if len(g) > 2 else ""},
    "runs": runs,
    "metrics": metrics,
}))
