#!/usr/bin/env python3
"""Doi llama-bench -o json thanh hop dong JSON chung.
Dung: parse.py <mode> <bench.json> <load_ms_csv> <out.json> [best.json]
"""
import json, sys, subprocess, datetime, statistics


def pct(v, p):
    v = sorted(v)
    k = (len(v) - 1) * p
    f = int(k)
    c = min(f + 1, len(v) - 1)
    return v[f] + (v[c] - v[f]) * (k - f)


def gpu_info():
    try:
        o = subprocess.check_output(
            ["nvidia-smi", "--query-gpu=name,driver_version,persistence_mode", "--format=csv,noheader"],
            text=True, timeout=10).strip().split(", ")
        return {"gpu": o[0], "driver": o[1], "persistence": o[2]}
    except Exception:
        return {"gpu": "n/a", "driver": "n/a", "persistence": "n/a"}


def metric(rows):
    s = [x for r in rows for x in r.get("samples_ts", [])]
    return {"median": statistics.median(s), "p95": pct(s, 0.95), "unit": "tokens/s", "better": "higher"}


def main():
    mode, bench, loads, out = sys.argv[1:5]
    rows = json.load(open(bench))
    pp = [r for r in rows if r["n_prompt"] == 512 and r["n_gen"] == 0]
    tg = [r for r in rows if r["n_gen"] == 128 and r["n_prompt"] == 0]
    m = {"llama_pp512_tps": metric(pp), "llama_tg128_tps": metric(tg)}
    lv = [float(x) for x in loads.split(",") if x]
    if lv:
        m["llama_load_ms"] = {"median": statistics.median(lv), "p95": max(lv), "unit": "ms", "better": "lower"}
    res = {"mode": mode, "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
           "host": gpu_info(), "runs": len(pp[0]["samples_ts"]) if pp else 0, "metrics": m,
           "model": rows[0].get("model_filename", ""), "build": rows[0].get("build_commit", "")}
    json.dump(res, open(out, "w"), indent=2)
    if len(sys.argv) > 5:  # sweep: chon cau hinh tot nhat theo tg128 (tie: pp512)
        cfg = {}
        for r in rows:
            k = (r["flash_attn"], r["n_batch"], r["n_ubatch"])
            d = cfg.setdefault(k, {})
            d["pp" if r["n_gen"] == 0 else "tg"] = r["avg_ts"]
        table = [{"fa": k[0], "b": k[1], "ub": k[2], "pp512": v.get("pp"), "tg128": v.get("tg")} for k, v in cfg.items()]
        table.sort(key=lambda x: (x["tg128"] or 0, x["pp512"] or 0), reverse=True)
        json.dump({"best": table[0], "sweep": table}, open(sys.argv[5], "w"), indent=2)


main()
