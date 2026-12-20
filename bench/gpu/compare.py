"""Markdown comparison tables.
Legacy:  python3 -I compare.py a.json b.json [...]   (one column per mode, % vs first)
Friendly: python3 -I compare.py --current A.json --off B-off.json --on B-on.json
              [--ablation dir] [--out compare.md]
          python3 -I compare.py --self-test
Friendly mode: columns metric | current | ctnode off | ctnode on | change | meaning.
Change = ctnode+opt vs current. "same" if |delta| < max(3%, relative p95 noise).
Ablation dir: result JSONs with mode ctnode-no-<opt>; effect of <opt> = ctnode vs ctnode-no-<opt>.
"""
import glob, json, os, sys

# plain-Vietnamese meaning for every metric (A-podman.json, agg.py, llama/admission extras)
MEANING = {
    "init_to_first_kernel_ms": "Từ lúc chương trình bắt đầu đến khi GPU chạy xong việc đầu tiên. Càng nhỏ càng tốt.",
    "jit_first_launch_ms": "Lần đầu chạy một chương trình GPU mới phải biên dịch, mất bao lâu. Càng nhỏ càng tốt.",
    "jit_relaunch_ms": "Mở lại chương trình GPU lần sau mất bao lâu để sẵn sàng; có cache thì gần như tức thì.",
    "wall_cold_start_ms": "Bật từ trạng thái nguội đến khi chạy được việc, tính theo đồng hồ treo tường. Càng nhỏ càng tốt.",
    "launch_latency_stream_us": "Độ trễ gửi một lệnh nhỏ cho GPU theo cách thường. Càng nhỏ càng tốt.",
    "launch_latency_graph_us": "Độ trễ gửi lệnh khi đã ghi sẵn cả chuỗi việc (CUDA graph). Càng nhỏ càng tốt.",
    "h2d_pageable_gbps": "Tốc độ chép dữ liệu từ RAM sang GPU (RAM thường). Càng lớn càng tốt.",
    "h2d_pinned_gbps": "Tốc độ chép từ RAM sang GPU khi RAM được ghim sẵn. Càng lớn càng tốt.",
    "d2h_pinned_gbps": "Tốc độ chép kết quả từ GPU về RAM (RAM ghim sẵn). Càng lớn càng tốt.",
    "sgemm_gflops": "Sức tính thô của GPU khi nhân ma trận lớn. Càng lớn càng mạnh.",
    "resnet50_fp32_ips": "Số ảnh nhận diện được mỗi giây (mạng ResNet50, số chính xác cao). Càng lớn càng tốt.",
    "resnet50_fp16_ips": "Số ảnh nhận diện được mỗi giây (ResNet50, số nửa độ chính xác, nhanh hơn). Càng lớn càng tốt.",
    "resnet50_fp32_p95_ms": "Thời gian xử lý một lô ảnh ở lượt chậm nhất trong 20 lượt (số chính xác cao). Càng nhỏ càng đều tay.",
    "resnet50_fp16_p95_ms": "Thời gian xử lý một lô ảnh ở lượt chậm nhất trong 20 lượt (nửa độ chính xác). Càng nhỏ càng đều tay.",
    "multi1_agg_gflops": "Sức tính khi 1 chương trình dùng GPU một mình.",
    "multi2_agg_gflops": "Tổng sức tính khi 2 chương trình dùng chung GPU. Gần mức 1 chương trình là chia sẻ tốt.",
    "multi4_agg_gflops": "Tổng sức tính khi 4 chương trình dùng chung GPU. Gần mức 1 chương trình là chia sẻ tốt.",
    "multi4_p95_iter_ms": "Khi 4 chương trình dùng chung, một vòng việc ở lượt chậm nhất mất bao lâu. Càng nhỏ càng ít bị giật.",
    "oom_failures": "Số lần chương trình chết vì hết bộ nhớ GPU khi chạy chung. Mong muốn bằng 0.",
    "admission_rejects": "Số việc bị từ chối từ đầu vì GPU không đủ chỗ, thay vì chạy rồi chết giữa chừng. Nhiều là hệ thống đang giữ an toàn.",
    "llama_pp512_tps": "Tốc độ đọc câu hỏi (512 từ) của mô hình chat cục bộ, từ/giây. Càng lớn càng tốt.",
    "llama_tg128_tps": "Tốc độ viết câu trả lời của mô hình chat cục bộ, từ/giây. Càng lớn càng tốt.",
    "llama_load_ms": "Thời gian nạp mô hình chat vào GPU. Càng nhỏ càng tốt.",
}

# what each ablated optimization targets
TARGETS = {
    "jit_cache": ["jit_relaunch_ms", "jit_first_launch_ms"],
    "lazy": ["init_to_first_kernel_ms", "wall_cold_start_ms"],
    "keeper": ["init_to_first_kernel_ms", "wall_cold_start_ms"],
    "admission": ["oom_failures", "admission_rejects"],
}
OPT_VN = {
    "jit_cache": "giữ cache biên dịch",
    "lazy": "nạp GPU lười",
    "keeper": "giữ GPU thức (persistence)",
    "admission": "kiểm soát nhận việc",
}
DASH = "—"


def load(p):
    return json.load(open(p)) if p else None


def metrics(d):
    return d["metrics"] if d else {}


def val(m):
    """-> (text, unit) human-friendly"""
    if not m:
        return DASH
    x, u = m["median"], m["unit"]
    if u == "ms" and abs(x) >= 1000:
        return "%.1f giây" % (x / 1000)
    if u == "us" and abs(x) >= 1000:
        return "%.1f ms" % (x / 1000)
    s = "%.2f" % x if abs(x) < 100 else "%.0f" % x
    return "%s %s" % (s, u)


def noise(m):
    return (m["p95"] - m["median"]) / m["median"] if m and m["median"] else 0.0


def change(base, new):
    """-> text; verdict by `better`, threshold max(3%, noise)."""
    if not base or not new:
        return DASH
    b, n = base["median"], new["median"]
    if b == 0:
        return DASH if n == 0 else "%s (không so được %%)" % ("tệ hơn" if base["better"] == "lower" else "tốt hơn")
    pct = (n - b) / abs(b)
    if abs(pct) < max(0.03, noise(base), noise(new)):
        return "%+.1f%% (không đổi)" % (pct * 100)
    good = pct < 0 if base["better"] == "lower" else pct > 0
    return "%+.1f%% (%s)" % (pct * 100, "tốt hơn" if good else "tệ hơn")


def order(docs):
    out = []
    for d in docs:
        for k in metrics(d):
            if k not in out:
                out.append(k)
    return out


def main_table(cur, off, on):
    docs = [cur, off, on]
    h = ["metric", "Hiện tại (podman+CDI)", "ctnode tắt tối ưu", "ctnode + tối ưu", "thay đổi", "Nghĩa là gì"]
    rows = ["| " + " | ".join(h) + " |", "|" + "|".join(["---"] * len(h)) + "|"]
    for k in order(docs):
        ms = [metrics(d).get(k) for d in docs]
        rows.append("| " + " | ".join([k] + [val(m) for m in ms] + [change(ms[0], ms[2]), MEANING.get(k, DASH)]) + " |")
    return rows


def ablation_table(on, abl):
    h = ["tối ưu tắt đi", "metric nhắm tới", "khi tắt", "khi bật (ctnode)", "bật tối ưu đổi"]
    rows = ["| " + " | ".join(h) + " |", "|" + "|".join(["---"] * len(h)) + "|"]
    effects = []  # (opt, metric, text)
    for opt, targets in TARGETS.items():
        d = abl.get(opt)
        for k in targets:
            a, b = metrics(d).get(k), metrics(on).get(k)
            if not a and not b:
                continue
            c = change(a, b)
            rows.append("| %s | %s | %s | %s | %s |" % (OPT_VN[opt], k, val(a), val(b), c))
            effects.append((opt, k, c))
    return rows, effects


def conclusion(effects, host):
    if not effects:
        return "Chưa có dữ liệu tắt-từng-tối-ưu nên chưa kết luận được tối ưu nào có tác dụng."
    good = sorted({OPT_VN[o] for o, _, c in effects if "tốt hơn" in c})
    flat = sorted({OPT_VN[o] for o, _, c in effects if "không đổi" in c} - set(good))
    bad = sorted({OPT_VN[o] for o, _, c in effects if "tệ hơn" in c} - set(good))
    s = []
    s.append("Có tác dụng rõ: %s." % ", ".join(good) if good else "Chưa tối ưu nào cho thấy cải thiện vượt ngưỡng nhiễu.")
    if flat:
        s.append("Chưa thấy khác biệt (dưới ngưỡng nhiễu): %s." % ", ".join(flat))
    if bad:
        s.append("Có dấu hiệu làm tệ đi: %s, cần xem lại." % ", ".join(bad))
    s.append("Riêng giữ GPU thức (keeper/persistence) chỉ thể hiện rõ trên máy chạy không màn hình (headless); máy này có gnome-shell giữ GPU sẵn nên kết quả ở đây không phản ánh hết.")
    p = (host or {}).get("persistence")
    if p:
        s.append("Máy đo: persistence = %s." % p)
    return " ".join(s)


def friendly(cur, off, on, abl, out):
    host = (cur or off or on or {}).get("host", {})
    lines = ["# So sánh GPU: hạ tầng hiện tại và ctnode", ""]
    lines.append("GPU: %s, driver %s. Cột trống (—) là chưa có số liệu. \"Thay đổi\" = ctnode + tối ưu so với hiện tại; coi là không đổi nếu chênh dưới max(3%%, độ nhiễu p95).\n" % (host.get("gpu", "?"), host.get("driver", "?")))
    lines += main_table(cur, off, on)
    lines += ["", "## Từng tối ưu có tác dụng không", ""]
    rows, effects = ablation_table(on, abl)
    lines += rows if effects else ["Chưa có dữ liệu tắt-từng-tối-ưu."]
    lines += ["", "## Kết luận", "", conclusion(effects, host), ""]
    text = "\n".join(lines)
    if out:
        open(out, "w").write(text)
    print(text)
    return text


def load_ablation(path):
    abl = {}
    for f in sorted(glob.glob(os.path.join(path, "*.json"))):
        d = load(f)
        mode = d.get("mode", "")
        if mode.startswith("ctnode-no-"):
            abl[mode[len("ctnode-no-"):].replace("-", "_")] = d
    return abl


def legacy(paths):
    docs = [load(p) for p in paths]
    names = [d["mode"] for d in docs]
    head = ["metric", "unit"] + names + ["%% vs %s: %s" % (names[0], n) for n in names[1:]]
    print("| " + " | ".join(head) + " |")
    print("|" + "|".join(["---"] * len(head)) + "|")
    for k in order(docs):
        ms = [metrics(d).get(k) for d in docs]
        ref = next(m for m in ms if m)
        row = [k, ref["unit"]] + [("%.2f" % m["median"] if abs(m["median"]) < 100 else "%.0f" % m["median"]) if m else "-" for m in ms]
        for m in ms[1:]:
            if not ms[0] or not m or ms[0]["median"] == 0:
                row.append("-")
                continue
            pct = (m["median"] - ms[0]["median"]) / ms[0]["median"] * 100
            better = (pct < 0) if ref["better"] == "lower" else (pct > 0)
            row.append("%+.1f%% (%s)" % (pct, "=" if abs(pct) < 1 else ("+" if better else "-")))
        print("| " + " | ".join(row) + " |")
    print("\nmedian of runs; (+) better, (-) worse than first column. Runs: " + ", ".join("%s=%s" % (d["mode"], d["runs"]) for d in docs))


def fake(mode, f):
    ms = {}
    for k in MEANING:
        better = "higher" if any(s in k for s in ("gflops", "gbps", "ips", "tps")) else "lower"
        ms[k] = {"median": round(100 * f(k), 3), "p95": round(104 * f(k), 3), "unit": "ms", "better": better}
    return {"mode": mode, "runs": 3, "host": {"gpu": "fake", "driver": "0", "persistence": "Disabled"}, "metrics": ms}


def self_test():
    cur = fake("podman", lambda k: 1.0)
    off = fake("ctnode-off", lambda k: 1.0)
    on = fake("ctnode", lambda k: 0.5 if k in ("jit_relaunch_ms", "init_to_first_kernel_ms") else 1.0)
    abl = {o: fake("ctnode-no-" + o, lambda k: 1.0) for o in TARGETS}
    text = friendly(cur, off, on, abl, None)
    cols = [c.strip() for c in text.split("| metric |")[1].split("\n")[0].split("|") if c.strip()]
    assert len(cols) == 5, cols
    for k in MEANING:
        row = next(l for l in text.splitlines() if l.startswith("| %s |" % k))
        assert row.rstrip().endswith("%s |" % MEANING[k]), k
    assert "tốt hơn" in text and "không đổi" in text and "headless" in text
    # missing files -> dash, still renders
    friendly(cur, None, None, {}, None)
    print("\nself-test ok")


def arg(a, name):
    return a[a.index(name) + 1] if name in a else None


if __name__ == "__main__":
    a = sys.argv[1:]
    if "--self-test" in a:
        self_test()
    elif any(x in a for x in ("--current", "--off", "--on", "--ablation")):
        ab = arg(a, "--ablation")
        friendly(load(arg(a, "--current")), load(arg(a, "--off")), load(arg(a, "--on")),
                 load_ablation(ab) if ab else {}, arg(a, "--out"))
    elif a:
        legacy(a)
    else:
        sys.exit("usage: compare.py --current A.json --off B-off.json --on B-on.json [--ablation dir] [--out f.md] | a.json b.json ... | --self-test")
