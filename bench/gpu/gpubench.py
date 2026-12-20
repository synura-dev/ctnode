"""GPU micro-benchmark, python/torch variant of gpubench.cu (same metric names, one JSON line on stdout).
Modes: (default) all | --init-only | --jit-only | --load SEC --mem MB
Driver-API phase (init, JIT) runs via ctypes BEFORE torch is imported.
"""
import ctypes, glob, json, os, sys, time

t_start = time.perf_counter()


def ms(t):
    return (time.perf_counter() - t) * 1000.0


def pct95(v):
    v = sorted(v)
    return v[min(len(v) - 1, int(len(v) * 0.95))]


def median(v):
    v = sorted(v)
    return v[len(v) // 2]


# ---------- driver API via ctypes ----------
cu = ctypes.CDLL("libcuda.so.1")


def CU(r, what=""):
    if r != 0:
        sys.stderr.write("cu error %d %s\n" % (r, what))
        sys.exit(2)


def find_nvrtc():
    for p in sys.path + glob.glob("/usr/local/lib/python3*/site-packages"):
        for f in glob.glob(os.path.join(p, "nvidia", "cuda_nvrtc", "lib", "libnvrtc.so.*")):
            return f
    return "libnvrtc.so.12"


def make_kernels(nonce):
    body = ('extern "C" __global__ void k%d(float *a){ int t=threadIdx.x+blockIdx.x*blockDim.x; float x=a[t];'
            ' for(int i=0;i<%d;i++){ x=x*1.0001f+sinf(x+i*0.5f+%d)*0.1f; x=fmaf(x,x,0.3f)/(1.0f+fabsf(x)); }'
            ' a[t]=x + %d.0f; }\n')
    return "".join(body % (n, (n % 7) + 4, n, nonce if n == 0 else 0) for n in range(200))


def compile_ptx(src):
    nv = ctypes.CDLL(find_nvrtc())
    prog = ctypes.c_void_p()
    assert nv.nvrtcCreateProgram(ctypes.byref(prog), src.encode(), b"k.cu", 0, None, None) == 0
    opts = (ctypes.c_char_p * 1)(b"--gpu-architecture=compute_52")
    r = nv.nvrtcCompileProgram(prog, 1, opts)
    if r != 0:
        n = ctypes.c_size_t(); nv.nvrtcGetProgramLogSize(prog, ctypes.byref(n))
        b = ctypes.create_string_buffer(n.value); nv.nvrtcGetProgramLog(prog, b)
        sys.stderr.write(b.value.decode()); sys.exit(2)
    n = ctypes.c_size_t(); nv.nvrtcGetPTXSize(prog, ctypes.byref(n))
    b = ctypes.create_string_buffer(n.value); nv.nvrtcGetPTX(prog, b)
    return b.raw


def drv_init_phase():
    """cuInit -> end of first small kernel. Returns (init_ms, ctx, dptr). Kernel for init = tiny PTX."""
    t = time.perf_counter()
    CU(cu.cuInit(0), "cuInit")
    dev = ctypes.c_int(); CU(cu.cuDeviceGet(ctypes.byref(dev), 0))
    ctx = ctypes.c_void_p(); CU(cu.cuDevicePrimaryCtxRetain(ctypes.byref(ctx), dev))
    CU(cu.cuCtxSetCurrent(ctx))
    mod = ctypes.c_void_p()
    CU(cu.cuModuleLoadData(ctypes.byref(mod), TINY_PTX), "tiny module")
    f = ctypes.c_void_p(); CU(cu.cuModuleGetFunction(ctypes.byref(f), mod, b"tiny"))
    d = ctypes.c_uint64(); CU(cu.cuMemAlloc_v2(ctypes.byref(d), 4096 * 4))
    CU(cu.cuMemsetD8_v2(d, 0, 4096 * 4))
    arg = ctypes.c_uint64(d.value); args = (ctypes.c_void_p * 1)(ctypes.addressof(arg))
    CU(cu.cuLaunchKernel(f, 1, 1, 1, 1, 1, 1, 0, None, args, None))
    CU(cu.cuCtxSynchronize())
    return ms(t), d


# Tiny kernel as handwritten PTX for sm_30+ (JITs quickly) so init is not dominated by NVRTC.
TINY_PTX = b""".version 7.0
.target sm_52
.address_size 64
.visible .entry tiny(.param .u64 p){
 .reg .b64 %rd<2>; .reg .b32 %r<2>;
 ld.param.u64 %rd1,[p]; mov.u32 %r1,1; st.global.u32 [%rd1],%r1; ret; }
"""


def jit_launch_ms(d, nonce):
    ptx = compile_ptx(make_kernels(nonce))  # compile excluded from timing
    t = time.perf_counter()
    mod = ctypes.c_void_p(); CU(cu.cuModuleLoadData(ctypes.byref(mod), ptx), "jit load")
    f = ctypes.c_void_p(); CU(cu.cuModuleGetFunction(ctypes.byref(f), mod, b"k0"))
    arg = ctypes.c_uint64(d.value); args = (ctypes.c_void_p * 1)(ctypes.addressof(arg))
    CU(cu.cuLaunchKernel(f, 4, 1, 1, 256, 1, 1, 0, None, args, None))
    CU(cu.cuCtxSynchronize())
    r = ms(t)
    cu.cuModuleUnload(mod)
    return r


def arg(name, default=None):
    return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else default


init_ms, dptr = drv_init_phase()
if "--init-only" in sys.argv:
    print(json.dumps({"init_to_first_kernel_ms": round(init_ms, 3)})); sys.exit(0)
if "--jit-only" in sys.argv:
    print(json.dumps({"jit_cached_launch_ms": round(jit_launch_ms(dptr, 0), 3)})); sys.exit(0)
jit_ms = None
if "--load" not in sys.argv:
    jit_ms = jit_launch_ms(dptr, time.time_ns() % 1000000007)

# ---------- torch phase ----------
import torch  # noqa: E402

dev = torch.device("cuda")


def sync():
    torch.cuda.synchronize()


def run_load(sec, mem_mb):
    try:
        hold = torch.empty(mem_mb << 20, dtype=torch.uint8, device=dev); hold.zero_()
        a = torch.zeros(2048, 2048, device=dev); b = torch.zeros(2048, 2048, device=dev)
        torch.mm(a, b); sync()
    except (torch.cuda.OutOfMemoryError, RuntimeError):
        print(json.dumps({"oom": 1, "iters": 0, "p95_iter_ms": 0, "gflops": 0})); return
    it = []
    t0 = time.perf_counter()
    while ms(t0) < sec * 1000:
        t = time.perf_counter(); torch.mm(a, b); sync(); it.append(ms(t))
    tot = ms(t0) / 1000
    print(json.dumps({"oom": 0, "iters": len(it), "p95_iter_ms": round(pct95(it), 3),
                      "gflops": round(len(it) * 2 * 2048 ** 3 / tot / 1e9, 2)}))


if "--load" in sys.argv:
    run_load(int(arg("--load")), int(arg("--mem", "0"))); sys.exit(0)

out = {"init_to_first_kernel_ms": round(init_ms, 3), "jit_first_launch_ms": round(jit_ms, 3)}

# launch latency: 10k tiny kernels, stream vs graph
NK = 10000
x = torch.zeros(16, device=dev)
for _ in range(100):
    x.add_(1)
sync()
t = time.perf_counter()
for _ in range(NK):
    x.add_(1)
sync()
out["launch_latency_stream_us"] = round(ms(t) * 1000 / NK, 3)
s = torch.cuda.Stream()
with torch.cuda.stream(s):
    for _ in range(3):
        x.add_(1)
s.synchronize()
g = torch.cuda.CUDAGraph()
with torch.cuda.graph(g, stream=s):
    for _ in range(NK):
        x.add_(1)
g.replay(); sync()
gv = []
for _ in range(5):
    t = time.perf_counter(); g.replay(); sync(); gv.append(ms(t) * 1000 / NK)
out["launch_latency_graph_us"] = round(median(gv), 3)

# transfers 64MB
SZ = 64 << 20
dv = torch.empty(SZ, dtype=torch.uint8, device=dev)
pg = torch.ones(SZ, dtype=torch.uint8)
pin = torch.ones(SZ, dtype=torch.uint8).pin_memory()


def bw(host, h2d):
    v = []
    for _ in range(7):
        t = time.perf_counter()
        (dv.copy_(host) if h2d else host.copy_(dv)); sync()
        v.append(SZ / (ms(t) / 1000) / 1e9)
    return round(median(v), 3)


out["h2d_pageable_gbps"] = bw(pg, True)
out["h2d_pinned_gbps"] = bw(pin, True)
out["d2h_pinned_gbps"] = bw(pin, False)

# sgemm
a = torch.randn(2048, 2048, device=dev); b = torch.randn(2048, 2048, device=dev)
for _ in range(3):
    torch.mm(a, b)
sync()
gf = []
for _ in range(10):
    t = time.perf_counter(); torch.mm(a, b); sync(); gf.append(2 * 2048 ** 3 / (ms(t) / 1000) / 1e9)
out["sgemm_gflops"] = round(median(gf), 2)

# resnet50 (random weights, eval, batch 8)
import torchvision  # noqa: E402

for dt, tag in ((torch.float32, "fp32"), (torch.float16, "fp16")):
    m = torchvision.models.resnet50(weights=None).eval().to(dev, dt)
    inp = torch.randn(8, 3, 224, 224, device=dev, dtype=dt)
    with torch.no_grad():
        for _ in range(5):
            m(inp)
        sync()
        lat = []
        for _ in range(30):
            t = time.perf_counter(); m(inp); sync(); lat.append(ms(t))
    out["resnet50_%s_ips" % tag] = round(8 / (median(lat) / 1000), 2)
    out["resnet50_%s_p95_ms" % tag] = round(pct95(lat), 3)
    del m, inp
    torch.cuda.empty_cache()
print(json.dumps(out))
