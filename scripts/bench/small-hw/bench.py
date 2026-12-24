"""Small-hardware bench of the crun-direct driver. Started by run.sh; see README.md.

Only reads /proc/<pid>/status and cgroup files of processes in its own cgroups; never argv.
"""
import collections, glob, hashlib, json, os, shutil, socket, statistics, subprocess, sys, tarfile, time

BIN = os.path.abspath(os.environ["CTNODE_BIN"])
TEMPLATE = os.path.abspath(os.environ["CTNODE_HOME"])
OUT = os.path.abspath(os.environ["OUT"])
CPUS = float(os.environ.get("CPUS", "1.0"))
MODES = os.environ.get("MODES", "direct proxy_allowlist none").split()
HOME, STATE = OUT + "/home", OUT + "/state"
IMG = "docker.io/library/alpine:3.22.8"
UNIT = "ctnode-bench-%d" % os.getpid()
SHORT = {"direct": "direct", "proxy_allowlist": "allowlist", "none": "none"}
daemon = None
live = []
results = {}

if CPUS < 1:
    raise SystemExit("CPUS must be >= 1: below that CFS throttling dominates the latency numbers")


def put(name, value):
    results[name] = value
    print("RESULT %s %s" % (name, value), flush=True)
    with open(OUT + "/results.txt", "a") as f:
        f.write("%s %s\n" % (name, value))


def load():
    return " ".join(open("/proc/loadavg").read().split()[:3])


def setup():
    os.makedirs(OUT)
    os.makedirs(STATE, mode=0o700)
    shutil.copytree(TEMPLATE, HOME, symlinks=True)
    # rebuild the layer blobs from the local podman image (offline: save never pulls)
    tar = OUT + "/img.tar"
    subprocess.run(["podman", "save", "-q", "-o", tar, IMG], check=True, timeout=120)
    blobs = HOME + "/store/blobs/sha256"
    os.makedirs(blobs, exist_ok=True)
    layers = []
    with tarfile.open(tar) as t:
        for name in json.load(t.extractfile("manifest.json"))[0]["Layers"]:
            data = t.extractfile(name).read()
            h = hashlib.sha256(data).hexdigest()
            with open(blobs + "/" + h, "wb") as f:
                f.write(data)
            layers.append(h)
    os.remove(tar)
    refs = HOME + "/store/images/refs"
    for name in os.listdir(refs):
        with open(refs + "/" + name) as f:
            ref = json.load(f)
        ref["layers"] = layers
        with open(refs + "/" + name, "w") as f:
            json.dump(ref, f)


def rpc(op, t=90):
    with socket.socket(socket.AF_UNIX) as c:
        c.settimeout(t)
        c.connect(STATE + "/cli/ctnode.sock")
        c.sendall((json.dumps(op) + "\n").encode())
        buf = b""
        while not buf.endswith(b"\n"):
            d = c.recv(65536)
            if not d:
                break
            buf += d
    return json.loads(buf)


def call(op):
    t = time.perf_counter()
    r = rpc(op)
    ms = (time.perf_counter() - t) * 1000
    if "ok" not in r:
        raise SystemExit("%s failed: %s" % (op["op"], json.dumps(r)[:700]))
    return ms


def create(key, egress, cpus=0.1):  # 8 x 0.1 fits the 1-core admission; latency passes CPUS
    spec = dict(key=key, image=IMG, cpus=cpus, cpu_weight=50, memory_bytes=64 << 20, swap_bytes=0, pids=128,
                nofile=1024, disk_bytes=256 << 20, egress=egress,
                egress_allow=["example.com"] if egress == "proxy_allowlist" else [], labels={})
    live.append("l-" + key)
    return call({"op": "create", "spec": spec})


def ex(sid, argv):
    return call({"op": "exec", "id": sid, "req": {"argv": argv, "workdir": None, "env": [],
                                                  "timeout_secs": 60, "cap": 4096}})


def stop(sid):
    return call({"op": "stop", "id": sid, "timeout_secs": 3})


def rm(sid):
    ms = call({"op": "remove", "id": sid, "purge_work": True})
    live.remove(sid)
    return ms


def pct(v, q):
    v = sorted(v)
    return round(statistics.median(v) if q == 50 else v[min(len(v) - 1, int(q / 100 * (len(v) - 1) + 0.5))])


def start():
    global daemon
    env = dict(os.environ, CTNODE_HOME=HOME)
    if os.environ.get("TRACE") == "1":
        os.makedirs(OUT + "/bin")
        wrap = os.path.join(os.path.dirname(os.path.abspath(__file__)), "wrap.sh")
        shutil.copy(wrap, OUT + "/bin/wrap.sh")
        os.chmod(OUT + "/bin/wrap.sh", 0o755)
        for n in ("crun", "pasta"):
            os.symlink("wrap.sh", OUT + "/bin/" + n)
        env.update(PATH=OUT + "/bin:" + env["PATH"], TRACE_LOG=OUT + "/trace.log")
    log = open(OUT + "/daemon.log", "a")
    daemon = subprocess.Popen(
        ["systemd-run", "--user", "--scope", "-q", "-p", "MemoryMax=1G", "-p", "CPUQuota=100%",
         "-p", "TasksMax=16384", "--unit", UNIT, "--", "timeout", "1200", BIN, "serve", "--mode", "cli",
         "--driver", "crun", "--state", STATE],
        env=env, stdout=log, stderr=log, stdin=subprocess.DEVNULL)
    for _ in range(100):
        time.sleep(0.2)
        try:
            if "ok" in rpc({"op": "find", "key": "l-nothing"}):
                return
        except (OSError, ValueError):
            pass
    raise SystemExit("daemon did not come up: " + open(OUT + "/daemon.log").read()[-1500:])


def cgroup():
    return "/sys/fs/cgroup" + open("/proc/%d/cgroup" % daemon.pid).read().strip().split("::")[1]


def cg_pids(d):
    out = []
    for root, _, files in os.walk(d):
        if "cgroup.procs" in files:
            out += [int(x) for x in open(root + "/cgroup.procs").read().split()]
    return out


def proc(pid):
    """(comm, ppid, VmRSS kB) from status; readable even for non-dumpable pasta."""
    try:
        d = dict(l.split(":", 1) for l in open("/proc/%d/status" % pid))
        return d["Name"].strip(), int(d["PPid"]), int(d.get("VmRSS", "0 kB").split()[0])
    except OSError:
        return None


def boxes():
    """the sandboxes' own cgroups (crun puts them next to the daemon scope, not inside)"""
    return [d for sid in live for d in glob.glob(os.path.dirname(cgroup()) + "/" + sid)]


def stat(d, key):
    return int(dict(l.split() for l in open(d + "/cpu.stat")).get(key, 0))


def snap():
    """(daemon kB, helper kB in the daemon scope, kB inside sandboxes)"""
    dmn = helpers = 0
    for pid in cg_pids(cgroup()):
        p = proc(pid)
        if not p or p[0] == "timeout":
            continue
        if p[1] == daemon.pid:
            dmn += p[2]
        else:
            helpers += p[2]
    inside = sum(p[2] for d in boxes() for p in map(proc, cg_pids(d)) if p)
    return dmn, helpers, inside


def latency():
    for egress in MODES:
        tag, m = SHORT[egress], collections.defaultdict(list)
        create("w" + tag, egress, CPUS)  # warm-up: first unpack is not part of the sample
        rm("l-w" + tag)
        for i in range(12):
            k = "b%s%d" % (tag, i)
            m["create"].append(create(k, egress, CPUS))
            m["stop"].append(stop("l-" + k))
            rm("l-" + k)
        create("x" + tag, egress, CPUS)
        time.sleep(2)
        box = boxes()[0]
        a = stat(box, "nr_throttled"), stat(cgroup(), "nr_throttled")
        for _ in range(40):
            m["exec"].append(ex("l-x" + tag, ["true"]))
            time.sleep(0.1)
        put("exec_nr_throttled_box_" + tag, stat(box, "nr_throttled") - a[0])
        put("exec_nr_throttled_daemon_" + tag, stat(cgroup(), "nr_throttled") - a[1])
        rm("l-x" + tag)
        for op in ("create", "exec", "stop"):
            put("%s_p50_ms_%s" % (op, tag), pct(m[op], 50))
            put("%s_p95_ms_%s" % (op, tag), pct(m[op], 95))


def ram():
    time.sleep(3)
    put("daemon_rss_kb", snap()[0])
    for egress in MODES:
        tag = SHORT[egress]
        base = snap()[0]
        for i in range(8):
            create("n%s%d" % (tag, i), egress)
        time.sleep(3)
        dmn, helpers, inside = snap()
        put("rss_per_box_kb_" + tag, round((dmn - base + helpers + inside) / 8))
        for sid in list(live):
            rm(sid)
        time.sleep(3)


def window(secs=60):
    """% of one core used by the daemon scope plus all sandbox cgroups"""
    dirs = [cgroup()] + boxes()
    a = sum(stat(d, "usage_usec") for d in dirs)
    time.sleep(secs)
    return round((sum(stat(d, "usage_usec") for d in dirs) - a) / 1e4 / secs, 2)


def cpu():
    for egress in MODES:
        tag = SHORT[egress]
        for i in range(8):
            create("c%s%d" % (tag, i), egress)
        time.sleep(15)
        put("idle_cpu_pct8_" + tag, window())
        for sid in live:
            ex(sid, ["sh", "-c", "mkdir -p /root/f; cd /root/f; seq 1 20000 | xargs touch"])
        time.sleep(12)
        put("files20k_cpu_pct8_" + tag, window())
        for sid in list(live):
            rm(sid)


phase = sys.argv[1]
if phase not in ("all", "lat", "ram", "cpu"):
    raise SystemExit("unknown phase " + phase)
setup()
try:
    print("load before:", load(), "cores:", os.cpu_count(), flush=True)
    put("load1_before", load().split()[0])
    start()
    if phase in ("all", "ram"):
        ram()
    if phase in ("all", "lat"):
        latency()
    if phase in ("all", "cpu"):
        cpu()
    put("load1_after", load().split()[0])
finally:
    for sid in list(live):
        try:
            rm(sid)
        except BaseException as e:
            print("cleanup rm failed", sid, str(e)[:300])
    if daemon and daemon.poll() is None:
        daemon.terminate()
        daemon.wait(timeout=30)
    time.sleep(1)
    left = []
    for p in os.listdir("/proc"):
        if p.isdigit():
            try:
                if UNIT in open("/proc/%s/cgroup" % p).read():
                    left.append(int(p))
            except OSError:
                pass
    mounts = [l.split()[4] for l in open("/proc/self/mountinfo") if OUT in l]
    bundles = os.listdir(STATE + "/crun/bundles") if os.path.isdir(STATE + "/crun/bundles") else []
    print("leftovers: pids=%s mounts=%s bundles=%s; work dir kept: %s" % (left, mounts, bundles, OUT), flush=True)
