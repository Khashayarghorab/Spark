#!/usr/bin/env python3
"""
Spark Control: live status, per-user usage, login history and admin actions
for a research group's DGX Spark.

Served at https://spark.example.invalid/status/ through the Cloudflare tunnel.

Security model
- The web server listens ONLY on a Unix socket (mode 600, owned by root).
  Only root can connect, and on Spark that means cloudflared. Other Linux users
  on Spark cannot read the page or call the API.
- Every request therefore came through Cloudflare Access ("spark status" app,
  Spark researchers policy). Cloudflare adds Cf-Access-Authenticated-User-Email.
- Stop actions also require that email to be in SPARK_STATUS_ADMINS, a POST with
  JSON, a custom header (blocks cross-site forms) and a same-origin Origin.
- Actions only target processes of the managed research accounts, never root or
  system users. Every action is written to an audit log.

Python standard library only.
"""
import html as htmlmod
import json
import os
import pwd
import re
import shutil
import signal
import socket
import socketserver
import hashlib
import secrets
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# ------------------------------------------------------------------ config
SOCKET_PATH = os.environ.get("SPARK_STATUS_SOCKET", "/run/spark-status/web.sock")
DEV_TCP = os.environ.get("SPARK_STATUS_DEV_TCP", "")          # e.g. 127.0.0.1:8099, testing only
DEV_ADMIN = os.environ.get("SPARK_STATUS_DEV_ADMIN", "")      # testing only, with DEV_TCP
STATE_DIR = os.environ.get("SPARK_STATUS_STATE", "/var/lib/spark-status")
PREFIX = "/" + os.environ.get("SPARK_STATUS_PREFIX", "status").strip("/")
PUBLIC_ORIGIN = os.environ.get("SPARK_STATUS_ORIGIN", "https://spark.example.invalid")
ADMINS = {e.strip().lower() for e in os.environ.get(
    "SPARK_STATUS_ADMINS", "lead@example.invalid,director@example.invalid").split(",") if e.strip()}

TICK = 5                 # seconds between process samples
SYS_EVERY = 3            # service/tunnel checks every 15 s
EVENTS_EVERY = 12        # log parsing every 60 s
SAVE_EVERY = 60          # persist history every 5 min
HISTORY_SECONDS = 24 * 3600
LONG_STEP = 300                      # long-term history: one point every 5 min
LONG_SECONDS = 90 * 24 * 3600        # kept for 90 days
DISK_EVERY = 1800                    # home folder sizes every 30 min
RANGES = {"1h": 3600, "6h": 6 * 3600, "24h": 24 * 3600, "7d": 7 * 86400, "30d": 30 * 86400, "90d": 90 * 86400}

USERS = [u.strip() for u in os.environ.get("SPARK_STATUS_USERS", "lab_lead,director,researcher_a,researcher_b,hostadmin").split(",") if u.strip()]
DISPLAY = {"lab_lead": "Lab Lead", "director": "Lab Director", "researcher_a": "Researcher A",
           "researcher_b": "Researcher B", "hostadmin": "Admin (hostadmin)"}
NO_STOP_ALL = {"hostadmin"}  # host admin account: single actions only
PROTECTED_ACCOUNTS = {"hostadmin", "root"}
CF_ACCOUNT = os.environ.get("SPARK_STATUS_CF_ACCOUNT", "")
CF_POLICY = {"lab": "Spark Control - JupyterLab users", "desktop": "Spark Control - Desktop users"}
CF_PLACEHOLDER = "nobody@spark-control.invalid"
GUAC_API = "http://127.0.0.1:8082/api"
GUAC_ADMIN = "spark-control"
SEED_PEOPLE = {
    "lab_lead": {"name": "Lab Lead", "email": "lead@example.invalid", "lab": True, "desktop": True},
    "director": {"name": "Lab Director", "email": "director@example.invalid", "lab": True, "desktop": True},
    "researcher_a": {"name": "Researcher A", "email": "researcher_a@example.invalid", "lab": True, "desktop": True},
    "researcher_b": {"name": "Researcher B", "email": "researcher_b@example.invalid", "lab": True, "desktop": True},
    "hostadmin": {"name": "Admin (hostadmin)", "email": "", "lab": True, "desktop": False},
}

SERVICES = ["cloudflared", "jupyterhub", "xrdp", "docker"]
COMPOSE_PROJECT = "spark-browser-desktop"
ORIGINS = [
    ("JupyterHub", "http://127.0.0.1:8000/hub/login", "spark.example.invalid"),
    ("Guacamole", "http://127.0.0.1:8082/", "desktop.example.invalid"),
]
LISTENERS = [
    ("127.0.0.1", 8000, "JupyterHub"),
    ("127.0.0.1", 8082, "Guacamole web"),
    ("127.0.0.1", 3389, "xrdp"),
    ("172.17.0.1", 4822, "guacd"),
]
MOUNTS = ["/", "/home"]

CLK = os.sysconf("SC_CLK_TCK")
PAGE = os.sysconf("SC_PAGE_SIZE")
NCPU = os.cpu_count() or 1
RANK = {"ok": 0, "unknown": 1, "warn": 2, "bad": 3}
IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b|\b[0-9a-f]{1,4}(?::[0-9a-f]{0,4}){3,7}\b", re.I)
_no_proxy = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def worst(*states):
    states = [s for s in states if s]
    return max(states, key=lambda s: RANK.get(s, 1)) if states else "unknown"


def run(cmd, timeout=8):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout.strip(), p.stderr.strip()
    except FileNotFoundError:
        return 127, "", "command not found"
    except subprocess.TimeoutExpired:
        return 124, "", "timed out"
    except Exception as e:  # noqa: BLE001
        return 1, "", str(e)


def http_get(url, timeout=8):
    t0 = time.monotonic()
    try:
        with _no_proxy.open(urllib.request.Request(url, method="GET"), timeout=timeout) as r:
            return r.status, round((time.monotonic() - t0) * 1000), r.read(4096)
    except urllib.error.HTTPError as e:
        return e.code, round((time.monotonic() - t0) * 1000), b""
    except Exception:  # noqa: BLE001
        return None, None, b""


def num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


_uid_cache = {}


def uname(uid):
    if uid not in _uid_cache:
        try:
            _uid_cache[uid] = pwd.getpwuid(uid).pw_name
        except KeyError:
            _uid_cache[uid] = str(uid)
    return _uid_cache[uid]


def uptime():
    try:
        with open("/proc/uptime") as fh:
            return float(fh.read().split()[0])
    except OSError:
        return 0.0


BOOT = time.time() - uptime()

# ------------------------------------------------------------------ processes


def read_procs():
    procs = {}
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        pid = int(name)
        try:
            with open(f"/proc/{pid}/stat", "rb") as fh:
                s = fh.read().decode(errors="replace")
            l, r = s.find("("), s.rfind(")")
            comm = s[l + 1:r]
            f = s[r + 2:].split()
            uid = os.stat(f"/proc/{pid}").st_uid
        except (OSError, ValueError, IndexError):
            continue
        try:
            procs[pid] = {
                "pid": pid, "comm": comm, "state": f[0], "ppid": int(f[1]),
                "ticks": int(f[11]) + int(f[12]), "start": int(f[19]),
                "rss": int(f[21]) * PAGE, "uid": uid,
            }
        except (ValueError, IndexError):
            continue
    return procs


def cmd_label(pid, comm):
    """Short, safe label: program plus script or module name. Never full arguments."""
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as fh:
            argv = [a.decode(errors="replace") for a in fh.read().split(b"\0") if a]
    except OSError:
        return comm
    if not argv:
        return comm
    prog = os.path.basename(argv[0])
    if comm.startswith("jupyterhub-sin") or any(os.path.basename(x) == "jupyterhub-singleuser" for x in argv[:2]):
        return "JupyterLab server"
    if prog.startswith("python") or comm.startswith("python"):
        rest = argv[1:]
        for i, a in enumerate(rest):
            if a == "-m" and i + 1 < len(rest):
                mod = rest[i + 1]
                if mod == "ipykernel_launcher":
                    return "Jupyter kernel"
                return f"python -m {mod}"[:48]
            if not a.startswith("-"):
                return f"python {os.path.basename(a)}"[:48]
        return "python"
    if comm.startswith("jupyterhub-sin"):
        return "JupyterLab server"
    return prog[:48] or comm


def gpu_snapshot():
    gpu = {"status": "unknown", "procs": {}}
    rc, out, err = run(["nvidia-smi", "--query-gpu=name,utilization.gpu,temperature.gpu,power.draw,clocks.sm",
                        "--format=csv,noheader,nounits"])
    if rc != 0 or not out:
        gpu.update(status="bad" if rc != 127 else "unknown", error=(err or "nvidia-smi failed")[:160])
        return gpu
    f = [x.strip() for x in out.splitlines()[0].split(",")]
    gpu.update(name=f[0], util=num(f[1]) if len(f) > 1 else None, temp=num(f[2]) if len(f) > 2 else None,
               power=num(f[3]) if len(f) > 3 else None, clock=num(f[4]) if len(f) > 4 else None, status="ok")
    if gpu["temp"] is not None and gpu["temp"] >= 85:
        gpu["status"] = "warn"
    # per-process: pmon gives SM % and framebuffer MB
    rc, out, _ = run(["nvidia-smi", "pmon", "-c", "1", "-s", "um"], timeout=6)
    if rc == 0:
        head = None
        for line in out.splitlines():
            if line.startswith("#"):
                if head is None:
                    head = line.lstrip("#").split()
                continue
            if not head:
                continue
            cols = line.split()
            row = dict(zip(head, cols))
            pid = row.get("pid", "-")
            if not pid.isdigit():
                continue
            gpu["procs"][int(pid)] = {"sm": num(row.get("sm")), "mem_mb": num(row.get("fb"))}
    # fill memory from compute-apps when pmon has no fb
    rc, out, _ = run(["nvidia-smi", "--query-compute-apps=pid,used_memory", "--format=csv,noheader,nounits"])
    if rc == 0:
        for line in out.splitlines():
            p = [x.strip() for x in line.split(",")]
            if len(p) >= 2 and p[0].isdigit():
                d = gpu["procs"].setdefault(int(p[0]), {"sm": None, "mem_mb": None})
                if d.get("mem_mb") is None:
                    d["mem_mb"] = num(p[1])
    return gpu


# ------------------------------------------------------------------ system checks

def check_services():
    out = []
    for s in SERVICES:
        _, active, _ = run(["systemctl", "is-active", s])
        _, enabled, _ = run(["systemctl", "is-enabled", s])
        active, enabled = active or "unknown", enabled or "unknown"
        st = ("ok" if enabled == "enabled" else "warn") if active == "active" else "bad"
        out.append({"name": s, "active": active, "enabled": enabled, "status": st})
    return out


def check_origins():
    out = []
    for name, url, public in ORIGINS:
        code, ms, _ = http_get(url)
        out.append({"name": name, "url": url, "public": public, "code": code, "ms": ms,
                    "status": "ok" if code == 200 else "bad"})
    return out


def check_listeners():
    rc, out, _ = run(["ss", "-ltnH"])
    seen = {line.split()[3] for line in out.splitlines() if len(line.split()) >= 4}
    return [{"name": n, "addr": f"{a}:{p}",
             "status": "ok" if f"{a}:{p}" in seen else ("unknown" if rc else "bad")} for a, p, n in LISTENERS]


def check_containers():
    rc, out, err = run(["docker", "ps", "-a", "--filter", f"label=com.docker.compose.project={COMPOSE_PROJECT}",
                        "--format", '{{.Label "com.docker.compose.service"}}\t{{.State}}\t{{.Status}}'])
    if rc != 0:
        return {"status": "unknown", "error": err[:160], "items": []}
    items = []
    for line in out.splitlines():
        svc, state, status = (line.split("\t") + ["", "", ""])[:3]
        st = "bad" if state != "running" or "unhealthy" in status else ("warn" if "starting" in status else "ok")
        items.append({"name": svc, "state": state, "detail": status, "status": st})
    for m in sorted({"database", "guacd", "web"} - {i["name"] for i in items}):
        items.append({"name": m, "state": "missing", "detail": "container not found", "status": "bad"})
    items.sort(key=lambda i: i["name"])
    return {"status": worst(*[i["status"] for i in items]), "items": items}


def check_tunnel():
    rc, log, _ = run(["journalctl", "-u", "cloudflared", "-b", "--no-pager", "-o", "short-iso", "-n", "600"])
    lines = log.splitlines() if rc == 0 else []
    registered = [l for l in lines if "Registered tunnel connection" in l]
    errors = [l for l in lines if " ERR " in l or "level=error" in l]
    metrics = None
    for l in reversed(lines):
        m = re.search(r"Starting metrics server on (\S+?)/metrics", l)
        if m:
            metrics = m.group(1)
            break
    ready = None
    if metrics:
        code, _, body = http_get(f"http://{metrics}/ready", timeout=4)
        try:
            ready = json.loads(body.decode()).get("readyConnections")
        except Exception:  # noqa: BLE001
            ready = 0 if code and code != 200 else None
    invalid = any("invalid" in l.lower() and "secret" in l.lower() for l in errors[-20:])
    if ready is not None:
        st = "ok" if ready >= 1 else "bad"
    elif registered:
        st = "warn" if errors and errors[-1] > registered[-1] else "ok"
    else:
        st = "unknown" if rc else "bad"
    if invalid:
        st = "bad"
    last_err = IP_RE.sub("x.x.x.x", errors[-1])[:200] if errors else None
    return {"status": st, "ready_connections": ready, "registered_since_boot": len(registered),
            "last_registered": registered[-1][:25] if registered else None,
            "last_error": last_err, "invalid_secret": invalid}


def check_memory():
    info = {}
    try:
        with open("/proc/meminfo") as fh:
            for line in fh:
                k, v = line.split(":", 1)
                info[k] = int(v.split()[0]) * 1024
    except OSError:
        return {"status": "unknown"}
    total, avail = info.get("MemTotal", 0), info.get("MemAvailable", 0)
    used = total - avail
    pct = round(used / total * 100, 1) if total else None
    st = "ok" if pct is None or pct < 85 else ("warn" if pct < 95 else "bad")
    return {"total": total, "used": used, "available": avail, "pct": pct,
            "swap_total": info.get("SwapTotal", 0),
            "swap_used": info.get("SwapTotal", 0) - info.get("SwapFree", 0), "status": st}


def check_disks():
    out, seen = [], set()
    for m in MOUNTS:
        try:
            dev = os.stat(m).st_dev
            if dev in seen:
                continue
            seen.add(dev)
            u = shutil.disk_usage(m)
        except OSError:
            continue
        pct = round(u.used / u.total * 100, 1)
        out.append({"mount": m, "total": u.total, "used": u.used, "free": u.free, "pct": pct,
                    "status": "ok" if pct < 85 else ("warn" if pct < 95 else "bad")})
    return out


def check_internet():
    try:
        socket.create_connection(("1.1.1.1", 443), timeout=3).close()
        return "ok"
    except OSError:
        return "bad"


# ------------------------------------------------------------------ login history

EVENT_RULES = [
    ("jupyterhub", re.compile(r"User logged in: (\S+)"), "lab", "login", "Signed in to JupyterHub"),
    ("jupyterhub", re.compile(r"User logged out: (\S+)"), "lab", "logout", "Signed out of JupyterHub"),
    ("jupyterhub", re.compile(r"Server (\S+) is ready"), "lab", "start", "JupyterLab server started"),
    ("jupyterhub", re.compile(r"User (\S+) server took [\d.]+ seconds to stop"), "lab", "stop", "JupyterLab server stopped"),
    ("jupyterhub", re.compile(r"User (\S+) server stopped with exit code"), "lab", "stop", "JupyterLab server exited"),
    ("xrdp-sesman", re.compile(r"Session started successfully for user (\S+)"), "desktop", "start", "Desktop session started"),
    ("xrdp-sesman", re.compile(r"reconnected session: username (\S+)"), "desktop", "reconnect", "Reconnected to desktop"),
    ("xrdp-sesman", re.compile(r"pam_unix\(xrdp-sesman:session\): session closed for user (\S+)"), "desktop", "stop", "Desktop session ended"),
    ("sshd", re.compile(r"Accepted \S+ for (\S+) from"), "ssh", "start", "SSH sign-in"),
    ("sshd", re.compile(r"pam_unix\(sshd:session\): session closed for user (\S+)"), "ssh", "stop", "SSH session closed"),
    ("jupyterhub", re.compile(r"Received signal SIGTERM, initiating shutdown"), "system", "hub-restart", "JupyterHub restarted"),
]
LINE_RE = re.compile(r"^(\S+) \S+ ([\w.@-]+?)(?:\[\d+\])?: (.*)$")


def read_events():
    rc, out, _ = run(["journalctl", "--since", "-7 days", "--no-pager", "-o", "short-iso",
                      "-u", "jupyterhub", "-u", "xrdp-sesman", "-u", "ssh"], timeout=25)
    events = []
    for line in out.splitlines():
        m = LINE_RE.match(line)
        if not m:
            continue
        ts, ident, msg = m.groups()
        for src, rx, channel, kind, label in EVENT_RULES:
            if not ident.startswith(src):
                continue
            mm = rx.search(msg)
            if not mm:
                continue
            try:
                t = datetime.fromisoformat(ts).timestamp()
            except ValueError:
                break
            user = mm.group(1).rstrip(",;") if mm.groups() else None
            events.append({"t": t, "user": user, "channel": channel, "kind": kind, "label": label})
            break
    # boots
    rc, out, _ = run(["journalctl", "--list-boots", "--no-pager", "-o", "json"], timeout=10)
    try:
        for b in json.loads(out or "[]"):
            t = b.get("first_entry")
            if t and t / 1e6 > time.time() - 7 * 86400:
                events.append({"t": t / 1e6, "user": None, "channel": "system", "kind": "boot", "label": "Spark started (boot)"})
    except (ValueError, TypeError):
        pass
    events.sort(key=lambda e: e["t"])
    return events


def build_intervals(events, online):
    """Pair start/stop events into sessions per user and channel."""
    now = time.time()
    since = now - 7 * 86400
    open_ = {}
    out = []
    for e in events:
        if e["channel"] == "system":
            # a reboot ends every session; a Hub restart ends JupyterLab servers
            chans = ("lab", "desktop", "ssh") if e["kind"] == "boot" else ("lab",)
            for key in [k for k in open_ if k[1] in chans]:
                out.append({"user": key[0], "channel": key[1], "start": open_.pop(key), "end": e["t"], "end_known": False})
            continue
        if e["channel"] not in ("lab", "desktop", "ssh") or not e["user"]:
            continue
        key = (e["user"], e["channel"])
        if e["kind"] in ("start",):
            if key in open_:
                out.append({"user": e["user"], "channel": e["channel"], "start": open_[key], "end": e["t"], "end_known": False})
            open_[key] = e["t"]
        elif e["kind"] == "stop":
            out.append({"user": e["user"], "channel": e["channel"], "start": open_.pop(key, since), "end": e["t"], "end_known": True})
    for (user, ch), t in open_.items():
        is_on = online.get(user, {}).get(ch, False)
        out.append({"user": user, "channel": ch, "start": t, "end": None if is_on else t, "end_known": False})
    # online now without a start event in the window
    for user, chans in online.items():
        for ch, on in chans.items():
            if on and not any(i["user"] == user and i["channel"] == ch and i["end"] is None for i in out):
                out.append({"user": user, "channel": ch, "start": since, "end": None, "end_known": False})
    return out


# ------------------------------------------------------------------ state

STATE = {"snap": b'{"pending":true}', "events": [], "procs_full": {}}
LOCK = threading.Lock()
SYS_HIST = deque(maxlen=HISTORY_SECONDS // TICK)
USER_HIST = {u: deque(maxlen=HISTORY_SECONDS // TICK) for u in USERS + ["other"]}
ACTIONS_FILE = os.path.join(STATE_DIR, "actions.jsonl")
HIST_FILE = os.path.join(STATE_DIR, "history.json")
LONG_FILE = os.path.join(STATE_DIR, "history_long.json")
LIMITS_FILE = os.path.join(STATE_DIR, "limits.json")
DISK_FILE = os.path.join(STATE_DIR, "disk.json")
NOTICE_FILE = os.path.join(STATE_DIR, "notice.json")
HUB_TEMPLATES = os.path.join(STATE_DIR, "hub-templates")
ALERTS_FILE = os.path.join(STATE_DIR, "alerts.json")
LONG_SYS = deque(maxlen=LONG_SECONDS // LONG_STEP)
LONG_USER = {u: deque(maxlen=LONG_SECONDS // LONG_STEP) for u in USERS + ["other"]}
DISK = {}


def read_json(path, default):
    try:
        with open(path) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def write_json(path, data):
    try:
        tmp = path + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(data, fh)
        os.replace(tmp, path)
        return True
    except OSError:
        return False


def load_long():
    d = read_json(LONG_FILE, {})
    cutoff = time.time() - LONG_SECONDS
    for row in d.get("sys", []):
        if row[0] > cutoff:
            LONG_SYS.append(row)
    for u, rows in d.get("users", {}).items():
        if u in LONG_USER:
            for row in rows:
                if row[0] > cutoff:
                    LONG_USER[u].append(row)


def save_long():
    write_json(LONG_FILE, {"sys": list(LONG_SYS), "users": {u: list(h) for u, h in LONG_USER.items()}})


def avg_rows(rows):
    """Average a bucket of samples; extra last column = peak of column 2 (memory)."""
    out = [rows[-1][0]]
    for k in range(1, len(rows[0])):
        vals = [r[k] for r in rows if r[k] is not None]
        out.append(round(sum(vals) / len(vals), 2) if vals else None)
    mem = [r[2] for r in rows if len(r) > 2 and r[2] is not None]
    out.append(round(max(mem), 2) if mem else None)
    return out


# ---------------- per-user limits (systemd user slices)

def uid_of(user):
    try:
        return pwd.getpwnam(user).pw_uid
    except KeyError:
        return None


def read_slice(user):
    uid = uid_of(user)
    base = f"/sys/fs/cgroup/user.slice/user-{uid}.slice"
    res = {"mem_current": None, "mem_max": None, "cpu_max": None, "mem_used": None}

    def rd(name):
        try:
            with open(os.path.join(base, name)) as fh:
                return fh.read().strip()
        except OSError:
            return None
    v = rd("memory.current")
    res["mem_current"] = int(v) if v and v.isdigit() else None
    v = rd("memory.stat")
    if v:
        st = dict(line.split() for line in v.splitlines() if len(line.split()) == 2)
        try:
            # program memory: anonymous + shared memory, without reclaimable file cache
            res["mem_used"] = int(st.get("anon", 0)) + int(st.get("shmem", 0))
        except ValueError:
            pass
    v = rd("memory.max")
    res["mem_max"] = int(v) if v and v.isdigit() else None
    v = rd("cpu.max")
    if v and not v.startswith("max"):
        try:
            q, per = v.split()
            res["cpu_max"] = round(int(q) / int(per), 2)
        except ValueError:
            pass
    return res


def load_limits():
    return read_json(LIMITS_FILE, {})


def apply_limit(user, mem_gb, cpu):
    uid = uid_of(user)
    if uid is None:
        return False, "Unknown user."
    props = [f"MemoryMax={int(mem_gb * 1024)}M" if mem_gb else "MemoryMax=infinity",
             f"CPUQuota={int(round(cpu * 100))}%" if cpu else "CPUQuota="]
    rc, _, err = run(["systemctl", "set-property", f"user-{uid}.slice", *props], timeout=30)
    return rc == 0, (err or "")[:200]


def parse_num(v, lo, hi, name):
    if v in (None, "", 0, "0"):
        return None
    try:
        f = float(v)
    except (TypeError, ValueError):
        raise ValueError(f"{name} must be a number.")
    if not lo <= f <= hi:
        raise ValueError(f"{name} must be between {lo:g} and {hi:g}.")
    return round(f, 2)


# ---------------- disk use per person

def measure_disk(u):
    try:
        home = pwd.getpwnam(u).pw_dir
    except KeyError:
        return
    rc, out, _ = run(["nice", "-n", "19", "ionice", "-c3", "du", "-sxb", home], timeout=1800)
    if out and out.split()[0].isdigit():
        DISK[u] = {"bytes": int(out.split()[0]), "t": time.time(), "partial": rc != 0}
        write_json(DISK_FILE, DISK)


def disk_loop():
    DISK.update(read_json(DISK_FILE, {}))
    time.sleep(20)
    while True:
        sync_people()
        for u in list(USERS):
            try:
                home = pwd.getpwnam(u).pw_dir
            except KeyError:
                continue
            rc, out, _ = run(["nice", "-n", "19", "ionice", "-c3", "du", "-sxb", home], timeout=1800)
            if out and out.split()[0].isdigit():
                DISK[u] = {"bytes": int(out.split()[0]), "t": time.time(), "partial": rc != 0}
        write_json(DISK_FILE, DISK)
        time.sleep(DISK_EVERY)


# ---------------- notices

HUB_PAGE = """{% extends "templates/page.html" %}
{% block announcement %}
{% include "spark_notice.html" ignore missing %}
{{ super() }}
{% endblock announcement %}
"""


def write_hub_notice(text):
    os.makedirs(HUB_TEMPLATES, exist_ok=True)
    body = ""
    if text:
        body = ('<div class="container text-center announcement alert alert-warning" role="alert" '
                f'style="margin-top:12px"><strong>Spark notice:</strong> {htmlmod.escape(text)}</div>\n')
    with open(os.path.join(HUB_TEMPLATES, "spark_notice.html"), "w") as fh:
        fh.write(body)


def ensure_hub_templates():
    try:
        os.makedirs(HUB_TEMPLATES, exist_ok=True)
        path = os.path.join(HUB_TEMPLATES, "page.html")
        cur = open(path).read() if os.path.exists(path) else None
        if cur != HUB_PAGE:
            with open(path, "w") as fh:
                fh.write(HUB_PAGE)
        n = read_json(NOTICE_FILE, {})
        write_hub_notice(n.get("text") if "hub" in n.get("channels", []) else "")
    except OSError:
        pass


def clean_text(text, limit=500):
    text = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", " ", str(text or "")).strip()
    return text[:limit]


def desktop_popup(text):
    sent = 0
    for p in read_procs().values():
        if p["comm"] != "xfce4-session":
            continue
        user = uname(p["uid"])
        if user not in USERS:
            continue
        try:
            with open(f"/proc/{p['pid']}/environ", "rb") as fh:
                raw = dict(kv.split(b"=", 1) for kv in fh.read().split(b"\0") if b"=" in kv)
            pw = pwd.getpwnam(user)
        except (OSError, KeyError, ValueError):
            continue
        env = {k: raw[k.encode()].decode(errors="replace") for k in
               ("DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR") if k.encode() in raw}
        if "DISPLAY" not in env:
            continue
        env.update(HOME=pw.pw_dir, USER=user, LOGNAME=user, PATH="/usr/bin:/bin")
        try:
            proc = subprocess.Popen(
                ["zenity", "--info", "--title=Spark notice", "--width=440", "--timeout=3600",
                 "--text=" + htmlmod.escape(text)],
                user=pw.pw_uid, group=pw.pw_gid, extra_groups=[], env=env, cwd=pw.pw_dir,
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True)
            threading.Thread(target=proc.wait, daemon=True).start()
            sent += 1
        except (OSError, subprocess.SubprocessError):
            pass
    return sent


def ssh_wall(text):
    try:
        subprocess.run(["wall"], input=f"Spark notice: {text}\n", text=True, timeout=10,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True
    except (OSError, subprocess.SubprocessError):
        return False


# ---------------- Teams alerts

ALERT_DEFAULTS = {"down": True, "share": True, "space": True, "actions": False, "share_min": 30}
ALERT_STATE = {}
ALERT_LOG = deque(maxlen=30)
ALERT_HOSTS = (".environment.api.powerplatform.com", ".logic.azure.com", ".webhook.office.com")


def alert_cfg():
    d = dict(ALERT_DEFAULTS)
    d.update(read_json(ALERTS_FILE, {}))
    return d


def valid_teams_url(url):
    try:
        u = urllib.parse.urlsplit(url)
    except ValueError:
        return False
    return u.scheme == "https" and any((u.hostname or "").endswith(h) for h in ALERT_HOSTS)


def teams_post(url, title, text, good=False):
    card = {"type": "message", "attachments": [{
        "contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None,
        "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": [{"type": "TextBlock", "text": title, "weight": "Bolder", "size": "Medium", "wrap": True,
                              "color": "Good" if good else "Attention"},
                             {"type": "TextBlock", "text": text or " ", "wrap": True, "spacing": "Small"},
                             {"type": "TextBlock", "text": "Spark Control · " + datetime.now().strftime("%b %d, %H:%M"),
                              "isSubtle": True, "size": "Small", "wrap": True}],
                    "actions": [{"type": "Action.OpenUrl", "title": "Open Spark Control",
                                 "url": PUBLIC_ORIGIN + PREFIX + "/"}]}}]}
    req = urllib.request.Request(url, data=json.dumps(card).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            ok, res = r.status in (200, 201, 202, 204), r.status
    except urllib.error.HTTPError as e:
        ok, res = False, e.code
    except Exception as e:  # noqa: BLE001
        ok, res = False, type(e).__name__
    ALERT_LOG.appendleft({"t": time.time(), "title": title, "ok": ok, "result": str(res)})
    return ok, res


def send_alert(title, text, good=False):
    url = alert_cfg().get("url")
    if url:
        threading.Thread(target=teams_post, args=(url, title, text, good), daemon=True).start()


def check_alerts(snap):
    cfg = alert_cfg()
    if not cfg.get("url"):
        ALERT_STATE.clear()
        return
    now = time.time()
    active = {}
    if cfg.get("down"):
        names = {"tunnel": "Cloudflare tunnel", "jupyter": "JupyterLab / JupyterHub", "desktop": "Remote desktop", "gpu": "GPU"}
        for k, label in names.items():
            if snap["summary"].get(k) == "bad":
                active["down:" + k] = (120, f"{label} is down on Spark", "Open Spark Control to see which check failed.")
    if cfg.get("space"):
        for d in snap.get("disks", []):
            if d["pct"] >= 90:
                active["disk:" + d["mount"]] = (600, f"Spark disk {d['mount']} is {d['pct']:g}% full",
                                                f"{d['free'] / 2**30:.0f} GB left.")
        m = snap.get("memory", {})
        if m.get("pct") and m["pct"] >= 95:
            active["mem"] = (600, f"Spark memory is {m['pct']:g}% used", "Programs may be stopped if it runs out.")
    if cfg.get("share"):
        for u in snap.get("users", []):
            for w in u.get("warnings", []):
                active[f"share:{u['user']}:{w.split(':')[0]}"] = (int(cfg.get("share_min") or 30) * 60, f"{u['name']}: {w}",
                                                                  "Open Spark Control to see their programs.")
    for key, (delay, title, detail) in active.items():
        st = ALERT_STATE.setdefault(key, {"since": now, "sent": False})
        st["title"] = title
        if not st["sent"] and now - st["since"] >= delay:
            send_alert("⚠️ " + title, detail)
            st["sent"] = True
    for key in list(ALERT_STATE):
        if key not in active:
            st = ALERT_STATE.pop(key)
            if st["sent"]:
                send_alert("✅ All clear: " + st["title"].split(":")[0] if key.startswith("share:") else "✅ All clear: " + st["title"],
                           f"Back to normal after {int((now - st['since']) / 60)} min.", good=True)


def alert_view():
    cfg = alert_cfg()
    url = cfg.get("url") or ""
    return {"configured": bool(url), "host": urllib.parse.urlsplit(url).hostname.split(".")[0][:12] + "…" if url else None,
            **{k: cfg.get(k) for k in ALERT_DEFAULTS},
            "active": [{"title": s["title"], "since": s["since"], "sent": s["sent"]} for s in ALERT_STATE.values()],
            "log": list(ALERT_LOG)[:10]}


# ---------------- researchers: add / remove

PEOPLE_FILE = os.path.join(STATE_DIR, "people.json")
HUB_USERS_FILE = os.path.join(STATE_DIR, "hub-users.json")
CF_FILE = os.path.join(STATE_DIR, "cloudflare.json")
GUAC_FILE = os.path.join(STATE_DIR, "guacamole.json")
JOBS = deque(maxlen=8)
JOB_LOCK = threading.Lock()
INTEG = {"cloudflare": None, "guacamole": None}
USERNAME_RE = re.compile(r"^[a-z][a-z0-9_-]{1,30}$")


def load_people():
    people = read_json(PEOPLE_FILE, None)
    if people is None:
        people = {}
        for u in USERS:
            seed = SEED_PEOPLE.get(u, {"name": u, "email": "", "lab": True, "desktop": False})
            people[u] = {**seed, "status": "active", "added_t": None, "added_by": "existing"}
        write_json(PEOPLE_FILE, people)
    return people


def discover_linux_people(people):
    """Add Linux accounts that exist on Spark but are not on the list yet (no access is changed)."""
    changed = False
    for e in pwd.getpwall():
        if not (1000 <= e.pw_uid < 60000) or not e.pw_dir.startswith("/home/"):
            continue
        if e.pw_shell.endswith(("nologin", "/false")) or e.pw_name in people:
            continue
        people[e.pw_name] = {"name": (e.pw_gecos.split(",")[0].strip() or e.pw_name.capitalize()), "email": "",
                             "lab": False, "desktop": False, "status": "active", "added_t": None,
                             "added_by": "found on Spark"}
        changed = True
    if changed:
        write_json(PEOPLE_FILE, people)
    return people


def sync_people():
    people = discover_linux_people(load_people())
    active = [u for u, v in people.items() if v.get("status", "active") == "active"]
    USERS[:] = active
    for u in active:
        DISPLAY[u] = people[u].get("name") or u
        USER_HIST.setdefault(u, deque(maxlen=HISTORY_SECONDS // TICK))
    if not os.path.exists(HUB_USERS_FILE):
        write_hub_users(people)
    return people


def write_hub_users(people):
    allowed = sorted(u for u, v in people.items() if v.get("status", "active") == "active" and v.get("lab"))
    return write_json(HUB_USERS_FILE, allowed)


def run_input(cmd, data, timeout=60):
    try:
        p = subprocess.run(cmd, input=data, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout.strip(), p.stderr.strip()
    except FileNotFoundError:
        return 127, "", "command not found"
    except subprocess.TimeoutExpired:
        return 124, "", "timed out"


def run_priv(cmd, data=None, timeout=120):
    """Run outside this service's sandbox (needed to write /etc/passwd and /home)."""
    if not DEV_TCP:
        cmd = ["systemd-run", "--quiet", "--wait", "--collect", "--pipe", "--service-type=exec", *cmd]
    if data is None:
        return run(cmd, timeout=timeout)
    return run_input(cmd, data, timeout=timeout)


def hub_restart_and_wait():
    rc, _, err = run(["systemctl", "restart", "jupyterhub"], timeout=120)
    if rc != 0 and not DEV_TCP:
        return False, err[:160]
    for _ in range(30):
        time.sleep(2)
        code, _, _ = http_get("http://127.0.0.1:8000/hub/login", timeout=5)
        if code == 200:
            return True, ""
    return False, "JupyterHub did not answer after the restart"


# ---- Guacamole (remote desktop) through its REST API, with a separate admin account

def guac_db(sql):
    _, cid, _ = run(["docker", "ps", "-q", "--filter", f"label=com.docker.compose.project={COMPOSE_PROJECT}",
                     "--filter", "label=com.docker.compose.service=database"])
    cid = cid.split()[0] if cid else ""
    if not cid:
        return False, "database container not found"
    rc, out, err = run_input(["docker", "exec", "-i", cid, "psql", "-U", "guacamole", "-d", "guacamole",
                              "-v", "ON_ERROR_STOP=1", "-q"], sql, timeout=30)
    return rc == 0, (err or out)[:200]


def guac_http(method, path, token=None, body=None, form=None):
    url = GUAC_API + path
    headers = {}
    data = None
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    elif body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if token:
        headers["Guacamole-Token"] = token
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with _no_proxy.open(req, timeout=20) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"null")
        except ValueError:
            return e.code, None
    except Exception as e:  # noqa: BLE001
        return None, str(e)[:120]


def guac_login():
    cfg = read_json(GUAC_FILE, {})
    if not cfg.get("password"):
        return None, None
    code, res = guac_http("POST", "/tokens", form={"username": GUAC_ADMIN, "password": cfg["password"]})
    if code == 200 and isinstance(res, dict):
        return res.get("authToken"), res.get("dataSource") or "postgresql"
    return None, None


def ensure_guac_admin():
    tok, ds = guac_login()
    if tok:
        guac_http("DELETE", f"/session", token=tok)
        INTEG["guacamole"] = {"ok": True, "t": time.time()}
        return True, ""
    pw = secrets.token_urlsafe(24)
    salt = secrets.token_bytes(32)
    digest = hashlib.sha256((pw + salt.hex().upper()).encode()).hexdigest()
    sql = f"""
INSERT INTO guacamole_entity (name, type) VALUES ('{GUAC_ADMIN}', 'USER') ON CONFLICT DO NOTHING;
INSERT INTO guacamole_user (entity_id, password_hash, password_salt, password_date)
  SELECT entity_id, decode('{digest}', 'hex'), decode('{salt.hex()}', 'hex'), CURRENT_TIMESTAMP
  FROM guacamole_entity WHERE name = '{GUAC_ADMIN}' AND type = 'USER'
  ON CONFLICT (entity_id) DO UPDATE SET password_hash = EXCLUDED.password_hash,
    password_salt = EXCLUDED.password_salt, password_date = EXCLUDED.password_date, disabled = false;
INSERT INTO guacamole_system_permission (entity_id, permission)
  SELECT entity_id, 'ADMINISTER' FROM guacamole_entity WHERE name = '{GUAC_ADMIN}' AND type = 'USER'
  ON CONFLICT DO NOTHING;
"""
    ok, err = guac_db(sql)
    if not ok:
        INTEG["guacamole"] = {"ok": False, "error": "Could not create the Spark admin in Guacamole: " + err, "t": time.time()}
        return False, err
    write_json(GUAC_FILE, {"username": GUAC_ADMIN, "password": pw})
    tok, _ = guac_login()
    if tok:
        guac_http("DELETE", "/session", token=tok)
    INTEG["guacamole"] = {"ok": bool(tok), "t": time.time(), "error": None if tok else "Login with the new account failed"}
    return bool(tok), "" if tok else "login failed"


def guac_template_params(tok, ds):
    code, conns = guac_http("GET", f"/session/data/{ds}/connections", token=tok)
    if code != 200 or not isinstance(conns, dict):
        return None
    best = None
    for cid, c in conns.items():
        if c.get("protocol") != "rdp":
            continue
        code, params = guac_http("GET", f"/session/data/{ds}/connections/{cid}/parameters", token=tok)
        if code == 200 and isinstance(params, dict) and params.get("hostname") in ("127.0.0.1", "localhost"):
            score = (1 if params.get("cert-fingerprints") else 0, 1 if params.get("username") in ("researcher_a", "researcher_b") else 0)
            if best is None or score > best[0]:
                best = (score, params)
    return dict(best[1]) if best else None


def guac_add(user, name, email, password):
    tok, ds = guac_login()
    if not tok:
        return False, "Guacamole admin login failed"
    try:
        params = guac_template_params(tok, ds) or {"hostname": "127.0.0.1", "port": "3389", "security": "tls", "ignore-cert": "false"}
        params.pop("password", None)
        params["username"] = user
        code, res = guac_http("POST", f"/session/data/{ds}/users", token=tok, body={
            "username": user, "password": password,
            "attributes": {"disabled": "", "expired": "", "guac-full-name": name, "guac-email-address": email,
                           "guac-organization": "Research Group"}})
        if code not in (200, 204) and not (code == 400 and "exist" in json.dumps(res).lower()):
            return False, f"user create failed ({code}) {json.dumps(res)[:120]}"
        code, conn = guac_http("POST", f"/session/data/{ds}/connections", token=tok, body={
            "parentIdentifier": "ROOT", "name": f"{name} desktop", "protocol": "rdp", "parameters": params,
            "attributes": {"max-connections": "", "max-connections-per-user": ""}})
        if code not in (200, 204) or not isinstance(conn, dict):
            return False, f"connection create failed ({code}) {json.dumps(conn)[:120]}"
        cid = conn.get("identifier")
        code, res = guac_http("PATCH", f"/session/data/{ds}/users/{urllib.parse.quote(user)}/permissions", token=tok, body=[
            {"op": "add", "path": f"/connectionPermissions/{cid}", "value": "READ"},
            {"op": "add", "path": f"/userPermissions/{user}", "value": "READ"},
            {"op": "add", "path": f"/userPermissions/{user}", "value": "UPDATE"}])
        if code not in (200, 204):
            return False, f"permission failed ({code})"
        return True, f"desktop login and connection \"{name} desktop\" created"
    finally:
        guac_http("DELETE", "/session", token=tok)


def guac_remove(user):
    tok, ds = guac_login()
    if not tok:
        return False, "Guacamole admin login failed"
    try:
        removed = 0
        code, conns = guac_http("GET", f"/session/data/{ds}/connections", token=tok)
        if code == 200 and isinstance(conns, dict):
            for cid, c in conns.items():
                code, params = guac_http("GET", f"/session/data/{ds}/connections/{cid}/parameters", token=tok)
                if code == 200 and isinstance(params, dict) and params.get("username") == user:
                    guac_http("DELETE", f"/session/data/{ds}/connections/{cid}", token=tok)
                    removed += 1
        code, _ = guac_http("DELETE", f"/session/data/{ds}/users/{urllib.parse.quote(user)}", token=tok)
        if code not in (200, 204, 404):
            return False, f"user delete failed ({code})"
        return True, f"desktop login deleted, {removed} connection(s) deleted"
    finally:
        guac_http("DELETE", "/session", token=tok)


# ---- Cloudflare Access through its API, using two policies that Spark Control manages

def cf_http(method, path, body=None):
    tok = read_json(CF_FILE, {}).get("token")
    if not tok:
        return None, {"errors": [{"message": "No Cloudflare token saved"}]}
    req = urllib.request.Request(f"https://api.cloudflare.com/client/v4/accounts/{CF_ACCOUNT}{path}",
                                 data=json.dumps(body).encode() if body is not None else None, method=method,
                                 headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except ValueError:
            return e.code, {}
    except Exception as e:  # noqa: BLE001
        return None, {"errors": [{"message": str(e)[:120]}]}


def cf_err(res):
    try:
        return "; ".join(x.get("message", "") for x in res.get("errors", []))[:160] or "unknown error"
    except AttributeError:
        return "unknown error"


def cf_policies():
    code, res = cf_http("GET", "/access/policies?per_page=200")
    if code != 200:
        return None, cf_err(res)
    return res.get("result") or [], ""


def cf_check():
    pols, err = cf_policies()
    if pols is None:
        INTEG["cloudflare"] = {"ok": False, "error": err, "t": time.time()}
        return INTEG["cloudflare"]
    names = {p.get("name"): p for p in pols}
    missing = [n for n in CF_POLICY.values() if n not in names]
    INTEG["cloudflare"] = {"ok": not missing, "t": time.time(),
                           "error": ("Policy not found: " + ", ".join(missing)) if missing else None}
    return INTEG["cloudflare"]


def cf_set_email(kind, email, present):
    pols, err = cf_policies()
    if pols is None:
        return False, err
    pol = next((p for p in pols if p.get("name") == CF_POLICY[kind]), None)
    if not pol:
        return False, f"policy \"{CF_POLICY[kind]}\" not found"
    rules = pol.get("include") or []
    emails = [r["email"]["email"] for r in rules if isinstance(r.get("email"), dict) and r["email"].get("email")]
    others = [r for r in rules if not isinstance(r.get("email"), dict)]
    emails = [e for e in emails if e.lower() not in (email.lower(), CF_PLACEHOLDER)]
    if present:
        emails.append(email)
    include = others + [{"email": {"email": e}} for e in emails]
    if not include:
        include = [{"email": {"email": CF_PLACEHOLDER}}]
    body = {"name": pol["name"], "decision": pol.get("decision", "allow"), "include": include,
            "exclude": pol.get("exclude") or [], "require": pol.get("require") or []}
    if pol.get("session_duration"):
        body["session_duration"] = pol["session_duration"]
    code, res = cf_http("PUT", f"/access/policies/{pol['id']}", body)
    if code != 200:
        return False, cf_err(res)
    return True, ("added to " if present else "removed from ") + f"\"{pol['name']}\""


def cf_other_policies(email):
    pols, _ = cf_policies()
    out = []
    for p in pols or []:
        if p.get("name") in CF_POLICY.values():
            continue
        for r in p.get("include") or []:
            if isinstance(r.get("email"), dict) and (r["email"].get("email") or "").lower() == email.lower():
                out.append(p.get("name"))
    return out


# ---- jobs with step-by-step progress

def new_job(kind, user, admin):
    job = {"id": secrets.token_hex(4), "kind": kind, "user": user, "admin": admin, "t": time.time(),
           "state": "running", "steps": []}
    with JOB_LOCK:
        JOBS.appendleft(job)
    return job


def step(job, label, fn):
    s = {"label": label, "state": "running"}
    job["steps"].append(s)
    try:
        ok, msg = fn()
    except Exception as e:  # noqa: BLE001
        ok, msg = False, f"{type(e).__name__}: {str(e)[:120]}"
    s["state"] = "ok" if ok is True else ("skip" if ok is None else "fail")
    s["msg"] = msg
    return ok is not False


def linux_exists(user):
    try:
        pwd.getpwnam(user)
        return True
    except KeyError:
        return False


def add_person_job(job, f, password):
    user, name, email = f["user"], f["name"], f["email"]
    people = load_people()

    def s_linux():
        if linux_exists(user):
            return None, "Linux account already exists, kept as is"
        rc, _, err = run_priv(["useradd", "-m", "-s", "/bin/bash", "-c", name, user])
        if rc != 0:
            return False, err[:160]
        run_priv(["chmod", "750", f"/home/{user}"])
        return True, "account and home folder created"

    def s_password():
        rc, _, err = run_priv(["chpasswd"], data=f"{user}:{password}\n")
        return (rc == 0), ("password set" if rc == 0 else err[:160])

    def s_xsession():
        if not f["desktop"]:
            return None, "not needed"
        rc, _, err = run_priv(["sh", "-c", 'umask 077; printf "exec startxfce4\\n" > "$1"; chown "$2:$2" "$1"; chmod 600 "$1"',
                               "sh", f"/home/{user}/.xsession", user])
        return (rc == 0), ("XFCE session file created" if rc == 0 else err[:160])

    if not step(job, "Linux account", s_linux):
        job["state"] = "failed"
        return
    step(job, "Password", s_password)
    step(job, "Desktop session file", s_xsession)
    people[user] = {"name": name, "email": email, "lab": f["lab"], "desktop": f["desktop"], "status": "active",
                    "added_t": time.time(), "added_by": job["admin"]}
    write_json(PEOPLE_FILE, people)
    sync_people()

    def s_hub():
        if not f["lab"]:
            return None, "not needed"
        write_hub_users(people)
        ok, err = hub_restart_and_wait()
        return ok, ("JupyterHub allows the new account" if ok else err)

    def s_guac():
        if not f["desktop"]:
            return None, "not needed"
        ensure_guac_admin()
        return guac_add(user, name, email, password)

    def s_cf():
        if not read_json(CF_FILE, {}).get("token"):
            return False, f"No Cloudflare token saved, so {email} was not approved. Add it by hand in Cloudflare Access."
        msgs = []
        for kind in ("lab", "desktop"):
            if f[kind]:
                ok, m = cf_set_email(kind, email, True)
                if not ok:
                    return False, m
                msgs.append(m)
        return True, "; ".join(msgs) or "not needed"

    def s_limits():
        lim = {k: f.get(k) for k in ("mem_gb", "cpu", "gpu_gb")}
        if not any(lim.values()):
            return None, "no limits set"
        ok, err = apply_limit(user, lim["mem_gb"], lim["cpu"])
        if ok:
            limits = load_limits()
            limits[user] = {**lim, "t": time.time(), "admin": job["admin"]}
            write_json(LIMITS_FILE, limits)
        return ok, "limits applied" if ok else err

    step(job, "JupyterHub access", s_hub)
    step(job, "Remote desktop login", s_guac)
    step(job, "Cloudflare email approval", s_cf)
    step(job, "Fair-share limits", s_limits)
    job["state"] = "fail" if any(s["state"] == "fail" for s in job["steps"]) else "ok"
    threading.Thread(target=measure_disk, args=(user,), daemon=True).start()
    write_action({"t": time.time(), "admin": job["admin"], "action": "add_person", "user": user,
                  "target": f"{name} ({user}, {email})", "verb": "added researcher", "signal": "-", "pids": [], "count": 0,
                  "reason": ", ".join(f"{s['label']}: {s['state']}" for s in job["steps"]), "ok": job["state"] == "ok"})


def remove_person_job(job, user):
    people = load_people()
    info = people.get(user, {})
    email = info.get("email") or ""
    uid = uid_of(user)

    def s_cf():
        if not email:
            return None, "no email on record"
        if not read_json(CF_FILE, {}).get("token"):
            return False, f"No Cloudflare token saved. Remove {email} by hand in Cloudflare Access."
        msgs = []
        for kind in ("lab", "desktop"):
            ok, m = cf_set_email(kind, email, False)
            if not ok:
                return False, m
            msgs.append(m)
        other = cf_other_policies(email)
        if other:
            return False, "Removed from Spark Control policies, but the email is still in: " + ", ".join(other)
        return True, "; ".join(msgs)

    def s_guac():
        ensure_guac_admin()
        return guac_remove(user)

    def s_hub():
        run(["systemctl", "stop", f"jupyter-{user}-singleuser"], timeout=60)
        info["lab"] = False
        people[user] = info
        write_hub_users({**people, user: {**info, "status": "removed"}})
        ok, err = hub_restart_and_wait()
        return ok, ("removed from JupyterHub" if ok else err)

    def s_procs():
        run_priv(["loginctl", "terminate-user", user], timeout=30)
        run_priv(["pkill", "-KILL", "-u", user], timeout=30)
        time.sleep(2)
        left = len(pids_of(user))
        return (left == 0), ("all programs stopped" if left == 0 else f"{left} process(es) still running")

    def s_limits():
        if uid is not None:
            run(["systemctl", "revert", f"user-{uid}.slice"], timeout=30)
        limits = load_limits()
        limits.pop(user, None)
        write_json(LIMITS_FILE, limits)
        return True, "limits removed"

    def s_linux():
        run_priv(["crontab", "-r", "-u", user], timeout=30)
        rc, _, err = run_priv(["userdel", "-r", "-f", user], timeout=600)
        if rc not in (0, 12) and linux_exists(user):
            return False, err[:160]
        return True, "account and home folder deleted" + (" (some files could not be removed)" if rc == 12 else "")

    step(job, "Cloudflare email approval", s_cf)
    step(job, "Remote desktop login", s_guac)
    step(job, "JupyterHub access", s_hub)
    step(job, "Stop programs", s_procs)
    step(job, "Fair-share limits", s_limits)
    step(job, "Linux account and files", s_linux)
    people = load_people()
    if user in people:
        people[user] = {**people[user], "status": "removed", "lab": False, "desktop": False,
                        "removed_t": time.time(), "removed_by": job["admin"]}
        write_json(PEOPLE_FILE, people)
    sync_people()
    DISK.pop(user, None)
    write_json(DISK_FILE, DISK)
    job["state"] = "fail" if any(s["state"] == "fail" for s in job["steps"]) else "ok"
    write_action({"t": time.time(), "admin": job["admin"], "action": "remove_person", "user": user,
                  "target": f"{info.get('name', user)} ({user})", "verb": "removed researcher", "signal": "-", "pids": [],
                  "count": 0, "reason": ", ".join(f"{s['label']}: {s['state']}" for s in job["steps"]),
                  "ok": job["state"] == "ok"})


def people_view():
    people = load_people()
    out = []
    for u, v in people.items():
        out.append({"user": u, "name": v.get("name"), "email": v.get("email"), "lab": v.get("lab"),
                    "desktop": v.get("desktop"), "status": v.get("status", "active"), "added_t": v.get("added_t"),
                    "removed_t": v.get("removed_t"),
                    "protected": u in PROTECTED_ACCOUNTS or (v.get("email") or "").lower() in ADMINS})
    return {"people": out, "jobs": list(JOBS)[:5],
            "integrations": {"cloudflare": {**(INTEG["cloudflare"] or {}), "configured": bool(read_json(CF_FILE, {}).get("token"))},
                             "guacamole": INTEG["guacamole"] or {}}}


def person_action(act, body, admin):
    if act == "add_person":
        f = {"user": str(body.get("user") or "").strip().lower(), "name": clean_text(body.get("name"), 80),
             "email": str(body.get("email") or "").strip().lower(), "lab": bool(body.get("lab")),
             "desktop": bool(body.get("desktop"))}
        password = str(body.get("password") or "")
        if not USERNAME_RE.match(f["user"]):
            return 400, {"ok": False, "message": "Username: 2-31 characters, lowercase letters, digits, - or _, starting with a letter."}
        if f["user"] in PROTECTED_ACCOUNTS or f["user"] in ("admin", "guacadmin", GUAC_ADMIN, "ubuntu", "nobody"):
            return 400, {"ok": False, "message": "That username is reserved."}
        if f["user"] in USERS:
            return 400, {"ok": False, "message": "This person is already on the list."}
        if not f["name"]:
            return 400, {"ok": False, "message": "Write the person's name."}
        if not re.match(r"^[^@\s]+@[^@\s]+\.[a-z]{2,}$", f["email"]):
            return 400, {"ok": False, "message": "Write a valid email address."}
        if len(password) < 10 or ":" in password or "\n" in password:
            return 400, {"ok": False, "message": "Password: at least 10 characters, no colon."}
        if not (f["lab"] or f["desktop"]):
            return 400, {"ok": False, "message": "Choose JupyterLab, remote desktop or both."}
        try:
            with open("/proc/meminfo") as fh:
                total_gb = int(fh.readline().split()[1]) / 2**20
            f["mem_gb"] = parse_num(body.get("mem_gb"), 1, round(total_gb), "Memory")
            f["cpu"] = parse_num(body.get("cpu"), 0.5, NCPU, "CPU cores")
            f["gpu_gb"] = parse_num(body.get("gpu_gb"), 0.5, round(total_gb), "GPU share")
        except ValueError as e:
            return 400, {"ok": False, "message": str(e)}
        if linux_exists(f["user"]) and not body.get("adopt"):
            return 409, {"ok": False, "needs_confirm": True,
                         "message": f"A Linux account \"{f['user']}\" already exists on Spark. Use it for this person?"}
        if any(j["state"] == "running" for j in JOBS):
            return 409, {"ok": False, "message": "Another add or remove is still running. Wait a moment."}
        job = new_job("add", f["user"], admin)
        threading.Thread(target=add_person_job, args=(job, f, password), daemon=True).start()
        return 200, {"ok": True, "message": f"Adding {f['name']}. Progress is shown below.", "job": job["id"]}
    if act == "remove_person":
        user = str(body.get("user") or "")
        people = load_people()
        info = people.get(user)
        if not info or info.get("status") == "removed":
            return 404, {"ok": False, "message": "Unknown person."}
        if user in PROTECTED_ACCOUNTS or (info.get("email") or "").lower() in ADMINS:
            return 403, {"ok": False, "message": "Admin accounts cannot be removed from this page."}
        if body.get("confirm") != user:
            return 400, {"ok": False, "message": f"Type {user} to confirm."}
        if any(j["state"] == "running" for j in JOBS):
            return 409, {"ok": False, "message": "Another add or remove is still running. Wait a moment."}
        job = new_job("remove", user, admin)
        threading.Thread(target=remove_person_job, args=(job, user), daemon=True).start()
        return 200, {"ok": True, "message": f"Removing {info.get('name', user)}. Progress is shown below.", "job": job["id"]}
    if act == "set_cf_token":
        tok = str(body.get("token") or "").strip()
        if body.get("remove"):
            try:
                os.unlink(CF_FILE)
            except FileNotFoundError:
                pass
            INTEG["cloudflare"] = None
            return 200, {"ok": True, "message": "Cloudflare token removed."}
        if not re.match(r"^[A-Za-z0-9_-]{30,80}$", tok):
            return 400, {"ok": False, "message": "That does not look like a Cloudflare API token."}
        write_json(CF_FILE, {"token": tok})
        st = cf_check()
        write_action({"t": time.time(), "admin": admin, "action": act, "user": None, "target": "Cloudflare API token",
                      "verb": "saved", "signal": "-", "pids": [], "count": 0, "reason": "", "ok": True})
        if st.get("ok"):
            return 200, {"ok": True, "message": "Cloudflare connected. Both Spark Control policies were found."}
        return 200, {"ok": False, "message": "Token saved, but: " + (st.get("error") or "check failed")}
    if act == "check_integrations":
        cf = cf_check() if read_json(CF_FILE, {}).get("token") else {"ok": False, "error": "No token saved"}
        g_ok, g_err = ensure_guac_admin()
        return 200, {"ok": bool(cf.get("ok")) and g_ok,
                     "message": f"Cloudflare: {'OK' if cf.get('ok') else cf.get('error')}. Remote desktop admin: {'OK' if g_ok else g_err}."}
    return 400, {"ok": False, "message": "Unknown action."}


# ---------------- restarts

RESTARTS = {}


def restart_job(kind):
    RESTARTS[kind] = {"state": "running", "t": time.time()}
    ok, msg = True, ""
    if kind == "hub":
        rc, _, err = run(["systemctl", "restart", "jupyterhub"], timeout=120)
        ok, msg = rc == 0, err
    elif kind == "desktop":
        rc, ids, err = run(["docker", "ps", "-q", "--filter", f"label=com.docker.compose.project={COMPOSE_PROJECT}"])
        ids = [i for i in ids.split() if i]
        targets = []
        for i in ids:
            _, svc, _ = run(["docker", "inspect", "-f", '{{index .Config.Labels "com.docker.compose.service"}}', i])
            if svc in ("guacd", "web"):
                targets.append(i)
        if targets:
            rc, _, err = run(["docker", "restart", *targets], timeout=120)
            ok, msg = rc == 0, err
        rc2, _, err2 = run(["systemctl", "restart", "xrdp"], timeout=60)
        ok, msg = ok and rc2 == 0, (msg or err2)
    RESTARTS[kind] = {"state": "done" if ok else "failed", "t": time.time(), "error": (msg or "")[:200]}


def load_history():
    try:
        with open(HIST_FILE) as fh:
            d = json.load(fh)
        cutoff = time.time() - HISTORY_SECONDS
        for row in d.get("sys", []):
            if row[0] > cutoff:
                SYS_HIST.append(row)
        for u, rows in d.get("users", {}).items():
            if u in USER_HIST:
                for row in rows:
                    if row[0] > cutoff:
                        USER_HIST[u].append(row)
    except (OSError, ValueError):
        pass


def save_history():
    try:
        tmp = HIST_FILE + ".tmp"
        with open(tmp, "w") as fh:
            json.dump({"sys": list(SYS_HIST), "users": {u: list(h) for u, h in USER_HIST.items()}}, fh)
        os.replace(tmp, HIST_FILE)
    except OSError:
        pass


def read_actions(limit=200):
    try:
        with open(ACTIONS_FILE) as fh:
            lines = fh.readlines()[-limit:]
        return [json.loads(l) for l in lines if l.strip()][::-1]
    except (OSError, ValueError):
        return []


def write_action(rec):
    try:
        with open(ACTIONS_FILE, "a") as fh:
            fh.write(json.dumps(rec) + "\n")
    except OSError:
        pass
    try:
        if alert_cfg().get("actions") and rec.get("action") not in ("set_alerts", "test_alert"):
            who = DISPLAY.get(rec.get("user"), rec.get("user") or "everyone")
            send_alert(f"🛠️ {rec.get('admin')} {rec.get('verb', 'stopped')} {rec.get('target')}",
                       f"Person: {who}." + (f" Reason: {rec['reason']}" if rec.get("reason") else ""), good=True)
    except Exception:  # noqa: BLE001
        pass


def downsample(rows, since, points=240):
    rows = [r for r in rows if r[0] >= since]
    if len(rows) <= points:
        return rows
    step = len(rows) / points
    out = []
    for i in range(points):
        chunk = rows[int(i * step):int((i + 1) * step)] or [rows[-1]]
        width = len(chunk[0])
        avg = [chunk[-1][0]]
        for k in range(1, width):
            vals = [c[k] for c in chunk if c[k] is not None]
            avg.append(round(sum(vals) / len(vals), 2) if vals else None)
        out.append(avg)
    return out


# ------------------------------------------------------------------ collector

class Collector:
    def __init__(self):
        self.prev = {}
        self.prev_t = None
        self.tick = 0
        self.sys = {}
        self.bucket = None

    def sample(self):
        now = time.time()
        procs = read_procs()
        dt = (now - self.prev_t) if self.prev_t else None
        up = uptime()
        gpu = gpu_snapshot()
        users = {u: {"user": u, "name": DISPLAY.get(u, u), "cpu": 0.0, "rss": 0, "gpu_mem": 0.0, "gpu_sm": 0.0,
                     "procs": 0, "kernels": 0, "lab": False, "desktop": False, "ssh": False} for u in USERS}
        other = {"cpu": 0.0, "rss": 0, "gpu_mem": 0.0, "gpu_sm": 0.0}
        plist = []
        for pid, p in procs.items():
            key = (pid, p["start"])
            cpu = 0.0
            if dt and key in self.prev:
                cpu = max(0.0, (p["ticks"] - self.prev[key]) / (dt * CLK) * 100)
            p["cpu"] = round(cpu, 1)
            g = gpu["procs"].get(pid, {})
            p["gpu_sm"], p["gpu_mem"] = g.get("sm"), g.get("mem_mb")
            user = uname(p["uid"])
            p["user"] = user
            if user in users:
                u = users[user]
                u["cpu"] += cpu
                u["rss"] += p["rss"]
                u["gpu_mem"] += p["gpu_mem"] or 0
                u["gpu_sm"] += p["gpu_sm"] or 0
                u["procs"] += 1
                c = p["comm"]
                if c.startswith("jupyterhub-sin"):
                    u["lab"] = True
                if c in ("xfce4-session",):
                    u["desktop"] = True
                if c in ("sshd", "sshd-session"):
                    u["ssh"] = True
                label = cmd_label(pid, c)
                if label == "Jupyter kernel":
                    u["kernels"] += 1
                plist.append({"pid": pid, "start": p["start"], "user": user, "name": label, "comm": c,
                              "state": p["state"], "cpu": p["cpu"], "rss": p["rss"],
                              "gpu_sm": p["gpu_sm"], "gpu_mem": p["gpu_mem"],
                              "elapsed": round(up - p["start"] / CLK)})
            else:
                other["cpu"] += cpu
                other["rss"] += p["rss"]
                other["gpu_mem"] += p["gpu_mem"] or 0
                other["gpu_sm"] += p["gpu_sm"] or 0
        self.prev = {(pid, p["start"]): p["ticks"] for pid, p in procs.items()}
        self.prev_t = now
        for u in users.values():
            u["cpu"] = round(u["cpu"], 1)
            u["gpu_mem"] = round(u["gpu_mem"], 1)
            u["gpu_sm"] = round(u["gpu_sm"], 1)
        # top system processes (no actions, for context)
        sys_top = sorted((p for p in procs.values() if p["user"] not in users),
                         key=lambda p: (p["cpu"], p["rss"]), reverse=True)[:8]
        sys_top = [{"pid": p["pid"], "user": p["user"], "name": p["comm"], "cpu": p["cpu"], "rss": p["rss"],
                    "gpu_sm": p["gpu_sm"], "gpu_mem": p["gpu_mem"], "elapsed": round(up - p["start"] / CLK)}
                   for p in sys_top]

        mem = check_memory()
        load = os.getloadavg()
        if self.tick % SYS_EVERY == 0:
            self.sys = {
                "services": check_services(), "origins": check_origins(), "listeners": check_listeners(),
                "containers": check_containers(), "tunnel": check_tunnel(), "disks": check_disks(),
                "internet": check_internet(),
            }
        if self.tick % EVENTS_EVERY == 0:
            ev = read_events()
            with LOCK:
                STATE["events"] = ev

        if dt:
            total_cpu = sum(u["cpu"] for u in users.values()) + other["cpu"]
            SYS_HIST.append([round(now), round(total_cpu / NCPU, 1), mem.get("pct"), gpu.get("util"), round(load[0], 2)])
            for name, u in users.items():
                USER_HIST.setdefault(name, deque(maxlen=HISTORY_SECONDS // TICK)).append([round(now), u["cpu"], round(u["rss"] / 2**30, 2), u["gpu_mem"], u["gpu_sm"]])
            USER_HIST["other"].append([round(now), round(other["cpu"], 1), round(other["rss"] / 2**30, 2),
                                       round(other["gpu_mem"], 1), round(other["gpu_sm"], 1)])
            b = self.bucket
            if b is None or b["t0"] // LONG_STEP != now // LONG_STEP:
                if b and b["sys"]:
                    LONG_SYS.append(avg_rows(b["sys"]))
                    for name, rows in b["users"].items():
                        if rows:
                            LONG_USER.setdefault(name, deque(maxlen=LONG_SECONDS // LONG_STEP)).append(avg_rows(rows))
                b = self.bucket = {"t0": now, "sys": [], "users": {k: [] for k in USER_HIST}}
            b["sys"].append(SYS_HIST[-1])
            for name in USER_HIST:
                if USER_HIST[name]:
                    b["users"].setdefault(name, []).append(USER_HIST[name][-1])

        s = self.sys
        jup = worst(next((x["status"] for x in s["services"] if x["name"] == "jupyterhub"), "unknown"), s["origins"][0]["status"])
        desk = worst(next((x["status"] for x in s["services"] if x["name"] == "xrdp"), "unknown"),
                     s["origins"][1]["status"], s["containers"]["status"])
        summary = {"tunnel": worst(s["tunnel"]["status"], s["internet"]), "jupyter": jup, "desktop": desk,
                   "gpu": gpu.get("status", "unknown"), "memory": mem.get("status", "unknown"),
                   "disk": worst(*[x["status"] for x in s["disks"]]) if s["disks"] else "unknown"}
        summary["overall"] = worst(*summary.values(), *[l["status"] for l in s["listeners"]])

        with LOCK:
            events = STATE["events"]
        limits = load_limits()
        last_seen = {}
        for e in events:
            if e["user"] in users:
                last_seen[e["user"]] = e
        for name, u in users.items():
            le = last_seen.get(name)
            u["last_event"] = le
            u["online"] = u["lab"] or u["desktop"] or u["ssh"]
            lim = limits.get(name, {})
            sl = read_slice(name)
            u["limit"] = {"mem_gb": lim.get("mem_gb"), "cpu": lim.get("cpu"), "gpu_gb": lim.get("gpu_gb"),
                          "eff_mem_gb": round(sl["mem_max"] / 2**30, 1) if sl["mem_max"] else None,
                          "eff_cpu": sl["cpu_max"]}
            u["slice_mem"] = sl["mem_used"] if sl["mem_used"] is not None else sl["mem_current"]
            u["disk"] = DISK.get(name)
            warn = []
            if lim.get("gpu_gb") and u["gpu_mem"] > lim["gpu_gb"] * 1024:
                warn.append(f"Over GPU share: {u['gpu_mem'] / 1024:.1f} of {lim['gpu_gb']:g} GB")
            if lim.get("mem_gb") and u["slice_mem"] and u["slice_mem"] > lim["mem_gb"] * 2**30 * 0.9:
                warn.append(f"Near memory limit: {u['slice_mem'] / 2**30:.1f} of {lim['mem_gb']:g} GB")
            if lim.get("cpu") and u["cpu"] > lim["cpu"] * 100 * 0.95:
                warn.append(f"At CPU limit: {u['cpu'] / 100:.1f} of {lim['cpu']:g} cores")
            u["warnings"] = warn

        snap = {
            "time": now, "tick": TICK, "host": {"hostname": socket.gethostname(), "uptime_s": up, "load": [round(x, 2) for x in load],
                                                "cpus": NCPU, "boot": BOOT},
            "summary": summary, "memory": mem,
            "gpu": {k: v for k, v in gpu.items() if k != "procs"},
            "users": list(users.values()), "other": {k: round(v, 1) if isinstance(v, float) else v for k, v in other.items()},
            "procs": sorted(plist, key=lambda p: (p["cpu"], p["rss"]), reverse=True),
            "sys_top": sys_top, **s,
            "notice": read_json(NOTICE_FILE, None) or None,
            "restarts": dict(RESTARTS),
            "alerts": alert_view(),
            "accounts": people_view(),
            "total_mem_gb": round((mem.get("total") or 0) / 2**30, 1),
        }
        with LOCK:
            STATE["snap_obj"] = snap
            STATE["procs_full"] = {p["pid"]: p for p in plist}
        try:
            check_alerts(snap)
        except Exception:  # noqa: BLE001
            pass
        self.tick += 1
        if self.tick % SAVE_EVERY == 0:
            save_history()
            save_long()

    def loop(self):
        while True:
            t0 = time.monotonic()
            try:
                self.sample()
            except Exception as e:  # noqa: BLE001
                with LOCK:
                    STATE["snap_obj"] = {"time": time.time(), "fatal": str(e)[:300]}
            time.sleep(max(0.5, TICK - (time.monotonic() - t0)))


# ------------------------------------------------------------------ actions

def proc_owner(pid):
    try:
        return uname(os.stat(f"/proc/{pid}").st_uid)
    except OSError:
        return None


def proc_start(pid):
    try:
        with open(f"/proc/{pid}/stat") as fh:
            s = fh.read()
        return int(s[s.rfind(")") + 2:].split()[19])
    except (OSError, ValueError, IndexError):
        return None


def pids_of(user, comms=None):
    out = []
    for p in read_procs().values():
        if uname(p["uid"]) != user:
            continue
        if comms and not any(p["comm"].startswith(c) for c in comms):
            continue
        out.append(p["pid"])
    return out


def send(pids, sig):
    done = []
    for pid in pids:
        if pid <= 1 or pid == os.getpid():
            continue
        try:
            os.kill(pid, sig)
            done.append(pid)
        except ProcessLookupError:
            pass
        except PermissionError:
            pass
    return done


def set_limits(body, admin, reason):
    user = body.get("user")
    if user not in USERS:
        return 400, {"ok": False, "message": "Unknown user."}
    try:
        with open("/proc/meminfo") as fh:
            total_gb = int(fh.readline().split()[1]) / 2**20
        mem = parse_num(body.get("mem_gb"), 1, round(total_gb), "Memory")
        cpu = parse_num(body.get("cpu"), 0.5, NCPU, "CPU cores")
        gpu = parse_num(body.get("gpu_gb"), 0.5, round(total_gb), "GPU share")
    except ValueError as e:
        return 400, {"ok": False, "message": str(e)}
    if user == "hostadmin" and mem is not None and mem < 8:
        return 400, {"ok": False, "message": "Keep at least 8 GB for the admin account."}
    sl = read_slice(user)
    cur = (sl["mem_used"] if sl["mem_used"] is not None else sl["mem_current"]) or 0
    if mem and cur > mem * 2**30 * 0.95 and not body.get("confirm_low"):
        return 409, {"ok": False, "needs_confirm": True,
                     "message": f"{DISPLAY.get(user, user)} is using {cur / 2**30:.1f} GB now. "
                                f"A {mem:g} GB limit may stop some of their programs."}
    ok, err = apply_limit(user, mem, cpu)
    if not ok:
        return 500, {"ok": False, "message": "Could not apply the limit: " + err}
    limits = load_limits()
    limits[user] = {"mem_gb": mem, "cpu": cpu, "gpu_gb": gpu, "t": time.time(), "admin": admin}
    write_json(LIMITS_FILE, limits)
    desc = ", ".join([f"memory {mem:g} GB" if mem else "memory no limit",
                      f"CPU {cpu:g} cores" if cpu else "CPU no limit",
                      f"GPU share {gpu:g} GB" if gpu else "GPU share none"])
    write_action({"t": time.time(), "admin": admin, "action": "set_limits", "user": user, "target": desc,
                  "verb": "set limits:", "signal": "-", "pids": [], "count": 0, "reason": reason, "ok": True})
    return 200, {"ok": True, "message": f"Saved for {DISPLAY.get(user, user)}: {desc}."}


def do_action(body, admin):
    act = body.get("action")
    user = body.get("user")
    reason = str(body.get("reason") or "")[:200]
    sig = signal.SIGKILL if body.get("force") else signal.SIGTERM
    sig_name = "KILL" if sig == signal.SIGKILL else "TERM"

    if act == "kill_pid":
        try:
            pid = int(body.get("pid"))
            start = int(body.get("start"))
        except (TypeError, ValueError):
            return 400, {"ok": False, "message": "Missing process ID."}
        owner = proc_owner(pid)
        if owner is None:
            return 404, {"ok": False, "message": "That process has already ended."}
        if owner not in USERS:
            return 403, {"ok": False, "message": "Only research account processes can be stopped here."}
        if proc_start(pid) != start:
            return 409, {"ok": False, "message": "That process ID now belongs to a different process. Refresh and try again."}
        user = owner
        done = send([pid], sig)
        target = f"PID {pid}"
        msg = f"Sent {sig_name} to process {pid} ({owner})." if done else "The process could not be signalled."
    elif act in ("stop_lab", "end_desktop", "stop_all"):
        if user not in USERS:
            return 400, {"ok": False, "message": "Unknown user."}
        if act == "stop_lab":
            unit = f"jupyter-{user}-singleuser"
            _, st, _ = run(["systemctl", "is-active", unit])
            if st == "active":
                rc, _, err = run(["systemctl", "stop", unit], timeout=90)
                ok = rc == 0
                rec = {"t": time.time(), "admin": admin, "action": act, "user": user, "target": "JupyterLab server",
                       "verb": "stopped", "signal": "stop", "pids": [], "count": 1 if ok else 0, "reason": reason, "ok": ok}
                write_action(rec)
                return 200, {"ok": ok, "message": f"Stopped {DISPLAY.get(user, user)}'s JupyterLab server." if ok
                             else "Could not stop the server: " + err[:120]}
            pids = pids_of(user, ["jupyterhub-sin"])
            target = "JupyterLab server"
        elif act == "end_desktop":
            pids = pids_of(user, ["xfce4-session"]) or pids_of(user, ["startxfce4"])
            target = "desktop session"
        else:
            if user in NO_STOP_ALL:
                return 403, {"ok": False, "message": "Stop everything is turned off for the host admin account."}
            if body.get("confirm") != user:
                return 400, {"ok": False, "message": f"Type {user} to confirm."}
            pids = pids_of(user)
            target = "all processes"
        if not pids:
            return 200, {"ok": True, "message": f"{DISPLAY.get(user, user)} has no {target} running.", "pids": []}
        done = send(pids, sig)
        msg = f"Sent {sig_name} to {len(done)} process(es): {DISPLAY.get(user, user)}'s {target}."
    elif act == "set_limits":
        return set_limits(body, admin, reason)
    elif act in ("add_person", "remove_person", "set_cf_token", "check_integrations"):
        return person_action(act, body, admin)
    elif act == "set_alerts":
        cfg = read_json(ALERTS_FILE, {})
        msg = "Alert settings saved."
        if body.get("remove"):
            cfg.pop("url", None)
            msg = "Teams link removed. No alerts will be sent."
        elif body.get("url"):
            url = str(body["url"]).strip()
            if not valid_teams_url(url):
                return 400, {"ok": False, "message": "That does not look like a Teams Workflow link."}
            cfg["url"] = url
            msg = "Teams link saved."
        for k in ("down", "share", "space", "actions"):
            if k in body:
                cfg[k] = bool(body[k])
        if "share_min" in body:
            try:
                cfg["share_min"] = max(5, min(720, int(body["share_min"])))
            except (TypeError, ValueError):
                return 400, {"ok": False, "message": "Minutes must be a number."}
        if not write_json(ALERTS_FILE, cfg):
            return 500, {"ok": False, "message": "Could not save the settings."}
        write_action({"t": time.time(), "admin": admin, "action": "set_alerts", "user": None,
                      "target": "Teams alert settings", "verb": "changed", "signal": "-", "pids": [], "count": 0,
                      "reason": msg, "ok": True})
        return 200, {"ok": True, "message": msg}
    elif act == "test_alert":
        url = alert_cfg().get("url")
        if not url:
            return 400, {"ok": False, "message": "Save the Teams link first."}
        ok, res = teams_post(url, "✅ Test from Spark Control", f"Alerts are connected. Sent by {admin}.", good=True)
        return (200 if ok else 502), {"ok": ok, "message": "Test message sent to Teams." if ok
                                      else f"Teams did not accept the message ({res})."}
    elif act == "post_notice":
        text = clean_text(body.get("text"))
        chans = [c for c in (body.get("channels") or []) if c in ("desktop", "ssh", "hub")]
        if not text:
            return 400, {"ok": False, "message": "Write a message first."}
        if not chans:
            return 400, {"ok": False, "message": "Choose where to show the notice."}
        notice = {"text": text, "channels": chans, "t": time.time(), "admin": admin}
        write_json(NOTICE_FILE, notice)
        parts = []
        if "hub" in chans:
            write_hub_notice(text)
            parts.append("JupyterHub pages")
        else:
            write_hub_notice("")
        if "desktop" in chans:
            parts.append(f"{desktop_popup(text)} open desktop(s)")
        if "ssh" in chans:
            ssh_wall(text)
            parts.append("SSH terminals")
        write_action({"t": time.time(), "admin": admin, "action": act, "user": None, "target": f"notice: {text[:80]}",
                      "verb": "posted", "signal": "-", "pids": [], "count": 0, "reason": ", ".join(parts), "ok": True})
        return 200, {"ok": True, "message": "Notice sent to " + ", ".join(parts) + "."}
    elif act == "clear_notice":
        try:
            os.unlink(NOTICE_FILE)
        except FileNotFoundError:
            pass
        write_hub_notice("")
        write_action({"t": time.time(), "admin": admin, "action": act, "user": None, "target": "the notice",
                      "verb": "cleared", "signal": "-", "pids": [], "count": 0, "reason": "", "ok": True})
        return 200, {"ok": True, "message": "Notice removed."}
    elif act in ("restart_hub", "restart_desktop"):
        kind = "hub" if act == "restart_hub" else "desktop"
        if RESTARTS.get(kind, {}).get("state") == "running":
            return 409, {"ok": False, "message": "A restart is already running."}
        threading.Thread(target=restart_job, args=(kind,), daemon=True).start()
        label = "JupyterHub" if kind == "hub" else "the remote desktop gateway"
        write_action({"t": time.time(), "admin": admin, "action": act, "user": None, "target": label,
                      "verb": "restarted", "signal": "-", "pids": [], "count": 0, "reason": reason, "ok": True})
        return 200, {"ok": True, "message": f"Restarting {label}. Status updates in about 30 seconds."}
    else:
        return 400, {"ok": False, "message": "Unknown action."}

    rec = {"t": time.time(), "admin": admin, "action": act, "user": user, "target": target, "verb": "stopped",
           "signal": sig_name, "pids": done[:50], "count": len(done), "reason": reason, "ok": bool(done)}
    write_action(rec)
    return 200, {"ok": bool(done), "message": msg, "pids": done}


# ------------------------------------------------------------------ web

PAGE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "status.html")


class Handler(BaseHTTPRequestHandler):
    server_version = "spark-status"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def address_string(self):
        return "cloudflared"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="application/json"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _who(self):
        if DEV_TCP and DEV_ADMIN:
            return DEV_ADMIN.lower()
        return (self.headers.get("Cf-Access-Authenticated-User-Email") or "").strip().lower()

    def _path(self):
        u = urllib.parse.urlsplit(self.path)
        p = u.path
        if p.startswith(PREFIX + "/"):
            p = p[len(PREFIX):]
        elif p == PREFIX:
            p = None
        return p, urllib.parse.parse_qs(u.query)

    def do_GET(self):  # noqa: N802
        path, q = self._path()
        if path is None:
            self.send_response(301)
            self.send_header("Location", PREFIX + "/")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        who = self._who()
        if path in ("/", "/index.html"):
            try:
                with open(PAGE_PATH, "rb") as fh:
                    return self._send(200, fh.read(), "text/html; charset=utf-8")
            except OSError:
                return self._send(500, b"status.html missing", "text/plain")
        if path == "/api/status":
            with LOCK:
                snap = dict(STATE.get("snap_obj") or {"pending": True})
            since = time.time() - 3600
            snap["history"] = {"sys": downsample(list(SYS_HIST), since, 180)}
            snap["me"] = {"email": who or None, "admin": who in ADMINS}
            return self._send(200, snap)
        if path in ("/api/history", "/api/history.csv"):
            key = (q.get("range") or ["1h"])[0]
            rng = RANGES.get(key, 3600)
            since = time.time() - rng
            long = rng > HISTORY_SECONDS
            sys_rows = list(LONG_SYS if long else SYS_HIST)
            users = {u: list(LONG_USER.get(u, []) if long else USER_HIST[u]) for u in USER_HIST if u in USERS or u == "other"}
            if path.endswith(".csv"):
                lines = ["time,person,account,cpu_cores,memory_gb,gpu_memory_mb,gpu_busy_pct"]
                for u, rows in users.items():
                    for r in rows:
                        if r[0] >= since:
                            ts = datetime.fromtimestamp(r[0]).strftime("%Y-%m-%d %H:%M:%S")
                            vals = [("" if v is None else (round(v / 100, 2) if i == 1 else v)) for i, v in enumerate(r[:5])]
                            lines.append(f"{ts},{DISPLAY.get(u, 'System' if u == 'other' else u)},{u},{vals[1]},{vals[2]},{vals[3]},{vals[4]}")
                body = ("\n".join(lines) + "\n").encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/csv; charset=utf-8")
                self.send_header("Content-Disposition", f'attachment; filename="spark-usage-{key}.csv"')
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            pts = 360 if long else 240
            return self._send(200, {"range": rng, "long": long, "sys": downsample(sys_rows, since, pts),
                                    "users": {u: downsample(rows, since, pts) for u, rows in users.items()}})
        if path == "/api/events":
            with LOCK:
                events = list(STATE["events"])
                snap = STATE.get("snap_obj") or {}
            online = {u["user"]: {"lab": u["lab"], "desktop": u["desktop"], "ssh": u["ssh"]} for u in snap.get("users", [])}
            return self._send(200, {"events": events[-1500:], "intervals": build_intervals(events, online),
                                    "actions": read_actions(), "now": time.time()})
        if path == "/healthz":
            return self._send(200, b"ok", "text/plain")
        return self._send(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        path, _ = self._path()
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        if n > 4096:
            self.close_connection = True
            return self._send(413, {"ok": False, "message": "Request too large."})
        raw = self.rfile.read(n) if n else b""
        if path != "/api/action":
            return self._send(404, {"error": "not found"})
        who = self._who()
        if who not in ADMINS:
            return self._send(403, {"ok": False, "message": "Only Spark admins can stop work."})
        if self.headers.get("X-Spark-Action") != "1" or "application/json" not in (self.headers.get("Content-Type") or ""):
            return self._send(400, {"ok": False, "message": "Bad request."})
        origin = self.headers.get("Origin")
        if origin and origin != PUBLIC_ORIGIN and not DEV_TCP:
            return self._send(403, {"ok": False, "message": "Bad origin."})
        try:
            body = json.loads(raw or b"{}")
            if not isinstance(body, dict):
                raise ValueError
        except (ValueError, TypeError):
            return self._send(400, {"ok": False, "message": "Bad JSON."})
        code, res = do_action(body, who)
        return self._send(code, res)

    def do_OPTIONS(self):  # noqa: N802
        self._send(405, {"error": "method not allowed"})


class UnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    allow_reuse_address = True


def main():
    os.makedirs(STATE_DIR, exist_ok=True)
    load_history()
    load_long()
    sync_people()
    ensure_hub_templates()
    threading.Thread(target=lambda: (time.sleep(15), ensure_guac_admin(),
                                     cf_check() if read_json(CF_FILE, {}).get("token") else None), daemon=True).start()
    c = Collector()
    threading.Thread(target=c.loop, daemon=True).start()
    threading.Thread(target=disk_loop, daemon=True).start()
    if DEV_TCP:
        host, port = DEV_TCP.rsplit(":", 1)
        srv = ThreadingHTTPServer((host, int(port)), Handler)
        print(f"spark-status DEV listening on http://{DEV_TCP}", flush=True)
    else:
        try:
            os.unlink(SOCKET_PATH)
        except FileNotFoundError:
            pass
        old = os.umask(0o177)
        srv = UnixHTTPServer(SOCKET_PATH, Handler)
        os.umask(old)
        os.chmod(SOCKET_PATH, 0o600)
        print(f"spark-status listening on unix:{SOCKET_PATH}", flush=True)
    try:
        srv.serve_forever()
    finally:
        save_history()
        save_long()


if __name__ == "__main__":
    main()
