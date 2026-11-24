"""阶段1验证：创建/启动双模式、重复启动拦截、任务数据隔离、状态以后端为准。"""
import json
import shutil
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.stdout.reconfigure(encoding="utf-8")

import socket

import uvicorn

from app.config import AppConfig
from app.main import create_app


def free_port(start=8791):
    for p in range(start, start + 50):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", p))
                return p
            except OSError:
                continue
    raise RuntimeError("no port")


PORT = free_port()
BASE = f"http://127.0.0.1:{PORT}"
data_dir = HERE / "tmp_s1"
shutil.rmtree(data_dir, ignore_errors=True)
cfg = AppConfig(program_dir=HERE.parent.parent, config_path=HERE / "tmp_s1.json")
cfg.set_data_dir(str(data_dir))
cfg.cfg["port"] = PORT
cfg.ensure_dirs()
(HERE / "tmp_s1.json").unlink(missing_ok=True)
app = create_app(cfg)
tok = app.state.tokens.new_bootstrap()
server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=PORT,
                                       log_level="warning", access_log=False))
threading.Thread(target=server.run, daemon=True).start()
time.sleep(2)

sess = None


def call(method, path, body=None):
    url = BASE + ("/api" + path if not path.startswith("/api") else path)
    rq = urllib.request.Request(
        url, data=json.dumps(body).encode() if body else None, method=method,
        headers={"X-Auth-Token": sess or "", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(rq, timeout=120) as r:
            return r.status, json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read().decode())
        except Exception:
            return e.code, {}


rq = urllib.request.Request(BASE + "/api/bootstrap",
                            data=json.dumps({"token": tok}).encode(),
                            headers={"Content-Type": "application/json"}, method="POST")
with urllib.request.urlopen(rq, timeout=5) as r:
    sess = json.loads(r.read())["session_token"]

PASS, FAIL = [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(("  [PASS] " if cond else "  [FAIL] ") + name + ("" if cond else f"  {detail}"))


def wait(tid, timeout=120):
    dl = time.time() + timeout
    st = None
    while time.time() < dl:
        _, p = call("GET", f"/tasks/{tid}/progress")
        st = p["task"]["status"]
        if st in ("done", "failed", "cancelled"):
            return st
        time.sleep(0.4)
    return st or "timeout"


print("[1] 仅创建 → 待启动")
st, r = call("POST", "/tasks", {"name": "仅创建任务",
                                "files": [str(HERE / "samples" / "big_plain.log")]})
tid1 = r["task_id"]
check("创建成功", st == 200, str(r)[:150])
_, tasks = call("GET", "/tasks")
t1 = next(x for x in tasks["tasks"] if x["id"] == tid1)
check("状态为 pending（待启动）", t1["status"] == "pending", t1["status"])

print("[2] 手动启动 → 运行中 → 重复启动被拒 → 完成")
st, _ = call("POST", f"/tasks/{tid1}/start")
check("启动返回 200", st == 200)
st2, body2 = call("POST", f"/tasks/{tid1}/start")
check("重复启动被后端拒绝(400)", st2 == 400, f"{st2} {body2}")
status = wait(tid1)
check("任务最终 done", status == "done", status)
_, tasks = call("GET", "/tasks")
t1 = next(x for x in tasks["tasks"] if x["id"] == tid1)
check("状态以后端为准(done)", t1["status"] == "done", t1["status"])

print("[3] 创建并启动（前端等价流程）")
st, r = call("POST", "/tasks", {"name": "创建即启动任务",
                                "files": [str(HERE / "samples" / "big_plain.log")]})
tid2 = r["task_id"]
st, _ = call("POST", f"/tasks/{tid2}/start")
check("创建后立即启动成功", st == 200)
status = wait(tid2)
check("自动启动任务完成", status == "done", status)

print("[4] 任务数据严格隔离")
st, rA = call("POST", "/tasks", {"name": "隔离A", "files":
                                 [str(HERE / "samples" / "nginx_combined.log")]})
tidA = rA["task_id"]
st, rB = call("POST", "/tasks", {"name": "隔离B", "files":
                                 [str(HERE / "samples" / "behavior_scan.log")]})
tidB = rB["task_id"]
call("POST", f"/tasks/{tidA}/start")
call("POST", f"/tasks/{tidB}/start")
wait(tidA)
wait(tidB)
st, A = call("GET", f"/tasks/{tidA}/stats/top?dim=ip&limit=100")
st, B = call("GET", f"/tasks/{tidB}/stats/top?dim=ip&limit=100")
a_labels = {x["label"] for x in A["items"]}
b_labels = {x["label"] for x in B["items"]}
check("A 任务 IP 集合非空", len(a_labels) > 0)
check("B 任务含扫描源 IP(203.77)", any("203.77" in x for x in b_labels), str(sorted(b_labels))[:120])
check("A 任务不含 B 的扫描 IP", not any("203.77" in x for x in a_labels))
st, ovA = call("GET", f"/tasks/{tidA}/stats/overview")
st, ovB = call("GET", f"/tasks/{tidB}/stats/overview")
check("A/B PV 各自独立", ovA["pv"] > 0 and ovB["pv"] > 0 and ovA["pv"] != ovB["pv"],
      f"A={ovA['pv']} B={ovB['pv']}")

server.should_exit = True
time.sleep(0.5)
print("=" * 50)
print(f"通过 {len(PASS)} 项，失败 {len(FAIL)} 项")
shutil.rmtree(data_dir, ignore_errors=True)
print("STAGE1 " + ("PASS" if not FAIL else "FAIL"))
sys.exit(0 if not FAIL else 1)
