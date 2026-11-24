"""复工自检：安全阶段暂停/停止、停止后重试、事件不重复。"""
import json
import shutil
import socket
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.stdout.reconfigure(encoding="utf-8")

import uvicorn  # noqa: E402

from app.config import AppConfig  # noqa: E402
from app.main import create_app  # noqa: E402


def free_port(start):
    for p in range(start, start + 50):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", p))
                return p
            except OSError:
                continue
    raise RuntimeError("no port")


PORT = free_port(8771)
BASE = f"http://127.0.0.1:{PORT}"
data_dir = HERE / "tmp_s5_data"
shutil.rmtree(data_dir, ignore_errors=True)
cfg = AppConfig(program_dir=HERE.parent.parent, config_path=HERE / "tmp_s5_config.json")
cfg.set_data_dir(str(data_dir))
cfg.cfg["port"] = PORT
cfg.ensure_dirs()
(HERE / "tmp_s5_config.json").unlink(missing_ok=True)
app = create_app(cfg)
token = app.state.tokens.new_bootstrap()
server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=PORT,
                                       log_level="warning", access_log=False))
threading.Thread(target=server.run, daemon=True).start()
time.sleep(2)
sess = None


def call(method, path, body=None):
    rq = urllib.request.Request(
        BASE + "/api" + path, data=json.dumps(body).encode() if body else None,
        method=method, headers={"X-Auth-Token": sess or "",
                                "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(rq, timeout=180) as r:
            return r.status, json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"raw": raw[:200]}


rq = urllib.request.Request(BASE + "/api/bootstrap",
                            data=json.dumps({"token": token}).encode(),
                            method="POST", headers={"Content-Type": "application/json"})
with urllib.request.urlopen(rq, timeout=5) as r:
    sess = json.loads(r.read())["session_token"]

PASS, FAIL = [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(("  [PASS] " if cond else "  [FAIL] ") + name + ("" if cond else f"  {detail}"))


def status(tid):
    st, p = call("GET", f"/tasks/{tid}/progress")
    return p


def wait_for(tid, pred, timeout=240, interval=0.15):
    end = time.time() + timeout
    p = None
    while time.time() < end:
        p = status(tid)
        if pred(p):
            return p
        time.sleep(interval)
    return p


def event_count(tid):
    con = sqlite3.connect(cfg.db_path)
    try:
        return con.execute("SELECT COUNT(*) FROM security_events WHERE task_id=?",
                           (tid,)).fetchone()[0]
    finally:
        con.close()


# 生成较大日志：解析后安全分析耗时足够观察暂停
log = data_dir / "resume_case.log"
ips = [f"10.5.{i // 250}.{i % 250 + 1}" for i in range(60)]
urls = [
    "/api/v1/user?id=1%20OR%201%3D1", "/admin/.env", "/.git/config",
    "/product?id=<script>alert(1)</script>", "/download?file=../../etc/passwd",
    "/index.html", "/static/app.js", "/api/orders", "/login", "/healthz",
]
with log.open("w", encoding="utf-8") as fh:
    for i in range(300000):
        sec = i % 60
        ts = f"20/Nov/2026:{10 + (i // 3600) % 12:02d}:{sec:02d}:{i % 60:02d} +0800"
        fh.write(f'{ips[i % len(ips)]} - - [{ts}] "GET {urls[i % len(urls)]} HTTP/1.1" '
                 f'{200 if i % 7 else 404} 512 "-" "Mozilla/5.0 test"\n')
print(f"样本 {log.stat().st_size // 1048576} MB")

st, r = call("POST", "/tasks", {"name": "复工自检-暂停重试", "files": [str(log)]})
assert st == 200, r
tid = r["task_id"]
call("POST", f"/tasks/{tid}/start")

print("[1] 解析→安全分析阶段可暂停")
p = wait_for(tid, lambda x: (x.get("overall") or {}).get("stage") == "security", 240, 0.08)
check("进入安全分析阶段", (p.get("overall") or {}).get("stage") == "security",
      json.dumps(p.get("overall"), ensure_ascii=False)[:200])
p = wait_for(tid, lambda x: (((x.get("overall") or {}).get("security") or {})
                             .get("total", 0) > 0), 90, 0.05)
sec = (p.get("overall") or {}).get("security") or {}
check("安全阶段有进度字段", bool(sec.get("phase")) and sec.get("total", 0) > 0,
      str(sec))
st, _ = call("POST", f"/tasks/{tid}/pause")
p = wait_for(tid, lambda x: (x["task"] or {}).get("status") == "paused", 120, 0.15)
check("安全阶段暂停生效", (p["task"] or {}).get("status") == "paused",
      (p["task"] or {}).get("status"))
check("暂停后阶段为 paused", (p.get("overall") or {}).get("stage") == "paused")

print("[2] 恢复后继续安全分析并完成")
st, _ = call("POST", f"/tasks/{tid}/resume")
check("恢复请求成功", st == 200, str(st))
p = wait_for(tid, lambda x: (x["task"] or {}).get("status") in ("done", "failed"), 300, 0.2)
check("恢复后任务完成", (p["task"] or {}).get("status") == "done",
      (p["task"] or {}).get("status"))
e1 = event_count(tid)
check("安全事件已生成", e1 > 0, str(e1))

print("[3] 停止后可重新分析，事件不重复")
st, _ = call("POST", f"/tasks/{tid}/start")
p = wait_for(tid, lambda x: (x.get("overall") or {}).get("stage") == "security", 120, 0.08)
check("重新分析进入安全阶段", (p.get("overall") or {}).get("stage") == "security",
      json.dumps(p.get("overall"), ensure_ascii=False)[:200])
st, _ = call("POST", f"/tasks/{tid}/cancel")
p = wait_for(tid, lambda x: (x["task"] or {}).get("status") == "cancelled", 120, 0.15)
check("安全阶段停止生效", (p["task"] or {}).get("status") == "cancelled",
      (p["task"] or {}).get("status"))
check("停止后旧事件保留未写半成品", event_count(tid) == e1)
st, r2 = call("POST", f"/tasks/{tid}/start")
check("停止后可再次启动", st == 200, str(r2)[:200])
p = wait_for(tid, lambda x: (x["task"] or {}).get("status") in ("done", "failed"), 300, 0.2)
check("重试后完成", (p["task"] or {}).get("status") == "done",
      (p["task"] or {}).get("status"))
check("重试后事件数一致（无重复）", event_count(tid) == e1,
      f"{event_count(tid)} vs {e1}")

print("[4] 暂停任务可直接再次启动（前端“重新分析”路径）")
st, _ = call("POST", f"/tasks/{tid}/start")
p = wait_for(tid, lambda x: (x.get("overall") or {}).get("stage") == "security", 120, 0.08)
call("POST", f"/tasks/{tid}/pause")
p = wait_for(tid, lambda x: (x["task"] or {}).get("status") == "paused", 120, 0.15)
st, r3 = call("POST", f"/tasks/{tid}/start")
check("暂停态启动不被后端拒绝", st == 200, str(r3)[:200])
p = wait_for(tid, lambda x: (x["task"] or {}).get("status") in ("running", "done"), 30, 0.1)
check("暂停态启动后恢复运行", (p["task"] or {}).get("status") in ("running", "done"),
      (p["task"] or {}).get("status"))
# 收尾：取消并等待退出
call("POST", f"/tasks/{tid}/cancel")
wait_for(tid, lambda x: (x["task"] or {}).get("status") in ("cancelled", "done"), 60)

server.should_exit = True
time.sleep(0.5)
print("=" * 60)
print(f"通过 {len(PASS)} 项，失败 {len(FAIL)} 项")
for x in FAIL:
    print("  FAIL:", x)
shutil.rmtree(data_dir, ignore_errors=True)
print("STAGE5 PRE TEST " + ("PASS" if not FAIL else "FAIL"))
sys.exit(0 if not FAIL else 1)
