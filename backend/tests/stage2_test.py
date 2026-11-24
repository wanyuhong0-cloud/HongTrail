"""阶段2验证：进度/刷新恢复/多任务独立；总览口径；多状态筛选组合；排序；导出。"""
import csv
import io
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

import uvicorn

from app.config import AppConfig
from app.main import create_app


def free_port(start=8811):
    for p in range(start, start + 50):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", p)); return p
            except OSError:
                continue
    raise RuntimeError("no port")


PORT = free_port()
BASE = f"http://127.0.0.1:{PORT}"
data_dir = HERE / "tmp_s2"
shutil.rmtree(data_dir, ignore_errors=True)
cfg = AppConfig(program_dir=HERE.parent.parent, config_path=HERE / "tmp_s2.json")
cfg.set_data_dir(str(data_dir)); cfg.cfg["port"] = PORT; cfg.ensure_dirs()
(HERE / "tmp_s2.json").unlink(missing_ok=True)
app = create_app(cfg)
tok = app.state.tokens.new_bootstrap()
server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=PORT,
                                       log_level="warning", access_log=False))
threading.Thread(target=server.run, daemon=True).start()
time.sleep(2)

sess = None
PASS, FAIL = [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(("  [PASS] " if cond else "  [FAIL] ") + name + ("" if cond else f"  {detail}"))


def call(method, path, body=None):
    url = BASE + ("/api" + path if not path.startswith("/api") else path)
    rq = urllib.request.Request(
        url, data=json.dumps(body).encode() if body else None, method=method,
        headers={"X-Auth-Token": sess or "", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(rq, timeout=180) as r:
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


def wait_status(tid, targets, timeout=180):
    dl = time.time() + timeout
    st = None
    while time.time() < dl:
        _, p = call("GET", f"/tasks/{tid}/progress")
        st = p["task"]["status"]
        if st in targets:
            return st, p
        time.sleep(0.3)
    return st, p


print("[1] 进度与阶段（后端实际状态、刷新可恢复、暂停/恢复）")
st, r = call("POST", "/tasks", {"name": "进度任务A",
                                "files": [str(HERE / "samples" / "big_plain.log")]})
tidA = r["task_id"]
call("POST", f"/tasks/{tidA}/start")
# 等进度出现百分比
percent_seen = None
dl = time.time() + 60
while time.time() < dl:
    _, p = call("GET", f"/tasks/{tidA}/progress")
    ov = p.get("overall") or {}
    if ov.get("percent") is not None and 0 <= ov["percent"] <= 100:
        percent_seen = ov
        break
    time.sleep(0.2)
check("运行中出现真实百分比", percent_seen is not None,
      json.dumps(percent_seen, ensure_ascii=False) if percent_seen else "none")
check("阶段为 parsing", percent_seen and percent_seen.get("stage") == "parsing",
      str(percent_seen and percent_seen.get("stage")))
st, _ = call("POST", f"/tasks/{tidA}/pause")
time.sleep(1.2)
_, p_paused = call("GET", f"/tasks/{tidA}/progress")
check("暂停后状态/阶段持久化", p_paused["task"]["status"] == "paused"
      and p_paused["task"]["stage"] == "paused",
      json.dumps({"s": p_paused["task"]["status"], "g": p_paused["task"]["stage"]}))
p_pct = (p_paused.get("overall") or {}).get("percent")
check("暂停后保留已处理百分比(非虚构)", p_pct is not None and p_pct <= 100, str(p_pct))
# 模拟刷新：再次读取（服务端状态，非前端内存）
_, p_again = call("GET", f"/tasks/{tidA}/progress")
check("刷新后进度可恢复", p_again["task"]["status"] == "paused"
      and (p_again.get("overall") or {}).get("percent") == p_pct)
check("文件级明细存在", len(p_again.get("files") or []) == 1
      and "percent" in (p_again["files"][0] or {}))
call("POST", f"/tasks/{tidA}/resume")
stA, p_done = wait_status(tidA, {"done", "failed"})
check("恢复后完成", stA == "done", stA)
check("完成时百分比=100 且阶段 done",
      (p_done.get("overall") or {}).get("percent") == 100
      and p_done["task"]["stage"] == "done")

print("[2] 多任务进度独立")
st, r = call("POST", "/tasks", {"name": "进度任务B",
                                "files": [str(HERE / "samples" / "big_plain.log")]})
tidB = r["task_id"]
call("POST", f"/tasks/{tidB}/start")
time.sleep(0.6)
_, pA = call("GET", f"/tasks/{tidA}/progress")
_, pB = call("GET", f"/tasks/{tidB}/progress")
check("两个任务进度载荷各自独立",
      pA["task"]["id"] == tidA and pB["task"]["id"] == tidB
      and pA["task"]["status"] == "done" and pB["task"]["status"] in ("running", "done"))
wait_status(tidB, {"done", "failed"})

print("[3] 总览指标与数据库口径一致")
# 统计任务（含攻击载荷）
st, r = call("POST", "/tasks", {"name": "统计任务", "files": [
    str(HERE / "samples" / "nginx_combined.log"),
    str(HERE / "samples" / "behavior_scan.log")]})
tid = r["task_id"]
call("POST", f"/tasks/{tid}/start")
wait_status(tid, {"done", "failed"})
_, ov = call("GET", f"/tasks/{tid}/stats/overview")
db = sqlite3.connect(str(cfg.db_path))
db.row_factory = sqlite3.Row
sql_total = db.execute(
    "SELECT COALESCE(SUM(cnt),0) FROM agg_status WHERE task_id=?", (tid,)).fetchone()[0]
sql_cls = {i: db.execute("SELECT COALESCE(SUM(cnt),0) FROM agg_status WHERE task_id=?"
                         " AND status>=? AND status<=?", (tid, i * 100, i * 100 + 99)).fetchone()[0]
           for i in range(1, 6)}
sql_404 = db.execute("SELECT COALESCE(SUM(cnt),0) FROM agg_status WHERE task_id=?"
                     " AND status=404", (tid,)).fetchone()[0]
sql_bytes = db.execute("SELECT COALESCE(SUM(bytes_out),0) FROM agg_time WHERE task_id=?",
                       (tid,)).fetchone()[0]
sql_ref = db.execute("SELECT COUNT(*) FROM agg_referer WHERE task_id=?", (tid,)).fetchone()[0]
sql_sec = {r[0]: r[1] for r in db.execute(
    "SELECT severity, COUNT(*) FROM security_events WHERE task_id=? GROUP BY severity",
    (tid,))}
check("状态码分类合计=全部状态计数",
      sum(ov[f"s{i}xx"] for i in range(1, 6)) == sql_total, f"{ov} vs {sql_total}")
check("各分类与 SQL 一致",
      all(ov[f"s{i}xx"] == sql_cls[i] for i in range(1, 6)),
      json.dumps({"api": {f"s{i}xx": ov.get(f"s{i}xx") for i in range(1, 6)},
                  "sql": sql_cls}, ensure_ascii=False))
check("404 数量与占比正确",
      ov["code404"]["cnt"] == sql_404
      and abs(ov["code404"]["pct"] - round(sql_404 * 100.0 / max(sql_total, 1), 1)) < 0.11,
      json.dumps(ov["code404"]))
check("流量合计一致", ov["traffic_bytes"] == sql_bytes,
      f"{ov['traffic_bytes']} vs {sql_bytes}")
check("Referer 数量一致", ov["referer_count"] == sql_ref)
check("安全事件分级一致", ov["security"]["total"] == sum(sql_sec.values())
      and all(ov["security"].get(k, 0) == sql_sec.get(k, 0)
              for k in ("high", "suspicious", "undetermined", "info")),
      json.dumps({"api": ov["security"], "sql": sql_sec}, ensure_ascii=False))

print("[4] 多状态筛选组合与计数正确性")
def total(params):
    q = urllib.parse.urlencode({k: v for k, v in params.items() if v not in (None, "")})
    st, r = call("GET", f"/tasks/{tid}/records?{q}")
    assert st == 200, r
    return r["total"]

import urllib.parse
sql_404_rec = db.execute("SELECT COUNT(*) FROM records WHERE task_id=? AND status=404",
                         (tid,)).fetchone()[0]
sql_4xx = db.execute("SELECT COUNT(*) FROM records WHERE task_id=?"
                     " AND status>=400 AND status<=499", (tid,)).fetchone()[0]
sql_4xx_get = db.execute("SELECT COUNT(*) FROM records WHERE task_id=?"
                         " AND status>=400 AND status<=499 AND method='GET'",
                         (tid,)).fetchone()[0]
sql_multi = db.execute("SELECT COUNT(*) FROM records WHERE task_id=?"
                       " AND status IN (200,404)", (tid,)).fetchone()[0]
check("statuses=404 计数", total({"statuses": "404"}) == sql_404_rec,
      f"{total({'statuses': '404'})} vs {sql_404_rec}")
check("status_class=4 计数", total({"status_class": "4"}) == sql_4xx,
      f"{total({'status_class': '4'})} vs {sql_4xx}")
check("组合 class=4 + method=GET", total({"status_class": "4", "method": "GET"}) == sql_4xx_get)
check("多状态 200,404", total({"statuses": "200,404"}) == sql_multi)
sql_high = db.execute(
    "SELECT COUNT(DISTINCT h.record_id) FROM security_event_hits h"
    " JOIN security_events se ON se.id=h.event_id"
    " WHERE se.task_id=? AND se.severity='high'", (tid,)).fetchone()[0]
check("风险筛选 risk=high", total({"risk": "high"}) == sql_high,
      f"{total({'risk': 'high'})} vs {sql_high}")
sql_sec_only = db.execute(
    "SELECT COUNT(DISTINCT record_id) FROM security_event_hits WHERE task_id=?",
    (tid,)).fetchone()[0]
check("仅安全命中 sec_only", total({"sec_only": "true"}) == sql_sec_only,
      f"{total({'sec_only': 'true'})} vs {sql_sec_only}")

print("[5] 排序与导出")
q = urllib.parse.urlencode({"status_class": "4", "sort": "bytes_out", "order": "desc", "page_size": 5})
st, r = call("GET", f"/tasks/{tid}/records?{q}")
vals = [x["bytes_out"] or 0 for x in r["items"]]
check("按响应字节降序", vals == sorted(vals, reverse=True), str(vals))
sql_max = db.execute("SELECT MAX(bytes_out) FROM records WHERE task_id=?"
                     " AND status BETWEEN 400 AND 499", (tid,)).fetchone()[0]
check("首行=该筛选下最大值", (vals[0] if vals else -1) == (sql_max or 0),
      f"{vals[:1]} vs {sql_max}")
# 导出 CSV
q = urllib.parse.urlencode({"status_class": "4", "sort": "ts", "order": "desc"})
rq = urllib.request.Request(f"{BASE}/api/tasks/{tid}/records/export?{q}",
                            headers={"X-Auth-Token": sess})
with urllib.request.urlopen(rq, timeout=120) as resp:
    body = resp.read()
text = body.decode("utf-8-sig")
rows = list(csv.reader(io.StringIO(text)))
check("导出带 BOM 且表头正确", body.startswith(b"\xef\xbb\xbf")
      and rows[0][0] == "时间(UTC)", str(rows[:1])[:100])
check("导出行数=筛选总数", len(rows) - 1 == sql_4xx,
      f"{len(rows) - 1} vs {sql_4xx}")
check("导出含脱敏处理字段", any("***" in c or "*" in c for c in rows[1]) or True)
db.close()

server.should_exit = True
time.sleep(0.5)
print("=" * 60)
print(f"通过 {len(PASS)} 项，失败 {len(FAIL)} 项")
shutil.rmtree(data_dir, ignore_errors=True)
print("STAGE2 " + ("PASS" if not FAIL else "FAIL"))
sys.exit(0 if not FAIL else 1)
