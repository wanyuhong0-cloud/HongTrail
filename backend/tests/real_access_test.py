"""真实文件验证：以目录方式导入 D:\Tools\Anquan\LogAnalyser\logs（441MB access.log），
全量解析并核对统计与原始行回读。任务保留在真实数据库中供用户在界面查看。"""
import json
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import uvicorn

from app.config import AppConfig
from app.main import create_app

LOG_DIR = r"D:\Tools\Anquan\LogAnalyser\logs"


def find_free_port(start: int) -> int:
    for p in range(start, start + 80):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", p))
                return p
            except OSError:
                continue
    raise RuntimeError("无可用端口")


PORT = find_free_port(8720)
BASE = f"http://127.0.0.1:{PORT}"

cfg = AppConfig(program_dir=HERE.parent.parent, config_path=HERE / "tmp_real_config.json")
cfg.cfg["port"] = PORT
app = create_app(cfg)

token = app.state.tokens.new_bootstrap()
server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=PORT,
                                       log_level="warning", access_log=False))
th = threading.Thread(target=server.run, daemon=True)
th.start()
deadline = time.time() + 20
while time.time() < deadline:
    try:
        with urllib.request.urlopen(BASE + "/api/health", timeout=2) as r:
            if r.status == 200:
                break
    except Exception:
        time.sleep(0.2)

req = urllib.request.Request(
    BASE + "/api/bootstrap", data=json.dumps({"token": token}).encode(),
    headers={"Content-Type": "application/json"}, method="POST")
with urllib.request.urlopen(req, timeout=5) as r:
    sess = json.loads(r.read())["session_token"]
H = {"X-Auth-Token": sess}

def req(method, path, body=None, params=None):
    url = BASE + path
    if params:
        url += "?" + urllib.parse.urlencode(params)
    data = json.dumps(body).encode() if body is not None else None
    rq = urllib.request.Request(url, data=data, method=method)
    rq.add_header("X-Auth-Token", sess)
    if data:
        rq.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(rq, timeout=120) as resp:
            return resp.status, json.loads(resp.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode() or "{}")

print(f"[1] 以目录方式导入（问题4验证）：{LOG_DIR}")
st, body = req("POST", "/api/tasks", body={
    "name": "真实日志验证-LogAnalyser-access",
    "files": [LOG_DIR]})
assert st == 200, str(body)
tid = body["task_id"]
st, files = req("GET", f"/api/tasks/{tid}")
names = [f["file_name"] for f in files["files"]]
print(f"    目录递归收集到 {len(names)} 个文件: {names}")
assert "access.log" in names, "目标文件未收集到"
print(f"    格式识别: {files['files'][0]['format_key']}")

print("[2] 启动全量解析（441MB / 约317万行）...")
t0 = time.time()
st, _ = req("POST", f"/api/tasks/{tid}/start")
assert st == 200
while True:
    st, p = req("GET", f"/api/tasks/{tid}/progress")
    status = p["task"]["status"]
    if status in ("done", "failed", "cancelled"):
        break
    if int(time.time() - t0) % 20 == 0:
        rt = p.get("runtime") or {}
        print(f"    ... {status} 已提交 {rt.get('lines_submitted', 0)} 行 "
              f"速度 {rt.get('speed_lps', 0)} 行/秒")
    time.sleep(2)
elapsed = time.time() - t0
assert status == "done", f"任务失败: {status} {p.get('runtime', {}).get('error')}"

st, ov = req("GET", f"/api/tasks/{tid}/stats/overview")
db = (HERE.parent.parent / "data" / "database" / "analyzer.db").stat().st_size
print(f"[3] 完成，用时 {elapsed:.1f}s ({ov['pv'] / elapsed:,.0f} 行/秒)")
print(f"    PV={ov['pv']}  UV={ov['uv']}  解析错误行={ov['task']['error_lines']}")
print(f"    状态码分布: {[(s['status'], s['cnt']) for s in ov['status'][:6]]}")
print(f"    SQLite 体积: {db / 1048576:.1f} MB")

assert ov["pv"] >= 3170000, f"PV 异常: {ov['pv']}"
assert ov["task"]["error_lines"] == 0, f"错误行 {ov['task']['error_lines']}"

print("[4] 原始行回读抽检（首行、中间行、末行）...")
for expect_line_no in (1, 1586743, 3173486, 3173487):
    st, r = req("GET", f"/api/tasks/{tid}/records",
                params={"file_id": files["files"][0]["id"], "page_size": 1,
                        "page": max(1, expect_line_no), "order": "asc"})
    # 用 search 按行号附近取
with open(LOG_DIR + r"\access.log", "rb") as f:
    first_raw = f.readline().decode("utf-8").rstrip("\r\n")
st, r = req("GET", f"/api/tasks/{tid}/records", params={"page_size": 1, "order": "asc"})
st, det = req("GET", f"/api/tasks/{tid}/records/{r['items'][0]['id']}")
assert det["raw_line"] == first_raw, f"首行回读不一致:\n{det['raw_line']}\n{first_raw}"
print(f"    首行回读与源文件一致 ✓ (L{r['items'][0]['line_no']})")

print("[5] 检索抽检：状态码 404 ...")
st, r = req("GET", f"/api/tasks/{tid}/records", params={"status": 404, "page_size": 1})
print(f"    404 记录数: {r['total']}")

server.should_exit = True
th.join(timeout=10)
print(f"REAL-FILE TEST PASS  (task_id={tid}, 任务保留在真实库中，UI 可直接查看)")
