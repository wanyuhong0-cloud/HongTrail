"""前端联调冒烟：后端服务 dist 静态资源 + 真实 HTTP 引导令牌流程。"""
import json
import re
import shutil
import socket
import sqlite3
import sys
import threading
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import uvicorn

from app.config import AppConfig
from app.main import create_app


def find_free_port(start: int) -> int:
    for p in range(start, start + 80):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", p))
                return p
            except OSError:
                continue
    raise RuntimeError("无可用端口")


PORT = find_free_port(8701)
data_dir = HERE / "tmp_smoke"
shutil.rmtree(data_dir, ignore_errors=True)

cfg = AppConfig(program_dir=HERE.parent.parent, config_path=HERE / "tmp_smoke_config.json")
cfg.set_data_dir(str(data_dir))
cfg.cfg["port"] = PORT
app = create_app(cfg)

token = app.state.tokens.new_bootstrap()
server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=PORT,
                                       log_level="warning", access_log=False))
threading.Thread(target=server.run, daemon=True).start()
time.sleep(1.5)

# 1. 带 tk 的首页可访问且为前端页面
with urllib.request.urlopen(f"http://127.0.0.1:{PORT}/?tk={token}", timeout=5) as r:
    html = r.read().decode("utf-8")
assert r.status == 200 and '<div id="app">' in html, "index.html 未正确返回"
print("[PASS] 静态首页服务正常（含前端挂载点）")

# 2. JS 资源加载
m = re.search(r'assets/index-[^"]+\.js', html)
assert m, "未找到前端资源引用"
with urllib.request.urlopen(f"http://127.0.0.1:{PORT}/{m.group(0)}", timeout=5) as r:
    size = len(r.read())
assert r.status == 200 and size > 10000, f"资源大小异常: {size}"
print(f"[PASS] 前端 JS 资源加载正常（{size // 1024}KB）")

# 3. 引导令牌 → 会话令牌（一次性）
req = urllib.request.Request(
    f"http://127.0.0.1:{PORT}/api/bootstrap",
    data=json.dumps({"token": token}).encode("utf-8"),
    headers={"Content-Type": "application/json"}, method="POST")
with urllib.request.urlopen(req, timeout=5) as r:
    d = json.loads(r.read())
assert "session_token" in d
print("[PASS] 引导令牌 → 会话令牌流程正常")

# 4. TTL 内复用引导令牌 → 返回同一会话令牌（防浏览器预加载/标签页恢复锁死）
with urllib.request.urlopen(req, timeout=5) as r:
    d2 = json.loads(r.read())
assert r.status == 200 and d2.get("session_token") == d["session_token"], "复用兑换应返回同一会话"
print("[PASS] 引导令牌重复兑换返回同一会话（进程生命周期内有效）")

# 5. 无 JS 依赖主通道：入口页 ?tk= 由服务端直接种 HttpOnly Cookie
import http.cookiejar
cj = http.cookiejar.CookieJar()
cj_opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
with cj_opener.open(f"http://127.0.0.1:{PORT}/?tk={token}", timeout=5) as r:
    assert r.status == 200
assert any(c.name == "la_session" for c in cj), "未下发会话 Cookie"
with cj_opener.open(f"http://127.0.0.1:{PORT}/api/tasks", timeout=5) as r:
    assert r.status == 200
print("[PASS] 入口页服务端 Cookie 登录（无 JS/存储依赖，浏览器重启保留）")

# 5. 无令牌访问 API 被拒
try:
    urllib.request.urlopen(f"http://127.0.0.1:{PORT}/api/tasks", timeout=5)
    raise AssertionError("未授权可访问")
except urllib.error.HTTPError as e:
    assert e.code == 401
print("[PASS] API 未授权拦截")

server.should_exit = True
time.sleep(0.5)
shutil.rmtree(data_dir, ignore_errors=True)
Path(HERE / "tmp_smoke_config.json").unlink(missing_ok=True)
print("SMOKE ALL PASS")
