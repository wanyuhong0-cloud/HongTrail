"""逐页 UI 冒烟：导航顺序、默认入口、直接访问、统一头部/数据范围、控制台错误。"""
import json
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

import websocket

sys.stdout.reconfigure(encoding="utf-8")
ROOT = Path(r"D:\AI\SCNet\Script\LogAnalyzer")
CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
sess = json.loads((ROOT / "data" / "runtime" / "session.json").read_text(encoding="utf-8"))
BASE = f"http://127.0.0.1:{sess['port']}"
tmp = Path(tempfile.mkdtemp(prefix="htpages_"))
proc = subprocess.Popen(
    [CHROME, "--headless=new", "--disable-gpu", "--no-sandbox",
     "--remote-debugging-port=9360", f"--user-data-dir={tmp}",
     sess["url"] + "#/tasks"],
    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
ws_url = None
for _ in range(80):
    try:
        data = json.loads(urllib.request.urlopen(
            "http://127.0.0.1:9360/json/list", timeout=1).read())
        pages = [t for t in data if t.get("type") == "page"]
        if pages:
            ws_url = pages[0]["webSocketDebuggerUrl"]; break
    except Exception:
        pass
    time.sleep(0.25)
ws = websocket.create_connection(ws_url, timeout=20)
mid = 0
errors = []


def send(method, params=None):
    global mid
    mid += 1
    ws.send(json.dumps({"id": mid, "method": method, "params": params or {}}))
    while True:
        msg = json.loads(ws.recv())
        if msg.get("method") == "Runtime.exceptionThrown":
            errors.append(str(msg["params"]["exceptionDetails"].get("text")))
        if msg.get("id") == mid:
            return msg.get("result", {})


def ev(expr):
    r = send("Runtime.evaluate", {"expression": expr, "returnByValue": True,
                                  "awaitPromise": True})
    return r.get("result", {}).get("value")


send("Runtime.enable")
time.sleep(3)
ev("localStorage.setItem('ht_welcome_seen','1'); location.reload()")
time.sleep(3)
nav = ev("Array.from(document.querySelectorAll('.nav a')).map(a=>a.textContent.trim())")
print("nav:", nav)
expected = ["日志导入与任务", "分析总览", "访问统计分析", "IP 行为分析",
            "URL 与 UA 分析", "安全审计", "原始日志检索", "系统设置", "帮助与说明"]
print("nav-order-ok:", nav[:len(expected)] == expected)
ev("location.hash='#/'")
time.sleep(1.2)
print("default-hash:", ev("location.hash"))

routes = ["tasks", "dashboard", "stats", "ip", "urlua", "security", "search", "settings", "help"]
results = []
for r in routes:
    ev(f"location.hash='#/{r}'")
    time.sleep(1.2)
    data = ev("""JSON.stringify({
      hash: location.hash,
      title: (document.querySelector('.page-title')||{}).textContent || '',
      scope: !!document.querySelector('.scope-bar'),
      cards: document.querySelectorAll('.card').length,
      body: document.body.innerText.slice(0, 160)
    })""")
    results.append(json.loads(data))
    print(r, json.loads(data))

print("console-errors:", errors[:10])
shot = send("Page.captureScreenshot", {"format": "png"})
if shot.get("data"):
    import base64
    out = ROOT / "data" / "reports" / "shot_ui_tasks.png"
    out.write_bytes(base64.b64decode(shot["data"]))
    print("shot", out.stat().st_size)

try:
    ws.close()
finally:
    proc.kill()
    shutil.rmtree(tmp, ignore_errors=True)
