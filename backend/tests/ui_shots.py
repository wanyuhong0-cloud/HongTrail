"""UI 截图：1440x900 下任务/总览/帮助页，检查横向溢出与控制台错误。"""
import base64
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
tmp = Path(tempfile.mkdtemp(prefix="htshot_"))
proc = subprocess.Popen(
    [CHROME, "--headless=new", "--disable-gpu", "--no-sandbox",
     "--remote-debugging-port=9365", "--window-size=1440,900",
     f"--user-data-dir={tmp}", sess["url"] + "#/tasks"],
    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
ws_url = None
for _ in range(80):
    try:
        data = json.loads(urllib.request.urlopen(
            "http://127.0.0.1:9365/json/list", timeout=1).read())
        pages = [t for t in data if t.get("type") == "page"]
        if pages:
            ws_url = pages[0]["webSocketDebuggerUrl"]; break
    except Exception:
        pass
    time.sleep(0.25)
ws = websocket.create_connection(ws_url, timeout=20)
mid = 0


def send(method, params=None):
    global mid
    mid += 1
    ws.send(json.dumps({"id": mid, "method": method, "params": params or {}}))
    while True:
        msg = json.loads(ws.recv())
        if msg.get("id") == mid:
            return msg.get("result", {})


def ev(expr):
    r = send("Runtime.evaluate", {"expression": expr, "returnByValue": True,
                                  "awaitPromise": True})
    return r.get("result", {}).get("value")


send("Runtime.enable")
send("Emulation.setDeviceMetricsOverride",
     {"width": 1440, "height": 900, "deviceScaleFactor": 1, "mobile": False})
time.sleep(2)
ev("localStorage.setItem('ht_welcome_seen','1'); location.reload()")
time.sleep(3)
for route in ("tasks", "dashboard", "help"):
    ev(f"location.hash='#/{route}'")
    time.sleep(1.5)
    info = ev("JSON.stringify({w:innerWidth,sw:document.documentElement.scrollWidth,"
              "h:innerHeight,sh:document.documentElement.scrollHeight})")
    print(route, info)
    shot = send("Page.captureScreenshot", {"format": "png"})
    out = ROOT / "data" / "reports" / f"shot_ui_{route}.png"
    out.write_bytes(base64.b64decode(shot["data"]))
    print(" ", out.name, out.stat().st_size)
try:
    ws.close()
finally:
    proc.kill()
    shutil.rmtree(tmp, ignore_errors=True)
