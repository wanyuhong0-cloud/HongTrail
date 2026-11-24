"""首次欢迎、帮助回看、导航收起与常见窗口尺寸溢出检查。"""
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
tmp = Path(tempfile.mkdtemp(prefix="htux_"))
proc = subprocess.Popen([CHROME, "--headless=new", "--disable-gpu", "--no-sandbox",
                         "--remote-debugging-port=9368", f"--user-data-dir={tmp}",
                         sess["url"] + "#/tasks"],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
ws_url = None
for _ in range(80):
    try:
        data = json.loads(urllib.request.urlopen(
            "http://127.0.0.1:9368/json/list", timeout=1).read())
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


def check(name, cond, detail=""):
    print(("  [PASS] " if cond else "  [FAIL] ") + name + ("" if cond else f"  {detail}"))


time.sleep(3)
check("首次欢迎出现", ev("!!document.querySelector('.welcome-card')") is True)
check("欢迎含三步以上引导", ev("document.querySelectorAll('.welcome-list li').length") >= 3)
ev("""(function(){
  var b=[].slice.call(document.querySelectorAll('.modal-actions button'))
    .filter(function(x){return x.textContent.indexOf('开始使用')>=0;})[0];
  if(b) b.click();
})()""")
time.sleep(1)
check("开始使用后关闭", ev("!document.querySelector('.welcome-card')") is True)
check("关闭标记已写入", ev("localStorage.getItem('ht_welcome_seen')") == '1')
ev("location.reload()")
time.sleep(2.5)
check("刷新后不再自动弹出", ev("!document.querySelector('.welcome-card')") is True)
ev("location.hash='#/help'")
time.sleep(1.5)
check("帮助页可打开", ev("!!document.querySelector('.page-title')") is True)
ev("""(function(){
  var b=[].slice.call(document.querySelectorAll('button'))
    .filter(function(x){return x.textContent.indexOf('重新查看欢迎说明')>=0;})[0];
  if(b) b.click();
})()""")
time.sleep(0.8)
check("帮助页可重新查看欢迎", ev("!!document.querySelector('.welcome-card')") is True)
ev("""(function(){
  var b=[].slice.call(document.querySelectorAll('.modal-actions button'))
    .filter(function(x){return x.textContent.indexOf('开始使用')>=0;})[0];
  if(b) b.click();
})()""")
time.sleep(0.5)

for w, h in ((1366, 768), (1920, 1080)):
    send("Emulation.setDeviceMetricsOverride",
         {"width": w, "height": h, "deviceScaleFactor": 1, "mobile": False})
    ev("location.hash='#/tasks'")
    time.sleep(1)
    over = ev("document.documentElement.scrollWidth - window.innerWidth")
    check(f"{w}x{h} 无横向溢出", over <= 0, str(over))

ev("""(function(){var b=document.querySelector('.nav-toggle'); if(b)b.click();})()""")
time.sleep(0.5)
check("导航可收起", ev("document.querySelector('.sidebar').classList.contains('collapsed')") is True)
check("收起后宽度变窄", ev("document.querySelector('.sidebar').getBoundingClientRect().width") <= 70)
ev("""(function(){var b=document.querySelector('.nav-toggle'); if(b)b.click();})()""")
time.sleep(0.3)

try:
    ws.close()
finally:
    proc.kill()
    shutil.rmtree(tmp, ignore_errors=True)
