"""CDP 端到端：首页 4xx 卡片点击后，检索页应带 status_class=4 并选中 4xx。"""
import json
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import websocket

ROOT = Path(r"D:\AI\SCNet\Script\LogAnalyzer")
CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
PROFILE = ROOT / "backend" / "tests" / "tmp_cdp_profile"
shutil.rmtree(PROFILE, ignore_errors=True)
sys.stdout.reconfigure(encoding="utf-8")

sess = json.loads((ROOT / "data" / "runtime" / "session.json").read_text(encoding="utf-8"))
base = sess["url"]
url = base + "#/tasks"
proc = subprocess.Popen(
    [CHROME, "--headless=new", "--disable-gpu", "--no-sandbox",
     "--remote-debugging-port=9333", f"--user-data-dir={PROFILE}", url],
    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

ws_url = None
for _ in range(80):
    try:
        data = json.loads(urllib.request.urlopen(
            "http://127.0.0.1:9333/json/list", timeout=1).read())
        pages = [t for t in data if t.get("type") == "page"]
        if pages:
            ws_url = pages[0]["webSocketDebuggerUrl"]
            break
    except Exception:
        pass
    time.sleep(0.25)
if not ws_url:
    proc.kill()
    raise SystemExit("no cdp target")

ws = websocket.create_connection(ws_url, timeout=15)
mid = 0


def ev(expr):
    global mid
    mid += 1
    ws.send(json.dumps({"id": mid, "method": "Runtime.evaluate",
                        "params": {"expression": expr, "returnByValue": True,
                                   "awaitPromise": True}}))
    while True:
        msg = json.loads(ws.recv())
        if msg.get("id") == mid:
            r = msg.get("result", {}).get("result", {})
            return r.get("value")


try:
    time.sleep(3)
    ev("location.hash = '#/tasks'")
    time.sleep(3)
    ev("location.hash = '#/dashboard'")
    time.sleep(3)
    stats = ev("document.querySelectorAll('.stat.clickable').length")
    clicked = ev("""(function(){
      var s=[].slice.call(document.querySelectorAll('.stat.clickable'));
      var c=s.filter(function(x){return x.textContent.indexOf('4xx')>=0;})[0];
      if(!c) return 'no-card';
      c.click(); return 'clicked';
    })()""")
    time.sleep(2)
    res = ev("""(function(){
      var sels=[].slice.call(document.querySelectorAll('select'));
      var sel=sels.filter(function(s){return s.textContent.indexOf('4xx')>=0;})[0];
      var inp=[].slice.call(document.querySelectorAll('input'))
        .filter(function(i){return (i.placeholder||'').indexOf('404')>=0;})[0];
      var body=document.body.innerText;
      var m=body.match(/共\\s*([\\d,]+)\\s*条/);
      return JSON.stringify({hash:location.hash, stats:__S__, clicked:__C__,
        statusClass:sel?sel.value:null, status:inp?inp.value:null,
        total:m?m[1]:null, locked:body.indexOf('会话未建立')>=0});
    })()""".replace("__S__", str(stats)).replace("__C__", json.dumps(clicked)))
    print(res)
finally:
    try:
        ws.close()
    except Exception:
        pass
    proc.kill()
    shutil.rmtree(PROFILE, ignore_errors=True)
