"""CDP 验证任务页提示框：应位于任务列表上方且不贴近页面顶部。"""
import base64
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
PROFILE = ROOT / "backend" / "tests" / "tmp_cdp_profile2"
shutil.rmtree(PROFILE, ignore_errors=True)
sys.stdout.reconfigure(encoding="utf-8")
sess = json.loads((ROOT / "data" / "runtime" / "session.json").read_text(encoding="utf-8"))
url = sess["url"] + "#/tasks"
proc = subprocess.Popen(
    [CHROME, "--headless=new", "--disable-gpu", "--no-sandbox",
     "--remote-debugging-port=9334", "--window-size=1600,1000",
     f"--user-data-dir={PROFILE}", url],
    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

ws_url = None
for _ in range(80):
    try:
        data = json.loads(urllib.request.urlopen(
            "http://127.0.0.1:9334/json/list", timeout=1).read())
        pages = [t for t in data if t.get("type") == "page"]
        if pages:
            ws_url = pages[0]["webSocketDebuggerUrl"]
            break
    except Exception:
        pass
    time.sleep(0.25)
if not ws_url:
    proc.kill()
    raise SystemExit("no target")

ws = websocket.create_connection(ws_url, timeout=15)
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


try:
    time.sleep(3)
    ev("""(function(){
      var i=document.querySelector('input[placeholder*="输入或浏览"]');
      if(!i) return 'no-input';
      i.value='Z:\\\\no-such-dir-'+Date.now();
      i.dispatchEvent(new Event('input'));
      var b=[].slice.call(document.querySelectorAll('button'))
        .filter(function(x){return x.textContent.trim()==='打开';})[0];
      if(!b) return 'no-button';
      b.click(); return 'ok';
    })()""")
    time.sleep(1.5)
    res = ev("""(function(){
      var d=document.querySelector('.task-dialog');
      var t=document.querySelector('table.tbl');
      if(!d) return JSON.stringify({has:false});
      d.scrollIntoView({block:'center'});
      var dr=d.getBoundingClientRect(), tr=t?t.getBoundingClientRect():null;
      return JSON.stringify({has:true, title:(d.querySelector('strong')||{}).textContent,
        top:Math.round(dr.top), bottom:Math.round(dr.bottom),
        tableTop:tr?Math.round(tr.top):null,
        text:d.innerText.slice(0,60), scrollY:Math.round(window.scrollY)});
    })()""")
    print(res)
    shot = send("Page.captureScreenshot", {"format": "png"})
    if shot.get("data"):
        out = ROOT / "data" / "reports" / "shot_tasks_dialog.png"
        out.write_bytes(base64.b64decode(shot["data"]))
        print("shot", out.stat().st_size)
finally:
    try:
        ws.close()
    except Exception:
        pass
    proc.kill()
    shutil.rmtree(PROFILE, ignore_errors=True)
