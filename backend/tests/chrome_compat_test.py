"""Chrome 普通/无痕兼容验收：Cookie 回退、旧 token 清理、重开与 Edge。"""
import json
import re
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
EDGE = Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")
sess = json.loads((ROOT / "data" / "runtime" / "session.json").read_text(encoding="utf-8"))
BASE = f"http://127.0.0.1:{sess['port']}"
TK_URL = sess["url"]
NOTK_URL = BASE + "/#/dashboard"

PASS, FAIL = [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(("  [PASS] " if cond else "  [FAIL] ") + name + ("" if cond else f"  {detail}"))


class CDP:
    def __init__(self, exe, profile, url, port, incognito=False):
        args = [exe, "--headless=new", "--disable-gpu", "--no-sandbox",
                f"--remote-debugging-port={port}", f"--user-data-dir={profile}",
                "--no-first-run", "--no-default-browser-check"]
        if incognito:
            args.append("--incognito")
        args.append(url)
        self.proc = subprocess.Popen(args, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL)
        ws_url = None
        for _ in range(100):
            try:
                data = json.loads(urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/json/list", timeout=1).read())
                pages = [t for t in data if t.get("type") == "page"]
                if pages:
                    ws_url = pages[0]["webSocketDebuggerUrl"]
                    break
            except Exception:
                pass
            time.sleep(0.2)
        if not ws_url:
            self.proc.kill()
            raise RuntimeError("no CDP target")
        self.ws = websocket.create_connection(ws_url, timeout=20)
        self.mid = 0
        self.errors = []
        self.send("Runtime.enable")
        self.send("Network.enable")
        self.send("Log.enable")

    def send(self, method, params=None):
        self.mid += 1
        mid = self.mid
        self.ws.send(json.dumps({"id": mid, "method": method, "params": params or {}}))
        while True:
            msg = json.loads(self.ws.recv())
            self._note(msg)
            if msg.get("id") == mid:
                return msg.get("result", {})

    def _note(self, msg):
        if msg.get("method") == "Runtime.exceptionThrown":
            d = msg["params"]["exceptionDetails"]
            self.errors.append("EXC " + str(d.get("text"))[:120])
        elif msg.get("method") == "Log.entryAdded":
            e = msg["params"]["entry"]
            if e.get("level") == "error":
                self.errors.append("LOG " + str(e.get("text"))[:120])
        elif msg.get("method") == "Network.responseReceived":
            r = msg["params"]["response"]
            if "/api/" in r["url"] and r["status"] >= 400:
                self.errors.append(f"HTTP {r['status']} {r['url']}")

    def ev(self, expr):
        r = self.send("Runtime.evaluate", {"expression": expr, "returnByValue": True,
                                           "awaitPromise": True})
        return r.get("result", {}).get("value")

    def goto(self, url, wait=2.8):
        self.send("Page.navigate", {"url": url})
        time.sleep(wait)

    def state(self):
        return json.loads(self.ev("""JSON.stringify({
          href: location.href,
          locked: document.body.innerText.indexOf('会话未建立') >= 0,
          brand: document.body.innerText.indexOf('HongTrail LogAnalyzer') >= 0,
          nav: document.body.innerText.indexOf('分析总览') >= 0,
          token: (localStorage.getItem('la_session_token')||'').slice(0,6)
        })"""))

    def close(self):
        try:
            self.ws.send(json.dumps({"id": 9999, "method": "Browser.close", "params": {}}))
            time.sleep(0.5)
        except Exception:
            pass
        try:
            self.ws.close()
        except Exception:
            pass
        try:
            self.proc.wait(timeout=8)
        except Exception:
            self.proc.kill()


try:
    with urllib.request.urlopen(BASE + "/", timeout=5) as r:
        check("服务在线", r.status == 200)
except Exception as e:
    print("服务未启动", e)
    sys.exit(1)

profiles = []
try:
    # [1] 普通模式：新 tk 地址首次引导
    p1 = Path(tempfile.mkdtemp(prefix="ckcompat_"))
    profiles.append(p1)
    c = CDP(CHROME, p1, TK_URL, 9351)
    c.goto(TK_URL, 3.5)
    s = c.state()
    check("普通模式(新 tk)可打开", not s["locked"] and s["brand"] and s["nav"], s)
    check("普通模式已写入会话 token", bool(s["token"]), s)
    check("普通模式无 JS/API 错误", not c.errors, c.errors[:3])

    # [2] 刷新后仍正常（带唯一查询参数强制整页重载）
    c.goto(BASE + "/?r=2#/dashboard")
    s = c.state()
    check("刷新到无 tk 地址仍正常", not s["locked"] and s["nav"], s)

    # [3] 仅 Cookie：清掉 localStorage token 后重载
    c.ev("localStorage.removeItem('la_session_token')")
    c.goto(BASE + "/?r=3#/dashboard")
    s = c.state()
    check("仅 Cookie（无 localStorage token）可打开", not s["locked"] and s["nav"], s)
    check("旧 token 已不存在", not s["token"], s)

    # [4] 旧 token：模拟旧进程遗留 token，Cookie 仍有效
    c.ev("localStorage.setItem('la_session_token','stale-token-from-old-process')")
    c.goto(BASE + "/?r=4#/dashboard")
    s = c.state()
    check("旧 token + 有效 Cookie 可自动回退", not s["locked"] and s["nav"], s)
    check("旧 token 已清理", not s["token"], s)

    # [4.5] 旧 Cookie + 旧 token + 新 tk：应通过 bootstrap 恢复
    c.send("Network.setCookie", {"name": "la_session", "value": "stale-cookie-value",
                                 "url": BASE + "/", "path": "/", "httpOnly": True,
                                 "sameSite": "Strict"})
    c.ev("localStorage.setItem('la_session_token','stale-token-2')")
    c.goto(TK_URL, 3.5)
    s = c.state()
    check("旧 Cookie+旧 token 经新 tk 可恢复", not s["locked"] and s["nav"], s)
    c.close()

    # [5] 关闭后重新打开（沿用同一普通配置）
    c2 = CDP(CHROME, p1, NOTK_URL, 9352)
    c2.goto(NOTK_URL, 3.0)
    s = c2.state()
    check("关闭后重新打开正常", not s["locked"] and s["nav"], s)
    c2.close()

    # [6] 无痕模式
    p2 = Path(tempfile.mkdtemp(prefix="ckincog_"))
    profiles.append(p2)
    ci = CDP(CHROME, p2, TK_URL, 9353, incognito=True)
    ci.goto(TK_URL, 3.5)
    s = ci.state()
    check("无痕模式可打开", not s["locked"] and s["brand"] and s["nav"], s)
    ci.close()

    # [7] Edge 普通模式（若安装）
    if EDGE.exists():
        p3 = Path(tempfile.mkdtemp(prefix="edgecompat_"))
        profiles.append(p3)
        ce = CDP(str(EDGE), p3, TK_URL, 9354)
        ce.goto(TK_URL, 4.0)
        s = ce.state()
        check("Edge 普通模式可打开", not s["locked"] and s["brand"], s)
        ce.close()
    else:
        print("  [SKIP] 未找到 Edge")

    # [8] 静态资源版本与缓存头
    idx = urllib.request.urlopen(BASE + "/", timeout=5)
    html = idx.read().decode("utf-8")
    cc = idx.headers.get("Cache-Control", "")
    assets = re.findall(r'(?:src|href)="(\.?/?assets/[^"]+)"', html)
    check("index.html 禁止强缓存", "no-cache" in cc, cc)
    check("index 引用带指纹资源", bool(assets) and any("-" in a for a in assets), assets)
    print("  index assets:", assets[:4])

finally:
    for p in profiles:
        shutil.rmtree(p, ignore_errors=True)

print("=" * 60)
print(f"通过 {len(PASS)} 项，失败 {len(FAIL)} 项")
for x in FAIL:
    print("  FAIL:", x)
print("CHROME COMPAT " + ("PASS" if not FAIL else "FAIL"))
sys.exit(0 if not FAIL else 1)
