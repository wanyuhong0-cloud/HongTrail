"""截图辅助：登录并发起一个运行中的大任务，供任务页进度截图。"""
import json
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, r"D:\AI\SCNet\Script\LogAnalyzer\backend")
sys.stdout.reconfigure(encoding="utf-8")

runtime = Path(r"D:\AI\SCNet\Script\LogAnalyzer\data\runtime\session.json")
info = json.loads(runtime.read_text(encoding="utf-8"))
url = info["url"]
base = url.split("/?")[0]
tok = url.split("tk=")[1]

rq = urllib.request.Request(base + "/api/bootstrap",
                            data=json.dumps({"token": tok}).encode(),
                            headers={"Content-Type": "application/json"},
                            method="POST")
with urllib.request.urlopen(rq, timeout=5) as r:
    sess = json.loads(r.read())["session_token"]


def call(method, path, body=None):
    rq = urllib.request.Request(
        base + "/api" + path,
        data=json.dumps(body).encode() if body else None, method=method,
        headers={"X-Auth-Token": sess, "Content-Type": "application/json"})
    with urllib.request.urlopen(rq, timeout=60) as r:
        return json.loads(r.read() or b"{}")


samples = Path(r"D:\AI\SCNet\Script\LogAnalyzer\backend\tests\samples")
r = call("POST", "/tasks", {"name": "截图-运行中任务",
                            "files": [str(samples / "big_plain.log")]})
tid = r["task_id"]
call("POST", f"/tasks/{tid}/start")
print("task", tid, "started at", base)
