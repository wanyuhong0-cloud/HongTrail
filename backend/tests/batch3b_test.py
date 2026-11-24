"""第三批 B 验证：备份/恢复、备份列表、自定义格式创建与预览。"""
import json
import shutil
import sys
import threading
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.stdout.reconfigure(encoding="utf-8")

import uvicorn

from app.config import AppConfig
from app.main import create_app

data_dir = HERE / "tmp_b3b_data"
shutil.rmtree(data_dir, ignore_errors=True)
cfg = AppConfig(program_dir=HERE.parent.parent, config_path=HERE / "tmp_b3b.json")
cfg.set_data_dir(str(data_dir))
cfg.cfg["port"] = 8745
cfg.ensure_dirs()
(HERE / "tmp_b3b.json").unlink(missing_ok=True)
app = create_app(cfg)

tok = app.state.tokens.new_bootstrap()
server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=8745,
                                       log_level="warning", access_log=False))
threading.Thread(target=server.run, daemon=True).start()
time.sleep(2)

def call(method, path, body=None):
    url = "http://127.0.0.1:8745" + ("/api" + path if not path.startswith("/api") else path)
    rq = urllib.request.Request(
        url,
        data=json.dumps(body).encode() if body else None, method=method,
        headers={"X-Auth-Token": sess, "Content-Type": "application/json"})
    with urllib.request.urlopen(rq, timeout=60) as r:
        return json.loads(r.read())

rq = urllib.request.Request(
    "http://127.0.0.1:8745/api/bootstrap",
    data=json.dumps({"token": tok}).encode(),
    headers={"Content-Type": "application/json"}, method="POST")
with urllib.request.urlopen(rq, timeout=5) as r:
    sess = json.loads(r.read())["session_token"]

ok_all = True
# 1. 备份
r = call("POST", "/maintenance/backup")
bak = Path(r["backup"])
print("[1] 备份:", bak.name, "存在:", bak.exists())
ok_all &= bak.exists()
# 2. 备份列表
r = call("GET", "/maintenance/backups")
print("[2] 备份列表数量:", len(r["backups"]))
ok_all &= len(r["backups"]) >= 1
# 3. 自定义格式：预览
sample = ('1.2.3.4 - - [19/Nov/2026:10:00:00 +0800] "GET /a HTTP/1.1" 200 123 '
          '"-" "ua1" "1.2.3.4"\n'
          '5.6.7.8 - - [19/Nov/2026:10:01:00 +0800] "POST /b HTTP/1.1" 404 0 '
          '"-" "ua2" "-"\n')
r = call("POST", "/formats/preview", {
    "parser_type": "nginx_template",
    "template": "$remote_addr - $remote_user [$time_local] \"$request\" $status "
                "$body_bytes_sent \"$http_referer\" \"$http_user_agent\" "
                "\"$http_x_forwarded_for\"",
    "sample_text": sample})
print("[3] 预览: 解析", r["parsed_count"], "行, 错误", r["error_count"])
ok_all &= r["parsed_count"] == 2 and r["error_count"] == 0
# 4. 保存自定义格式
r = call("POST", "/formats", {
    "name": "自测Nginx格式", "parser_type": "nginx_template",
    "template": "$remote_addr - $remote_user [$time_local] \"$request\" $status "
                "$body_bytes_sent \"$http_referer\" \"$http_user_agent\" "
                "\"$http_x_forwarded_for\""})
key = r["key"]
r = call("GET", "/formats")
found = any(f["key"] == key for f in r["formats"])
print("[4] 自定义格式已保存:", key, "列表可见:", found)
ok_all &= found
# 5. 恢复（从刚才的备份）
r = call("POST", "/maintenance/restore", {"backup_path": str(bak)})
print("[5] 恢复完成，恢复前备份:", Path(r["pre_restore_backup"]).exists())
ok_all &= Path(r["pre_restore_backup"]).exists()

server.should_exit = True
time.sleep(0.5)
print("BATCH3B " + ("PASS" if ok_all else "FAIL"))
sys.exit(0 if ok_all else 1)
