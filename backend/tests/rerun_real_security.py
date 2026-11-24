"""对真实 441MB 任务重跑安全分析（第二批验收）：事件落库供 UI 查看。"""
import json
import socket
import sqlite3
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.stdout.reconfigure(encoding="utf-8")

import uvicorn

from app.config import AppConfig
from app.main import create_app

cfg = AppConfig(program_dir=HERE.parent.parent, config_path=HERE / "tmp_rerun_config.json")
cfg.cfg["port"] = 8730
app = create_app(cfg)

conn = sqlite3.connect(str(cfg.db_path))
tid = conn.execute(
    "SELECT id FROM tasks WHERE name LIKE '%真实日志验证%' ORDER BY id DESC LIMIT 1"
).fetchone()
conn.close()
if tid is None:
    print("未找到真实日志验证任务，请先运行 real_access_test.py")
    sys.exit(1)
tid = tid[0]
print(f"目标任务: #{tid}")

token = app.state.tokens.new_bootstrap()
server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=8730,
                                       log_level="warning", access_log=False))
th = threading.Thread(target=server.run, daemon=True)
th.start()
time.sleep(2)

from app.security.engine import run_security_analysis  # noqa: E402

t0 = time.time()
summary = run_security_analysis(cfg, app.state.writer, tid, None)
elapsed = time.time() - t0
print(f"安全分析完成，用时 {elapsed:.1f}s")
print(f"事件: {summary['incident_count']}  命中证据行: {summary['hit_rows']}")
print(f"分级: {summary['by_severity']}")
print(f"类型: {summary['by_type']}")

conn = sqlite3.connect(str(cfg.db_path))
conn.row_factory = sqlite3.Row
rows = conn.execute(
    "SELECT e.severity, e.event_type, e.hit_count, di.value ip"
    " FROM security_events e LEFT JOIN dict_ips di ON di.id=e.ip_id"
    " WHERE e.task_id=? ORDER BY CASE e.severity WHEN 'high' THEN 0"
    " WHEN 'suspicious' THEN 1 ELSE 2 END, e.hit_count DESC LIMIT 12",
    (tid,)).fetchall()
conn.close()
print("\nTOP 事件:")
for r in rows:
    print(f"  [{r['severity']:>11}] {r['event_type']:<16} "
          f"命中 {r['hit_count']:>6}  {r['ip']}")

server.should_exit = True
th.join(timeout=10)
(HERE / "tmp_rerun_config.json").unlink(missing_ok=True)
print("\nREAL SECURITY RERUN PASS")
