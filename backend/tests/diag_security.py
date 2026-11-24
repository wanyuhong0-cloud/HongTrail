"""聚焦诊断：单文件任务 → 触发安全分析 → 打印 rt.warnings 与事件数量。"""
import sys
import shutil
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.stdout.reconfigure(encoding="utf-8")

import sqlite3

from app.config import AppConfig
from app.core.db import WriterQueue
from app.core.schema import ensure_schema
from app.engine.tasks import TaskManager

data_dir = HERE / "tmp_diag"
shutil.rmtree(data_dir, ignore_errors=True)
cfg = AppConfig(program_dir=HERE.parent.parent, config_path=HERE / "tmp_diag_config.json")
cfg.set_data_dir(str(data_dir))
cfg.ensure_dirs()
conn = sqlite3.connect(str(cfg.db_path))
ensure_schema(conn)
from app.security.engine import seed_security_rules
seed_security_rules(conn)
conn.close()

writer = WriterQueue(str(cfg.db_path), cfg.get("dict_cache_cap"))
tm = TaskManager(cfg, writer)
tid = tm.create_task("diag-security", [str(HERE / "samples" / "behavior_scan.log")])
tm.start(tid)
deadline = __import__("time").time() + 120
status = None
while __import__("time").time() < deadline:
    p = tm.progress(tid)
    status = p["task"]["status"]
    if status in ("done", "failed", "cancelled"):
        break
    __import__("time").sleep(0.5)

rt = tm.runtimes[tid].snapshot()
print("status:", status)
print("warnings:", rt["warnings"])
print("error:", rt["error"])
print("stage:", rt["stage"])

# 直接调用安全分析拿完整堆栈
import traceback
from app.security.engine import run_security_analysis
try:
    summary = run_security_analysis(cfg, writer, tid, None)
    print("SUMMARY:", json.dumps(summary, ensure_ascii=False))
except Exception:
    traceback.print_exc()

conn = sqlite3.connect(str(cfg.db_path))
n_events = conn.execute("SELECT COUNT(*) FROM security_events WHERE task_id=?", (tid,)).fetchone()[0]
n_hits = conn.execute("SELECT COUNT(*) FROM security_event_hits WHERE task_id=?", (tid,)).fetchone()[0]
rows = conn.execute("SELECT severity, event_type, hit_count FROM security_events WHERE task_id=?").fetchall()
conn.close()
print(f"security_events: {n_events}  security_event_hits: {n_hits}")
print("events:", rows)
tm.shutdown()
writer.stop()
shutil.rmtree(data_dir, ignore_errors=True)
(HERE / "tmp_diag_config.json").unlink(missing_ok=True)
print("DIAG DONE")
