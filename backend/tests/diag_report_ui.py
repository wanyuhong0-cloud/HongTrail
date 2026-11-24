"""诊断：报告任务的安全事件与载荷、图表初始化。"""
import json
import shutil
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.stdout.reconfigure(encoding="utf-8")

import sqlite3

from app.config import AppConfig
from app.core.db import WriterQueue
from app.core.filters import SensitiveFilter
from app.core.schema import ensure_schema
from app.engine.tasks import TaskManager
from app.reporting.engine import generate_report

data_dir = HERE / "tmp_diag_rep"
shutil.rmtree(data_dir, ignore_errors=True)
cfg = AppConfig(program_dir=HERE.parent.parent, config_path=HERE / "tmp_diag_rep.json")
cfg.set_data_dir(str(data_dir))
cfg.ensure_dirs()
(HERE / "tmp_diag_rep.json").unlink(missing_ok=True)
conn = sqlite3.connect(str(cfg.db_path))
ensure_schema(conn)
from app.security.engine import seed_security_rules
seed_security_rules(conn)
conn.close()

writer = WriterQueue(str(cfg.db_path), cfg.get("dict_cache_cap"))
tm = TaskManager(cfg, writer)
tid = tm.create_task("diag", [str(HERE / "samples" / "nginx_combined.log"),
                              str(HERE / "samples" / "behavior_scan.log")])
tm.start(tid)
deadline = time.time() + 120
while time.time() < deadline:
    p = tm.progress(tid)
    if p["task"]["status"] in ("done", "failed"):
        break
    time.sleep(0.5)
rt = tm.runtimes[tid].snapshot()
print("status:", p["task"]["status"], "warnings:", rt["warnings"])

conn = sqlite3.connect(str(cfg.db_path))
conn.row_factory = sqlite3.Row
n = conn.execute("SELECT COUNT(*) FROM security_events WHERE task_id=?", (tid,)).fetchone()[0]
print("security_events:", n)
for r in conn.execute("SELECT severity, event_type, hit_count FROM security_events"
                      " WHERE task_id=? ORDER BY hit_count DESC LIMIT 8", (tid,)):
    print("  ", dict(r))
task = dict(conn.execute("SELECT * FROM tasks WHERE id=?", (tid,)).fetchone())
conn.close()

result = generate_report(cfg, SensitiveFilter(cfg.get("sensitive_defaults")), task,
                         {"report_name": "诊断报告", "report_type": "full"})
html = Path(result["path"]).read_text(encoding="utf-8")
d = json.loads(html.split('id="report-data">', 1)[1].split("</script>", 1)[0])
print("sections:", len(d["sections"]))
print("sec_details events:", len(d["d"]["sec_details"]["events"]) if "sec_details" in d["d"] else "N/A")
print("含 alert:", "alert" in html, " 含 <\\/script>:", "<\\/script>" in html)
print("data 中出现原始 </script>alert:",
      "</script>alert" in html.split('id="report-data"')[1].split("</script>")[0])
tm.shutdown()
writer.stop()
shutil.rmtree(data_dir, ignore_errors=True)
