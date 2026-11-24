"""报告引擎直接诊断：完整 traceback。"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.stdout.reconfigure(encoding="utf-8")

import sqlite3
import traceback

from app.config import AppConfig
from app.core.filters import SensitiveFilter
from app.reporting.engine import generate_report

cfg = AppConfig(program_dir=HERE.parent.parent)
conn = sqlite3.connect(str(cfg.db_path))
conn.row_factory = sqlite3.Row
task = dict(conn.execute(
    "SELECT * FROM tasks WHERE name LIKE '%真实日志验证%' ORDER BY id DESC LIMIT 1"
).fetchone())
conn.close()
print("任务:", task["id"], task["name"], task["status"])

try:
    result = generate_report(cfg, SensitiveFilter(cfg.get("sensitive_defaults")),
                             task, {"report_name": "诊断报告"})
    print("OK:", result["file"])
except Exception:
    traceback.print_exc()
