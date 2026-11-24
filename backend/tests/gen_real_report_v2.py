"""用新引擎为真实 441MB 任务生成新版报告并登记到数据库。"""
import sqlite3
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.stdout.reconfigure(encoding="utf-8")

from app.config import AppConfig
from app.core.filters import SensitiveFilter
from app.core.schema import ensure_schema
from app.reporting.engine import generate_report

cfg = AppConfig(program_dir=HERE.parent.parent)
conn = sqlite3.connect(str(cfg.db_path))
conn.row_factory = sqlite3.Row
task = dict(conn.execute(
    "SELECT * FROM tasks WHERE name LIKE '%真实日志验证%' ORDER BY id DESC LIMIT 1"
).fetchone())
conn.close()

result = generate_report(
    cfg, SensitiveFilter(cfg.get("sensitive_defaults")), task,
    {"report_name": "441MB 真实访问日志安全审计报告（新版）",
     "project_name": "LogAnalyser access.log 分析",
     "report_type": "full"})
p = Path(result["path"])
html = p.read_text(encoding="utf-8")
print("报告:", result["file"])
print("大小:", len(html) // 1024, "KB", "| 模块:", len(result["modules"]),
      "| 生成耗时:", result.get("elapsed_sec"), "s")

conn = sqlite3.connect(str(cfg.db_path))
ensure_schema(conn)  # 迁移真实库：reports 状态字段与新索引
conn.execute(
    "INSERT INTO reports(task_id,name,project,file,params_json,created_at,status,"
    "report_type,modules_json) VALUES(?,?,?,?,?,?,?,?,?)",
    (task["id"], result["report_name"], "LogAnalyser access.log 分析",
     result["file"], "{}", int(time.time() * 1000), "active", "full",
     __import__("json").dumps(result.get("modules", []), ensure_ascii=False)))
conn.commit()
print("已登记报告记录")
conn.close()
