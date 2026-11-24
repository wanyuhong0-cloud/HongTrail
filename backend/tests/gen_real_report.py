"""生成真实任务（441MB）的正式报告（修复后引擎）。"""
import sqlite3
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.stdout.reconfigure(encoding="utf-8")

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

result = generate_report(
    cfg, SensitiveFilter(cfg.get("sensitive_defaults")), task,
    {"report_name": "441MB 真实访问日志安全审计报告",
     "project_name": "LogAnalyser access.log 分析"})
p = Path(result["path"])
c = p.read_text(encoding="utf-8")
print("报告:", result["file"])
print("大小:", len(c) // 1024, "KB")
print("CSS 花括号残留:", "{{" in c)
print("外部引用:", "无" if "http://" not in c and "https://" not in c else "存在!")
print("完整路径:", p)
