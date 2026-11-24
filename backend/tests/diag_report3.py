"""诊断4：复刻报告引擎的原始行读取循环，打印每步异常。"""
import json
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, r"D:\AI\SCNet\Script\LogAnalyzer\backend")
sys.stdout.reconfigure(encoding="utf-8")

from app.config import AppConfig
from app.core.filters import SensitiveFilter
from app.engine.rawread import RawReader

cfg = AppConfig(program_dir=Path(r"D:\AI\SCNet\Script\LogAnalyzer\backend\tests"),
                 config_path=Path(r"D:\AI\SCNet\Script\LogAnalyzer\backend\tests\tmp_rep_config.json"))
cfg.set_data_dir(str(Path(r"D:\AI\SCNet\Script\LogAnalyzer\backend\tests\tmp_rep_data")))
conn = sqlite3.connect(str(cfg.db_path))
conn.row_factory = sqlite3.Row
mf = SensitiveFilter(cfg.get("sensitive_defaults"))
raw_reader = RawReader(cfg)

ev_rows = conn.execute(
    "SELECT e.*, di.value ip FROM security_events e"
    " LEFT JOIN dict_ips di ON di.id=e.ip_id WHERE e.task_id=?"
    " ORDER BY CASE e.severity WHEN 'high' THEN 0 WHEN 'suspicious' THEN 1 ELSE 2 END",
    (1,)).fetchall()
print("事件数:", len(ev_rows))
raw_budget = 40
for e in ev_rows:
    if e["severity"] not in ("high", "suspicious"):
        continue
    evidence = json.loads(e["evidence_json"] or "[]")
    print(f"事件 {e['id']} {e['event_type']} groups={len(evidence)}")
    for grp in evidence:
        for s in grp.get("samples", []):
            if raw_budget <= 0:
                break
            rid = s.get("record_id")
            if rid is None:
                print("  无 record_id:", json.dumps(s, ensure_ascii=False)[:100])
                continue
            try:
                rec = conn.execute(
                    "SELECT r.line_offset, r.line_len, r.line_no, sf.encoding,"
                    " sf.original_path, sf.is_gz, sf.size_bytes, sf.mtime_utc, sf.sha256"
                    " FROM records r JOIN source_files sf ON sf.id=r.file_id"
                    " WHERE r.id=?", (rid,)).fetchone()
                if rec is None:
                    print(f"  record {rid} 不存在")
                    continue
                raw = raw_reader.read_line(dict(rec), rec["line_offset"],
                                           rec["line_len"], rec["line_no"])
                masked = mf.mask_line(raw, e["ip"])
                raw_budget -= 1
                print(f"  OK L{rec['line_no']}: {masked[:80]}")
            except Exception as ex:
                import traceback
                print(f"  异常 record {rid}: {ex}")
                traceback.print_exc()
            if raw_budget <= 0:
                break
    if raw_budget <= 0:
        break
conn.close()
print("剩余预算:", raw_budget)
