"""诊断2：报告原始行读取全链路（read_line + mask_line）单点验证。"""
import json
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, r"D:\AI\SCNet\Script\LogAnalyzer\backend")
sys.stdout.reconfigure(encoding="utf-8")

from app.config import AppConfig
from app.core.filters import SensitiveFilter
from app.engine.rawread import RawReader

cfg = AppConfig(program_dir=Path(r"D:\AI\SCNet\Script\LogAnalyzer"))
conn = sqlite3.connect(str(cfg.db_path))
conn.row_factory = sqlite3.Row
ev = conn.execute(
    "SELECT * FROM security_events WHERE severity='high' AND hit_count>10"
    " ORDER BY hit_count DESC LIMIT 1").fetchone()
evidence = json.loads(ev["evidence_json"])
mf = SensitiveFilter(cfg.get("sensitive_defaults"))
rr = RawReader(cfg)

rid = None
for g in evidence:
    for s in g.get("samples", []):
        if s.get("record_id"):
            rid = s["record_id"]
            break
    if rid:
        break
print("rid =", rid)
rec = conn.execute(
    "SELECT r.line_offset, r.line_len, r.line_no, sf.encoding, sf.original_path,"
    " sf.is_gz, sf.size_bytes, sf.mtime_utc, sf.sha256, sf.file_name"
    " FROM records r JOIN source_files sf ON sf.id=r.file_id WHERE r.id=?",
    (rid,)).fetchone()
print("rec:", dict(rec))
try:
    raw = rr.read_line(dict(rec), rec["line_offset"], rec["line_len"], rec["line_no"])
    print("回读 OK:", raw[:120])
    masked = mf.mask_line(raw, ev["ip"])
    print("脱敏 OK:", masked[:120])
except Exception as e:
    import traceback
    traceback.print_exc()
conn.close()
