"""真实 441MB 文件：中/末行回读验证（从真实库 records 按 line_no 取，经 RawReader 比对源文件）。"""
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, r"D:\AI\SCNet\Script\LogAnalyzer\backend")
sys.stdout.reconfigure(encoding="utf-8")

from app.config import AppConfig  # noqa: E402
from app.engine.rawread import RawReader  # noqa: E402

TARGETS = (1586743, 3173486, 3173487)
db = r"D:\AI\SCNet\Script\LogAnalyzer\data\database\analyzer.db"
conn = sqlite3.connect(db)
conn.row_factory = sqlite3.Row
rows = conn.execute(
    "SELECT r.*, sf.original_path, sf.encoding, sf.is_gz, sf.size_bytes,"
    " sf.mtime_utc, sf.sha256, sf.file_name FROM records r"
    " JOIN source_files sf ON sf.id=r.file_id"
    " WHERE r.line_no IN (?,?,?) ORDER BY r.line_no", TARGETS).fetchall()
assert len(rows) == 3, f"应取到3条, 实际{len(rows)}"

src_lines = {}
with open(r"D:\Tools\Anquan\LogAnalyser\logs\access.log", "rb") as f:
    for i, ln in enumerate(f, 1):
        if i in TARGETS:
            src_lines[i] = ln.decode("utf-8").rstrip("\r\n")

cfg = AppConfig(program_dir=Path(r"D:\AI\SCNet\Script\LogAnalyzer"))
rr = RawReader(cfg)
for rec in rows:
    raw = rr.read_line(dict(rec), rec["line_offset"], rec["line_len"], rec["line_no"])
    expect = src_lines[rec["line_no"]]
    assert raw == expect, f"L{rec['line_no']} 不一致:\n{raw}\n{expect}"
    print(f"L{rec['line_no']} 回读一致 OK: {raw[:70]}...")
conn.close()
print("MID/TAIL LINE READBACK PASS")
