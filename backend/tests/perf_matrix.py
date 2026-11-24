"""大文件性能矩阵：生成合成日志 → 导入分析（跳过安全分析）→ 记录指标。

用法: python perf_matrix.py 100MB [1GB 5GB ...]
指标: 总时长/速度/峰值内存/DB体积/按IP检索/URL关键字检索/时间范围检索/原始行回读。
"""
import ctypes
import ctypes.wintypes
import json
import random
import shutil
import sqlite3
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.stdout.reconfigure(encoding="utf-8")

from app.config import AppConfig
from app.core.db import WriterQueue, connect
from app.core.schema import ensure_schema
from app.engine.rawread import RawReader
from app.engine.tasks import TaskManager

SIZES = {"100MB": 100 * 1024 * 1024, "1GB": 1024 ** 3,
         "5GB": 5 * 1024 ** 3, "10GB": 10 * 1024 ** 3}


class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.wintypes.DWORD),
        ("PageFaultCount", ctypes.wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def peak_rss_mb() -> float:
    try:
        psapi = ctypes.WinDLL("psapi.dll")
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetCurrentProcess.restype = ctypes.wintypes.HANDLE
        psapi.GetProcessMemoryInfo.argtypes = [
            ctypes.wintypes.HANDLE, ctypes.POINTER(PROCESS_MEMORY_COUNTERS),
            ctypes.wintypes.DWORD]
        psapi.GetProcessMemoryInfo.restype = ctypes.wintypes.BOOL
        pmc = PROCESS_MEMORY_COUNTERS()
        pmc.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
        ok = psapi.GetProcessMemoryInfo(kernel32.GetCurrentProcess(),
                                        ctypes.byref(pmc), pmc.cb)
        if not ok:
            return -1.0
        return round(pmc.PeakWorkingSetSize / 1048576, 1)
    except Exception:
        return -1.0


def gen_log(path: Path, target_bytes: int) -> int:
    """生成合成 nginx combined 日志（含 30% 攻击特征、多样性 IP/URL/UA）。"""
    rng = random.Random(20261120)
    uas = ["Mozilla/5.0 (Windows NT 10.0) Chrome/120.0",
           "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0) Safari/605.1",
           "python-requests/2.31.0", "curl/8.0.1", "Mozilla/5.0 Firefox/121.0"]
    urls = ["/index.html", "/api/v1/user?id={n}", "/static/app.js", "/products/{n}",
            "/news/{n}", "/api/v1/list?page={n}", "/static/logo.png", "/about.html"]
    attacks = ["/api/v1/user?id=1 UNION SELECT password FROM users",
               "/search?q=<script>alert(1)</script>",
               "/index.php?file=../../etc/passwd", "/.env",
               "/admin.php?cmd=cat /etc/passwd",
               "/api/fetch?url=http://169.254.169.254/latest/meta-data/",
               "/wp-admin/setup.php", "/phpmyadmin/index.php"]
    base_ts = 1763460000
    n_lines = 0
    written = 0
    with path.open("w", encoding="utf-8", newline="\n", buffering=1024 * 1024) as f:
        chunk = []
        while written < target_bytes:
            i = n_lines
            ip = f"172.{16 + i % 16}.{i // 65536 % 256}.{i % 250 + 1}"
            if i % 100 < 3:
                url = attacks[(i // 100) % len(attacks)]
                status = rng.choice([200, 403, 404])
            else:
                url = urls[i % len(urls)].format(n=i % 999)
                status = rng.choices([200, 301, 404, 500], [85, 6, 7, 2])[0]
            ts = time.strftime("%d/%b/%Y:%H:%M:%S +0800",
                               time.gmtime(base_ts + i % 259200))
            line = (f'{ip} - - [{ts}] "GET {url} HTTP/1.1" {status} '
                    f'{rng.randint(100, 5000)} "-" "{uas[i % len(uas)]}" "-"\n')
            chunk.append(line)
            n_lines += 1
            if len(chunk) >= 20000:
                s = "".join(chunk)
                f.write(s)
                written += len(s.encode("utf-8"))
                chunk = []
        if chunk:
            s = "".join(chunk)
            f.write(s)
            written += len(s.encode("utf-8"))
    return n_lines


def run_one(size_label: str, target_bytes: int) -> dict:
    data_dir = HERE / f"tmp_perf_{size_label}"
    cfg = AppConfig(program_dir=HERE.parent.parent,
                    config_path=HERE / f"tmp_perf_{size_label}.json")
    cfg.set_data_dir(str(data_dir))
    if data_dir.exists():
        shutil.rmtree(data_dir, ignore_errors=True)
    cfg.ensure_dirs()
    (HERE / f"tmp_perf_{size_label}.json").unlink(missing_ok=True)
    conn = sqlite3.connect(str(cfg.db_path))
    ensure_schema(conn)
    conn.close()
    writer = WriterQueue(str(cfg.db_path), cfg.get("dict_cache_cap"))
    tm = TaskManager(cfg, writer)

    log_path = data_dir / "perf_access.log"
    print(f"[{size_label}] 生成合成日志 ...", flush=True)
    t_gen = time.time()
    lines = gen_log(log_path, target_bytes)
    gen_sec = time.time() - t_gen
    print(f"[{size_label}] 生成 {log_path.stat().st_size / 1048576:.0f}MB / "
          f"{lines} 行，用时 {gen_sec:.0f}s", flush=True)

    tid = tm.create_task(f"perf-{size_label}", [str(log_path)], None,
                         {"skip_security": True})
    t0 = time.time()
    tm.start(tid)
    last = 0
    while True:
        p = tm.progress(tid)
        st = p["task"]["status"]
        if st in ("done", "failed", "cancelled"):
            break
        rt = p.get("runtime") or {}
        cur = rt.get("lines_submitted", 0) or rt.get("lines_committed", 0)
        if cur - last > 200000:
            elapsed = time.time() - t0
            print(f"[{size_label}] ... {cur} 行，{cur / max(elapsed, 1):.0f} 行/秒",
                  flush=True)
            last = cur
        time.sleep(2)
    total = time.time() - t0
    assert st == "done", f"{size_label} 任务失败: {st}"

    rt_snap = tm.runtimes[tid].snapshot()
    db_size = cfg.db_path.stat().st_size
    wal = Path(str(cfg.db_path) + "-wal")
    db_size += wal.stat().st_size if wal.exists() else 0

    # 检索指标
    conn = connect(str(cfg.db_path), readonly=True)
    conn.row_factory = sqlite3.Row
    t = time.time()
    conn.execute("SELECT d.value, a.requests FROM agg_ip a JOIN dict_ips d"
                 " ON d.id=a.ip_id WHERE a.task_id=? ORDER BY a.requests DESC"
                 " LIMIT 50", (tid,)).fetchall()
    top_ip_ms = (time.time() - t) * 1000
    t = time.time()
    ids = conn.execute("SELECT id FROM dict_urls WHERE value LIKE '%admin%' LIMIT 500"
                       ).fetchall()
    if ids:
        marks = ",".join("?" * len(ids))
        conn.execute(f"SELECT COUNT(*) FROM records WHERE task_id=? AND url_id IN ({marks})",
                     [tid] + [r[0] for r in ids]).fetchone()
    else:
        conn.execute("SELECT COUNT(*) FROM records WHERE task_id=? AND url_id IN"
                     " (SELECT id FROM dict_urls WHERE value LIKE '%admin%')",
                     (tid,)).fetchone()
    url_kw_ms = (time.time() - t) * 1000
    t = time.time()
    row = conn.execute("SELECT MIN(bucket), MAX(bucket) FROM agg_time WHERE task_id=?",
                       (tid,)).fetchone()
    lo, hi = row[0] or 0, row[1] or 0
    mid = (lo + hi) // 2
    conn.execute("SELECT COUNT(*) FROM records WHERE task_id=? AND ts BETWEEN ? AND ?",
                 (tid, mid - 3600000, mid + 3600000)).fetchone()
    range_ms = (time.time() - t) * 1000
    recs = conn.execute("SELECT r.id, r.line_no, r.line_offset, r.line_len, r.file_id,"
                        " sf.encoding, sf.original_path, sf.is_gz, sf.size_bytes,"
                        " sf.mtime_utc, sf.sha256 FROM records r JOIN source_files sf"
                        " ON sf.id=r.file_id WHERE r.task_id=? ORDER BY r.id LIMIT 100",
                        (tid,)).fetchall()
    conn.close()
    rr = RawReader(cfg)
    t = time.time()
    ok = 0
    for r in recs:
        try:
            rr.read_line(dict(r), r["line_offset"], r["line_len"], r["line_no"])
            ok += 1
        except Exception:
            pass
    readback_ms = ((time.time() - t) * 1000) / max(len(recs), 1)

    result = {
        "size": size_label, "file_mb": round(log_path.stat().st_size / 1048576, 1),
        "lines": lines, "total_sec": round(total, 1),
        "speed_lps": int(lines / total), "peak_rss_mb": peak_rss_mb(),
        "db_mb": round(db_size / 1048576, 1),
        "top_ip_ms": round(top_ip_ms, 1), "url_kw_ms": round(url_kw_ms, 1),
        "range_ms": round(range_ms, 1), "readback_ms": round(readback_ms, 2),
        "readback_ok": f"{ok}/{len(recs)}",
        "errors": rt_snap["errors_committed"],
    }
    print("RESULT " + json.dumps(result, ensure_ascii=False), flush=True)
    tm.shutdown()
    writer.stop()
    shutil.rmtree(data_dir, ignore_errors=True)
    return result


def main():
    sizes = sys.argv[1:] or ["100MB"]
    out = []
    for s in sizes:
        if s not in SIZES:
            print(f"未知尺寸: {s}")
            continue
        out.append(run_one(s, SIZES[s]))
    print("ALL RESULTS:")
    print(json.dumps(out, ensure_ascii=False, indent=2))
    (HERE / "perf_results.json").write_text(
        json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
