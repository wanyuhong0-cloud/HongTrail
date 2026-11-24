"""任务管理：创建/启动/暂停/恢复/取消 + 断点续析校验。

断点续析校验：文件 size+mtime 快检 → cursor>0 时全量 SHA256 → 解析器/格式版本比对。
任一不一致拒绝续析并标记文件状态，绝不从错误偏移回读。
"""
import gzip
import json
import os
import sqlite3
import threading
import time
from pathlib import Path

from ..config import PARSER_VERSION
from ..core.db import connect
from ..parsers.encoding import detect_encoding
from ..parsers.detect import detect_format
from .pipeline import run_file, TaskRuntime, wait_pending
from .rawread import sha256_file, SourceChangedError, SourceMissingError
from .writer import fn_create_task, fn_set_task_status, fn_mark_file, fn_set_stage


class ResumeBlocked(Exception):
    pass


def _read_head(path: str, is_gz: bool, size: int = 262144) -> bytes:
    op = gzip.open if is_gz else open
    with op(path, "rb") as f:
        return f.read(size)


def _sample_lines(head: bytes, enc: str, max_lines: int = 60) -> list[str]:
    text = head.decode(enc, errors="replace")
    out = []
    for ln in text.splitlines():
        ln = ln.rstrip("\r")
        if ln.strip():
            out.append(ln)
        if len(out) >= max_lines:
            break
    return out


class TaskManager:
    def __init__(self, cfg, writer):
        self.cfg = cfg
        self.writer = writer
        self.runtimes: dict[int, TaskRuntime] = {}
        self.controls: dict[int, dict] = {}
        self.threads: dict[int, threading.Thread] = {}
        self._lock = threading.Lock()

    # ---------- 创建 ----------
    def create_task(self, name: str, file_paths: list[str],
                    display_tz: str | None = None,
                    options: dict | None = None) -> int:
        from ..core.fsutil import expand_log_dir
        expanded: list[Path] = []
        for p in file_paths:
            path = Path(p)
            if path.is_dir():
                found = expand_log_dir(path)
                if not found:
                    raise FileNotFoundError(
                        f"目录中未找到日志文件（.log/.txt/.csv/.gz）：{p}")
                expanded.extend(found)
            elif path.is_file():
                expanded.append(path)
            else:
                raise FileNotFoundError(f"路径不存在：{p}")
        if not expanded:
            raise FileNotFoundError("未选择任何日志文件")
        files_meta = []
        for path in expanded:
            st = path.stat()
            is_gz = path.suffix.lower() == ".gz"
            sha = sha256_file(str(path))
            head = _read_head(str(path), is_gz)
            encinfo = detect_encoding(head)
            lines = _sample_lines(head, encinfo["encoding"])
            key, conf, note = detect_format(lines)
            files_meta.append({
                "original_path": str(path.resolve()), "file_name": path.name,
                "size_bytes": st.st_size, "mtime_utc": st.st_mtime, "sha256": sha,
                "format_key": key, "format_version": 1, "parser_version": PARSER_VERSION,
                "encoding": encinfo["encoding"], "encoding_conf": encinfo["confidence"],
                "is_gz": is_gz, "detect_note": note,
            })
        fut = self.writer.submit(
            lambda c, w: fn_create_task(c, w, name, files_meta, display_tz, options))
        return fut.result(timeout=120)

    # ---------- 控制 ----------
    def start(self, task_id: int):
        self._launch(task_id, fresh=True)

    def resume(self, task_id: int):
        c = self.controls.get(task_id)
        if c:
            c["pause"].clear()
            c["cancel"].clear()
        self._launch(task_id)

    def pause(self, task_id: int):
        c = self.controls.get(task_id)
        if c:
            c["pause"].set()

    def cancel(self, task_id: int):
        c = self.controls.get(task_id)
        if c:
            c["cancel"].set()

    def running(self) -> list[int]:
        return [tid for tid, t in self.threads.items() if t.is_alive()]

    def shutdown(self):
        for tid in self.running():
            self.cancel(tid)
        for tid, t in list(self.threads.items()):
            t.join(timeout=10)

    # ---------- 内部 ----------
    def _launch(self, task_id: int, fresh: bool = False):
        with self._lock:
            th = self.threads.get(task_id)
            if th is not None and th.is_alive():
                raise RuntimeError("任务已在运行中")
            ev = self.controls.setdefault(task_id, {
                "pause": threading.Event(), "cancel": threading.Event()})
            if fresh:
                ev["pause"].clear()
                ev["cancel"].clear()
            rt = TaskRuntime(task_id)
            self.runtimes[task_id] = rt
            t = threading.Thread(target=self._run, args=(task_id, rt, ev),
                                 name=f"task-{task_id}", daemon=True)
            self.threads[task_id] = t
            t.start()
        return rt

    def _load(self, task_id: int):
        conn = connect(self.cfg.db_path, readonly=True)
        conn.row_factory = sqlite3.Row
        try:
            task = conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
            if task is None:
                raise RuntimeError(f"任务 {task_id} 不存在")
            files = conn.execute(
                "SELECT sf.*, lf.parser_type, lf.template, lf.fields_json,"
                " lf.version AS fmt_version"
                " FROM source_files sf LEFT JOIN log_formats lf ON lf.key=sf.format_key"
                " WHERE sf.task_id=? ORDER BY sf.id", (task_id,)).fetchall()
            return task, files
        finally:
            conn.close()

    def _validate(self, f: sqlite3.Row) -> dict:
        """回读/续析前校验。返回 finfo；失败抛 SourceChanged/Missing/ResumeBlocked。"""
        path = f["original_path"]
        try:
            st = os.stat(path)
        except OSError:
            raise SourceMissingError(f"源文件不存在：{path}")
        if st.st_size != f["size_bytes"] or abs(st.st_mtime - f["mtime_utc"]) > 1.0:
            raise SourceChangedError(f"源文件已修改：{f['file_name']}")
        if int(f["cursor_line"] or 0) > 0:
            if sha256_file(path) != f["sha256"]:
                raise SourceChangedError(f"源文件内容已变化：{f['file_name']}")
        if (f["parser_version"] or "") != PARSER_VERSION:
            raise ResumeBlocked(f"解析器版本变更（{f['file_name']}），请重新导入")
        return dict(f)

    def _run(self, task_id: int, rt: TaskRuntime, ev: dict):
        pending: list = []
        reason = "done"
        try:
            task, files = self._load(task_id)
            rt.files_total = len(files)
            options = json.loads(task["options_json"] or "{}")
            self.writer.submit(
                lambda c, w: fn_set_task_status(c, w, task_id, "running", stage="parsing")
            ).result(30)
            rt.status = "running"
            rt.stage = "parsing"
            rt.started_at = time.time()
            for f in files:
                if ev["cancel"].is_set():
                    reason = "cancelled"
                    break
                if f["status"] == "parsed":
                    rt.files_done += 1
                    continue
                if f["status"] in ("changed", "missing", "failed"):
                    rt.warnings.append(f"{f['file_name']}：文件状态为 {f['status']}，跳过")
                    continue
                rt.current_file = f["file_name"]
                self.writer.submit(
                    lambda c, w: fn_set_stage(c, w, task_id, "parsing"))
                try:
                    finfo = self._validate(f)
                except (SourceChangedError, SourceMissingError, ResumeBlocked) as e:
                    st = ("changed" if isinstance(e, SourceChangedError)
                          else "missing" if isinstance(e, SourceMissingError) else "failed")
                    self.writer.submit(
                        lambda c, w, fid=f["id"], s=st: fn_mark_file(c, w, fid, s)
                    ).result(30)
                    rt.warnings.append(f"{f['file_name']}：{e}")
                    continue
                reason = run_file(self.cfg, self.writer, rt, finfo, options,
                                  ev["pause"], ev["cancel"], pending)
                lines, errs = wait_pending(pending)
                rt.add_committed(lines, errs)
                rt.files_done += 1
                if reason != "done":
                    break
            if reason == "done":
                # 安全分析（第二批）：特征→行为→关联；支持暂停/取消，事件落库后任务才置完成
                if not options.get("skip_security"):
                    rt.stage = "security"
                    rt.set_security("准备", 0, 0, 0)
                    self.writer.submit(
                        lambda c, w: fn_set_stage(c, w, task_id, "security"))
                    try:
                        from ..security.engine import run_security_analysis
                        summary = run_security_analysis(
                            self.cfg, self.writer, task_id, rt,
                            ev["pause"], ev["cancel"])
                        if summary.get("aborted") in ("paused", "cancelled"):
                            reason = summary["aborted"]
                        else:
                            rt.warnings.append(
                                "安全分析完成：事件 "
                                f"{summary['incident_count']} 个（高风险 "
                                f"{summary['by_severity'].get('high', 0)}，可疑 "
                                f"{summary['by_severity'].get('suspicious', 0)}）")
                    except Exception as e:
                        reason = "failed"
                        rt.error = f"安全分析失败：{e}"
                        rt.warnings.append(rt.error)
                if reason == "done":
                    self.writer.submit(
                        lambda c, w: fn_set_task_status(c, w, task_id, "done",
                                                         stage="done")).result(60)
                    rt.status = "done"
                    rt.stage = "done"
            if reason == "paused":
                wait_pending(pending)
                self.writer.submit(
                    lambda c, w: fn_set_task_status(c, w, task_id, "paused",
                                                     stage="paused")).result(30)
                rt.status = "paused"
                rt.stage = "paused"
            elif reason == "cancelled":
                wait_pending(pending)
                self.writer.submit(
                    lambda c, w: fn_set_task_status(c, w, task_id, "cancelled",
                                                     stage="cancelled")).result(30)
                rt.status = "cancelled"
                rt.stage = "cancelled"
            elif reason == "failed":
                self.writer.submit(
                    lambda c, w, er=(rt.error or "任务失败"): fn_set_task_status(
                        c, w, task_id, "failed", stage="failed", error=er)).result(30)
                rt.status = "failed"
                rt.stage = "failed"
            elif reason != "done":
                self.writer.submit(
                    lambda c, w: fn_set_task_status(c, w, task_id, "failed",
                                                     stage="failed")).result(30)
                rt.status = reason
                rt.stage = "failed"
        except Exception as e:
            rt.status = "failed"
            rt.error = str(e)
            try:
                self.writer.submit(
                    lambda c, w, er=str(e): fn_set_task_status(
                        c, w, task_id, "failed", error=er)).result(30)
            except Exception:
                pass

    # ---------- 进度 ----------
    def progress(self, task_id: int) -> dict:
        rt = self.runtimes.get(task_id)
        snap = rt.snapshot() if rt else None
        conn = connect(self.cfg.db_path, readonly=True)
        conn.row_factory = sqlite3.Row
        try:
            task = conn.execute("SELECT * FROM tasks WHERE id=?", (task_id,)).fetchone()
            files = conn.execute(
                "SELECT id, file_name, status, parsed_lines, error_line_count,"
                " size_bytes, cursor_offset, cursor_line, line_count, is_gz, encoding,"
                " format_key FROM source_files WHERE task_id=? ORDER BY id",
                (task_id,)).fetchall()
        finally:
            conn.close()
        if task is None:
            return {"task": None, "files": [], "runtime": snap, "overall": None}

        files_out = []
        bytes_total = 0
        bytes_parsed = 0
        bytes_partial = 0
        lines_done = 0
        unknown_active = False
        for f in files:
            d = dict(f)
            total = d["size_bytes"] or 0
            bytes_total += total
            st = d["status"]
            lines_done += d["parsed_lines"] or 0
            if st == "parsed":
                pct = 100.0
                bytes_parsed += total
            elif st == "parsing":
                if d["is_gz"]:
                    # GZ 总行数未知，只能显示已处理行数与阶段，不虚构百分比
                    pct = None
                    unknown_active = True
                elif total:
                    pct = min(100.0, round((d["cursor_offset"] or 0) * 100.0 / total, 1))
                    bytes_partial += d["cursor_offset"] or 0
                else:
                    pct = None
            else:
                pct = None
            d["percent"] = pct
            files_out.append(d)

        status = task["status"]
        stage = task["stage"] or ("parsing" if status == "running" else status)
        bytes_done = bytes_parsed + bytes_partial
        percent = None
        if status == "done":
            percent = 100.0
        elif status == "running":
            if stage == "security":
                percent = None  # 安全分析阶段，不混用解析百分比
            elif unknown_active or bytes_total <= 0:
                percent = None
            else:
                percent = round(bytes_done * 100.0 / bytes_total, 1)
        elif status == "paused":
            if not unknown_active and bytes_total > 0:
                percent = round(bytes_done * 100.0 / bytes_total, 1)

        lines_total = None
        if status == "done" or all(f["status"] == "parsed" for f in files):
            lines_total = sum((f["line_count"] or 0) for f in files) or None

        return {
            "task": dict(task),
            "files": files_out,
            "runtime": snap,
            "overall": {
                "percent": percent,
                "stage": stage,
                "status": status,
                "bytes_done": bytes_done,
                "bytes_total": bytes_total,
                "lines_done": lines_done,
                "lines_total": lines_total,
                "unknown_percent": percent is None and status in ("running", "paused"),
                "current_file": (snap or {}).get("current_file") or "",
                "speed_lps": (snap or {}).get("speed_lps", 0),
                "security": (snap or {}).get("security"),
                "last_activity": (snap or {}).get("last_activity"),
            },
        }
