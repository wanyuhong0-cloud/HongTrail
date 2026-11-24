"""流式解析流水线：块读取 → 行切分（保留字节偏移）→ 批量解析 → 单写队列提交。

- 1MB 块（可配）；行切分在字节层进行以保留精确偏移；UTF-16 用双字节换行模式。
- GZ：gzip 流式解压，仅行号游标；断点续析时跳过已提交行。
- 暂停/取消：批间协作检查；未提交的半批数据丢弃，恢复时从游标重读（一致性优先）。
"""
import collections
import gzip
import threading
import time

from ..parsers import get_parser
from ..parsers.base import ParsedLine, ErrorLine
from .writer import Batch, commit_batch


class TaskRuntime:
    """任务运行时状态（内存，UI 进度用）。lines_committed 以事务提交为准；
    lines_submitted 为已投递写入队列的估计值（速度展示用）。"""

    def __init__(self, task_id: int):
        self.task_id = task_id
        self.status = "pending"
        self.stage = ""
        self.current_file = ""
        self.files_done = 0
        self.files_total = 0
        self.lines_committed = 0
        self.errors_committed = 0
        self.lines_submitted = 0
        self.speed_lps = 0.0
        self.started_at = None
        self.error = None
        self.warnings: list[str] = []
        self.sec_phase = ""
        self.sec_done = 0
        self.sec_total = 0
        self.sec_candidates = 0
        self.last_activity = None
        self._win: collections.deque = collections.deque()
        self.lock = threading.Lock()

    def add_submitted(self, lines: int):
        with self.lock:
            self.lines_submitted += lines
            now = time.time()
            self._win.append((now, lines))
            while self._win and self._win[0][0] < now - 5.0:
                self._win.popleft()
            total = sum(c for _, c in self._win)
            span = max(now - self._win[0][0], 0.001) if self._win else 1.0
            if len(self._win) > 1:
                self.speed_lps = round(total / span, 1)

    def add_committed(self, lines: int, errors: int):
        with self.lock:
            self.lines_committed += lines
            self.errors_committed += errors

    def set_security(self, phase=None, done=None, total=None, candidates=None):
        with self.lock:
            if phase is not None:
                self.sec_phase = phase
                self.stage = f"安全分析-{phase}"
            if done is not None:
                self.sec_done = done
            if total is not None:
                self.sec_total = total
            if candidates is not None:
                self.sec_candidates = candidates
            self.last_activity = time.time()

    def snapshot(self) -> dict:
        with self.lock:
            return {
                "task_id": self.task_id, "status": self.status, "stage": self.stage,
                "current_file": self.current_file, "files_done": self.files_done,
                "files_total": self.files_total,
                "lines_committed": self.lines_committed,
                "lines_submitted": self.lines_submitted,
                "errors_committed": self.errors_committed,
                "speed_lps": self.speed_lps, "started_at": self.started_at,
                "error": self.error, "warnings": list(self.warnings),
                "security": {"phase": self.sec_phase, "done": self.sec_done,
                             "total": self.sec_total,
                             "candidates": self.sec_candidates},
                "last_activity": self.last_activity,
            }


def _decode_line(raw: bytes, enc: str) -> str:
    t = raw.decode(enc, errors="replace").rstrip("\r")
    return t.lstrip("\ufeff")


def _iter_lines(f, is_gz: bool, newline: bytes, block: int, start_offset: int = 0):
    """字节层按行迭代，yield (raw, offset|None, len含换行)。start_offset 用于续析定位。"""
    if not is_gz and start_offset:
        f.seek(start_offset)
    buf = b""
    while True:
        chunk = f.read(block)
        if not chunk:
            if buf:
                off = (f.tell() - len(buf)) if not is_gz else None
                yield buf, off, len(buf)
            return
        buf = buf + chunk if buf else chunk
        abs_start = (f.tell() - len(buf)) if not is_gz else 0
        scan = 0
        while True:
            idx = buf.find(newline, scan)
            if idx < 0:
                break
            yield buf[scan:idx], (abs_start + scan) if not is_gz else None, \
                  (idx + len(newline) - scan)
            scan = idx + len(newline)
        buf = buf[scan:]


def run_file(cfg, writer, runtime: TaskRuntime, finfo: dict,
             options: dict, pause_ev: threading.Event,
             cancel_ev: threading.Event, pending: list) -> str:
    """解析单个文件。返回 done/paused/cancelled；异常向上抛出。"""
    parser = get_parser(finfo["parser_type"], finfo.get("template"),
                        finfo.get("fields_json"), options)
    parser.reset()
    enc = finfo["encoding"] or "utf-8"
    newline = (b"\n\x00" if enc == "utf-16-le"
               else b"\x00\n" if enc == "utf-16-be" else b"\n")
    batch_size = int(cfg.get("batch_size"))
    block = int(cfg.get("read_block"))
    is_gz = bool(finfo["is_gz"])
    committed = int(finfo["cursor_line"] or 0)

    opener = gzip.open if is_gz else open
    recs: list[ParsedLine] = []
    errs: list[ErrorLine] = []
    cursor_off = None
    batch_first = None
    batch_last = 0

    def _drain_failures():
        for fut in [p for p in pending if p.done()]:
            pending.remove(fut)
            exc = fut.exception()
            if exc is not None:
                raise exc

    def _submit(final: bool):
        nonlocal recs, errs, batch_first
        b = Batch(task_id=finfo["task_id"], file_id=finfo["id"], records=recs,
                  errors=errs, first_line=batch_first or 0, last_line=batch_last,
                  cursor_offset=cursor_off if not is_gz else None,
                  cursor_line=batch_last, final=final)
        pending.append(writer.submit(lambda conn, w: commit_batch(conn, w, b)))
        runtime.add_submitted(len(b.records))
        recs, errs = [], []
        batch_first = None

    with opener(finfo["original_path"], "rb") as f:
        start_offset = int(finfo["cursor_offset"] or 0) if not is_gz else 0
        for raw, off, ln in _iter_lines(f, is_gz, newline, block, start_offset):
            committed += 1
            if committed <= int(finfo["cursor_line"] or 0):
                continue  # GZ 续析：跳过已提交行
            if not is_gz:
                cursor_off = off + ln  # 下一行起始字节偏移
            batch_last = committed
            if batch_first is None:
                batch_first = committed
            text = _decode_line(raw, enc)
            r = parser.parse_line(text, committed, off, ln)
            if isinstance(r, ParsedLine):
                recs.append(r)
            elif isinstance(r, ErrorLine):
                errs.append(r)
            if len(recs) + len(errs) >= batch_size:
                _drain_failures()
                _submit(False)
                if cancel_ev.is_set():
                    return "cancelled"
                if pause_ev.is_set():
                    return "paused"
        # 文件结束：提交收尾批（含剩余半批 / 空批用于标记 parsed）
        if cancel_ev.is_set():
            return "cancelled"
        if pause_ev.is_set():
            return "paused"
        _drain_failures()
        _submit(True)
    return "done"


def wait_pending(pending: list, timeout: float = 600.0) -> tuple[int, int]:
    """等待全部批次提交完成，首个异常直接抛出；返回 (lines, errors) 累计。"""
    deadline = time.time() + timeout
    lines = errors = 0
    while pending:
        fut = pending[0]
        l, e = fut.result(timeout=max(deadline - time.time(), 1.0))
        lines += l
        errors += e
        pending.pop(0)
    return lines, errors
