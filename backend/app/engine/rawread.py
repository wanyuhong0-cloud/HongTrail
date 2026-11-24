"""原始行回读与 GZ 解压缓存。

- 普通文件：line_offset/line_len 直接定位（回读前 size+mtime 快检）。
- GZ：首次回读时流式解压到 data/cache/gzip（含并发锁、磁盘空间检查、
  取消、异常清理、稀疏行索引），后续按缓存文件直读。
- 全量 SHA256 仅在导入/续析/主动校验/备份时计算，普通回读不做。
"""
import bisect
import gzip
import hashlib
import json
import os
import shutil
import threading
import time
from pathlib import Path

IDX_EVERY = 2000
LOCK_STALE_SEC = 600


class SourceChangedError(Exception):
    pass


class SourceMissingError(Exception):
    pass


class CacheBuildError(Exception):
    pass


def sha256_file(path: str, block: int = 1048576) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(block)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def _strip(raw: bytes, enc: str | None) -> str:
    t = raw.decode(enc or "utf-8", errors="replace").rstrip("\r\n")
    return t.lstrip("\ufeff")


class RawReader:
    def __init__(self, cfg):
        self.cfg = cfg
        self._idx_cache: dict[int, tuple[float, list]] = {}

    # ---------- 通用 ----------
    def check_ok(self, fi: dict):
        try:
            st = os.stat(fi["original_path"])
        except OSError:
            raise SourceMissingError(f"源文件不存在或不可访问：{fi['original_path']}")
        if st.st_size != fi["size_bytes"] or abs(st.st_mtime - fi["mtime_utc"]) > 1.0:
            raise SourceChangedError(
                f"源文件已修改/移动：{fi['file_name']}，无法回读原始行（统计数据保持导入时快照）")

    def read_line(self, fi: dict, line_offset, line_len, line_no: int) -> str:
        self.check_ok(fi)
        if not fi["is_gz"]:
            with open(fi["original_path"], "rb") as f:
                f.seek(line_offset)
                raw = f.read(line_len)
            return _strip(raw, fi["encoding"])
        return self._read_gz_line(fi, line_no)

    def full_verify(self, fi: dict) -> bool:
        try:
            return sha256_file(fi["original_path"]) == fi["sha256"]
        except OSError:
            return False

    # ---------- GZ 缓存 ----------
    def _prefix(self, fi: dict) -> Path:
        return Path(self.cfg.cache_gz) / f"fid{fi['id']}"

    def _ensure_cache(self, fi: dict) -> Path:
        prefix = self._prefix(fi)
        meta_p = Path(str(prefix) + ".meta.json")
        if meta_p.exists():
            try:
                meta = json.loads(meta_p.read_text(encoding="utf-8"))
                if meta.get("done") and meta.get("source_sha256") == fi["sha256"]:
                    return prefix
            except Exception:
                pass
        return self._build_cache(fi)

    @staticmethod
    def _stale_lock(p: Path) -> bool:
        try:
            return time.time() - p.stat().st_mtime > LOCK_STALE_SEC
        except OSError:
            return False

    def _build_cache(self, fi: dict, cancel: threading.Event | None = None) -> Path:
        prefix = self._prefix(fi)
        dec = Path(str(prefix) + ".dec")
        idxp = Path(str(prefix) + ".idx")
        meta_p = Path(str(prefix) + ".meta.json")
        lockp = Path(str(prefix) + ".lock")
        got = False
        for _ in range(60):
            try:
                fd = os.open(lockp, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                os.close(fd)
                got = True
                break
            except FileExistsError:
                if cancel is not None and cancel.is_set():
                    raise CacheBuildError("缓存构建已取消")
                if self._stale_lock(lockp):
                    lockp.unlink(missing_ok=True)
                    continue
                time.sleep(1.0)
        if not got:
            raise CacheBuildError("等待其他缓存构建超时")
        try:
            if cancel is not None and cancel.is_set():
                raise CacheBuildError("缓存构建已取消")
            self._check_free()
            for p in (dec, idxp, meta_p):
                p.unlink(missing_ok=True)
            min_free_mb = int(self.cfg.get("gz_cache_min_free_mb"))
            count = 0
            offset = 0
            idx_lines = [(1, 0)]
            written = 0
            with gzip.open(fi["original_path"], "rb") as src, open(dec, "wb") as out:
                while True:
                    if cancel is not None and cancel.is_set():
                        raise CacheBuildError("缓存构建已取消")
                    chunk = src.read(1048576)
                    if not chunk:
                        break
                    out.write(chunk)
                    written += len(chunk)
                    scan = 0
                    while True:
                        p = chunk.find(b"\n", scan)
                        if p < 0:
                            break
                        count += 1
                        nxt = offset + p + 1
                        if count % IDX_EVERY == 0:
                            idx_lines.append((count + 1, nxt))
                        scan = p + 1
                    offset += len(chunk)
                    if written >= 32 * 1048576:
                        written = 0
                        free = shutil.disk_usage(self.cfg.data_dir).free // (1024 * 1024)
                        if free < min_free_mb:
                            raise CacheBuildError(f"磁盘空间不足（剩余 {free}MB），已中止并清理")
            idxp.write_text("".join(f"{ln} {o}\n" for ln, o in idx_lines), encoding="ascii")
            meta_p.write_text(json.dumps({
                "source_sha256": fi["sha256"], "source_size": fi["size_bytes"],
                "source_mtime": fi["mtime_utc"], "lines": count, "done": True,
                "built_at": time.time()}), encoding="utf-8")
            self.enforce_cache_limit(exclude_fid=fi["id"])
            return prefix
        except Exception:
            for p in (dec, idxp, meta_p):
                p.unlink(missing_ok=True)
            raise
        finally:
            lockp.unlink(missing_ok=True)

    def _check_free(self):
        free = shutil.disk_usage(self.cfg.data_dir).free // (1024 * 1024)
        if free < int(self.cfg.get("gz_cache_min_free_mb")):
            raise CacheBuildError(f"磁盘空间不足（剩余 {free}MB）")

    def enforce_cache_limit(self, exclude_fid: int | None = None):
        limit = int(self.cfg.get("gz_cache_limit_mb")) * 1048576
        items = []
        total = 0
        for meta_p in Path(self.cfg.cache_gz).glob("fid*.meta.json"):
            try:
                meta = json.loads(meta_p.read_text(encoding="utf-8"))
            except Exception:
                continue
            fid = int(meta_p.name[3:-10])  # fid<id>.meta.json
            if fid == exclude_fid:
                continue
            decp = meta_p.parent / (meta_p.name[:-10] + ".dec")
            if not decp.exists():
                continue
            sz = decp.stat().st_size
            items.append((meta.get("built_at", 0), fid, sz))
            total += sz
        if total <= limit:
            return
        for built, fid, sz in sorted(items):
            if total <= limit:
                break
            for suffix in (".dec", ".idx", ".meta.json"):
                (Path(self.cfg.cache_gz) / f"fid{fid}{suffix}").unlink(missing_ok=True)
            total -= sz
        self._idx_cache.clear()

    def _load_idx(self, fid: int, idxp: Path) -> list:
        try:
            m = idxp.stat().st_mtime
        except OSError:
            raise FileNotFoundError("GZ 缓存索引缺失")
        cached = self._idx_cache.get(fid)
        if cached and cached[0] == m:
            return cached[1]
        entries = []
        for line in idxp.read_text(encoding="ascii").splitlines():
            a, b = line.split()
            entries.append((int(a), int(b)))
        entries.sort()
        self._idx_cache[fid] = (m, entries)
        return entries

    def _read_gz_line(self, fi: dict, line_no: int) -> str:
        prefix = self._ensure_cache(fi)
        dec = Path(str(prefix) + ".dec")
        idxp = Path(str(prefix) + ".idx")
        entries = self._load_idx(fi["id"], idxp)
        keys = [e[0] for e in entries]
        i = bisect.bisect_right(keys, line_no) - 1
        start_ln, start_off = entries[i] if i >= 0 else (1, 0)
        with open(dec, "rb") as f:
            f.seek(start_off)
            n = start_ln
            line = None
            while n <= line_no:
                line = f.readline()
                if not line:
                    raise FileNotFoundError(f"GZ 缓存中行 {line_no} 越界")
                n += 1
            return _strip(line, fi["encoding"])

    # ---------- 管理 ----------
    def cache_usage(self) -> dict:
        total = 0
        files = 0
        for p in Path(self.cfg.cache_gz).glob("*"):
            if p.is_file():
                total += p.stat().st_size
                files += 1
        return {"files": files, "bytes": total,
                "limit_mb": int(self.cfg.get("gz_cache_limit_mb"))}

    def clean_cache(self):
        for p in Path(self.cfg.cache_gz).glob("*"):
            p.unlink(missing_ok=True)
        self._idx_cache.clear()
