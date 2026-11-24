"""本地文件系统只读浏览：用于 UI 内选择日志文件/文件夹（浏览器拿不到绝对路径）。"""
import os
import string
from pathlib import Path

GZ_EXT = {".gz"}
ALLOWED_LOG_EXT = {".log", ".txt", ".csv", ".gz"}
SKIP_DIR_NAMES = {"node_modules", "$recycle.bin", "system volume information"}


def expand_log_dir(root: Path) -> list[Path]:
    """递归收集目录下的日志文件（.log/.txt/.csv/.gz）。

    跳过隐藏目录与常见系统目录；返回按路径排序的文件列表。
    """
    out: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames
                       if not d.startswith(".") and d.lower() not in SKIP_DIR_NAMES]
        for name in filenames:
            if Path(name).suffix.lower() in ALLOWED_LOG_EXT:
                out.append(Path(dirpath) / name)
    return sorted(out)


def list_drives() -> list[str]:
    out = []
    for ch in string.ascii_uppercase:
        p = f"{ch}:\\"
        if os.path.exists(p):
            out.append(p)
    return out


def _safe_stat(p: Path) -> dict:
    st = p.stat()
    return {"name": p.name, "path": str(p), "size": st.st_size,
            "mtime": st.st_mtime, "is_gz": p.suffix.lower() in GZ_EXT}


def list_dir(path: str | None) -> dict:
    if not path or path in ("\\", "/"):
        return {"path": "", "parent": None, "drives": list_drives(),
                "dirs": [], "files": []}
    p = Path(path)
    if not p.exists() or not p.is_dir():
        raise FileNotFoundError(f"目录不存在：{path}")
    dirs, files = [], []
    try:
        for entry in p.iterdir():
            try:
                if entry.is_dir():
                    dirs.append({"name": entry.name, "path": str(entry)})
                else:
                    if entry.suffix.lower() in ALLOWED_LOG_EXT:
                        files.append(_safe_stat(entry))
            except OSError:
                continue  # 无权限项跳过
    except PermissionError as e:
        raise PermissionError(f"无权限访问：{path}（{e}）")
    dirs.sort(key=lambda x: x["name"].lower())
    files.sort(key=lambda x: x["name"].lower())
    parent = str(p.parent) if p.parent != p else None
    return {"path": str(p), "parent": parent, "drives": [],
            "dirs": dirs, "files": files}
