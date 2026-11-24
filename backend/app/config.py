"""应用配置：程序目录与数据目录分离，绿色便携。

- dev 模式：程序目录 = LogAnalyzer/（backend/app/config.py 向上三级）
- 冻结模式（PyInstaller）：程序目录 = exe 所在目录
- 数据目录默认 <程序目录>/data，可通过 config.json 的 data_dir 自定义
"""
import json
import os
import sys
from pathlib import Path

APP_NAME = "HongTrail"
APP_VERSION = "1.1.0"
SCHEMA_VERSION = 1
PARSER_VERSION = "1.0"

DEFAULT_CONFIG = {
    "data_dir": "",                # 空 = <程序目录>/data
    "host": "127.0.0.1",
    "port": 8620,
    "batch_size": 5000,            # 每批解析行数
    "read_block": 1048576,         # 读取块大小(字节)
    "dict_cache_cap": 100000,      # 写入线程字典缓存上限(条)
    "gz_cache_limit_mb": 2048,     # GZ 解压缓存总上限
    "gz_cache_min_free_mb": 2048,  # 建缓存所需磁盘最低空闲
    "display_timezone": "local",   # local | utc | IANA 名称
    "sensitive_defaults": {
        "ip_mask": "partial",      # none | partial | full
        "url_param_mask": True,    # URL 敏感参数值掩码
        "cookie_mask": True,
        "ua_mask": "none",
        "referer_mask": "none"
    }
}


def is_frozen() -> bool:
    return getattr(sys, "frozen", False)


def program_root() -> Path:
    if is_frozen():
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parents[2]


class AppConfig:
    def __init__(self, program_dir: Path | None = None, config_path: Path | None = None):
        self.program_dir = Path(program_dir) if program_dir else program_root()
        # config_path 可隔离测试配置，避免测试写入真实 config.json
        self.config_path = Path(config_path) if config_path else \
            self.program_dir / "config" / "config.json"
        self.cfg = dict(DEFAULT_CONFIG)
        self._load()
        self._resolve_data_dir()

    # ---------- 加载/保存 ----------
    def _load(self):
        if self.config_path.exists():
            try:
                user = json.loads(self.config_path.read_text(encoding="utf-8"))
                if isinstance(user, dict):
                    self.cfg.update(user)
            except Exception:
                pass  # 配置损坏时用默认值，不阻塞启动；保存时会被覆盖

    def save(self):
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.config_path.write_text(
            json.dumps(self.cfg, ensure_ascii=False, indent=2), encoding="utf-8")

    # ---------- 数据目录 ----------
    def _resolve_data_dir(self):
        raw = self.cfg.get("data_dir") or ""
        self.data_dir = Path(raw) if raw else self.program_dir / "data"
        self.db_path = self.data_dir / "database" / "analyzer.db"
        self.cache_gz = self.data_dir / "cache" / "gzip"
        self.cache_idx = self.data_dir / "cache" / "index"
        self.reports_dir = self.data_dir / "reports"
        self.temp_dir = self.data_dir / "temp"
        self.backups_dir = self.data_dir / "backups"
        self.runtime_dir = self.data_dir / "runtime"

    def set_data_dir(self, path: str):
        self.cfg["data_dir"] = str(path)
        self._resolve_data_dir()

    def ensure_dirs(self):
        for p in (self.data_dir, self.db_path.parent, self.cache_gz, self.cache_idx,
                  self.reports_dir, self.temp_dir, self.backups_dir, self.runtime_dir):
            p.mkdir(parents=True, exist_ok=True)

    def check_data_dir(self) -> tuple[bool, str]:
        """可写性与存在性检查；绝不静默重建，由调用方决定行为。"""
        d = self.data_dir
        if d.exists() and not d.is_dir():
            return False, f"数据目录路径不是文件夹：{d}"
        parent = d if d.exists() else d.parent
        if not parent.exists():
            return False, f"目录不存在：{parent}"
        probe = parent / f".la_probe_{os.getpid()}"
        try:
            probe.write_text("x", encoding="utf-8")
            probe.unlink()
        except Exception as e:
            return False, f"目录不可写：{d}（{e}）"
        return True, "ok"

    # ---------- 其他 ----------
    def get(self, key, default=None):
        return self.cfg.get(key, DEFAULT_CONFIG.get(key, default))

    def as_public(self) -> dict:
        return {k: v for k, v in self.cfg.items() if k != "sensitive_defaults"} | \
               {"program_dir": str(self.program_dir), "data_dir": str(self.data_dir),
                "app_version": APP_VERSION}
