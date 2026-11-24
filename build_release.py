"""HongTrail 发布打包：Vite 前端 + PyInstaller onedir + 纯净数据目录 + zip 打包 + 完整性校验。

产物：
  backend/dist/HongTrail/            可直接运行的目录（含 HongTrail.exe）
  backend/dist/HongTrail-Release.zip 发布压缩包（含 exe，无任何历史数据）

纯净保证：
  - data/ 下只保留空目录（database/cache/reports/temp/backups/runtime）
  - analyzer.db 为全新库（仅 schema + 内置日志格式 + 默认项目，0 任务 / 0 记录 / 0 报告）
  - 不含 session.json / app.lock / *.log / 任何报告或缓存
"""
import os
import shutil
import sqlite3
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
FRONTEND = ROOT / "frontend"
BACKEND = ROOT / "backend"
DIST = BACKEND / "dist"
RELEASE = DIST / "HongTrail"
ZIP_PATH = DIST / "HongTrail-Release.zip"
sys.stdout.reconfigure(encoding="utf-8")

DATA_SUBDIRS = ["database", "cache", "reports", "temp", "backups", "runtime"]
CACHE_SUBDIRS = ["cache/gzip", "cache/index"]


def run(cmd, cwd):
    print("[RUN]", " ".join(str(x) for x in cmd), flush=True)
    p = subprocess.run(cmd, cwd=str(cwd))
    if p.returncode != 0:
        raise SystemExit(f"命令失败（{p.returncode}）：{cmd}")


def build_frontend():
    print("[1/6] 构建前端")
    npm = shutil.which("npm.cmd") or shutil.which("npm")
    if not npm:
        raise SystemExit("未找到 npm，无法构建前端")
    run([npm, "run", "build"], FRONTEND)
    if not (FRONTEND / "dist" / "index.html").is_file():
        raise SystemExit("前端产物缺失：frontend/dist/index.html")
    if not (FRONTEND / "dist" / "assets").is_dir():
        raise SystemExit("前端 assets 缺失：frontend/dist/assets")


def build_exe():
    print("[2/6] 清理旧产物")
    if RELEASE.exists():
        shutil.rmtree(RELEASE)
    print("[3/6] PyInstaller onedir 打包")
    run([
        sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean",
        "--name", "HongTrail", "--contents-directory", "runtime",
        "--add-data", "app\\reporting\\echarts.min.js;app\\reporting",
        "--add-data", "app\\security\\rules_builtin.json;app\\security",
        "run.py",
    ], BACKEND)


def copy_assets():
    print("[4/6] 复制前端静态资源与启动器")
    dest = RELEASE / "frontend" / "dist"
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(FRONTEND / "dist", dest)
    launcher = ROOT / "启动分析平台.bat"
    if launcher.is_file():
        shutil.copy2(launcher, RELEASE / launcher.name)
    readme = ROOT / "README.md"
    if readme.is_file():
        shutil.copy2(readme, RELEASE / "README.md")
    docs = ROOT / "docs"
    if docs.is_dir():
        docs_dest = RELEASE / "docs"
        if docs_dest.exists():
            shutil.rmtree(docs_dest)
        shutil.copytree(docs, docs_dest)
        print(f"     已复制 docs（含 {len(list((docs_dest / 'images').glob('*.png'))) if (docs_dest / 'images').is_dir() else 0} 张配图）")


def make_clean_data():
    """生成纯净数据目录：空子目录 + 全新数据库（仅 schema / 内置格式 / 默认项目）。"""
    print("[5/6] 生成纯净数据目录")
    data_dir = RELEASE / "data"
    if data_dir.exists():
        shutil.rmtree(data_dir)
    for sub in DATA_SUBDIRS:
        (data_dir / sub).mkdir(parents=True, exist_ok=True)
    for sub in CACHE_SUBDIRS:
        (data_dir / sub).mkdir(parents=True, exist_ok=True)

    # 用项目自身 schema 建库并灌入内置数据，保证与运行时完全一致
    sys.path.insert(0, str(BACKEND))
    from app.core.schema import ensure_schema  # noqa: E402
    from app.security.engine import seed_security_rules  # noqa: E402

    db_path = data_dir / "database" / "analyzer.db"
    conn = sqlite3.connect(str(db_path))
    try:
        ensure_schema(conn)
        seed_security_rules(conn)
        conn.commit()
        # 自检：必须是空库
        for table in ("tasks", "source_files", "records", "reports", "security_events"):
            n = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            if n:
                raise SystemExit(f"纯净库校验失败：{table} 有 {n} 行历史数据")
    finally:
        conn.close()
    # WAL 残留清掉
    for suffix in ("-shm", "-wal"):
        p = Path(str(db_path) + suffix)
        if p.exists():
            p.unlink()
    print(f"      DB 大小 {db_path.stat().st_size / 1024:.1f} KB（空库）")


def verify():
    print("[6/6] 校验 + 打包 zip")
    run([sys.executable, str(BACKEND / "tools" / "verify_release.py"), str(RELEASE)], BACKEND)

    # 纯净性断言：不能出现历史数据文件
    forbidden = ["session.json", "app.lock", "startup.log", "security.log",
                 "server.err.log", "server.out.log"]
    data_dir = RELEASE / "data"
    for name in forbidden:
        hits = list(data_dir.rglob(name))
        if hits:
            raise SystemExit(f"发布包含运行时残留：{hits}")
    reports = list((data_dir / "reports").glob("*"))
    if reports:
        raise SystemExit(f"reports 目录非空：{reports}")

    if ZIP_PATH.exists():
        ZIP_PATH.unlink()
    count = 0
    with zipfile.ZipFile(ZIP_PATH, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for p in sorted(RELEASE.rglob("*")):
            if p.is_file():
                zf.write(p, p.relative_to(RELEASE.parent))
                count += 1
    size_mb = ZIP_PATH.stat().st_size / 1024 / 1024
    print(f"[OK] 打包完成：{ZIP_PATH}")
    print(f"     文件 {count} 个，压缩包 {size_mb:.1f} MB")
    print(f"     解压后双击 HongTrail.exe 或 启动分析平台.bat 运行（无需 Python）")


def main():
    build_frontend()
    build_exe()
    copy_assets()
    make_clean_data()
    verify()


if __name__ == "__main__":
    main()
