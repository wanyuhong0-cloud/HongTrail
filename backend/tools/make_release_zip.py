"""生成可分发 ZIP（保留 HongTrail/ 顶层目录与 UTF-8 文件名）。"""
import sys
import zipfile
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8")
ROOT = Path(r"D:\AI\SCNet\Script\LogAnalyzer")
RELEASE = ROOT / "backend" / "dist" / "HongTrail"
OUT = ROOT / "backend" / "dist" / "HongTrail-Release.zip"

if not (RELEASE / "HongTrail.exe").is_file():
    raise SystemExit("发布目录不存在，请先运行 build_release.py")
with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
    for p in sorted(RELEASE.rglob("*")):
        if p.is_file():
            z.write(p, Path("HongTrail") / p.relative_to(RELEASE))
with zipfile.ZipFile(OUT) as z:
    names = z.namelist()
    bad = [n for n in names if "启动分析平台" in n]
    if not any(n.endswith("HongTrail.exe") for n in names):
        raise SystemExit("ZIP 缺少 HongTrail.exe")
    if not any("/assets/" in n and n.endswith(".js") for n in names):
        raise SystemExit("ZIP 缺少 assets JS")
    print(f"[OK] {OUT} ({OUT.stat().st_size // 1048576} MB, {len(names)} files)")
    print("     launcher entries:", bad)
