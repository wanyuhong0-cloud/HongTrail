"""构建后校验：EXE、runtime、前端入口与全部指纹资源必须存在。"""
import re
import sys
from pathlib import Path

root = Path(sys.argv[1]) if len(sys.argv) > 1 else (
    Path(__file__).resolve().parents[1] / "dist" / "HongTrail")
errors = []

if not (root / "HongTrail.exe").is_file():
    errors.append(f"缺少 EXE：{root / 'HongTrail.exe'}")
if not (root / "runtime").is_dir():
    errors.append(f"缺少 runtime 目录：{root / 'runtime'}")

index = root / "frontend" / "dist" / "index.html"
if not index.is_file():
    errors.append(f"缺少前端入口：{index}")
else:
    html = index.read_text(encoding="utf-8", errors="replace")
    refs = re.findall(r'(?:src|href)="([^"]+)"', html)
    assets = [r for r in refs if "assets/" in r and not r.startswith("data:")]
    if not assets:
        errors.append("index.html 未引用 assets/ 资源")
    for ref in assets:
        rel = ref.split("?", 1)[0].split("#", 1)[0]
        if rel.startswith("./"):
            rel = rel[2:]
        path = root / "frontend" / "dist" / rel
        if not path.is_file():
            errors.append(f"前端资源缺失：{ref} -> {path}")
    if "boot-fallback" not in html:
        errors.append("index.html 缺少空白页兜底提示")

assets_dir = root / "frontend" / "dist" / "assets"
if not assets_dir.is_dir() or not any(assets_dir.iterdir()):
    errors.append(f"assets 目录为空或不存在：{assets_dir}")

if errors:
    for e in errors:
        print("[X]", e)
    sys.exit(1)
print(f"[OK] 发布目录校验通过：{root}")
