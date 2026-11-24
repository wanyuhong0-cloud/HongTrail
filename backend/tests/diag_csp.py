"""诊断：报告 CSP 哈希与实际内联脚本是否一致。"""
import base64
import hashlib
import re
import sys
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8")
p = Path(r"D:\AI\SCNet\Script\LogAnalyzer\data\reports\verify_report.html")
c = p.read_text(encoding="utf-8")

m = re.search(r'content="([^"]*sha256[^"]*)"', c)
print("CSP meta:", (m.group(1)[:200] + "...") if m else "未找到")
csp_hashes = re.findall(r"'sha256-([A-Za-z0-9+/=]+)'", m.group(1)) if m else []
print("CSP 中哈希数:", len(csp_hashes))

# 提取可执行脚本（排除 application/json 数据块）
scripts = re.findall(r'<script>(.*?)</script>', c, re.S)
print("内联脚本数:", len(scripts))
for i, s in enumerate(scripts):
    h = base64.b64encode(hashlib.sha256(s.encode("utf-8")).digest()).decode()
    print(f"  脚本{i}: 长度 {len(s)}, 哈希 {h[:20]}..., 在CSP中: {h in csp_hashes}")

# 检查疑似占位符误替换
for token in ("{data}", "{csp}", "{app}", "{title}", "{echarts}"):
    print(f"残留占位符 {token}: {c.count(token)}")
