"""access.log 诊断：确认卡点与扩展正则方案命中率。"""
import re
import sys

sys.path.insert(0, r"D:\AI\SCNet\Script\LogAnalyzer\backend")
from app.parsers.detect import detect_format
from app.parsers.nginx import CLF_RE

# 扩展方案：UA 之后允许任意数量的额外引号字段（如 X-Forwarded-For）
EXT = re.compile(
    r'^(\S+)\s+(\S+)\s+(\S+)\s+\[([^\]]*)\]\s+"((?:\\.|[^"\\])*)"\s+(\d{3}|-)\s+(\d+|-)'
    r'(?:\s+"((?:\\.|[^"\\])*)"\s+"((?:\\.|[^"\\])*)")?'
    r'(?:\s+"(?:\\.|[^"\\])*")*\s*$')

p = r"D:\Tools\Anquan\LogAnalyser\logs\access.log"
with open(p, "rb") as f:
    head = f.read(65536)
lines = [l.decode("utf-8", "replace").rstrip("\r\n") for l in head.split(b"\n") if l.strip()]
print("detect_format:", detect_format(lines))
print("当前 CLF_RE 前20行命中:", sum(1 for l in lines[:20] if CLF_RE.match(l)), "/ 20")
print("扩展正则 前20行命中:", sum(1 for l in lines[:20] if EXT.match(l)), "/ 20")

old_hit = new_hit = bad = 0
checked = 0
bad_samples = []
with open(p, "rb") as f:
    for i, raw in enumerate(f, 1):
        if i % 5000 == 0 or i <= 60:
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            checked += 1
            o = bool(CLF_RE.match(line))
            n = bool(EXT.match(line))
            old_hit += o
            new_hit += n
            if not n:
                bad += 1
                if len(bad_samples) < 5:
                    bad_samples.append((i, line[:200]))
print("全文件抽样检查行数:", checked)
print("旧正则命中:", old_hit, "| 扩展正则命中:", new_hit, "| 异常行:", bad)
for i, s in bad_samples:
    print(f"  异常行示例 L{i}: {s!r}")
