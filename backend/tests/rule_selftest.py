"""规则库样本自测：攻击样本覆盖率（按类别）+ 正常样本误报统计。

用法：python rule_selftest.py [--min-coverage 0.9]
退出码 0 = 达标；1 = 未达标（用于验收门槛）。
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.stdout.reconfigure(encoding="utf-8")

from app.core.db import connect  # noqa: E402
from app.core.schema import ensure_schema  # noqa: E402
from app.security.engine import FeatureMatcher, seed_security_rules, load_enabled_rules  # noqa: E402

MIN_COVERAGE = 0.9
if "--min-coverage" in sys.argv:
    MIN_COVERAGE = float(sys.argv[sys.argv.index("--min-coverage") + 1])

tmp_db = HERE / "tmp_selftest.db"
if tmp_db.exists():
    tmp_db.unlink()
conn = connect(str(tmp_db))
ensure_schema(conn)
seed_security_rules(conn)
rules = load_enabled_rules(conn)
matcher = FeatureMatcher(rules)
print(f"启用规则数: {len(rules)}（特征 {len(matcher.rules)} 条）")

with open(HERE / "security_corpus.json", encoding="utf-8") as f:
    corpus = json.load(f)

hit_categories = set()
per_cat = {}
for cat, samples in corpus["attack"].items():
    ok = 0
    total = 0
    for s in samples:
        if isinstance(s, str):
            url, ua, method = s, None, "GET"
        else:
            url = s.get("url", "")
            ua = s.get("ua")
            method = s.get("method", "GET")
        total += 1
        hits = matcher.match_record(url, ua, None, method)
        cats = {r["category"] for r, _ in hits}
        if cats:
            hit_categories.update(cats)
        # 归类命中：样本命中任一同类别规则即视为覆盖
        if cat in cats:
            ok += 1
        elif total - ok <= 3:
            pass
    per_cat[cat] = (ok, total, round(ok / max(total, 1), 2))

fp = 0
fp_detail = []
for url in corpus["normal"]:
    hits = matcher.match_record(url, None, None, "GET")
    if hits:
        fp += 1
        fp_detail.append((url, sorted({r["rule_key"] for r, _ in hits})))

print("\n=== 攻击样本覆盖率（按类别） ===")
total_attack = 0
total_ok = 0
for cat, (ok, total, ratio) in per_cat.items():
    mark = "PASS" if ratio >= 1.0 else ("WARN" if ratio >= MIN_COVERAGE else "FAIL")
    print(f"  [{mark}] {cat:<12} {ok}/{total} = {ratio:.0%}")
    total_attack += total
    total_ok += ok
overall = total_ok / max(total_attack, 1)
print(f"\n总体覆盖率: {total_ok}/{total_attack} = {overall:.0%}（目标 ≥ {MIN_COVERAGE:.0%}）")
print(f"正常样本误报: {fp}/{len(corpus['normal'])} = {fp / len(corpus['normal']):.1%}"
      f"（目标 ≤ 6%）")
for url, keys in fp_detail:
    print(f"  误报样例: {url}  -> {keys}")

try:
    conn.close()
except Exception:
    pass
tmp_db.unlink(missing_ok=True)

fail = overall < MIN_COVERAGE or fp / len(corpus["normal"]) > 0.06
print("\nSELFTEST " + ("FAIL" if fail else "PASS"))
sys.exit(1 if fail else 0)
