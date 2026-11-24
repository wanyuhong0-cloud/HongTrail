"""安全分析引擎：特征检测（解码链+正则）→ 行为检测（滑动窗口）→ 关联定级。

- 明文规则库存于 security_rules 表（内置规则来自 rules_builtin.json，可禁用）
- 特征命中聚合为 (rule_key, ip) 命中组，每组保留 ≤8 条证据样本记录
- 关联分析按 IP 融合多组命中 → 评分定级（high/suspicious/info/undetermined）
- 事件明细写 security_events，证据写 security_event_hits（可下钻原始日志）
- 内存受控：批式读库、命中组有界、行为窗口按活跃 IP 上限降级
"""
import json
import math
import re
import time
import urllib.parse
from collections import defaultdict, deque
from pathlib import Path

from ..core.db import connect

RANK = {"info": 1, "undetermined": 2, "suspicious": 3, "high": 4}
EVIDENCE_PER_GROUP = 8      # 事件 JSON 中用于展示的证据样本上限
GROUPS_PER_INCIDENT = 8     # 事件内证据组上限
SAMPLES_PER_GROUP = 120     # 内存中保留的命中样本上限（供明细表落库）
HITS_PER_GROUP = 100        # security_event_hits 每规则组明细行上限
HITS_PER_INCIDENT = 500     # security_event_hits 每事件明细行上限

_SEED_DONE = False


def seed_security_rules(conn) -> int:
    """内置规则写入 security_rules 表（已存在则跳过，保留启用状态）。"""
    global _SEED_DONE
    if _SEED_DONE:
        return 0
    rules_path = Path(__file__).parent / "rules_builtin.json"
    with open(rules_path, encoding="utf-8") as f:
        data = json.load(f)
    cur = conn.cursor()
    n = 0
    for r in data["rules"]:
        cur.execute(
            "INSERT INTO security_rules(rule_key,name,tier,category,engine,patterns_json,"
            "match_fields,params_json,weight,severity_default,floor_on_200,description,"
            "advice,enabled,is_builtin,version)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,1,1,?)"
            " ON CONFLICT(rule_key) DO NOTHING",
            (r["rule_key"], r["name"], r["tier"], r["category"], r["engine"],
             json.dumps(r.get("patterns", []), ensure_ascii=False),
             json.dumps(r.get("match_fields", []), ensure_ascii=False),
             json.dumps(r.get("params", {}), ensure_ascii=False),
             r["weight"], r["severity_default"], 1 if r.get("floor_on_200") else 0,
             r["description"], r["advice"], r.get("version", 1)))
        if cur.rowcount:
            n += 1
    conn.commit()
    _SEED_DONE = True
    return n


def load_enabled_rules(conn) -> list[dict]:
    cur = conn.cursor()
    rows = cur.execute(
        "SELECT rule_key,name,tier,category,engine,patterns_json,match_fields,"
        "params_json,weight,severity_default,floor_on_200,description,advice"
        " FROM security_rules WHERE enabled=1 ORDER BY weight DESC").fetchall()
    cols = [c[0] for c in cur.description]
    rules = []
    for row in rows:
        d = dict(zip(cols, row))
        d["patterns"] = json.loads(d.pop("patterns_json") or "[]")
        d["match_fields"] = json.loads(d.pop("match_fields") or "[]")
        d["params"] = json.loads(d.pop("params_json") or "{}")
        rules.append(d)
    return rules


def decode_url(u: str) -> str:
    """规范化解码链：%XX 迭代解码（上限3次）+ '+'→空格。返回小写。"""
    if "%" not in u and "+" not in u:
        return u.lower()
    d = u
    for _ in range(3):
        nd = urllib.parse.unquote(d)
        if nd == d:
            break
        d = nd
    return d.replace("+", " ").lower()


class FeatureMatcher:
    """特征检测：每字段合并正则（一次匹配定位），命中后回查具体规则。"""

    def __init__(self, rules: list[dict]):
        self.rules = [r for r in rules if r["engine"] == "regex"]
        self.by_field: dict[str, list] = defaultdict(list)
        self.combined: dict[str, re.Pattern] = {}
        for r in self.rules:
            for field in r["match_fields"]:
                for pat in r["patterns"]:
                    try:
                        self.by_field[field].append((r, re.compile(pat, re.IGNORECASE)))
                    except re.error:
                        continue
        for field, pairs in self.by_field.items():
            alts = "|".join(f"(?:{p.pattern})" for _, p in pairs)
            try:
                self.combined[field] = re.compile(alts, re.IGNORECASE)
            except re.error:
                self.combined[field] = None

    def match_record(self, url_raw: str, ua: str, referer: str, method: str):
        """返回 [(rule, matched_text)]；url 同时检查原始与解码形态。"""
        hits = []
        seen_rules = set()
        url_raw_l = url_raw.lower()
        url_dec_l = decode_url(url_raw) if url_raw else ""
        ua_l = (ua or "").lower()
        ref_l = (referer or "").lower()
        method_l = (method or "").lower()
        candidates = {
            "url": [url_raw_l, url_dec_l],
            "ua": [ua_l],
            "referer": [ref_l],
            "method": [method_l],
            "url_raw_start": [url_raw_l[:8]],
        }
        for field, pair_list in self.by_field.items():
            creg = self.combined.get(field)
            if creg is None:
                continue
            matched_text = None
            for cand in candidates.get(field, []):
                if cand and creg.search(cand):
                    matched_text = cand
                    break
            if matched_text is None:
                continue
            for rule, pat in pair_list:
                if rule["rule_key"] in seen_rules:
                    continue
                if pat.search(matched_text):
                    seen_rules.add(rule["rule_key"])
                    hits.append((rule, matched_text))
        # 自定义引擎：静态资源 POST / 超长 URL
        for rule in self.rules:
            if rule["rule_key"] in seen_rules:
                continue
            eng = rule["engine"]
            if eng == "static_post" and (method or "").upper() == "POST" and url_raw:
                exts = rule["params"].get("exts", [])
                path = url_raw.split("?")[0].lower()
                if any(path.endswith(e) for e in exts):
                    seen_rules.add(rule["rule_key"])
                    hits.append((rule, path))
            elif eng == "url_anomaly" and url_raw and \
                    len(url_raw) >= rule["params"].get("min_len", 1500):
                seen_rules.add(rule["rule_key"])
                hits.append((rule, f"len={len(url_raw)}"))
        return hits


class BehaviorTracker:
    """行为检测：按 IP 维护时间窗状态，批末评估，窗口桶去重。"""

    LOGIN_HINT = ("login", "signin", "sign-in", "auth", "token", "session",
                  "sso", "oauth", "cas", "passwd", "password")

    def __init__(self, rules: list[dict], max_ips: int = 150000,
                 max_tracked_events: int = 2_000_000):
        self.rules = [r for r in rules if r["engine"] == "behavior"]
        self.max_ips = max_ips
        self.max_tracked = max_tracked_events
        # 每 IP 窗口队列设上界：超高流量源（如负载均衡健康检查）不会导致
        # 评估复杂度失控；超限时丢弃最旧记录，窗口内计数为估算值
        self.win: dict[int, deque] = defaultdict(lambda: deque(maxlen=5000))
        self.last_seen: dict[int, int] = {}
        self.emitted: dict[int, dict] = defaultdict(dict)  # ip_id -> {rule_key: bucket}
        self.login_urls: set = set()
        self.tracked = 0
        self.degraded = False

    def feed_batch(self, records: list[dict]) -> list[tuple]:
        """records 已按 ts 升序。返回本批评估产生的新命中。"""
        new_hits = []
        touched = set()
        for rec in records:
            ip_id = rec["ip_id"]
            if ip_id is None or rec["ts"] is None:
                continue
            url_id = rec["url_id"]
            self.win[ip_id].append(
                (rec["ts"], rec["status"], url_id, rec["method"], rec["ua_id"]))
            self.tracked += 1
            self.last_seen[ip_id] = rec["ts"]
            touched.add(ip_id)
            if url_id and rec["url"] and any(
                    k in rec["url"].lower() for k in self.LOGIN_HINT):
                self.login_urls.add(url_id)
        if not self.degraded:
            if self.tracked > self.max_tracked or len(self.win) > self.max_ips:
                self.degraded = True
                self.win.clear()
                self.last_seen.clear()
                self.emitted.clear()
        for ip_id in touched:
            if self.degraded:
                break
            for rule in self.rules:
                stats = self._eval(rule, ip_id)
                if stats is None:
                    continue
                newest = self.win[ip_id][-1][0]
                bucket = newest // (rule["params"]["window_sec"] * 1000)
                last_bucket = self.emitted[ip_id].get(rule["rule_key"])
                if last_bucket == bucket:
                    continue
                self.emitted[ip_id][rule["rule_key"]] = bucket
                new_hits.append((rule, ip_id, newest, stats))
        self._evict()
        return new_hits

    def _eval(self, rule, ip_id):
        w = rule["params"]
        kind, win_sec = w["kind"], w["window_sec"]
        dq = self.win.get(ip_id)
        if not dq:
            return None
        newest = dq[-1][0]
        cutoff = newest - win_sec * 1000
        ents = [e for e in dq if e[0] is not None and e[0] >= cutoff]
        n = len(ents)
        if not n:
            return None
        if kind == "scan_404":
            r4 = sum(1 for e in ents if e[1] and 400 <= e[1] < 500)
            distinct = len({e[2] for e in ents if e[2]})
            if n >= w["min_requests"] and r4 / n >= w["min_4xx_ratio"] \
                    and distinct >= w["min_distinct_url"]:
                return {"requests": n, "4xx": r4, "distinct_url": distinct}
        elif kind == "rate_high":
            if n >= w["min_requests"]:
                return {"requests": n}
        elif kind == "post_burst":
            posts = sum(1 for e in ents if (e[3] or "").upper() == "POST")
            if posts >= w["min_posts"]:
                return {"posts": posts, "requests": n}
        elif kind == "url_enum":
            distinct = len({e[2] for e in ents if e[2]})
            if distinct >= w["min_distinct_url"]:
                return {"distinct_url": distinct, "requests": n}
        elif kind == "login_focus":
            login = sum(1 for e in ents if e[2] in self.login_urls)
            r4 = sum(1 for e in ents if e[2] in self.login_urls
                     and e[1] and 400 <= e[1] < 500)
            if login >= w["min_requests"] and r4 / login >= w["min_4xx_ratio"]:
                return {"login_requests": login, "login_4xx": r4}
        elif kind == "ua_rotation":
            uas = {e[4] for e in ents if e[4]}
            if len(uas) >= w["min_distinct_ua"] and n >= w["min_requests"]:
                return {"distinct_ua": len(uas), "requests": n}
        elif kind == "err5xx":
            r5 = sum(1 for e in ents if e[1] and e[1] >= 500)
            if r5 >= w["min_5xx"]:
                return {"5xx": r5}
        return None

    def _evict(self):
        # 窗口过期清理 + 活跃 IP 上限降级
        max_win_ms = max((r["params"]["window_sec"] for r in self.rules), default=3600) * 1000
        now = max(self.last_seen.values()) if self.last_seen else 0
        stale = [ip for ip, ls in self.last_seen.items() if now - ls > max_win_ms]
        for ip in stale:
            self.win.pop(ip, None)
            self.last_seen.pop(ip, None)
            self.emitted.pop(ip, None)
        if len(self.win) > self.max_ips:
            ordered = sorted(self.last_seen.items(), key=lambda kv: kv[1])
            for ip, _ in ordered[: len(self.win) - self.max_ips]:
                self.win.pop(ip, None)
                self.last_seen.pop(ip, None)
                self.emitted.pop(ip, None)


def correlate(groups: dict, rules_by_key: dict, ip_texts: dict) -> tuple:
    """融合命中组 → 事件（security_events 行 + 证据行）。"""
    by_ip = defaultdict(list)
    for (rule_key, ip_id), g in groups.items():
        by_ip[ip_id].append((rule_key, g))
    incidents, hit_rows = [], []
    for ip_id, glist in by_ip.items():
        contributions = []
        categories = set()
        has_tier2 = False
        has_200 = False
        all_200 = True
        score = 0.0
        for rule_key, g in glist:
            rule = rules_by_key.get(rule_key)
            if rule is None:
                continue
            contribution = rule["weight"] * min(1 + math.log2(max(1, g["count"])), 3)
            score += contribution
            categories.add(rule["category"])
            if rule["tier"] == 2:
                has_tier2 = True
            g_200 = any(s in (200, 206) for _, _, _, s in g["samples"])
            if g_200:
                has_200 = True
            else:
                all_200 = False
            contributions.append({
                "rule_key": rule_key, "rule_name": rule["name"],
                "category": rule["category"], "tier": rule["tier"],
                "weight": rule["weight"], "count": g["count"],
                "contribution": round(contribution, 2),
                "first_ts": g["first_ts"], "last_ts": g["last_ts"],
                "stats": g.get("stats")})
        if not contributions:
            continue
        if len(categories) >= 2:
            score += 2
        if has_tier2:
            score += 2
        if has_200:
            score += 1
        contributions.sort(key=lambda c: -c["contribution"])
        dominant = contributions[0]
        if score >= 10:
            level = "high"
        elif score >= 5:
            level = "suspicious"
        elif score >= 2:
            level = "info"
        else:
            continue  # 低于报告阈值
        if any(rules_by_key.get(c["rule_key"], {}).get("floor_on_200") for c in contributions) \
                and has_200:
            level = "high"
        if level == "info" and all_200 and not has_tier2 and has_200:
            level = "undetermined"
        first_ts_list = [c["first_ts"] for c in contributions if c["first_ts"] is not None]
        last_ts_list = [c["last_ts"] for c in contributions if c["last_ts"] is not None]
        first_ts = min(first_ts_list) if first_ts_list else None
        last_ts = max(last_ts_list) if last_ts_list else None
        total_hits = sum(c["count"] for c in contributions)
        evidence = []
        for c in contributions[:GROUPS_PER_INCIDENT]:
            g = groups.get((c["rule_key"], ip_id), {})
            samples = [{"record_id": rid, "ts": ts, "url": u, "status": s}
                       for rid, ts, u, s in g.get("samples", [])[:EVIDENCE_PER_GROUP]]
            evidence.append({"rule_key": c["rule_key"], "rule_name": c["rule_name"],
                             "category": c["category"], "count": c["count"], "samples": samples})
        basis = {
            "score": round(score, 2),
            "contributions": contributions,
            "thresholds": {"high": 10, "suspicious": 5, "info": 2},
            "bonuses": {"multi_category": len(categories) >= 2,
                        "behavior_hit": has_tier2, "evidence_200": has_200},
            "note": "特征命中≠攻击成功；access 日志不含请求体/响应体，"
                    "定级反映检测到的攻击特征与行为强度，需结合业务核实"}
        related = {"categories": sorted(categories), "group_count": len(contributions)}
        rule = rules_by_key.get(dominant["rule_key"], {})
        hit_evidence_rows = []
        if level in ("high", "suspicious"):
            n = 0
            for c in contributions:
                g = groups.get((c["rule_key"], ip_id), {})
                per_group = 0
                for rid, ts, u, s in g.get("samples", []):
                    # 明细行只存引用（record_id）与状态码，URL/时间/行号回查 records，避免冗余
                    hit_evidence_rows.append(
                        (c["rule_key"], rid, ts,
                         json.dumps({"status": s}, ensure_ascii=False)))
                    n += 1
                    per_group += 1
                    if n >= HITS_PER_INCIDENT or per_group >= HITS_PER_GROUP:
                        break
                if n >= HITS_PER_INCIDENT:
                    break
        incidents.append({
            "ip_id": ip_id, "ip_text": ip_texts.get(ip_id),
            "rule_key": dominant["rule_key"], "event_type": dominant["category"],
            "severity": level, "first_ts": first_ts, "last_ts": last_ts,
            "hit_count": total_hits,
            "evidence_json": evidence, "basis_json": basis, "related_json": related,
            "advice": rule.get("advice", ""),
            "description": rule.get("description", ""),
            "hit_evidence_rows": hit_evidence_rows})
    return incidents


def run_security_analysis(cfg, writer, task_id: int, runtime=None,
                          pause=None, cancel=None) -> dict:
    """任务解析完成后的安全分析入口（特征 → 行为 → 关联 → 落库）。

    支持协作式暂停/取消：每批记录前检查事件，命中时直接返回
    ``{"aborted": "paused"|"cancelled", ...}``，不写入半成品事件；
    同时通过 runtime.set_security() 上报阶段与已处理行数。
    """
    conn = connect(cfg.db_path, readonly=True)
    conn.row_factory = __import__("sqlite3").Row
    try:
        rules = load_enabled_rules(conn)
        rules_by_key = {r["rule_key"]: r for r in rules}
        matcher = FeatureMatcher(rules)
        tracker = BehaviorTracker(rules)

        def abort_reason():
            if cancel is not None and cancel.is_set():
                return "cancelled"
            if pause is not None and pause.is_set():
                return "paused"
            return None

        def aborted(reason):
            return {"aborted": reason, "incident_count": 0,
                    "by_severity": {}, "by_type": {}, "hit_rows": 0,
                    "behavior_degraded": tracker.degraded}

        early = abort_reason()
        if early:
            return aborted(early)
        ip_texts = {}
        groups: dict = defaultdict(lambda: {"count": 0, "first_ts": None,
                                            "last_ts": None, "samples": [],
                                            "stats": None})

        def add_group(rule, ip_id, count, first_ts, last_ts, samples, stats=None):
            g = groups[(rule["rule_key"], ip_id)]
            g["count"] += count
            g["first_ts"] = first_ts if g["first_ts"] is None else min(g["first_ts"], first_ts)
            g["last_ts"] = last_ts if g["last_ts"] is None else max(g["last_ts"], last_ts)
            g["stats"] = stats or g["stats"]
            for s in samples:
                if len(g["samples"]) < SAMPLES_PER_GROUP:
                    g["samples"].append(s)

        # ---- 预加载字典映射（有界；超限时回退惰性查询）——消除逐批 JOIN 开销 ----
        def load_dict(name, cap=2_000_000):
            try:
                n = conn.execute(f"SELECT COUNT(*) FROM {name}").fetchone()[0]
                if n > cap:
                    return None
                return {i: v for i, v in conn.execute(f"SELECT id, value FROM {name}")}
            except Exception:
                return {}

        url_map = load_dict("dict_urls")
        ua_map = load_dict("dict_uas")
        ip_map = load_dict("dict_ips")
        ref_map = load_dict("dict_referers")

        # ---- 特征检测（按主键分批，字典查表解析） ----
        last_id = 0
        batch_sql = (
            "SELECT r.id, r.ts, r.ip_id, r.method, r.status, r.url_id, r.ua_id, r.referer_id"
            " FROM records r"
            " WHERE r.task_id=? AND r.id>? ORDER BY r.id LIMIT 5000")
        total_records = conn.execute(
            "SELECT COUNT(*) FROM records WHERE task_id=?", (task_id,)).fetchone()[0]
        processed = 0
        while True:
            rows = conn.execute(batch_sql, (task_id, last_id)).fetchall()
            if not rows:
                break
            reason = abort_reason()
            if reason:
                return aborted(reason)
            matched_records = []
            for row in rows:
                last_id = row["id"]
                if row["ip_id"] is None:
                    continue
                url_raw = url_map.get(row["url_id"]) if url_map is not None else None
                if url_raw is None and row["url_id"] is not None:
                    r2 = conn.execute("SELECT value FROM dict_urls WHERE id=?",
                                      (row["url_id"],)).fetchone()
                    url_raw = r2[0] if r2 else None
                ua = ua_map.get(row["ua_id"]) if ua_map is not None else None
                referer = ref_map.get(row["referer_id"]) if ref_map is not None else None
                ip_text = ip_map.get(row["ip_id"]) if ip_map is not None else None
                ip_texts.setdefault(row["ip_id"], ip_text)
                hits = matcher.match_record(url_raw or "", ua, referer,
                                            row["method"])
                if hits:
                    matched_records.append((row, url_raw or "", hits))
            for row, url_raw, hits in matched_records:
                for rule, mtext in hits:
                    samples = []
                    if rule["engine"] == "url_anomaly":
                        samples = [(row["id"], row["ts"],
                                    (url_raw or "")[:200], row["status"])]
                    elif row["ts"] is not None:
                        samples = [(row["id"], row["ts"],
                                    (url_raw or "")[:200], row["status"])]
                    add_group(rule, row["ip_id"], 1, row["ts"], row["ts"], samples)
            processed += len(rows)
            if runtime is not None:
                runtime.set_security("特征检测", processed, total_records, len(groups))

        # ---- 行为检测（按时间分批流式，字典查表解析） ----
        if tracker.rules and not tracker.degraded:
            cursor_ts, cursor_id = 0, 0
            processed = 0
            if runtime is not None:
                runtime.set_security("行为检测", 0, total_records, len(groups))
            beh_sql = (
                "SELECT r.id, r.ts, r.ip_id, r.method, r.status, r.url_id, r.ua_id"
                " FROM records r"
                " WHERE r.task_id=? AND (r.ts > ? OR (r.ts = ? AND r.id > ?))"
                " ORDER BY r.ts, r.id LIMIT 5000")
            while True:
                rows = conn.execute(beh_sql, (task_id, cursor_ts, cursor_ts,
                                              cursor_id)).fetchall()
                if not rows:
                    break
                reason = abort_reason()
                if reason:
                    return aborted(reason)
                recs = [dict(r) for r in rows]
                for rec in recs:
                    rec["url"] = url_map.get(rec["url_id"]) if url_map is not None else None
                cursor_ts = recs[-1]["ts"] or cursor_ts
                cursor_id = recs[-1]["id"]
                for rec in recs:
                    if rec["ip_id"] is not None:
                        ip_texts.setdefault(rec["ip_id"], None)
                for rule, ip_id, ts, stats in tracker.feed_batch(recs):
                    add_group(rule, ip_id, 1, ts, ts, [], stats)
                processed += len(rows)
                if runtime is not None:
                    runtime.set_security("行为检测", processed, total_records, len(groups))

        # ---- 关联定级 ----
        reason = abort_reason()
        if reason:
            return aborted(reason)
        incidents = correlate(dict(groups), rules_by_key, ip_texts)
        if runtime is not None:
            runtime.set_security("关联定级", total_records, total_records,
                                 len(incidents))
        reason = abort_reason()
        if reason:
            return aborted(reason)
    finally:
        conn.close()

    # ---- 落库（清旧写新，支持重跑；证据行随事件插入，event_id 直接关联） ----
    incidents = sorted(incidents, key=lambda x: -RANK.get(x["severity"], 0))

    def fn_write(conn, w):
        cur = conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            cur.execute("DELETE FROM security_event_hits WHERE task_id=?", (task_id,))
            cur.execute("DELETE FROM security_events WHERE task_id=?", (task_id,))
            by_sev = defaultdict(int)
            by_type = defaultdict(int)
            hit_total = 0
            for inc in incidents:
                cur.execute(
                    "INSERT INTO security_events(task_id,rule_key,event_type,severity,"
                    "ip_id,first_ts,last_ts,hit_count,evidence_json,basis_json,"
                    "related_json,status,created_at)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (task_id, inc["rule_key"], inc["event_type"], inc["severity"],
                     inc["ip_id"], inc["first_ts"], inc["last_ts"], inc["hit_count"],
                     json.dumps(inc["evidence_json"], ensure_ascii=False),
                     json.dumps({"basis": inc["basis_json"], "advice": inc["advice"],
                                 "description": inc["description"]},
                                ensure_ascii=False),
                     json.dumps(inc["related_json"], ensure_ascii=False),
                     "open", int(time.time() * 1000)))
                eid = cur.lastrowid
                by_sev[inc["severity"]] += 1
                by_type[inc["event_type"]] += 1
                for rule_key, rid, ts, ev in inc.get("hit_evidence_rows", []):
                    cur.execute(
                        "INSERT INTO security_event_hits(task_id,event_id,rule_key,"
                        "record_id,hit_ts,evidence_json) VALUES(?,?,?,?,?,?)",
                        (task_id, eid, rule_key, rid, ts, ev))
                    hit_total += 1
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        return {"incident_count": len(incidents),
                "by_severity": dict(by_sev), "by_type": dict(by_type),
                "hit_rows": hit_total, "behavior_degraded": tracker.degraded}

    summary = writer.submit(fn_write).result(300)
    return summary
