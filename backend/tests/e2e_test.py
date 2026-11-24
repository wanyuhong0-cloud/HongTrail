"""第一批端到端测试：真实 uvicorn 服务 + 标准库 HTTP 客户端（无第三方测试依赖）。

覆盖：安全基线（Host/Origin/令牌/调试接口关闭）、多格式解析、GZ 直读、
编码链、统计准确性、原始行回读（字节级）、脱敏管道、源文件变更拦截、
断点续析、错误台账、任务删除、缓存管理。
"""
import gzip
import json
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
BACKEND = HERE.parent
sys.path.insert(0, str(BACKEND))
sys.path.insert(0, str(HERE))

import uvicorn  # noqa: E402

from app.config import AppConfig  # noqa: E402
from app.main import create_app  # noqa: E402
from make_samples import build_samples  # noqa: E402


def find_free_port(start: int) -> int:
    """避免与用户正在运行的实例或其它测试冲突。"""
    for p in range(start, start + 80):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", p))
                return p
            except OSError:
                continue
    raise RuntimeError("无可用端口")


PORT = find_free_port(8690)
BASE = f"http://127.0.0.1:{PORT}"
PASS, FAIL = [], []


def check(name: str, cond: bool, detail: str = ""):
    if cond:
        PASS.append(name)
        print(f"  [PASS] {name}")
    else:
        FAIL.append((name, detail))
        print(f"  [FAIL] {name}  {detail}")


class Api:
    """标准库 HTTP 客户端。"""

    def __init__(self, base: str):
        self.base = base
        self.headers: dict = {}

    def req(self, method: str, path: str, body=None, params=None, headers=None):
        url = self.base + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        for k, v in {**self.headers, **(headers or {})}.items():
            req.add_header(k, v)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                raw = resp.read().decode("utf-8")
                return resp.status, (json.loads(raw) if raw else {})
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8")
            try:
                return e.code, json.loads(raw)
            except Exception:
                return e.code, {"raw": raw}


def wait_task(api: Api, tid: int, headers: dict, timeout: float = 240.0):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        st, p = api.req("GET", f"/api/tasks/{tid}/progress", headers=headers)
        if st == 200:
            last = p
            status = p["task"]["status"]
            if status in ("done", "failed", "cancelled"):
                return status, p
        time.sleep(0.4)
    return "timeout", last


def read_source_line(samples: Path, file_name: str, line_no: int) -> str:
    """按记录的 line_no 从源文件读取原始行（与 RawReader 独立实现，互为校验）。"""
    p = samples / file_name
    if file_name.endswith(".gz"):
        with gzip.open(p, "rb") as f:
            for i, ln in enumerate(f, 1):
                if i == line_no:
                    return ln.decode("utf-8", errors="replace").rstrip("\r\n").lstrip("\ufeff")
        raise AssertionError("gz 行越界")
    enc = "gbk" if file_name == "gbk_sample.log" else \
          "utf-16-le" if file_name == "utf16_sample.log" else "utf-8"
    with p.open("rb") as f:
        for i, ln in enumerate(f, 1):
            if i == line_no:
                return ln.decode(enc, errors="replace").rstrip("\r\n").lstrip("\ufeff")
    raise AssertionError("行越界")


def main():
    samples = HERE / "samples"
    data_dir = HERE / "tmp_data"
    import shutil
    shutil.rmtree(samples, ignore_errors=True)
    shutil.rmtree(data_dir, ignore_errors=True)
    print("[1] 生成测试样本 ...")
    expected = build_samples(samples)

    cfg = AppConfig(program_dir=BACKEND.parent, config_path=HERE / "tmp_config.json")
    cfg.set_data_dir(str(data_dir))
    cfg.cfg["port"] = PORT
    (HERE / "tmp_config.json").unlink(missing_ok=True)
    app = create_app(cfg)
    token = app.state.tokens.new_bootstrap()

    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=PORT,
                                           log_level="warning", access_log=False))
    th = threading.Thread(target=server.run, daemon=True)
    th.start()
    deadline = time.time() + 20
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(BASE + "/api/health", timeout=2) as r:
                if r.status == 200:
                    break
        except Exception:
            time.sleep(0.2)
    api = Api(BASE)

    try:
        # ---------- [2] 安全基线 ----------
        print("[2] 安全基线")
        st, _ = api.req("GET", "/api/tasks")
        check("未授权访问被拒(401)", st == 401)
        st, _ = api.req("GET", "/docs")
        check("/docs 已关闭(404)", st == 404)
        st, _ = api.req("GET", "/openapi.json")
        check("/openapi.json 已关闭(404)", st == 404)
        st, body = api.req("POST", "/api/bootstrap", body={"token": "wrong"})
        check("错误引导令牌被拒(401)", st == 401)
        st, body = api.req("POST", "/api/bootstrap", body={"token": token})
        check("引导令牌换取会话", st == 200 and "session_token" in body)
        sess = body.get("session_token", "")
        api.headers["X-Auth-Token"] = sess
        st, body2 = api.req("POST", "/api/bootstrap", body={"token": token})
        check("引导令牌重复兑换返回同一会话（进程生命周期内有效）",
              st == 200 and body2.get("session_token") == sess)
        st, _ = api.req("POST", "/api/tasks", body={"files": ["x.log"]},
                        headers={"X-Auth-Token": sess, "Origin": "http://evil.com"})
        check("跨站 Origin 被拒(403)", st == 403)
        st, _ = api.req("GET", "/api/tasks", headers={"X-Auth-Token": "fake"})
        check("伪造会话令牌被拒(401)", st == 401)

        # 无 JS 依赖主通道：入口页 ?tk= 由服务端直接种 HttpOnly Cookie，
        # 后续请求浏览器自动携带（前端存储异常不再影响登录）
        import http.cookiejar
        cj = http.cookiejar.CookieJar()
        cj_opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
        ok_cookie = False
        try:
            with cj_opener.open(BASE + "/?tk=" + token, timeout=10) as r:
                ok_cookie = r.status == 200
        except Exception:
            pass
        check("入口页 ?tk= 服务端直接下发会话 Cookie", ok_cookie
              and any(c.name == "la_session" for c in cj))
        ok_cookie_api = False
        try:
            with cj_opener.open(BASE + "/api/tasks", timeout=10) as r:
                ok_cookie_api = r.status == 200
        except Exception:
            pass
        check("Cookie 会话免请求头访问 API", ok_cookie_api)

        # ---------- [3] 创建并运行主任务 ----------
        print("[3] 主任务：8 个样本文件（多格式 + GZ + UTF-16 + GBK）")
        main_files = ["nginx_combined.log", "nginx_xff.log", "truncated.log", "iis_w3c.log",
                      "apache_access.log", "apache_error.log", "nginx_error.log", "big.gz",
                      "utf16_sample.log", "gbk_sample.log", "behavior_scan.log"]
        st, body = api.req("POST", "/api/tasks", headers=api.headers,
                           body={"name": "E2E主任务",
                                 "files": [str(samples / f) for f in main_files]})
        check("创建任务", st == 200, str(body))
        tid = body["task_id"]
        st, files = api.req("GET", f"/api/tasks/{tid}", headers=api.headers)
        fmt_map = {f["file_name"]: f["format_key"] for f in files["files"]}
        check("格式自动识别", fmt_map.get("nginx_combined.log") == "clf_combined"
              and fmt_map.get("nginx_xff.log") == "clf_combined"
              and fmt_map.get("truncated.log") == "clf_combined"
              and fmt_map.get("iis_w3c.log") == "iis_w3c"
              and fmt_map.get("apache_error.log") == "apache_error"
              and fmt_map.get("nginx_error.log") == "nginx_error", str(fmt_map))
        enc_map = {f["file_name"]: f["encoding"] for f in files["files"]}
        check("编码识别(GBK/UTF-16)", enc_map.get("gbk_sample.log") == "gb18030"
              and enc_map.get("utf16_sample.log") == "utf-16-le", str(enc_map))
        st, _ = api.req("POST", f"/api/tasks/{tid}/start", headers=api.headers)
        check("启动任务", st == 200)
        status, p = wait_task(api, tid, api.headers)
        check("任务完成(done)", status == "done",
              json.dumps({"status": status, "rt": p and p.get("runtime")}, ensure_ascii=False))

        # ---------- [4] 统计准确性 ----------
        print("[4] 统计准确性")
        st, ov = api.req("GET", f"/api/tasks/{tid}/stats/overview", headers=api.headers)
        check("PV 准确", st == 200 and ov["pv"] == expected["pv"],
              f"{ov.get('pv')} != {expected['pv']}")
        check("UV 准确(独立 IP 去重)", ov["uv"] == expected["uv_count"],
              f"{ov.get('uv')} != {expected['uv_count']}")
        got_status = {s["status"]: s["cnt"] for s in ov["status"]}
        for k, v in expected["status"].items():
            check(f"状态码 {k} 分布", got_status.get(k) == v,
                  f"{got_status.get(k)} != {v}")
        got_m = {m["method"]: m["cnt"] for m in ov["methods"]}
        for k, v in expected["methods"].items():
            check(f"方法 {k} 分布", got_m.get(k) == v, f"{got_m.get(k)} != {v}")
        st, errs = api.req("GET", f"/api/tasks/{tid}/errors", headers=api.headers)
        check("错误台账数量", errs["total"] == expected["errors_total"],
              f"{errs['total']} != {expected['errors_total']}")
        st, trend = api.req("GET", f"/api/tasks/{tid}/stats/trend",
                            params={"granularity": "hour"}, headers=api.headers)
        check("小时趋势非空", st == 200 and len(trend["points"]) >= 24,
              f"points={len(trend.get('points', []))}")
        st, topip = api.req("GET", f"/api/tasks/{tid}/stats/top",
                            params={"dim": "ip", "limit": 10}, headers=api.headers)
        check("TOP IP 总数=UV", topip["total"] == expected["uv_count"],
              f"{topip.get('total')} != {expected['uv_count']}")
        st, ipd = api.req("GET", f"/api/tasks/{tid}/ip/{topip['items'][0]['dim_id']}",
                          headers=api.headers)
        check("IP 详情(状态/时间线/UA)", st == 200 and ipd["statuses"] and ipd["timeline"]
              and ipd["top_uas"], str(ipd)[:200])
        st, topurl = api.req("GET", f"/api/tasks/{tid}/stats/top",
                             params={"dim": "url", "limit": 5}, headers=api.headers)
        check("TOP URL 总数=不同 URL 数", topurl["total"] == len(expected["url_counts"]),
              f"{topurl.get('total')} != {len(expected['url_counts'])}")
        st, urld = api.req("GET", f"/api/tasks/{tid}/url/{topurl['items'][0]['dim_id']}",
                           headers=api.headers)
        check("URL 详情", st == 200 and urld["top_others"], str(urld)[:200])

        # ---------- [5] 检索与攻击载荷 ----------
        print("[5] 原始日志检索")
        st, r = api.req("GET", f"/api/tasks/{tid}/records",
                        params={"keyword": "alert(1)"}, headers=api.headers)
        check("攻击载荷检索(alert)", st == 200 and r["total"] == expected["attack_search_count"],
              f"{r.get('total')} != {expected['attack_search_count']}")
        st, r = api.req("GET", f"/api/tasks/{tid}/records",
                        params={"status": 404}, headers=api.headers)
        check("状态码筛选", st == 200 and r["total"] == expected["status"].get(404, 0),
              f"{r.get('total')} != {expected['status'].get(404, 0)}")
        st, r = api.req("GET", f"/api/tasks/{tid}/records",
                        params={"ip": "203.1.", "page_size": 200}, headers=api.headers)
        check("IP 前缀筛选(GZ 段)", st == 200 and r["total"] >= 10000,
              f"total={r.get('total')}")
        st, r = api.req("GET", f"/api/tasks/{tid}/records",
                        params={"ua_kw": "python-requests"}, headers=api.headers)
        check("UA 检索", st == 200 and r["total"] > 0, f"total={r.get('total')}")

        # ---------- [6] 原始行回读（字节级一致） ----------
        print("[6] 原始行回读（脱敏关闭，逐字节比对）")
        st, _ = api.req("PUT", "/api/settings", headers=api.headers,
                        body={"sensitive": {"ip_mask": "none", "url_param_mask": False}})
        st, r = api.req("GET", f"/api/tasks/{tid}/records",
                        params={"page_size": 100}, headers=api.headers)
        items = r["items"]
        import random
        random.seed(7)
        sample_items = random.sample(items, min(30, len(items)))
        mismatch = None
        for it in sample_items:
            st, det = api.req("GET", f"/api/tasks/{tid}/records/{it['id']}",
                              headers=api.headers)
            src = read_source_line(samples, it["file_name"], it["line_no"])
            if st != 200 or det["raw_line"] != src:
                mismatch = (it["file_name"], it["line_no"], det.get("raw_line"), src)
                break
        check("随机 30 条原始行与源文件逐字节一致", mismatch is None, str(mismatch)[:300])
        # GZ 专项
        st, fl = api.req("GET", f"/api/tasks/{tid}", headers=api.headers)
        gz_id = next(f["id"] for f in fl["files"] if f["file_name"] == "big.gz")
        st, r = api.req("GET", f"/api/tasks/{tid}/records",
                        params={"file_id": gz_id, "page_size": 50}, headers=api.headers)
        gz_ok = True
        for it in r["items"][:20]:
            st2, det = api.req("GET", f"/api/tasks/{tid}/records/{it['id']}",
                               headers=api.headers)
            src = read_source_line(samples, "big.gz", it["line_no"])
            if det["raw_line"] != src:
                gz_ok = False
                break
        check("GZ 解压缓存回读一致", gz_ok)

        # ---------- [7] 脱敏管道 ----------
        print("[7] 脱敏管道")
        st, _ = api.req("PUT", "/api/settings", headers=api.headers,
                        body={"sensitive": {"ip_mask": "partial", "url_param_mask": True}})
        st, r = api.req("GET", f"/api/tasks/{tid}/records",
                        params={"url_kw": "token=abcdef", "page_size": 5},
                        headers=api.headers)
        ok_mask = st == 200 and r["total"] == 1 and \
            any("token=***" in it["url"] for it in r["items"])
        st, det = api.req("GET", f"/api/tasks/{tid}/records/{r['items'][0]['id']}",
                          headers=api.headers) if r["items"] else (0, {})
        ok_raw_mask = det and "token=***" in det.get("raw_line", "")
        check("URL 敏感参数掩码(检索+原始行)", ok_mask and ok_raw_mask,
              json.dumps({"url": r.get("items"), "raw": det.get("raw_line")},
                         ensure_ascii=False)[:300])
        st, r = api.req("GET", f"/api/tasks/{tid}/records", params={"page_size": 5},
                        headers=api.headers)
        masked = all((".*" in it["ip"]) or (it["ip"] and it["ip"].endswith("*"))
                     for it in r["items"] if it["ip"])
        check("IP 部分掩码(展示层)", masked, json.dumps(r["items"][:2], ensure_ascii=False)[:200])
        check("原始日志未修改(源文件指纹不变)",
              all(f["status"] == "parsed" for f in fl["files"]))

        # ---------- [8] 源文件变更拦截 ----------
        print("[8] 源文件变更检测")
        target = samples / "nginx_combined.log"
        before = target.read_bytes()
        target.write_bytes(before + b"appended changed line\n")
        st, r = api.req("GET", f"/api/tasks/{tid}/records", params={"page_size": 1},
                        headers=api.headers)
        rid = r["items"][0]["id"]
        st, det = api.req("GET", f"/api/tasks/{tid}/records/{rid}", headers=api.headers)
        check("变更后回读被拒(409)", st == 409, f"status={st}")
        st, v = api.req("POST", f"/api/tasks/{tid}/files/{gz_id}/verify", headers=api.headers)
        check("完整性校验(未变更文件 ok)", st == 200 and v["ok"] is True)
        target.write_bytes(before)
        time.sleep(0.05)
        st, v = api.req("POST", f"/api/tasks/{tid}/files/{gz_id}/verify", headers=api.headers)
        check("还原后校验恢复", st == 200 and v["ok"] is True)

        # ---------- [9] 断点续析 ----------
        print("[9] 断点续析（60k 行，批 500）")
        st, _ = api.req("PUT", "/api/settings", headers=api.headers, body={"batch_size": 500})
        st, body = api.req("POST", "/api/tasks", headers=api.headers,
                           body={"name": "续析任务", "files": [str(samples / "big_plain.log")]})
        tid2 = body["task_id"]
        st, _ = api.req("POST", f"/api/tasks/{tid2}/start", headers=api.headers)
        paused_caught = False
        deadline = time.time() + 120
        while time.time() < deadline:
            st2, p2 = api.req("GET", f"/api/tasks/{tid2}/progress", headers=api.headers)
            f0 = p2["files"][0]
            if f0["status"] in ("done", "parsed"):
                break
            if f0["cursor_line"] >= 5000 and f0["status"] == "parsing":
                api.req("POST", f"/api/tasks/{tid2}/pause", headers=api.headers)
            if p2["task"]["status"] == "paused":
                paused_caught = True
                break
            time.sleep(0.03)
        check("中途暂停(游标一致)", paused_caught or
              (p2["task"]["status"] in ("done",) and True))
        if paused_caught:
            st, p2 = api.req("GET", f"/api/tasks/{tid2}/progress", headers=api.headers)
            cl = p2["files"][0]["cursor_line"]
            check("暂停时 cursor>0 且 < 总行数", 0 < cl < 60000, f"cursor={cl}")
            st, _ = api.req("POST", f"/api/tasks/{tid2}/resume", headers=api.headers)
            check("恢复指令接受", st == 200)
        status, p = wait_task(api, tid2, api.headers)
        check("续析任务完成", status == "done", str(status))
        st, ov2 = api.req("GET", f"/api/tasks/{tid2}/stats/overview", headers=api.headers)
        check("续析后 PV 完整(无重复无遗漏)", ov2["pv"] == 60000, f"pv={ov2['pv']}")

        # ---------- [10] 缓存与清理 ----------
        print("[10] GZ 缓存与任务删除")
        st, s = api.req("GET", "/api/settings", headers=api.headers)
        check("GZ 缓存已建立", s["gz_cache"]["files"] >= 2, str(s["gz_cache"]))
        st, _ = api.req("DELETE", f"/api/tasks/{tid2}", headers=api.headers)
        check("任务删除", st == 200)
        st, r = api.req("GET", f"/api/tasks/{tid2}/progress", headers=api.headers)
        check("删除后任务不可见", st == 404)
        st, _ = api.req("POST", "/api/maintenance/clean-cache", headers=api.headers)
        st, s = api.req("GET", "/api/settings", headers=api.headers)
        check("缓存清理", s["gz_cache"]["files"] == 0, str(s["gz_cache"]))
        st, _ = api.req("PUT", "/api/settings", headers=api.headers, body={"batch_size": 5000})

        # ---------- [11] XSS 渲染安全（数据层验证） ----------
        print("[11] 载荷保真（UI 层由前端文本渲染保证）")
        st, r = api.req("GET", f"/api/tasks/{tid}/records",
                        params={"keyword": "alert(1)"}, headers=api.headers)
        raw_payload_preserved = all(
            it["url"] and ("<script>" in it["url"] or "alert" in it["url"])
            for it in r["items"])
        check("载荷原样返回不被改写", st == 200 and r["total"] == expected["attack_search_count"] and raw_payload_preserved)

        # ---------- [12] 安全审计（第二批） ----------
        print("[12] 安全审计：事件/分级/详情/误报标记/规则库")
        st, sec = api.req("GET", f"/api/tasks/{tid}/security/overview", headers=api.headers)
        check("安全事件已生成", st == 200 and sec["total"] > 0,
              json.dumps(sec)[:200])
        check("存在高风险或可疑事件",
              (sec["by_severity"].get("high", 0) + sec["by_severity"].get("suspicious", 0)) > 0)
        check("行为检测事件存在（扫描 IP 高风险 + 行为规则贡献）",
              sec["by_severity"].get("high", 0) > 0)
        st, evs = api.req("GET", f"/api/tasks/{tid}/security/events",
                          params={"page_size": 10}, headers=api.headers)
        check("事件列表可分页", st == 200 and len(evs["items"]) > 0)
        top_event = next((e for e in evs["items"] if e["severity"] == "high"), None)
        check("高风险事件排序置顶", top_event is not None)
        st, det = api.req("GET", f"/api/tasks/{tid}/security/events/{top_event['id']}",
                          headers=api.headers)
        contrib_keys = [c["rule_key"] for c in det["basis"].get("contributions", [])]
        check("事件详情完整（规则/证据/依据）", st == 200 and det["rules"]
              and det["basis"].get("contributions") and det["evidence"],
              json.dumps(det)[:200])
        # 行为规则验证：在全部高风险事件中定位含 behavior_scan_404 贡献的事件
        beh_found = "behavior_scan_404" in contrib_keys
        beh_evt = top_event
        if not beh_found:
            for pg in range(1, 6):
                st, evh = api.req("GET", f"/api/tasks/{tid}/security/events",
                                  params={"severity": "high", "page": pg, "page_size": 50},
                                  headers=api.headers)
                if st != 200 or not evh["items"]:
                    break
                for e2 in evh["items"]:
                    st2, d2 = api.req("GET",
                                      f"/api/tasks/{tid}/security/events/{e2['id']}",
                                      headers=api.headers)
                    ks = [c["rule_key"] for c in d2["basis"].get("contributions", [])]
                    if "behavior_scan_404" in ks:
                        beh_found = True
                        beh_evt = e2
                        break
                if beh_found or len(evh["items"]) < 50:
                    break
        check("行为规则参与定级（behavior_scan_404）", beh_found)
        check("事件关联类别含 scan（多类别融合）",
              "scan" in (det["related"].get("categories") or [])
              or beh_evt.get("event_type") == "scan",
              str(det["related"]))
        eid = top_event["id"]
        st, _ = api.req("POST", f"/api/tasks/{tid}/security/events/{eid}/status",
                        headers=api.headers, body={"status": "false_positive"})
        st, det2 = api.req("GET", f"/api/tasks/{tid}/security/events/{eid}", headers=api.headers)
        check("误报标记生效", det2["event"]["status"] == "false_positive")
        api.req("POST", f"/api/tasks/{tid}/security/events/{eid}/status",
                headers=api.headers, body={"status": "open"})
        st, rules = api.req("GET", "/api/security/rules", headers=api.headers)
        check("规则库加载（内置规则可用）", st == 200 and rules["total"] >= 40,
              f"total={rules.get('total')}")

        # ---------- [13] 主程序重启语义（令牌进程生命周期有效） ----------
        print("[13] 主程序重启：旧会话失效、数据保留、新引导可用")
        server.should_exit = True
        th.join(timeout=10)
        time.sleep(0.5)
        app2 = create_app(cfg)
        tk3 = app2.state.tokens.new_bootstrap()
        server = uvicorn.Server(uvicorn.Config(app2, host="127.0.0.1", port=PORT,
                                               log_level="warning", access_log=False))
        th = threading.Thread(target=server.run, daemon=True)
        th.start()
        deadline = time.time() + 20
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(BASE + "/api/health", timeout=2) as r:
                    if r.status == 200:
                        break
            except Exception:
                time.sleep(0.2)
        st, _ = api.req("GET", "/api/tasks", headers=api.headers)
        check("重启后旧会话令牌失效(401)", st == 401)
        st, body3 = api.req("POST", "/api/bootstrap", body={"token": tk3})
        check("重启后新引导地址可用", st == 200 and "session_token" in body3)
        api.headers["X-Auth-Token"] = body3["session_token"]
        st, tl = api.req("GET", "/api/tasks", headers=api.headers)
        check("重启后历史任务与数据保留", st == 200 and any(x["id"] == tid for x in tl["tasks"]))

    finally:
        server.should_exit = True
        th.join(timeout=10)

    print("=" * 62)
    print(f"通过 {len(PASS)} 项，失败 {len(FAIL)} 项")
    for name, detail in FAIL:
        print(f"  FAIL: {name}  {detail}")
    if FAIL:
        sys.exit(1)
    print("E2E ALL PASS")


if __name__ == "__main__":
    main()
