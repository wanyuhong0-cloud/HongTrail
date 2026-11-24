"""报告端到端验证（UI 升级版）：类型/模块/状态生命周期/离线性/转义/渲染。"""
import json
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.stdout.reconfigure(encoding="utf-8")

import uvicorn  # noqa: E402

from app.config import AppConfig  # noqa: E402
from app.main import create_app  # noqa: E402

CHROME = Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe")


def find_free_port(start: int) -> int:
    for p in range(start, start + 50):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", p))
                return p
            except OSError:
                continue
    raise RuntimeError("无可用端口")


PORT = find_free_port(8741)
BASE = f"http://127.0.0.1:{PORT}"

data_dir = HERE / "tmp_rep_data"
shutil.rmtree(data_dir, ignore_errors=True)
cfg = AppConfig(program_dir=HERE.parent.parent, config_path=HERE / "tmp_rep_config.json")
cfg.set_data_dir(str(data_dir))
cfg.cfg["port"] = PORT
cfg.ensure_dirs()
(HERE / "tmp_rep_config.json").unlink(missing_ok=True)
app = create_app(cfg)

token = app.state.tokens.new_bootstrap()
server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=PORT,
                                       log_level="warning", access_log=False))
threading.Thread(target=server.run, daemon=True).start()
time.sleep(2)

sess = None


def call(method, path, body=None, expect=None):
    url = BASE + ("/api" + path if not path.startswith("/api") else path)
    rq = urllib.request.Request(
        url, data=json.dumps(body).encode() if body else None, method=method,
        headers={"X-Auth-Token": sess or "", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(rq, timeout=180) as r:
            return r.status, (json.loads(r.read().decode() or "{}")
                              if "json" in r.headers.get("content-type", "") else {})
    except urllib.error.HTTPError as e:
        body = e.read().decode()
        try:
            return e.code, json.loads(body)
        except Exception:
            return e.code, {"raw": body[:200]}


rq = urllib.request.Request(
    BASE + "/api/bootstrap", data=json.dumps({"token": token}).encode(),
    headers={"Content-Type": "application/json"}, method="POST")
with urllib.request.urlopen(rq, timeout=5) as r:
    sess = json.loads(r.read())["session_token"]

# ---------- 准备任务（含攻击载荷样本） ----------
st, r = call("POST", "/tasks", {"name": "报告UI验证任务", "files": [
    str(HERE / "samples" / "nginx_combined.log"),
    str(HERE / "samples" / "behavior_scan.log")]})
tid = r["task_id"]
call("POST", f"/tasks/{tid}/start")
deadline = time.time() + 180
while time.time() < deadline:
    st, p = call("GET", f"/tasks/{tid}/progress")
    if p["task"]["status"] in ("done", "failed"):
        break
    time.sleep(1)
assert p["task"]["status"] == "done", json.dumps(p)[:300]

PASS, FAIL = [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(("  [PASS] " if cond else "  [FAIL] ") + name + ("" if cond else f"  {detail}"))


def read_report(rid):
    st, r = call("GET", f"/tasks/{tid}/reports/{rid}/download")
    if st != 200:
        return st, None
    # download 返回 HTML；用 urllib 直取文本
    url = BASE + f"/api/tasks/{tid}/reports/{rid}/download"
    rq = urllib.request.Request(url, headers={"X-Auth-Token": sess})
    with urllib.request.urlopen(rq, timeout=30) as resp:
        return resp.status, resp.read().decode("utf-8")


def data_of(html_text):
    return json.loads(html_text.split('id="report-data">', 1)[1].split("</script>", 1)[0])


print("[1] 综合报告（full）生成与结构检查")
st, r = call("POST", f"/tasks/{tid}/report",
             {"report_name": "全量报告", "project_name": "验证项目"})
check("生成成功", st == 200, str(r)[:200])
rid_full = r["report_id"]
st, html_text = read_report(rid_full)
check("下载可读", st == 200 and html_text is not None)
d = data_of(html_text)
check("包含全部模块", len(d["sections"]) == 15, str(len(d["sections"])))
check("目录分组完整", set(d["groups"]) == {"概览", "访问分析", "安全审计", "结论与附录"})
check("关键结论非空", bool(d["findings"]))
check("无外部资源引用", not re.findall(r'(?:src|href)="https?://[^"]+"', html_text))
check("hash-CSP", "sha256-" in html_text)
check("载荷已转义", "<\\/script>" in html_text and "</script>alert" not in
      html_text.split('id="report-data"')[1].split("</script>")[0])
check("CSS 正常", "{{" not in html_text and ":root {" in html_text)
check("侧栏目录容器存在", 'id="toc"' in html_text)
check("模块折叠按钮存在", "mod-toggle" in html_text)
check("TOP 列表默认精简(initial)", "展开更多" in html_text)
check("仪表盘指标完整", all(k in d["d"].get("overview", {}) for k in
      ("traffic_bytes", "classes", "code404", "methods", "security", "parse")))
check("状态分类含占比", "s2xx_pct" in d["d"]["overview"]["classes"])
cross = d["d"].get("cross", {}).get("groups", [])
check("交叉分析已生成", len(cross) >= 4, str([g.get("key") for g in cross]))
check("交叉分析含状态码×方法且行非空",
      any(g.get("key") == "status_method" and g.get("rows") for g in cross))
check("交叉分析行结构完整", all({"l1", "l2", "c"} <= set(r) for g in cross for r in g["rows"][:3]))
check("关键结论包含自动提炼项", len(d["findings"]) >= 4, str(len(d["findings"])))

print("[2] 其余三种报告类型与模块子集")
expected = {
    "security": {"overview", "sec_overview", "sec_sources", "sec_details",
                 "sec_evidence", "cross", "risk_summary", "parse_quality"},
    "traffic": {"overview", "trend", "status", "methods", "top_ip", "top_url",
                "top_ua", "top_referer", "cross", "parse_quality"},
    "attack": {"overview", "sec_overview", "sec_sources", "sec_details",
               "sec_evidence", "cross", "risk_summary"},
}
for rtype, mods in expected.items():
    st, r = call("POST", f"/tasks/{tid}/report",
                 {"report_name": f"{rtype}报告", "report_type": rtype})
    ok = st == 200
    if ok:
        _, ht = read_report(r["report_id"])
        dd = data_of(ht)
        got = {s["id"] for s in dd["sections"]}
        ok = got == mods
    check(f"{rtype} 类型模块集正确", ok, str(got) if st == 200 else str(r)[:150])

st, r = call("POST", f"/tasks/{tid}/report",
             {"report_name": "自定义子集", "report_type": "full",
              "modules": ["overview", "top_ip", "risk_summary"]})
check("自定义模块子集生效", st == 200)
if st == 200:
    _, ht = read_report(r["report_id"])
    dd = data_of(ht)
    check("子集仅含所选模块",
          {s["id"] for s in dd["sections"]} == {"overview", "top_ip", "risk_summary"},
          str([s["id"] for s in dd["sections"]]))

print("[3] 报告状态生命周期")
st, r = call("POST", f"/tasks/{tid}/report", {"report_name": "待删除报告"})
rid_del = r["report_id"]
st, _ = call("DELETE", f"/tasks/{tid}/reports/{rid_del}")
check("软删除成功", st == 200)
st, body = call("GET", f"/tasks/{tid}/reports")
row = next((x for x in body["reports"] if x["id"] == rid_del), None)
check("记录保留且状态为 deleted", row is not None and row["status"] == "deleted", str(row))
st, body = call("GET", f"/tasks/{tid}/reports/{rid_del}/download")
check("已删除报告拒绝打开(410)", st == 410, str(st))

print("[3.5] 安全事件命中明细追溯")
st, evs = call("GET", f"/tasks/{tid}/security/events?page_size=5&severity=high")
check("存在高风险事件", st == 200 and evs["items"])
if st == 200 and evs["items"]:
    eid = evs["items"][0]["id"]
    st, hits = call("GET", f"/tasks/{tid}/security/events/{eid}/hits?page_size=20")
    items = hits.get("items") or []
    check("命中明细非空", st == 200 and hits.get("total", 0) > 0, str(hits)[:160])
    check("明细含原始记录引用", any(h.get("record_id") for h in items))
    check("明细含 URL 与行号", any(h.get("url") and h.get("line_no") for h in items))
    check("明细含命中时间", any(h.get("hit_ts") for h in items))

print("[4] 无头 Chrome 真实渲染")
if CHROME.exists():
    # 重新生成一份全量报告作为渲染目标（避免选中子集报告）
    st, r_dom = call("POST", f"/tasks/{tid}/report",
                     {"report_name": "DOM验证报告", "report_type": "full"})
    assert st == 200, str(r_dom)[:200]
    target = cfg.reports_dir / r_dom["file"]
    out = subprocess.run(
        [str(CHROME), "--headless=new", "--disable-gpu", "--no-sandbox",
         "--virtual-time-budget=10000", "--dump-dom", f"file:///{target.as_posix()}"],
        capture_output=True, timeout=120)
    dom = out.stdout.decode("utf-8", "replace")
    check("DOM 已渲染(标题填充)", '<h1 id="r-title">' in dom and
          re.search(r'<h1 id="r-title">[^<]+</h1>', dom) is not None)
    check("目录项已生成", len(re.findall(r'class="toc-i', dom)) >= 10,
          str(len(re.findall(r'class="toc-i', dom))))
    check("模块区块已生成", len(re.findall(r'class="mod"', dom)) == 15,
          str(len(re.findall(r'class="mod"', dom))))
    check("表格已渲染", len(re.findall(r"<table", dom)) >= 5,
          str(len(re.findall(r"<table", dom))))
    check("图表 canvas 已渲染", len(re.findall(r"<canvas", dom)) >= 2,
          str(len(re.findall(r"<canvas", dom))))
    check("展开更多按钮存在", "展开更多" in dom)
else:
    print("  [SKIP] 未找到 Chrome，跳过渲染检查")

server.should_exit = True
time.sleep(0.5)
print("=" * 60)
print(f"通过 {len(PASS)} 项，失败 {len(FAIL)} 项")
for f in FAIL:
    print("  FAIL:", f)
shutil.rmtree(data_dir, ignore_errors=True)
print("REPORT TEST " + ("PASS" if not FAIL else "FAIL"))
sys.exit(0 if not FAIL else 1)
