"""阶段4验证：报告交互（搜索/排序/分页/展开）、XSS、打印、口径一致与性能上限。"""
import json
import re
import shutil
import socket
import sqlite3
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
    raise RuntimeError("no free port")


PORT = find_free_port(8761)
BASE = f"http://127.0.0.1:{PORT}"

data_dir = HERE / "tmp_s4_data"
shutil.rmtree(data_dir, ignore_errors=True)
cfg = AppConfig(program_dir=HERE.parent.parent, config_path=HERE / "tmp_s4_config.json")
cfg.set_data_dir(str(data_dir))
cfg.cfg["port"] = PORT
cfg.ensure_dirs()
(HERE / "tmp_s4_config.json").unlink(missing_ok=True)
app = create_app(cfg)

token = app.state.tokens.new_bootstrap()
server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=PORT,
                                       log_level="warning", access_log=False))
threading.Thread(target=server.run, daemon=True).start()
time.sleep(2)

sess = None


def call(method, path, body=None):
    url = BASE + ("/api" + path if not path.startswith("/api") else path)
    rq = urllib.request.Request(
        url, data=json.dumps(body).encode() if body else None, method=method,
        headers={"X-Auth-Token": sess or "", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(rq, timeout=180) as r:
            return r.status, json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"raw": raw[:200]}


rq = urllib.request.Request(
    BASE + "/api/bootstrap", data=json.dumps({"token": token}).encode(),
    headers={"Content-Type": "application/json"}, method="POST")
with urllib.request.urlopen(rq, timeout=5) as r:
    sess = json.loads(r.read())["session_token"]

# 含恶意载荷的样本：URL/UA/Referer 均带脚本与事件属性
mal = data_dir / "malicious.log"
mal.write_text(
    '10.9.8.7 - - [20/Nov/2026:10:00:00 +0000] '
    '"GET /x/<script>alert(1)</script>?q=<img src=x onerror=window.__xss=1> HTTP/1.1" '
    '200 128 "http://evil.example/<svg onload=window.__xss=2>" '
    '"Mozilla/5.0 <img src=x onerror=window.__xss=3>"\n'
    '10.9.8.8 - - [20/Nov/2026:10:01:00 +0000] "GET /a HTTP/1.1" 404 12 "-" "-"\n',
    encoding="utf-8")

st, r = call("POST", "/tasks", {"name": "阶段4验证任务", "files": [
    str(HERE / "samples" / "nginx_combined.log"),
    str(HERE / "samples" / "behavior_scan.log"),
    str(mal)]})
assert st == 200, r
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


def download(rid):
    url = BASE + f"/api/tasks/{tid}/reports/{rid}/download"
    rq = urllib.request.Request(url, headers={"X-Auth-Token": sess})
    with urllib.request.urlopen(rq, timeout=60) as resp:
        return resp.read().decode("utf-8")


def data_of(html_text):
    return json.loads(html_text.split('id="report-data">', 1)[1].split("</script>", 1)[0])


print("[1] 生成报告并检查数据契约")
t0 = time.time()
st, r = call("POST", f"/tasks/{tid}/report",
             {"report_name": "阶段4交互报告", "report_type": "full"})
gen_sec = time.time() - t0
check("生成成功", st == 200, str(r)[:200])
rid = r["report_id"]
html_text = download(rid)
d = data_of(html_text)
rep_file = cfg.reports_dir / r["file"]
size_kb = rep_file.stat().st_size / 1024
print(f"  报告体积 {size_kb:.0f} KB，API 生成耗时 {gen_sec:.2f}s")

check("header 含统计口径", len(d["header"].get("scope") or []) >= 8)
check("header 明确 UTC", d["header"].get("timezone") == "UTC")
tr = d["d"].get("trend", {})
check("趋势含小时/天两种粒度", bool(tr.get("hourly")) and bool(tr.get("daily")))
check("趋势含安全事件序列", "sec" in tr and "sec_events" in tr)
check("趋势点数受限", len(tr.get("hourly", [])) <= 2000)
tip = d["d"].get("top_ip", {}).get("items", [])
check("TOP IP 含占比与风险字段",
      bool(tip) and all({"pct", "risk"} <= set(x) for x in tip[:5]))
check("TOP IP 含下钻事件/URL", bool(tip) and {"events", "urls"} <= set(tip[0]))
turl = d["d"].get("top_url", {}).get("items", [])
check("TOP URL 含关联事件字段", bool(turl) and "risk_events" in turl[0])
check("TOP 列表限 50 条以内", all(len(d["d"].get(k, {}).get("items", [])) <= 50
                                 for k in ("top_ip", "top_url", "top_ua", "top_referer")))
sd = d["d"].get("sec_details", {})
meta = sd.get("meta", {})
check("事件总数与汇总一致", meta.get("total") == d["summary"]["events"],
      f"{meta.get('total')} vs {d['summary']['events']}")
check("事件摘要覆盖全部（未截断时）",
      meta.get("truncated") or meta.get("shown") == meta.get("total"),
      f"shown={meta.get('shown')} total={meta.get('total')}")
check("事件说明区分总数与原始样例", "不是" in (sd.get("note") or "") and
      "原始" in (sd.get("note") or ""))
sev_set = {e.get("severity") for e in sd.get("events", [])}
check("详情包含全部风险等级", {"high", "suspicious"} <= sev_set or not
      d["summary"].get("suspicious"), str(sorted(sev_set)))
raw_total = sum(len(e.get("raw_lines") or []) for e in sd.get("events", []))
check("原始样例总数受预算限制(<=40)", raw_total <= 40, str(raw_total))
check("TOP 数据不含原始日志行", "raw_lines" not in json.dumps(tip)[:2000])
check("报告体积可控(<8MB)", size_kb < 8192, f"{size_kb:.0f}KB")

print("[2] 与数据库口径一致性")
con = sqlite3.connect(cfg.db_path)
pv_db = con.execute("SELECT COALESCE(SUM(requests),0) FROM agg_time WHERE task_id=?",
                    (tid,)).fetchone()[0]
uv_db = con.execute("SELECT COUNT(*) FROM agg_ip WHERE task_id=?", (tid,)).fetchone()[0]
ev_db = con.execute("SELECT COUNT(*) FROM security_events WHERE task_id=?",
                    (tid,)).fetchone()[0]
url_db = con.execute("SELECT COUNT(*) FROM agg_url WHERE task_id=?", (tid,)).fetchone()[0]
ua_db = con.execute("SELECT COUNT(*) FROM agg_ua WHERE task_id=?", (tid,)).fetchone()[0]
s4_db = con.execute("SELECT COALESCE(SUM(cnt),0) FROM agg_status WHERE task_id=?"
                    " AND status>=400 AND status<500", (tid,)).fetchone()[0]
con.close()
check("PV 与 agg_time 一致", d["summary"]["pv"] == pv_db, f"{d['summary']['pv']} vs {pv_db}")
check("UV 与 agg_ip 一致", d["summary"]["uv"] == uv_db)
check("URL/UA 计数一致", d["summary"]["durl"] == url_db and d["summary"]["dua"] == ua_db)
check("4xx 与 agg_status 一致", d["summary"]["d4xx"] == s4_db)
check("安全事件数与库一致", d["summary"]["events"] == ev_db)
ov = d["d"]["overview"]
check("仪表盘与汇总同源", ov["parse"]["success"] == d["summary"]["pv"] and
      ov["security"]["total"] == d["summary"]["events"])

print("[3] XSS 与离线安全")
payload_block = html_text.split('id="report-data">', 1)[1].split("</script>", 1)[0]
check("数据块内无原始闭标签", "</script>" not in payload_block)
check("数据块已转义 <\\/script>", "<\\/script>" in payload_block)
check("无外部资源", not re.findall(r'(?:src|href)="https?://', html_text))
check("保留 hash-CSP", "sha256-" in html_text and "default-src" in html_text)
check("打印样式存在", "@media print" in html_text and "break-inside" in html_text)
check("beforeprint 展开逻辑", "beforeprint" in html_text)

print("[4] 无头 Chrome 交互测试")
if not CHROME.exists():
    print("  [SKIP] 未找到 Chrome")
else:
    test_html = html_text
    # 测试副本：仅放开脚本来源，报告本体 CSP 不变
    test_html = re.sub(
        r'<meta http-equiv="Content-Security-Policy" content="[^"]*">',
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        'script-src \'unsafe-inline\'; style-src \'unsafe-inline\'; img-src data:">',
        test_html, count=1)
    probe = r"""
<script>
(function () {
  document.title = 'PROBE-RAN';
  var out = {};
  try {
      var D = JSON.parse(document.getElementById('report-data').textContent);
      var body = document.getElementById('body-top_ip');
      body.style.display = 'block';
      var dt = body.querySelector('.dt');
      var q = dt.querySelector('.dt-q');
      var info = dt.querySelector('.dt-info');
      out.rowsInitial = dt.querySelectorAll('tbody tr').length;
      q.value = '1';
      q.dispatchEvent(new Event('input'));
      out.rowsFiltered = dt.querySelectorAll('tbody tr').length;
      out.filterInfo = info.textContent;
      var ths = dt.querySelectorAll('th.sortable');
      var cellVal = function () {
        var td = dt.querySelector('tbody tr td:nth-child(3)');
        return td ? parseFloat(td.textContent.replace(/,/g, '')) : null;
      };
      ths[1].click(); out.sortFirst = cellVal();
      ths[1].click(); out.sortSecond = cellVal();
      q.value = ''; q.dispatchEvent(new Event('input'));
      var btns = dt.querySelectorAll('button.more');
      btns[btns.length - 1].click();
      out.pageInfo = info.textContent;
      out.drillBefore = !!body.querySelector('.drill').firstChild;
      dt.querySelector('tbody tr').click();
      out.drillAfter = !!body.querySelector('.drill').firstChild;

      var sec = document.getElementById('body-sec_details');
      sec.style.display = 'block';
      out.cards = sec.querySelectorAll('.evt').length;
      var firstToggle = sec.querySelector('.evt-head button');
      firstToggle.click();
      out.evtBodies = sec.querySelectorAll('.evt-body').length;
      var openCnt = 0;
      sec.querySelectorAll('.evt-body').forEach(function (b) {
        if (b.style.display !== 'none') openCnt++;
      });
      out.evtOpen = openCnt;
      var bAll = null, bNone = null;
      sec.querySelectorAll('button.more').forEach(function (b) {
        if (b.textContent === '全部展开') bAll = b;
        if (b.textContent === '全部收起') bNone = b;
      });
      if (bAll) bAll.click();
      out.evtAfterAll = sec.querySelectorAll('.evt-body').length;
      if (bNone) bNone.click();
      var openAfterClose = 0;
      sec.querySelectorAll('.evt-body').forEach(function (b) {
        if (b.style.display !== 'none') openAfterClose++;
      });
      out.evtAfterClose = openAfterClose;

      var inst = echarts.getInstanceByDom(document.getElementById('ch-trend'));
      out.chart = !!inst;
      if (inst) {
        out.trendBefore = inst.getOption().xAxis[0].data.length;
        var dayBtn = null;
        document.getElementById('body-trend').querySelectorAll('button.more')
          .forEach(function (b) { if (b.textContent === '按天') dayBtn = b; });
        if (dayBtn) dayBtn.click();
        out.trendAfter = inst.getOption().xAxis[0].data.length;
        out.daily = D.d.trend.daily.length;
      }
      out.xss = !!window.__xss;
      out.scripts = document.querySelectorAll('script').length;
      out.badTags = document.querySelectorAll('img[onerror], svg[onload]').length;
      out.payloadLiteral = document.getElementById('content').textContent.indexOf('<img src=x') >= 0;
    } catch (e) { out.error = String(e); }
    var pre = document.createElement('pre');
    pre.id = 'selftest';
    pre.textContent = JSON.stringify(out);
    document.body.appendChild(pre);
})();
</script>
"""
    idx = test_html.rfind("</body>")
    test_html = test_html[:idx] + probe + test_html[idx:]
    probe_path = data_dir / "probe.html"
    probe_path.write_text(test_html, encoding="utf-8")
    out = subprocess.run(
        [str(CHROME), "--headless=new", "--disable-gpu", "--no-sandbox",
         "--virtual-time-budget=20000", "--dump-dom",
         f"file:///{probe_path.as_posix()}"],
        capture_output=True, timeout=180)
    dom = out.stdout.decode("utf-8", "replace")
    m = re.search(r'<pre id="selftest">(.*?)</pre>', dom, re.S)
    res = {}
    if m:
        try:
            res = json.loads(m.group(1))
        except Exception as e:
            res = {"parseError": str(e), "raw": m.group(1)[:200]}
    check("交互脚本执行", bool(res) and "error" not in res, str(res)[:200])
    if res and "error" not in res:
        check("排行搜索生效", res.get("rowsFiltered", 0) <= res.get("rowsInitial", 0)
              and "已筛选" in (res.get("filterInfo") or ""), str(res)[:200])
        check("排行排序生效", res.get("sortFirst") is not None and
              res.get("sortFirst") != res.get("sortSecond"),
              f"{res.get('sortFirst')} vs {res.get('sortSecond')}")
        check("分页切换生效", "第 2 /" in (res.get("pageInfo") or ""), res.get("pageInfo"))
        check("点击行下钻生效", res.get("drillAfter") is True and
              res.get("drillBefore") is False)
        check("单条展开生效", res.get("evtOpen") == 1, str(res.get("evtOpen")))
        check("全部展开生效", res.get("evtAfterAll", 0) >= res.get("cards", 0) - 1,
              f"{res.get('evtAfterAll')} / {res.get('cards')}")
        check("全部收起生效", res.get("evtAfterClose") == 0, str(res.get("evtAfterClose")))
        check("趋势图初始化", res.get("chart") is True)
        check("按小时/按天切换", res.get("trendAfter") == res.get("daily"),
              f"{res.get('trendAfter')} vs {res.get('daily')}")
        check("XSS 未执行", res.get("xss") is False and res.get("badTags") == 0,
              str(res)[:200])
        check("载荷按文本展示", res.get("payloadLiteral") is True)
    else:
        check("交互脚本执行", False, str(res)[:300])

server.should_exit = True
time.sleep(0.5)
print("=" * 60)
print(f"通过 {len(PASS)} 项，失败 {len(FAIL)} 项")
for f in FAIL:
    print("  FAIL:", f)
shutil.rmtree(data_dir, ignore_errors=True)
print("STAGE4 TEST " + ("PASS" if not FAIL else "FAIL"))
sys.exit(0 if not FAIL else 1)
