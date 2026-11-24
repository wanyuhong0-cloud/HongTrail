"""生成阶段4界面验收截图：TOP 排行工具条、安全事件摘要与展开。"""
import re
import subprocess
from pathlib import Path

REPORTS = Path(r"D:\AI\SCNet\Script\LogAnalyzer\data\reports")
CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
rep = sorted([p for p in REPORTS.glob("*.html") if not p.name.startswith("_")],
             key=lambda p: p.stat().st_mtime)[-1]
html = rep.read_text(encoding="utf-8")
html = re.sub(
    r'<meta http-equiv="Content-Security-Policy" content="[^"]*">',
    '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
    'script-src \'unsafe-inline\'; style-src \'unsafe-inline\'; img-src data:">',
    html, count=1)

shots = {
    "shot_s4_top.png": """
<style>
.hd, .findings, aside.toc-wrap, section.mod:not(#sec-top_ip) { display:none !important; }
.layout { grid-template-columns:1fr !important; padding:12px !important; }
</style>
<script>
setTimeout(function () {
  var b = document.getElementById('body-top_ip');
  b.style.display = 'block';
  var q = b.querySelector('.dt-q');
  q.value = '10.';
  q.dispatchEvent(new Event('input'));
  var ths = b.querySelectorAll('th.sortable');
  if (ths[1]) ths[1].click();
  var tr = b.querySelector('tbody tr');
  if (tr) tr.click();
}, 300);
</script>
""",
    "shot_s4_sec.png": """
<style>
.hd, .findings, aside.toc-wrap, section.mod:not(#sec-sec_details) { display:none !important; }
.layout { grid-template-columns:1fr !important; padding:12px !important; }
</style>
<script>
setTimeout(function () {
  var b = document.getElementById('body-sec_details');
  b.style.display = 'block';
  var t = b.querySelector('.evt-head button');
  if (t) t.click();
}, 300);
</script>
""",
}
for name, probe in shots.items():
    idx = html.rfind("</body>")
    variant = html[:idx] + probe + html[idx:]
    src = REPORTS / ("_v_" + name.replace(".png", ".html"))
    src.write_text(variant, encoding="utf-8")
    dst = REPORTS / name
    out = subprocess.run(
        [CHROME, "--headless=new", "--disable-gpu", "--no-sandbox",
         "--hide-scrollbars", "--virtual-time-budget=15000",
         "--window-size=1920,1200", f"--screenshot={dst}",
         f"file:///{src.as_posix()}"], capture_output=True, timeout=180)
    print(name, dst.stat().st_size if dst.exists() else "MISSING",
          out.stderr.decode("utf-8", "replace")[:120])
