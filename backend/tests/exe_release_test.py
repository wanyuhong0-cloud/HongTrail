"""发布包验收：启动/健康检查/端口占用/单实例/重复开关/异地复制/Chrome。"""
import http.client
import json
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8")
ROOT = Path(r"D:\AI\SCNet\Script\LogAnalyzer")
RELEASE = ROOT / "backend" / "dist" / "HongTrail"
EXE = RELEASE / "HongTrail.exe"
CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
PASS, FAIL = [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(("  [PASS] " if cond else "  [FAIL] ") + name + ("" if cond else f"  {detail}"))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_session(data: Path, timeout=15):
    p = data / "runtime" / "session.json"
    end = time.time() + timeout
    while time.time() < end:
        if p.exists():
            try:
                return json.loads(p.read_text(encoding="utf-8"))
            except Exception:
                pass
        time.sleep(0.2)
    return None


def req(port, path):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    c.request("GET", path)
    r = c.getresponse()
    body = r.read()
    c.close()
    return r.status, body


def start(data: Path, extra=None):
    out = data / "stdout.log"
    err = data / "stderr.log"
    args = [str(EXE), "--no-browser", "--no-messagebox", "--data-dir", str(data)]
    if extra:
        args += extra
    proc = subprocess.Popen(args, cwd=str(RELEASE), stdout=open(out, "w", encoding="utf-8"),
                            stderr=open(err, "w", encoding="utf-8"))
    return proc


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
    try:
        proc.wait(timeout=10)
    except Exception:
        proc.kill()
        proc.wait(timeout=5)


def log_text(data: Path):
    p = data / "runtime" / "startup.log"
    return p.read_text(encoding="utf-8", errors="replace") if p.exists() else ""


def port_free(port):
    with socket.socket() as s:
        try:
            s.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


# [1] 基本启动 + 资源 + 正常界面
d1 = Path(tempfile.mkdtemp(prefix="htexe1_"))
p1 = start(d1, ["--port", "8661"])
try:
    s = wait_session(d1, 20)
    check("发布包后端启动并写入会话", bool(s), log_text(d1)[-300:])
    check("健康检查可访问", req(8661, "/api/health")[0] == 200 if s else False)
    st, body = req(8661, "/")
    check("根页面 200", st == 200)
    html = body.decode("utf-8", "replace")
    refs = [r for r in html.split('"') if "assets/" in r]
    asset = next((r for r in refs if r.endswith(".js")), "")
    if asset:
        st2, b2 = req(8661, "/" + asset.lstrip("./"))
        check("入口 JS 可加载", st2 == 200 and len(b2) > 1000, str(st2))
    check("index 有空白兜底", 'id="boot-fallback"' in html)
    if s:
        out = subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--no-sandbox",
                              "--virtual-time-budget=12000", "--dump-dom", s["url"]],
                             capture_output=True, timeout=120)
        dom = out.stdout.decode("utf-8", "replace")
        check("Chrome 普通模式进入界面", "HongTrail LogAnalyzer" in dom and "分析总览" in dom
              and "会话未建立" not in dom, dom[:120])
finally:
    stop(p1)

# [2] 显式端口被占用：明确失败
occ = free_port()
sock = socket.socket()
sock.bind(("127.0.0.1", occ))
sock.listen(1)
d2 = Path(tempfile.mkdtemp(prefix="htexe2_"))
p2 = start(d2, ["--port", str(occ)])
try:
    p2.wait(timeout=20)
    log = log_text(d2)
    check("显式端口占用时失败", p2.returncode != 0, str(p2.returncode))
    check("端口占用日志明确", str(occ) in log and ("已被占用" in log or "无法启动" in log), log[-300:])
finally:
    if p2.poll() is None:
        stop(p2)
    sock.close()

# [3] 默认端口占用：自动顺延并提示
d3 = Path(tempfile.mkdtemp(prefix="htexe3_"))
holder = None
if port_free(8620):
    holder = socket.socket()
    holder.bind(("127.0.0.1", 8620))
    holder.listen(1)
p3 = start(d3, [])
try:
    s3 = wait_session(d3, 20)
    log3 = log_text(d3)
    check("默认端口占用时自动换端口", bool(s3) and s3.get("port") != 8620, str(s3))
    check("自动换端口有明确提示", "被占用" in log3 or "自动改用" in log3, log3[-300:])
    if s3:
        check("换端口后服务可用", req(s3["port"], "/api/health")[0] == 200)
finally:
    stop(p3)
    if holder:
        holder.close()

# [4] 单实例：第二个进程不再启动后端
d4 = Path(tempfile.mkdtemp(prefix="htexe4_"))
p4 = start(d4, ["--port", "8664"])
try:
    s4 = wait_session(d4, 20)
    check("单实例首个进程启动", bool(s4))
    p4b = start(d4, ["--no-browser"])
    p4b.wait(timeout=15)
    check("第二个实例快速退出", p4b.returncode == 0, str(p4b.returncode))
    check("第二个实例提示已在运行", "已在运行" in log_text(d4), log_text(d4)[-200:])
    check("首个实例仍存活", p4.poll() is None)
finally:
    stop(p4)

# [5] 连续启动/关闭，端口释放且无重复进程
for i, port in enumerate((8665, 8666, 8667), 1):
    di = Path(tempfile.mkdtemp(prefix=f"htexe5{i}_"))
    pi = start(di, ["--port", str(port)])
    si = wait_session(di, 20)
    check(f"连续启动 #{i}", bool(si), log_text(di)[-200:])
    if si:
        check(f"连续启动 #{i} 健康", req(port, "/api/health")[0] == 200)
    stop(pi)
    time.sleep(0.8)
    check(f"关闭 #{i} 后端口释放", port_free(port), str(port))

# [6] 复制整个发布目录到其他路径并启动
copy_root = Path(tempfile.mkdtemp(prefix="htcopy_")) / "HongTrail"
shutil.copytree(RELEASE, copy_root)
copy_exe = copy_root / "HongTrail.exe"
cd = Path(tempfile.mkdtemp(prefix="htcopydata_"))
cp = subprocess.Popen([str(copy_exe), "--no-browser", "--no-messagebox",
                       "--port", "8668", "--data-dir", str(cd)],
                      cwd=str(copy_root), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                      text=True, encoding="utf-8", errors="replace")
try:
    sc = wait_session(cd, 20)
    check("异地复制后启动", bool(sc), (cp.stderr.read() if cp.poll() is not None else "")[-300:])
    if sc:
        check("异地复制后健康", req(8668, "/api/health")[0] == 200)
        st, body = req(8668, "/")
        check("异地复制后根页面", st == 200)
        out = subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--no-sandbox",
                              "--virtual-time-budget=12000", "--dump-dom", sc["url"]],
                             capture_output=True, timeout=120)
        dom = out.stdout.decode("utf-8", "replace")
        check("异地复制后进入界面", "分析总览" in dom and "会话未建立" not in dom, dom[:120])
finally:
    stop(cp)

print("=" * 60)
print(f"通过 {len(PASS)} 项，失败 {len(FAIL)} 项")
for x in FAIL:
    print("  FAIL:", x)
print("EXE RELEASE " + ("PASS" if not FAIL else "FAIL"))
sys.exit(0 if not FAIL else 1)
