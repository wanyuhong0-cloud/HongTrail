"""开发/绿色版启动入口（PyInstaller 冻结模式同逻辑）。

启动顺序：
1. 初始化数据目录与单实例锁；
2. 选择端口（默认端口占用时明确提示并顺延；显式 --port 占用则报错）；
3. 启动 uvicorn，轮询 /api/health，确认后端真正可用；
4. 写入会话地址并打开浏览器；
5. 退出时停止本进程内的 uvicorn，不遗留后台服务。
"""
import argparse
import http.client
import json
import os
import socket
import sys
import threading
import time
import urllib.parse
import webbrowser
from pathlib import Path

import uvicorn

from app.config import AppConfig, APP_VERSION
from app.main import create_app

HOST = "127.0.0.1"
_LOG_PATH: Path | None = None
_LOCK_FILE = None


def log(msg: str):
    line = f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}"
    try:
        print(line, flush=True)
    except Exception:
        pass
    if _LOG_PATH is not None:
        try:
            _LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
            with _LOG_PATH.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except Exception:
            pass


def show_error(title: str, msg: str, gui: bool = True):
    log(f"[启动失败] {title}: {msg}")
    if gui and os.name == "nt":
        try:
            import ctypes
            ctypes.windll.user32.MessageBoxW(None, msg, title, 0x10)
        except Exception:
            pass


def port_available(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.3)
        try:
            s.bind((HOST, port))
            return True
        except OSError:
            return False


def choose_port(preferred: int, explicit: bool) -> tuple[int, str | None]:
    if port_available(preferred):
        return preferred, None
    if explicit:
        raise RuntimeError(
            f"端口 {preferred} 已被占用。请关闭占用该端口的程序，"
            f"或使用 --port 指定其他端口。")
    for p in range(preferred + 1, preferred + 51):
        if port_available(p):
            return p, f"端口 {preferred} 被占用，已自动改用 {p}（原端口可能被其他程序使用）"
    raise RuntimeError(f"端口 {preferred} 及后续 50 个端口均被占用，无法启动")


def health_ok(port: int) -> bool:
    try:
        conn = http.client.HTTPConnection(HOST, port, timeout=1.0)
        conn.request("GET", "/api/health")
        resp = conn.getresponse()
        ok = resp.status == 200
        resp.read()
        conn.close()
        return ok
    except Exception:
        return False


def acquire_instance_lock(lock_path: Path):
    """单实例锁：同一数据目录只允许一个后端进程。"""
    fh = open(lock_path, "a+")
    try:
        fh.seek(0, os.SEEK_END)
        if fh.tell() == 0:
            fh.write("1")
            fh.flush()
        fh.seek(0)
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fh
    except OSError:
        fh.close()
        return None


def open_existing(cfg: AppConfig, no_browser: bool):
    url = None
    try:
        sess = json.loads((cfg.runtime_dir / "session.json").read_text(encoding="utf-8"))
        url = sess.get("url")
    except Exception:
        pass
    log("HongTrail 已在运行，本次不再启动新的后端进程。")
    if url:
        log(f"已有实例地址：{url}")
        if not no_browser:
            try:
                webbrowser.open(url)
            except Exception:
                pass
    else:
        log("已有实例正在运行，但未找到会话地址；请关闭原实例后重试。")


def main() -> int:
    global _LOG_PATH, _LOCK_FILE
    ap = argparse.ArgumentParser(description="HongTrail LogAnalyzer 日志分析与事件追踪工具")
    ap.add_argument("--port", type=int, default=None)
    ap.add_argument("--data-dir", default=None, help="自定义数据目录")
    ap.add_argument("--no-browser", action="store_true")
    ap.add_argument("--no-messagebox", action="store_true",
                    help="启动失败时不弹出 Windows 消息框（自动化测试用）")
    args = ap.parse_args()

    cfg = AppConfig()
    if args.data_dir:
        # 隔离：--data-dir 指定的实例，配置文件跟随数据目录，
        # 避免多个实例互相覆盖主机上的 config/config.json（端口、脱敏等）。
        cfg = AppConfig(config_path=Path(args.data_dir) / "config.json")
        cfg.set_data_dir(args.data_dir)

    ok, msg = cfg.check_data_dir()
    if not ok:
        show_error("HongTrail 启动失败", f"数据目录不可用：{msg}",
                   gui=not args.no_messagebox)
        return 1

    try:
        cfg.ensure_dirs()
    except Exception as e:
        show_error("HongTrail 启动失败", f"无法创建数据目录：{e}",
                   gui=not args.no_messagebox)
        return 1
    _LOG_PATH = cfg.runtime_dir / "startup.log"

    _LOCK_FILE = acquire_instance_lock(cfg.runtime_dir / "app.lock")
    if _LOCK_FILE is None:
        open_existing(cfg, args.no_browser)
        return 0

    log(f"HongTrail LogAnalyzer v{APP_VERSION} 启动中（程序目录：{cfg.program_dir}）")
    preferred = int(args.port or cfg.get("port") or 8620)
    try:
        port, port_note = choose_port(preferred, explicit=args.port is not None)
    except RuntimeError as e:
        show_error("HongTrail 启动失败", str(e), gui=not args.no_messagebox)
        return 1
    if port_note:
        log(port_note)
    cfg.cfg["port"] = port

    try:
        app = create_app(cfg)
    except Exception as e:
        show_error("HongTrail 后端初始化失败", str(e), gui=not args.no_messagebox)
        return 1

    token = app.state.tokens.new_bootstrap()
    issued_at = time.time()
    # 30 分钟内复用磁盘上的引导令牌；过期/缺失则重新签发并覆写 session.json。
    sess_path = cfg.runtime_dir / "session.json"
    try:
        old = json.loads(sess_path.read_text(encoding="utf-8"))
        old_tk = urllib.parse.parse_qs(
            urllib.parse.urlparse(old.get("url", "")).query).get("tk", [None])[0]
        old_issued = float(old.get("issued_at") or 0)
        if old_tk and time.time() - old_issued <= 1800:
            app.state.tokens._bootstrap_token = old_tk
            token = old_tk
            issued_at = old_issued
            log("复用 30 分钟内的引导令牌")
    except Exception:
        pass
    url = f"http://{HOST}:{port}/?tk={token}"
    uv_cfg = uvicorn.Config(app, host=HOST, port=port,
                            log_level="warning", access_log=False)
    server = uvicorn.Server(uv_cfg)
    th = threading.Thread(target=server.run, name="hongtrail-uvicorn", daemon=True)
    th.start()

    deadline = time.time() + 20
    ready = False
    while time.time() < deadline:
        if health_ok(port):
            ready = True
            break
        if not th.is_alive():
            break
        time.sleep(0.15)

    if not ready:
        detail = "后端服务未能通过健康检查（/api/health）。"
        if not th.is_alive():
            detail += " uvicorn 线程已退出，请查看本窗口或 data/runtime/startup.log。"
        server.should_exit = True
        try:
            th.join(timeout=5)
        except Exception:
            pass
        show_error("HongTrail 启动失败",
                   detail + f"\n端口：{port}\n日志：{_LOG_PATH}",
                   gui=not args.no_messagebox)
        return 1

    try:
        (cfg.runtime_dir / "session.json").write_text(json.dumps(
            {"url": url, "port": port, "issued_at": issued_at},
            ensure_ascii=False), encoding="utf-8")
    except Exception as e:
        log(f"警告：无法写入会话文件：{e}")

    log(f"后端健康检查通过：http://{HOST}:{port}/api/health")
    log(f"访问地址：{url}")
    log("关闭本窗口即可停止服务；服务运行在本进程内，不会遗留后台进程。")
    if not args.no_browser:
        try:
            opened = webbrowser.open(url)
        except Exception as e:
            opened = False
            log(f"无法自动打开浏览器：{e}")
        if not opened:
            log(f"请手动在浏览器打开：{url}")

    interrupted = False
    try:
        while th.is_alive():
            th.join(0.5)
    except KeyboardInterrupt:
        interrupted = True
        log("收到退出信号，正在停止服务…")
    finally:
        server.should_exit = True
        try:
            th.join(timeout=10)
        except Exception:
            pass
        try:
            _LOCK_FILE.close()
        except Exception:
            pass
        log("HongTrail 已退出")

    if not interrupted and not th.is_alive():
        show_error("HongTrail 服务已停止",
                   f"后端服务意外退出。请查看日志：{_LOG_PATH}",
                   gui=not args.no_messagebox)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
