"""FastAPI 应用工厂：关闭调试接口，挂载安全中间件与前端静态资源。"""
import sqlite3
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from .api.routes import router
from .config import AppConfig, APP_VERSION
from .core.db import WriterQueue
from .core.filters import SensitiveFilter
from .core.schema import ensure_schema
from .core.security import SecurityMiddleware, TokenManager
from .engine.rawread import RawReader
from .engine.tasks import TaskManager


def create_app(cfg: AppConfig | None = None) -> FastAPI:
    cfg = cfg or AppConfig()
    tokens = TokenManager()  # 单实例：中间件与 lifespan 共用，不重建

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        ok, msg = cfg.check_data_dir()
        if not ok:
            raise RuntimeError(f"数据目录不可用：{msg}（请检查数据目录设置或磁盘）")
        cfg.ensure_dirs()
        conn = sqlite3.connect(str(cfg.db_path))
        try:
            ensure_schema(conn)
            from .security.engine import seed_security_rules
            seed_security_rules(conn)
            # 启动恢复：上次异常退出（进程被杀/断电）后残留的任务状态标为 interrupted，
            # 避免半成品任务被当作完成状态；数据保留在游标处，可手动重新启动续析
            cur = conn.cursor()
            cur.execute("UPDATE tasks SET status='interrupted' WHERE status='running'")
            cur.execute("UPDATE source_files SET status='partial'"
                        " WHERE status IN ('parsing','indexing')")
            conn.commit()
        finally:
            conn.close()
        app.state.cfg = cfg
        app.state.tokens = tokens
        app.state.writer = WriterQueue(str(cfg.db_path), int(cfg.get("dict_cache_cap")))
        app.state.tasks = TaskManager(cfg, app.state.writer)
        app.state.raw = RawReader(cfg)
        app.state.filter = SensitiveFilter(cfg.get("sensitive_defaults"))
        yield
        app.state.tasks.shutdown()
        app.state.writer.stop()
        from .core.db import checkpoint
        checkpoint(str(cfg.db_path), "TRUNCATE")  # 退出时回写 WAL，避免文件滞留膨胀

    app = FastAPI(
        title="HongTrail LogAnalyzer",
        version=APP_VERSION,
        docs_url=None,        # 调试接口全部关闭，未授权不暴露
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.cfg = cfg
    app.state.tokens = tokens
    app.add_middleware(SecurityMiddleware, tokens=tokens,
                       port=int(cfg.get("port")))
    app.include_router(router)

    dist = cfg.program_dir / "frontend" / "dist"

    @app.get("/", include_in_schema=False)
    def index(request: Request):
        """入口页：携带 ?tk= 时由服务端直接校验引导令牌并下发 HttpOnly 会话
        Cookie（登录不依赖前端 JS 与任何浏览器存储）；无 tk 时正常返回页面，
        已有 Cookie 的浏览器直接进入。"""
        index_path = dist / "index.html"
        if not index_path.exists():
            return JSONResponse({"app": "HongTrail LogAnalyzer",
                                 "hint": "前端未构建：请执行 cd frontend && npm run build"})
        resp = FileResponse(index_path)
        resp.headers["Cache-Control"] = "no-cache"
        tk = request.query_params.get("tk")
        cookie = request.cookies.get("la_session")
        tm: TokenManager = request.app.state.tokens
        if not tk and cookie and tm.check_session(cookie):
            return resp
        if not tk and cookie:
            # 旧会话 Cookie 已失效（多为后端重启）：自动带当前引导令牌跳转一次，
            # 避免用户死锁在「会话未建立」页；retry=1 防止循环。
            tk_now = tm.current_bootstrap()
            if tk_now and request.query_params.get("retry") != "1":
                return RedirectResponse(url=f"/?tk={tk_now}&retry=1", status_code=302)
        if tk:
            if tm.consume_bootstrap(tk):
                resp.set_cookie(
                    "la_session", tm.current_session(),
                    max_age=90 * 24 * 3600, httponly=True,
                    samesite="strict", path="/")
        return resp

    if dist.exists():
        app.mount("/", StaticFiles(directory=str(dist), html=True), name="frontend")
    return app
