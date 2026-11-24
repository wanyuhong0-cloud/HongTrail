"""本地服务安全基线：Host/Origin 校验 + 会话令牌 + 安全响应头。

- bootstrap 令牌：一次性、短 TTL，仅用于换取会话令牌
- 会话令牌：随服务进程生命周期，前端经 X-Auth-Token 头携带
- /docs、/redoc、/openapi.json 在 FastAPI 构造时彻底禁用
"""
import ipaddress
import secrets
import time
import urllib.parse

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware


class TokenManager:
    """令牌生命周期 = 主程序进程生命周期。

    - 引导令牌：进程存活期间有效，可重复兑换且始终返回同一会话，
      防止浏览器预加载/标签页恢复/从历史记录再次打开导致锁死
    - 会话令牌：随进程退出失效；前端存 localStorage，跨浏览器重启保留
    - 主程序重启 = 全部令牌作废，通过自动打开的新地址重新引导
    """

    def __init__(self):
        self._bootstrap_token: str | None = None
        self._session: str | None = None
        self._sessions: set[str] = set()

    def new_bootstrap(self) -> str:
        self._bootstrap_token = secrets.token_urlsafe(24)
        self._session = None
        return self._bootstrap_token

    def consume_bootstrap(self, token: str) -> bool:
        if (self._bootstrap_token
                and secrets.compare_digest(token, self._bootstrap_token)):
            if self._session is None:
                self._session = self.new_session()
            return True
        return False

    def current_session(self) -> str | None:
        return self._session

    def current_bootstrap(self) -> str | None:
        return self._bootstrap_token

    def new_session(self) -> str:
        tok = secrets.token_urlsafe(32)
        self._sessions.add(tok)
        return tok

    def check_session(self, token: str | None) -> bool:
        return bool(token) and token in self._sessions

    def revoke_all(self):
        self._sessions.clear()


def _split_host(host: str) -> tuple[str, str]:
    h = (host or "").strip().lower()
    if h.startswith("["):
        name, _, rest = h[1:].partition("]")
        return name, rest.lstrip(":")
    name, _, port = h.partition(":")
    return name, port


def _is_loopback(name: str) -> bool:
    if not name:
        return False
    if name in ("localhost", "::1"):
        return True
    try:
        return ipaddress.ip_address(name).is_loopback
    except ValueError:
        return False


def _host_ok(host: str, port: int) -> bool:
    """只接受回环地址。端口允许缺省或任意：服务本身只监听 127.0.0.1，
    因端口差异把本地页面整体判死只会造成"功能全不可用"，防不住真实攻击。"""
    name, p = _split_host(host)
    if not _is_loopback(name):
        return False
    return p == "" or p == str(port) or p.isdigit()


def _origin_ok(origin: str | None) -> bool:
    """回环来源放行，非回环来源拒绝（防跨站写操作）。

    - 无 Origin：同源 GET、本地客户端 → 放行，后续仍受会话令牌保护
    - Origin: null：沙箱/隐私模式；接口不回 CORS 头且需会话令牌，放行后仍受保护
    - 回环主机（任意端口）：放行，避免端口顺延/多实例导致整站不可用
    """
    if not origin:
        return True
    o = origin.strip().lower()
    if o == "null":
        return True
    try:
        u = urllib.parse.urlsplit(o)
    except Exception:
        return False
    return u.scheme in ("http", "https") and _is_loopback((u.hostname or "").lower())


class SecurityMiddleware(BaseHTTPMiddleware):
    """顺序：Host → Origin(非GET) → 会话令牌(/api/* 除 bootstrap)。"""

    def __init__(self, app, tokens: TokenManager, port: int):
        super().__init__(app)
        self.tokens = tokens
        self.port = port

    def _log(self, request: Request, status: int, detail: str):
        """把拒绝原因落到 data/runtime/security.log，便于一次性定位。"""
        try:
            cfg = getattr(request.app.state, "cfg", None)
            if cfg is None:
                return
            path = cfg.runtime_dir / "security.log"
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as fh:
                fh.write(
                    f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {status} {detail} "
                    f"method={request.method} path={request.url.path} "
                    f"host={request.headers.get('host')!r} "
                    f"origin={request.headers.get('origin')!r} "
                    f"referer={request.headers.get('referer')!r}\n")
        except Exception:
            pass

    def _reject(self, request: Request, detail: str, status: int = 403):
        self._log(request, status, detail)
        return JSONResponse({"error": "forbidden", "detail": detail},
                            status_code=status)

    async def dispatch(self, request: Request, call_next):
        # 1. Host 校验（防 DNS rebinding）
        if not _host_ok(request.headers.get("host", ""), self.port):
            return self._reject(request, "host 不合法（仅允许本机回环地址）")
        # 2. Origin 校验：跨站写操作拒绝；同源/回环来源放行
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            origin = request.headers.get("origin")
            if not _origin_ok(origin):
                return self._reject(request, f"origin 不合法：{origin}")
        path = request.url.path
        # 3. 令牌：仅拦 /api/*（静态资源与 /api/health 无敏感数据，豁免）。
        #    会话凭据优先级：X-Auth-Token 头 → Cookie（HttpOnly，主通道）
        if path.startswith("/api") and path not in ("/api/bootstrap", "/api/health"):
            token = request.headers.get("x-auth-token")
            if not token:
                auth = request.headers.get("authorization", "")
                if auth.startswith("Bearer "):
                    token = auth[7:] or None
            if not token:
                token = request.cookies.get("la_session")
            if not self.tokens.check_session(token):
                self._log(request, 401, "session 无效或缺失")
                return JSONResponse({"error": "unauthorized",
                                     "detail": "会话未建立或已失效：请通过主程序启动并完成引导"},
                                    status_code=401)
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response
