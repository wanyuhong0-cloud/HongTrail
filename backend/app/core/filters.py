"""敏感信息脱敏管道：应用于 UI 展示、检索结果、原始行回读、报告导出等所有输出层。

分析层（SQLite 中的原始数据）不受影响——脱敏只发生在呈现与导出边界。
"""
import re

SENSITIVE_PARAM_RE = re.compile(
    r"(^|[?&])((?:token|key|secret|password|passwd|pwd|session|sessionid|sess|auth|jwt|"
    r"cookie|sid|access_token|refresh_token|api_key|apikey|sig|sign|ticket)"
    r"[a-z0-9_\-]*)=([^&#\s]*)", re.IGNORECASE)


def mask_ip(ip: str | None, mode: str) -> str | None:
    if not ip or mode == "none":
        return ip
    if mode == "full":
        return "***"
    if ":" in ip:  # IPv6
        parts = ip.split(":")
        return ":".join(parts[:3]) + "::*"
    parts = ip.split(".")
    if len(parts) == 4:
        return ".".join(parts[:2] + ["*", "*"])
    return ip[: max(len(ip) // 2, 1)] + ".*"


def mask_query(q: str) -> str:
    return SENSITIVE_PARAM_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}=***", q)


def mask_url(url: str | None, enabled: bool) -> str | None:
    if not url or not enabled:
        return url
    i = url.find("?")
    if i < 0:
        return url
    return url[:i] + "?" + mask_query(url[i + 1:])


class SensitiveFilter:
    def __init__(self, conf: dict):
        self.conf = dict(conf or {})

    @property
    def ip_mode(self) -> str:
        return self.conf.get("ip_mask", "partial")

    def mask_line(self, line: str, ip: str | None = None) -> str:
        out = line
        if ip and self.ip_mode != "none" and ip in out:
            out = out.replace(ip, mask_ip(ip, self.ip_mode), 1)
        if self.conf.get("url_param_mask", True):
            i = out.find("?")
            if i >= 0:
                out = out[:i] + "?" + mask_query(out[i + 1:])
        return out

    def mask_record(self, rec: dict) -> dict:
        rec = dict(rec)
        if rec.get("ip"):
            rec["ip"] = mask_ip(rec["ip"], self.ip_mode)
        if rec.get("url"):
            rec["url"] = mask_url(rec["url"], self.conf.get("url_param_mask", True))
        if rec.get("referer") and self.conf.get("referer_mask") == "param":
            rec["referer"] = mask_url(rec["referer"], True)
        return rec
