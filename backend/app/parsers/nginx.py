"""Nginx/Apache 通用组合格式（CLF）解析器 + 自定义模板解析器。"""
import re

from .base import (LogParser, ParsedLine, ErrorLine,
                   clf_time_to_ms, iso8601_to_ms, naive_to_ms,
                   unescape_log, split_request, norm_ip, to_int)

# 组合格式；Common 格式缺少尾部 referer/UA（组 8/9 不存在）。
# 兼容最常见自定义变体：UA 之后允许任意数量的额外引号字段
# （如负载均衡/CDN 追加的 $http_x_forwarded_for），额外字段暂不解析。
CLF_RE = re.compile(
    r'^(\S+)\s+(\S+)\s+(\S+)\s+\[([^\]]*)\]\s+"((?:\\.|[^"\\])*)"\s+(\d{3}|-)\s+(\d+|-)'
    r'(?:\s+"((?:\\.|[^"\\])*)"\s+"((?:\\.|[^"\\])*)")?'
    r'(?:\s+"(?:\\.|[^"\\])*")*\s*$')


class ClfParser(LogParser):
    """Nginx combined / Apache common+combined 通用解析。"""
    key = "clf_combined"
    version = 1

    def parse_line(self, line, line_no, offset=None, length=None):
        m = CLF_RE.match(line)
        if not m:
            return ErrorLine(line_no, offset, length, "clf_format_mismatch", line[:512])
        ts = clf_time_to_ms(m.group(4))
        method, url = split_request(unescape_log(m.group(5)))
        return ParsedLine(
            line_no=line_no, line_offset=offset, line_len=length, ts=ts,
            ip=norm_ip(m.group(1)), method=method, url=url,
            status=to_int(m.group(6)), bytes_out=to_int(m.group(7), minus_is_zero=True),
            referer=unescape_log(m.group(8)) if m.group(8) and m.group(8) != "-" else None,
            ua=unescape_log(m.group(9)) if m.group(9) and m.group(9) != "-" else None)


class NginxErrorParser(LogParser):
    """Nginx error.log。时间为服务器本地时间（按 server_tz 折算 UTC）。"""
    key = "nginx_error"
    version = 1

    _RE = re.compile(
        r"^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})\s+\[(\w+)\]\s+(\d+)#(\d+):\s+(?:\*(\d+)\s+)?(.*)$")
    _INFO_RE = re.compile(
        r'client:\s*([^,]+),\s+server:\s*([^,]+),\s+request:\s*"((?:\\.|[^"\\])*)"'
        r'(?:,\s+(?:upstream:[^,]*,\s+)?host:\s*"([^"]*)")?')

    def __init__(self, server_tz: str | None = None):
        self.server_tz = server_tz

    def parse_line(self, line, line_no, offset=None, length=None):
        m = self._RE.match(line)
        if not m:
            return ErrorLine(line_no, offset, length, "nginx_error_format_mismatch", line[:512])
        ts = naive_to_ms(m.group(1), ["%Y/%m/%d %H:%M:%S"], self.server_tz)
        info = self._INFO_RE.search(m.group(6))
        method = url = host = None
        ip = None
        if info:
            ip = norm_ip(info.group(1).strip())
            host = info.group(2).strip() if info.group(2) != "-" else None
            method, url = split_request(unescape_log(info.group(3)))
            host = info.group(4).strip() if info.group(4) and info.group(4) != "-" else host
        return ParsedLine(line_no=line_no, line_offset=offset, line_len=length,
                          ts=ts, ip=ip, method=method, url=url, host=host)


class NginxTemplateParser(LogParser):
    """自定义 log_format 模板解析器：$var 编译为正则。"""
    key = "nginx_template"
    version = 1

    ACTIONS = {
        "remote_addr": "ip", "time_local": "time_clf", "time_iso8601": "time_iso",
        "request": "request", "status": "status", "body_bytes_sent": "bytes_out",
        "bytes_sent": "bytes_out", "request_length": "bytes_in",
        "http_referer": "referer", "http_user_agent": "ua",
        "host": "host", "http_host": "host",
        "request_time": "time_taken_s", "msec": "time_msec",
        "http_x_forwarded_for": "xff", "request_method": "method_only",
        "request_uri": "url_only",
    }

    def __init__(self, template: str, trusted_proxy: bool = False):
        self.trusted_proxy = trusted_proxy
        parts = re.split(r"(\$[A-Za-z_][A-Za-z0-9_]*)", template)
        rx = []
        self.mapping: list[tuple[str, int, str]] = []  # (var, group_idx, action)
        gi = 0
        for i, part in enumerate(parts):
            if part.startswith("$"):
                var = part[1:]
                gi += 1
                action = self.ACTIONS.get(var)  # None = 捕获但忽略
                self.mapping.append((var, gi, action))
                rx.append(self._var_pattern(
                    var,
                    parts[i - 1] if i > 0 else "",
                    parts[i + 1] if i + 1 < len(parts) else ""))
            else:
                rx.append(re.escape(part))
        self.re = re.compile("".join(rx))

    @staticmethod
    def _var_pattern(var: str, prev_lit: str, next_lit: str) -> str:
        if prev_lit.rstrip().endswith('"') or next_lit.lstrip().startswith('"'):
            return r'((?:\\.|[^"\\])*)'
        if prev_lit.rstrip().endswith("[") or next_lit.lstrip().startswith("]"):
            return r"([^\]]*)"
        return r"(\S*)"

    def parse_line(self, line, line_no, offset=None, length=None):
        m = self.re.match(line)
        if not m:
            return ErrorLine(line_no, offset, length, "template_mismatch", line[:512])
        rec = ParsedLine(line_no=line_no, line_offset=offset, line_len=length)
        xff = None
        for var, gi, action in self.mapping:
            val = m.group(gi)
            if val is None or val == "-":
                if action == "xff":
                    xff = None
                continue
            if action == "ip":
                rec.ip = norm_ip(val)
            elif action == "time_clf":
                rec.ts = clf_time_to_ms(val)
            elif action == "time_iso":
                rec.ts = iso8601_to_ms(val)
            elif action == "time_msec":
                try:
                    rec.ts = int(float(val) * 1000)
                except ValueError:
                    pass
            elif action == "request":
                rec.method, rec.url = split_request(unescape_log(val))
            elif action == "method_only":
                rec.method = val
            elif action == "url_only":
                rec.url = val
            elif action == "status":
                rec.status = to_int(val)
            elif action == "bytes_out":
                rec.bytes_out = to_int(val)
            elif action == "bytes_in":
                rec.bytes_in = to_int(val)
            elif action == "referer":
                rec.referer = unescape_log(val)
            elif action == "ua":
                rec.ua = unescape_log(val)
            elif action == "host":
                rec.host = val
            elif action == "time_taken_s":
                try:
                    rec.time_taken_ms = float(val) * 1000
                except ValueError:
                    pass
            elif action == "xff":
                xff = val
        # 可信代理：XFF 首个地址作为客户端 IP
        if self.trusted_proxy and xff and rec.ip:
            first = xff.split(",")[0].strip()
            if first:
                rec.ip = norm_ip(first)
        return rec
