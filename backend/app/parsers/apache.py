"""Apache error.log 解析器 + Apache 自定义 LogFormat 模板解析器。"""
import re

from .base import (LogParser, ParsedLine, ErrorLine,
                   clf_time_to_ms, naive_to_ms, unescape_log, split_request,
                   norm_ip, to_int)

APACHE_ERROR_RE = re.compile(
    r"^\[([^\]]+)\]\s+\[(\w+)(?::(\w+))?\]\s+(?:\[client\s+([^\]]+)\]\s+)?(.*)$")


class ApacheErrorParser(LogParser):
    key = "apache_error"
    version = 1

    def __init__(self, server_tz: str | None = None):
        self.server_tz = server_tz

    def parse_line(self, line, line_no, offset=None, length=None):
        m = APACHE_ERROR_RE.match(line)
        if not m:
            return ErrorLine(line_no, offset, length, "apache_error_format_mismatch", line[:512])
        ts = naive_to_ms(m.group(1),
                         ["%a %b %d %H:%M:%S.%f %Y", "%a %b %d %H:%M:%S %Y"],
                         self.server_tz)
        ip = norm_ip(m.group(4)) if m.group(4) else None
        # 错误消息中常包含请求行，尽力提取
        method = url = None
        rm = re.search(r'(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s+(\S+)', m.group(5))
        if rm:
            url = rm.group(1)
            method = m.group(5).split()[0][:16]
        return ParsedLine(line_no=line_no, line_offset=offset, line_len=length,
                          ts=ts, ip=ip, method=method, url=url)


_APACHE_TOKEN_RE = re.compile(r"%[<>!]?[a-zA-Z%]|%\{[^}]+\}i?")


class ApacheTemplateParser(LogParser):
    """自定义 LogFormat 模板：%h %t "%r" %>s %b "%{Referer}i" ..."""
    key = "apache_template"
    version = 1

    ACTIONS = {"h": "ip", "a": "ip", "t": "time_clf", "r": "request",
               "s": "status", ">s": "status", "b": "bytes_out", "B": "bytes_out",
               "D": "time_taken_us", "I": "bytes_in", "O": "bytes_out",
               "%{Referer}i": "referer", "%{User-Agent}i": "ua", "%{Host}i": "host",
               "U": "url_only", "q": "query"}

    def __init__(self, template: str):
        parts = _APACHE_TOKEN_RE.split(template)
        tokens = _APACHE_TOKEN_RE.findall(template)
        rx = []
        self.mapping: list[tuple[str, int, str]] = []
        gi = 0
        for i, part in enumerate(parts):
            rx.append(re.escape(part))
            if i < len(tokens):
                tok = tokens[i]
                gi += 1
                action = self.ACTIONS.get(tok)
                self.mapping.append((tok, gi, action))
                rx.append(self._var_pattern(tok, part, parts[i + 1] if i + 1 < len(parts) else ""))
        self.re = re.compile("".join(rx))

    @staticmethod
    def _var_pattern(tok: str, prev_lit: str, next_lit: str) -> str:
        if tok == "t":
            return r"\[([^\]]+)\]"
        if prev_lit.rstrip().endswith('"') or next_lit.lstrip().startswith('"'):
            return r'((?:\\.|[^"\\])*)'
        return r"(\S*)"

    def parse_line(self, line, line_no, offset=None, length=None):
        m = self.re.match(line)
        if not m:
            return ErrorLine(line_no, offset, length, "apache_template_mismatch", line[:512])
        rec = ParsedLine(line_no=line_no, line_offset=offset, line_len=length)
        query = None
        for tok, gi, action in self.mapping:
            val = m.group(gi)
            if val is None or val == "-":
                continue
            if action == "ip":
                rec.ip = norm_ip(val)
            elif action == "time_clf":
                rec.ts = clf_time_to_ms(val)
            elif action == "request":
                rec.method, rec.url = split_request(unescape_log(val))
            elif action == "status":
                rec.status = to_int(val)
            elif action == "bytes_out":
                rec.bytes_out = to_int(val, minus_is_zero=True)
            elif action == "bytes_in":
                rec.bytes_in = to_int(val, minus_is_zero=True)
            elif action == "time_taken_us":
                try:
                    rec.time_taken_ms = float(val) / 1000.0
                except ValueError:
                    pass
            elif action == "referer":
                rec.referer = unescape_log(val)
            elif action == "ua":
                rec.ua = unescape_log(val)
            elif action == "host":
                rec.host = val
            elif action == "url_only":
                rec.url = val
            elif action == "query":
                query = val
        if rec.url and query and query != "-":
            rec.url = rec.url + ("?" + query if not query.startswith("?") else query)
        return rec
