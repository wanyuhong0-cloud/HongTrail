"""IIS W3C 日志解析器：按每个文件的 #Fields 指令动态解析。

- W3C 规范中 date/time 为 UTC（GMT），按 UTC 入库，展示层转时区。
- IIS 用 '+' 编码字段内空格，解析 UA/Referer/URI 时还原。
- #Version/#Software/#Date 等其他指令行跳过且不计错误。
"""
from .base import LogParser, ParsedLine, ErrorLine, w3c_utc_to_ms, to_int

_ALIAS = {
    "ip": "c-ip",
    "method": "cs-method",
    "status": "sc-status",
    "bytes_out": "sc-bytes",
    "bytes_in": "cs-bytes",
    "time_taken_ms": "time-taken",
}


class IisW3cParser(LogParser):
    key = "iis_w3c"
    version = 1

    def __init__(self, fields: list[str] | None = None):
        self._init_fields = list(fields) if fields else None
        self.fields = list(fields) if fields else None

    def reset(self):
        self.fields = list(self._init_fields) if self._init_fields else None

    def parse_line(self, line, line_no, offset=None, length=None):
        if line.startswith("#"):
            if line.lower().startswith("#fields"):
                parts = line.split(None, 1)
                if len(parts) == 2:
                    self.fields = parts[1].split()
                return None  # 指令行
            return None
        if not self.fields:
            return ErrorLine(line_no, offset, length, "missing_fields_directive", line[:512])
        parts = line.split()
        if len(parts) != len(self.fields):
            return ErrorLine(line_no, offset, length, "field_count_mismatch", line[:512])
        rec = dict(zip(self.fields, parts))

        def g(name):
            v = rec.get(name, "-")
            return None if v in ("-", "") else v

        def g_dec(name):
            v = g(name)
            return v.replace("+", " ") if v else None

        ts = None
        d, t = g("date"), g("time")
        if d and t:
            ts = w3c_utc_to_ms(d, t)
        ip = g("c-ip")
        if not ip:
            ip = g("s-ip")
        method = g("cs-method")
        stem, query = g_dec("cs-uri-stem"), g("cs-uri-query")
        url = None
        if stem:
            url = stem + (("?" + query) if query else "")
        ua = g_dec("cs(User-Agent)")
        referer = g_dec("cs(Referer)")
        host = g("cs(Host)")
        status = to_int(g("sc-status"))
        bytes_out = to_int(g("sc-bytes"))
        bytes_in = to_int(g("cs-bytes"))
        tt = to_int(g("time-taken"))
        return ParsedLine(line_no=line_no, line_offset=offset, line_len=length,
                          ts=ts, ip=ip, method=method, url=url, status=status,
                          bytes_in=bytes_in, bytes_out=bytes_out,
                          referer=referer, ua=ua, host=host,
                          time_taken_ms=float(tt) if tt is not None else None)
