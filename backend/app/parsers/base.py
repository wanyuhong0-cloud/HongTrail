"""解析器基类与时间/文本工具。所有解析器只做"一行 → 结构化记录"，不做 IO。"""
import calendar
import re
from dataclasses import dataclass
from datetime import datetime, timezone

MONTHS = {"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
          "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12}

_CLF_TIME_RE = re.compile(
    r"^(\d{1,2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})"
    r"(?:\s+([+-])(\d{2})(\d{2}))?$")


@dataclass
class ParsedLine:
    line_no: int
    line_offset: int | None = None   # 普通文件：行起始字节偏移；GZ：None
    line_len: int | None = None      # 含换行符的字节长度
    ts: int | None = None            # UTC 毫秒
    ip: str | None = None
    method: str | None = None
    url: str | None = None
    status: int | None = None
    bytes_in: int | None = None
    bytes_out: int | None = None
    referer: str | None = None
    ua: str | None = None
    host: str | None = None
    time_taken_ms: float | None = None


@dataclass
class ErrorLine:
    line_no: int
    offset: int | None
    length: int | None
    reason: str
    sample: str


class LogParser:
    key = "base"
    version = 1

    def reset(self):
        """每个文件开始解析前调用，重置状态（如 IIS #Fields）。"""

    def parse_line(self, line: str, line_no: int,
                   offset: int | None = None, length: int | None = None):
        """返回 ParsedLine / ErrorLine / None(指令行，跳过且不计错误)。"""
        raise NotImplementedError


# ---------- 时间解析 ----------

def clf_time_to_ms(s: str) -> int | None:
    """19/Nov/2025:10:32:22 +0800 → UTC ms。无时区时按本机时区。"""
    m = _CLF_TIME_RE.match(s.strip())
    if not m:
        return None
    d, mon, y, hh, mm, ss, sign, tzh, tzm = m.groups()
    mon_n = MONTHS.get(mon.lower())
    if not mon_n:
        return None
    try:
        dt = datetime(int(y), mon_n, int(d), int(hh), int(mm), int(ss))
    except ValueError:
        return None
    if sign:
        off = int(tzh) * 3600 + int(tzm) * 60
        dt = dt.replace(tzinfo=timezone.utc)
        ep = int(dt.timestamp()) - (off if sign == "+" else -off)
    else:
        ep = int(dt.timestamp())  # naive → 本机时区
    return ep * 1000


def iso8601_to_ms(s: str) -> int | None:
    try:
        t = s.strip()
        if t.endswith("Z"):
            t = t[:-1] + "+00:00"
        dt = datetime.fromisoformat(t)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return int(dt.timestamp() * 1000)
    except Exception:
        return None


def naive_to_ms(s: str, fmts: list[str], tz: str | None = None) -> int | None:
    """无时区字符串按指定时区（缺省本机时区）解析。"""
    import zoneinfo
    dt = None
    for f in fmts:
        try:
            dt = datetime.strptime(s.strip(), f)
            break
        except ValueError:
            continue
    if dt is None:
        return None
    if tz:
        try:
            dt = dt.replace(tzinfo=zoneinfo.ZoneInfo(tz))
        except Exception:
            return None
    return int(dt.timestamp() * 1000)


def w3c_utc_to_ms(date: str, time: str) -> int | None:
    """IIS W3C 的 date/time 为 UTC（GMT）。"""
    try:
        dt = datetime.strptime(f"{date} {time}", "%Y-%m-%d %H:%M:%S")
        return calendar.timegm(dt.timetuple()) * 1000
    except ValueError:
        return None


# ---------- 文本工具 ----------

_ESC_RE = re.compile(r'\\["\\ntr]|\\x[0-9a-fA-F]{2}')
_ESC_MAP = {'\\"': '"', "\\\\": "\\", "\\n": "\n", "\\t": "\t", "\\r": "\r"}


def unescape_log(s: str) -> str:
    if "\\" not in s:
        return s

    def sub(m):
        t = m.group(0)
        if t in _ESC_MAP:
            return _ESC_MAP[t]
        try:
            return chr(int(t[2:], 16))
        except ValueError:
            return t

    return _ESC_RE.sub(sub, s)


def split_request(req: str) -> tuple[str | None, str | None]:
    """"GET /path HTTP/1.1" → (method, url)；无法识别时 url=原文。"""
    if not req or req == "-":
        return None, None
    m = re.match(r"^([A-Za-z]{1,16})\s+(\S+)(?:\s+\S+)?$", req)
    if m:
        return m.group(1), m.group(2)
    return None, req


def norm_ip(ip: str | None) -> str | None:
    if not ip or ip == "-":
        return None
    if ip.startswith("::ffff:") and "." in ip[7:]:
        return ip[7:]  # IPv4-mapped IPv6 还原
    return ip


def to_int(v: str | None, minus_is_zero: bool = False) -> int | None:
    if v is None or v == "" or v == "-":
        return 0 if minus_is_zero else None
    try:
        return int(v)
    except ValueError:
        return None
