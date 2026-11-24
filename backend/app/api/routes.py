"""REST API：引导令牌 / 任务 / 文件浏览 / 格式 / 统计 / 检索 / 原始回读 / 设置。"""
import json
import shutil
import sqlite3
import time
from collections import defaultdict
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from ..config import APP_VERSION
from ..core.db import connect, WriterQueue
from ..core.fsutil import list_dir, list_drives
from ..core.filters import SensitiveFilter, mask_ip, mask_url
from ..engine.rawread import RawReader, SourceChangedError, SourceMissingError
from ..engine.tasks import TaskManager
from ..engine.writer import fn_set_task_status
from ..parsers import get_parser
from ..parsers.detect import detect_format

router = APIRouter(prefix="/api")

TOP_DIMS = {
    "ip": ("agg_ip", "ip_id", "dict_ips"),
    "url": ("agg_url", "url_id", "dict_urls"),
    "ua": ("agg_ua", "ua_id", "dict_uas"),
    "referer": ("agg_referer", "referer_id", "dict_referers"),
    "host": ("agg_host", "host_id", "dict_hosts"),
}


def _conn(request: Request) -> sqlite3.Connection:
    conn = connect(request.app.state.cfg.db_path, readonly=True)
    conn.row_factory = sqlite3.Row
    return conn


def _mask(request: Request) -> SensitiveFilter:
    return request.app.state.filter


def _get_task(request: Request, tid: int) -> sqlite3.Row:
    conn = _conn(request)
    try:
        row = conn.execute("SELECT * FROM tasks WHERE id=?", (tid,)).fetchone()
        if row is None:
            raise HTTPException(404, f"任务 {tid} 不存在")
        return row
    finally:
        conn.close()


# ============================================================ 引导与状态

class BootstrapBody(BaseModel):
    token: str


@router.post("/bootstrap")
def bootstrap(request: Request, body: BootstrapBody):
    tm = request.app.state.tokens
    if not tm.consume_bootstrap(body.token):
        raise HTTPException(401, "引导令牌无效，请通过主程序重新启动")
    resp = JSONResponse({"session_token": tm.current_session()})
    # HttpOnly + SameSite=Strict：JS 不可读、跨站请求不携带；随主程序进程失效
    resp.set_cookie("la_session", tm.current_session(),
                    max_age=90 * 24 * 3600, httponly=True,
                    samesite="strict", path="/")
    return resp


@router.get("/health")
def health(request: Request):
    return {"ok": True, "version": request.app.state.cfg.get("__version", APP_VERSION)}


# ============================================================ 文件浏览

@router.get("/fs/drives")
def fs_drives():
    return {"drives": list_drives()}


@router.get("/fs/list")
def fs_list(path: str | None = None):
    try:
        return list_dir(path)
    except FileNotFoundError as e:
        raise HTTPException(404, str(e))
    except PermissionError as e:
        raise HTTPException(403, str(e))


# ============================================================ 日志格式

@router.get("/formats")
def formats(request: Request):
    conn = _conn(request)
    try:
        rows = conn.execute("SELECT * FROM log_formats ORDER BY is_builtin DESC, key").fetchall()
        return {"formats": [dict(r) for r in rows]}
    finally:
        conn.close()


class FormatPreviewBody(BaseModel):
    parser_type: str
    template: str | None = None
    fields: list[str] | None = None
    sample_text: str
    server_tz: str | None = None
    trusted_proxy: bool = False


@router.post("/formats/preview")
def formats_preview(request: Request, body: FormatPreviewBody):
    try:
        parser = get_parser(body.parser_type, body.template,
                           json.dumps(body.fields or []), {
                               "server_tz": body.server_tz,
                               "trusted_proxy": body.trusted_proxy})
    except Exception as e:
        raise HTTPException(400, f"格式无效：{e}")
    rows, errors = [], []
    for i, ln in enumerate(body.sample_text.splitlines(), 1):
        if not ln.strip():
            continue
        r = parser.parse_line(ln, i)
        if r is None:
            continue
        d = r.__dict__ if hasattr(r, "__dict__") else vars(r)
        if hasattr(r, "reason"):
            errors.append({"line_no": i, "reason": r.reason})
        else:
            rows.append({k: v for k, v in d.items()
                         if k in ("ts", "ip", "method", "url", "status",
                                  "bytes_in", "bytes_out", "referer", "ua", "host")})
    return {"parsed": rows[:20], "parsed_count": len(rows), "error_count": len(errors),
            "errors": errors[:10]}


class CustomFormatBody(BaseModel):
    name: str
    parser_type: str
    template: str | None = None
    fields: list[str] | None = None


@router.post("/formats")
def add_format(request: Request, body: CustomFormatBody):
    if body.parser_type not in ("nginx_template", "apache_template", "iis_fields"):
        raise HTTPException(400, "自定义格式仅支持 nginx_template/apache_template/iis_fields")
    key = f"custom_{abs(hash((body.name, body.parser_type, body.template))) % 10**10}_{int(time.time())}"
    conn = connect(request.app.state.cfg.db_path)
    try:
        conn.execute(
            "INSERT INTO log_formats(key,name,family,parser_type,template,fields_json,"
            "is_builtin,version) VALUES(?,?,?,?,?,?,0,1)",
            (key, body.name, "web", body.parser_type, body.template,
             json.dumps(body.fields or [], ensure_ascii=False)))
        conn.commit()
    finally:
        conn.close()
    return {"key": key}


# ============================================================ 任务

class TaskCreateBody(BaseModel):
    name: str | None = None
    files: list = Field(..., min_length=1)
    display_tz: str | None = None
    options: dict | None = None


@router.post("/tasks")
def create_task(request: Request, body: TaskCreateBody):
    tm: TaskManager = request.app.state.tasks
    paths = []
    overrides = {}
    for item in body.files:
        if isinstance(item, str):
            paths.append(item)
        elif isinstance(item, dict) and item.get("path"):
            paths.append(item["path"])
            if item.get("format"):
                overrides[str(item["path"])] = item["format"]
        else:
            raise HTTPException(400, f"文件参数无效：{item!r}")
    try:
        tid = tm.create_task(body.name or f"分析任务-{time.strftime('%Y%m%d-%H%M%S')}",
                             paths, body.display_tz, body.options)
    except FileNotFoundError as e:
        raise HTTPException(400, str(e))
    if overrides:
        _apply_format_overrides(request, tid, overrides)
    return {"task_id": tid}


def _apply_format_overrides(request: Request, tid: int, overrides: dict):
    conn = connect(request.app.state.cfg.db_path)
    try:
        for p, key in overrides.items():
            conn.execute("UPDATE source_files SET format_key=? WHERE task_id=? AND original_path=?",
                         (key, tid, str(__import__("pathlib").Path(p).resolve())))
        conn.commit()
    finally:
        conn.close()


@router.get("/tasks")
def list_tasks(request: Request):
    conn = _conn(request)
    try:
        rows = conn.execute(
            "SELECT t.*, (SELECT COUNT(*) FROM task_files tf WHERE tf.task_id=t.id) file_count"
            " FROM tasks t ORDER BY t.id DESC LIMIT 200").fetchall()
        return {"tasks": [dict(r) for r in rows]}
    finally:
        conn.close()


@router.get("/tasks/{tid}")
def task_detail(request: Request, tid: int):
    _get_task(request, tid)
    conn = _conn(request)
    try:
        files = conn.execute(
            "SELECT id,file_name,original_path,size_bytes,format_key,encoding,encoding_conf,"
            "is_gz,line_count,parsed_lines,error_line_count,status,cursor_line,sha256"
            " FROM source_files WHERE task_id=? ORDER BY id", (tid,)).fetchall()
        return {"task": dict(_get_task(request, tid)), "files": [dict(f) for f in files]}
    finally:
        conn.close()


@router.post("/tasks/{tid}/start")
def task_start(request: Request, tid: int):
    task = _get_task(request, tid)
    conn = _conn(request)
    try:
        bad = conn.execute(
            "SELECT file_name, format_key FROM source_files"
            " WHERE task_id=? AND (format_key IS NULL OR format_key='unknown')"
            " AND status!='parsed'", (tid,)).fetchall()
    finally:
        conn.close()
    if bad:
        names = "、".join(r["file_name"] for r in bad)
        raise HTTPException(400, f"以下文件无法自动识别格式，请先指定格式：{names}")
    if task["status"] in ("running",):
        raise HTTPException(400, "任务正在运行")
    try:
        request.app.state.tasks.start(tid)
    except RuntimeError as e:
        raise HTTPException(400, str(e))
    return {"ok": True}


@router.post("/tasks/{tid}/pause")
def task_pause(request: Request, tid: int):
    request.app.state.tasks.pause(tid)
    return {"ok": True}


@router.post("/tasks/{tid}/resume")
def task_resume(request: Request, tid: int):
    try:
        request.app.state.tasks.resume(tid)
    except RuntimeError as e:
        raise HTTPException(400, str(e))
    return {"ok": True}


@router.post("/tasks/{tid}/cancel")
def task_cancel(request: Request, tid: int):
    request.app.state.tasks.cancel(tid)
    return {"ok": True}


@router.get("/tasks/{tid}/progress")
def task_progress(request: Request, tid: int):
    _get_task(request, tid)
    return request.app.state.tasks.progress(tid)


@router.delete("/tasks/{tid}")
def task_delete(request: Request, tid: int, purge: bool = True):
    _get_task(request, tid)
    if tid in request.app.state.tasks.running():
        raise HTTPException(400, "任务正在运行，请先取消")
    cfg = request.app.state.cfg

    def _del(conn, w):
        cur = conn.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            fids = [r[0] for r in cur.execute(
                "SELECT id FROM source_files WHERE task_id=?", (tid,)).fetchall()]
            for t in ("records", "parse_errors", "task_files", "source_files",
                      "agg_time", "agg_status", "agg_method", "agg_ip", "agg_url",
                      "agg_ua", "agg_referer", "agg_host",
                      "security_events", "security_event_hits"):
                col = "task_id"
                cur.execute(f"DELETE FROM {t} WHERE {col}=?", (tid,))
            cur.execute("DELETE FROM tasks WHERE id=?", (tid,))
            conn.commit()
            return fids
        except Exception:
            conn.rollback()
            raise

    fids = request.app.state.writer.submit(_del).result(120)
    if purge:
        for fid in fids:
            for suffix in (".dec", ".idx", ".meta.json", ".lock"):
                (cfg.cache_gz / f"fid{fid}{suffix}").unlink(missing_ok=True)
    return {"ok": True, "removed_files": len(fids)}


# ============================================================ 统计

def _bucket_range(from_ts, to_ts):
    return (int(from_ts) if from_ts else None, int(to_ts) if to_ts else None)


@router.get("/tasks/{tid}/stats/overview")
def stats_overview(request: Request, tid: int, from_ts: int | None = None,
                   to_ts: int | None = None):
    _get_task(request, tid)
    lo, hi = _bucket_range(from_ts, to_ts)
    conn = _conn(request)
    try:
        t = dict(_get_task(request, tid))
        conds = ["task_id=?"]
        params = [tid]
        if lo:
            conds.append("bucket>=?")
            params.append(lo)
        if hi:
            conds.append("bucket<=?")
            params.append(hi)
        pv = conn.execute(
            f"SELECT COALESCE(SUM(requests),0) FROM agg_time WHERE {' AND '.join(conds)}",
            params).fetchone()[0]
        uv_cond = ""
        uv_params = [tid]
        if lo:
            uv_cond += " AND last_ts >= ?"
            uv_params.append(lo)
        if hi:
            uv_cond += " AND first_ts <= ?"
            uv_params.append(hi)
        uv = conn.execute("SELECT COUNT(*) FROM agg_ip WHERE task_id=?" + uv_cond,
                          uv_params).fetchone()[0]
        dua = conn.execute("SELECT COUNT(*) FROM agg_ua WHERE task_id=?", (tid,)).fetchone()[0]
        durl = conn.execute("SELECT COUNT(*) FROM agg_url WHERE task_id=?", (tid,)).fetchone()[0]
        status = conn.execute(
            "SELECT status, cnt FROM agg_status WHERE task_id=? ORDER BY cnt DESC", (tid,)).fetchall()
        methods = conn.execute(
            "SELECT method, cnt FROM agg_method WHERE task_id=? ORDER BY cnt DESC", (tid,)).fetchall()
        errs = conn.execute(
            "SELECT reason, COUNT(*) c FROM parse_errors WHERE task_id=? GROUP BY reason"
            " ORDER BY c DESC LIMIT 10", (tid,)).fetchall()
        # 扩展指标：流量、状态码分类、404、Referer/Host 数量、安全事件分布
        traffic_bytes = conn.execute(
            f"SELECT COALESCE(SUM(bytes_out),0) FROM agg_time WHERE {' AND '.join(conds)}",
            params).fetchone()[0]
        class_counts = {f"s{i}xx": 0 for i in range(1, 6)}
        for r in status:
            code = r[0]
            if code:
                cls = int(code) // 100
                if 1 <= cls <= 5:
                    class_counts[f"s{cls}xx"] += r[1]
        code404 = next((r[1] for r in status if r[0] == 404), 0)
        total_status = sum(r[1] for r in status) or 0
        referer_count = conn.execute(
            "SELECT COUNT(*) FROM agg_referer WHERE task_id=?", (tid,)).fetchone()[0]
        host_count = conn.execute(
            "SELECT COUNT(*) FROM agg_host WHERE task_id=?", (tid,)).fetchone()[0]
        sec_rows = conn.execute(
            "SELECT severity, COUNT(*) FROM security_events WHERE task_id=?"
            " GROUP BY severity", (tid,)).fetchall()
        sec = {r[0]: r[1] for r in sec_rows}
        security_total = sum(sec.values())
        mf = request.app.state.filter
        return {
            "task": {k: t[k] for k in ("id", "name", "status", "total_lines",
                                       "parsed_lines", "error_lines", "time_min",
                                       "time_max", "display_tz", "created_at", "stage")},
            "pv": pv, "uv": uv, "distinct_ua": dua, "distinct_url": durl,
            "traffic_bytes": traffic_bytes,
            **class_counts,
            "code404": {"cnt": code404,
                        "pct": round(code404 * 100.0 / total_status, 1) if total_status else 0},
            "referer_count": referer_count, "host_count": host_count,
            "security": {"total": security_total,
                         "high": sec.get("high", 0),
                         "suspicious": sec.get("suspicious", 0),
                         "undetermined": sec.get("undetermined", 0),
                         "info": sec.get("info", 0)},
            "status": [{"status": r[0], "cnt": r[1]} for r in status],
            "methods": [{"method": r[0], "cnt": r[1]} for r in methods],
            "error_reasons": [{"reason": r[0], "cnt": r[1]} for r in errs],
            "stat_note": "PV=解析成功行数；UV=独立客户端 IP 数（基于导入快照，支持时间范围）；状态码分类/404/流量均来自实际分析结果",
        }
    finally:
        conn.close()


@router.get("/tasks/{tid}/stats/trend")
def stats_trend(request: Request, tid: int, granularity: str = "hour",
                from_ts: int | None = None, to_ts: int | None = None):
    _get_task(request, tid)
    if granularity not in ("hour", "day"):
        raise HTTPException(400, "granularity 仅支持 hour/day")
    conn = _conn(request)
    try:
        div = 1 if granularity == "hour" else 86400000
        conds = ["task_id=?"]
        params = [tid]
        if from_ts:
            conds.append("bucket>=?")
            params.append(int(from_ts))
        if to_ts:
            conds.append("bucket<=?")
            params.append(int(to_ts))
        rows = conn.execute(
            f"SELECT (bucket/{div})*{div} AS b, SUM(requests) r, SUM(s4xx) s4,"
            f" SUM(s5xx) s5, SUM(bytes_out) bo FROM agg_time"
            f" WHERE {' AND '.join(conds)} GROUP BY b ORDER BY b",
            params).fetchall()
        return {"granularity": granularity,
                "points": [{"bucket": r[0], "requests": r[1], "s4xx": r[2],
                            "s5xx": r[3], "bytes_out": r[4]} for r in rows]}
    finally:
        conn.close()


@router.get("/tasks/{tid}/stats/top")
def stats_top(request: Request, tid: int, dim: str = "ip",
              limit: int = 50, offset: int = 0):
    if dim not in TOP_DIMS:
        raise HTTPException(400, f"dim 仅支持 {'/'.join(TOP_DIMS)}")
    agg, k, dt = TOP_DIMS[dim]
    limit = max(1, min(limit, 500))
    full = dim in ("ip", "url")
    cols = ("a.requests, a.s4xx, a.s5xx, a.bytes_out, a.first_ts, a.last_ts"
            if full else
            "a.requests, NULL AS s4xx, NULL AS s5xx, NULL AS bytes_out, "
            "NULL AS first_ts, NULL AS last_ts")
    conn = _conn(request)
    try:
        rows = conn.execute(
            f"SELECT {cols},"
            f" d.id AS dim_id, d.value AS label FROM {agg} a"
            f" JOIN {dt} d ON d.id=a.{k} WHERE a.task_id=?"
            f" ORDER BY a.requests DESC LIMIT ? OFFSET ?",
            (tid, limit, offset)).fetchall()
        mf = _mask(request)
        out = []
        for r in rows:
            d = dict(r)
            if dim == "ip":
                d["label"] = mask_ip(d["label"], mf.ip_mode)
            if dim == "url":
                d["label"] = mask_url(d["label"], mf.conf.get("url_param_mask", True))
            out.append(d)
        total = conn.execute(f"SELECT COUNT(*) FROM {agg} WHERE task_id=?", (tid,)).fetchone()[0]
        return {"dim": dim, "total": total, "items": out}
    finally:
        conn.close()


def _range_ms(key: str | None) -> int | None:
    """详情时间窗：7d/24h/30m；all/0 表示全量。"""
    key = (key or "7d").strip().lower()
    if key in ("all", "0", ""):
        return None
    try:
        n = float(key[:-1])
        unit = {"m": 60_000, "h": 3_600_000, "d": 86_400_000}[key[-1]]
        return int(n * unit)
    except Exception:
        return 7 * 86_400_000


def _dim_detail(request, tid, dim, did, range_="7d"):
    if dim not in TOP_DIMS:
        raise HTTPException(400, "dim 无效")
    agg, k, dt = TOP_DIMS[dim]
    full = dim in ("ip", "url")
    a_cols = ("requests, s4xx, s5xx, bytes_out, first_ts, last_ts" if full else
              "requests, NULL AS s4xx, NULL AS s5xx, NULL AS bytes_out, "
              "NULL AS first_ts, NULL AS last_ts")
    conn = _conn(request)
    try:
        label = conn.execute(f"SELECT value FROM {dt} WHERE id=?", (did,)).fetchone()
        if label is None:
            raise HTTPException(404, "对象不存在")
        a = conn.execute(
            f"SELECT {a_cols} FROM {agg}"
            f" WHERE task_id=? AND {k}=?", (tid, did)).fetchone()
        delta = _range_ms(range_)
        max_ts = a["last_ts"] if a and a["last_ts"] else conn.execute(
            f"SELECT MAX(ts) FROM records WHERE task_id=? AND {k}=?", (tid, did)).fetchone()[0]
        since = max_ts - delta if (max_ts and delta) else None
        win = " AND ts>=?" if since else ""
        params = [tid, did] + ([since] if since else [])
        statuses = conn.execute(
            "SELECT status, COUNT(*) c FROM records WHERE task_id=? AND "
            + k + "=?" + win + " GROUP BY status ORDER BY c DESC LIMIT 100",
            params).fetchall()
        timeline = conn.execute(
            "SELECT (ts/3600000)*3600000 b, COUNT(*) c FROM records"
            " WHERE task_id=? AND " + k + "=?" + " GROUP BY b ORDER BY b",
            (tid, did)).fetchall()
        other_k, other_dict = ("url_id", "dict_urls") if dim == "ip" else (
            "ip_id", "dict_ips") if dim == "url" else ("ip_id", "dict_ips")
        others = conn.execute(
            f"SELECT od.value AS label, COUNT(*) c FROM records r"
            f" JOIN {other_dict} od ON od.id=r.{other_k}"
            f" WHERE r.task_id=? AND r.{k}=?"
            + (" AND r.ts>=?" if since else "") +
            f" GROUP BY r.{other_k} ORDER BY c DESC LIMIT 20",
            params).fetchall()
        uas = conn.execute(
            "SELECT dua.value AS label, COUNT(*) c FROM records r"
            " JOIN dict_uas dua ON dua.id=r.ua_id"
            " WHERE r.task_id=? AND " + k + "=?"
            + (" AND r.ts>=?" if since else "") +
            " GROUP BY r.ua_id ORDER BY c DESC LIMIT 20",
            params).fetchall()
        mf = _mask(request)
        lab = label[0]
        if dim == "ip":
            lab = mask_ip(lab, mf.ip_mode)
        if dim == "url":
            lab = mask_url(lab, mf.conf.get("url_param_mask", True))
        others = [{"label": mask_url(o["label"], mf.conf.get("url_param_mask", True))
                   if other_k == "url_id" else
                   (mask_ip(o["label"], mf.ip_mode) if other_k == "ip_id" else o["label"]),
                   "cnt": o["c"]} for o in others]
        return {
            "dim": dim, "dim_id": did, "label": lab,
            "agg": dict(a) if a else None,
            "range": {"key": range_, "since": since, "until": max_ts},
            "statuses": [{"status": s[0], "cnt": s[1]} for s in statuses],
            "timeline": [{"bucket": t[0], "cnt": t[1]} for t in timeline],
            "top_others": others,
            "top_uas": [{"label": u["label"], "cnt": u["c"]} for u in uas],
        }
    finally:
        conn.close()


@router.get("/tasks/{tid}/ip/{ip_id}")
def ip_detail(request: Request, tid: int, ip_id: int, range: str = "7d"):
    _get_task(request, tid)
    return _dim_detail(request, tid, "ip", ip_id, range)


@router.get("/tasks/{tid}/url/{url_id}")
def url_detail(request: Request, tid: int, url_id: int, range: str = "7d"):
    _get_task(request, tid)
    return _dim_detail(request, tid, "url", url_id, range)


@router.get("/tasks/{tid}/ua/{ua_id}")
def ua_detail(request: Request, tid: int, ua_id: int, range: str = "7d"):
    _get_task(request, tid)
    return _dim_detail(request, tid, "ua", ua_id, range)


# ============================================================ 原始日志检索

def _like_kw(kw: str) -> str:
    esc = kw.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{esc}%"


def _build_record_filters(request: Request, tid: int, *, ip=None, ip_id=None,
                          url_id=None, ua_id=None, url_kw=None, ua_kw=None,
                          referer_kw=None, host=None, keyword=None, status=None,
                          statuses=None, status_class=None, method=None,
                          file_id=None, from_ts=None, to_ts=None, risk=None,
                          sec_only=False):
    conds = ["r.task_id=?"]
    params: list = [tid]
    if ip_id:
        conds.append("r.ip_id=?"); params.append(ip_id)
    if url_id:
        conds.append("r.url_id=?"); params.append(url_id)
    if ua_id:
        conds.append("r.ua_id=?"); params.append(ua_id)
    if ip:
        if "*" in ip:
            prefix = ip.split("*")[0].rstrip(".")
            prefix_esc = prefix.replace("%", "\\%").replace("_", "\\_")
            conds.append("r.ip_id IN (SELECT id FROM dict_ips WHERE value LIKE ? ESCAPE '\\')")
            params.append(prefix_esc + "%")
        else:
            ip_esc = ip.replace("%", "\\%").replace("_", "\\_")
            conds.append("r.ip_id IN (SELECT id FROM dict_ips WHERE value=? OR value LIKE ? ESCAPE '\\')")
            params.extend([ip, ip_esc + "%"])
    if url_kw:
        kw = _like_kw(url_kw)
        cnt = _dict_match_count(request, "dict_urls", kw)
        if cnt > 1000:
            raise HTTPException(400, f"URL 关键字匹配 {cnt} 个不同 URL，请缩小范围")
        conds.append("r.url_id IN (SELECT id FROM dict_urls WHERE value LIKE ? ESCAPE '\\' OR path_norm LIKE ? ESCAPE '\\')")
        params.extend([kw, kw])
    if ua_kw:
        conds.append("r.ua_id IN (SELECT id FROM dict_uas WHERE value LIKE ? ESCAPE '\\')")
        params.append(_like_kw(ua_kw))
    if referer_kw:
        conds.append("r.referer_id IN (SELECT id FROM dict_referers WHERE value LIKE ? ESCAPE '\\')")
        params.append(_like_kw(referer_kw))
    if host:
        conds.append("r.host_id IN (SELECT id FROM dict_hosts WHERE value LIKE ? ESCAPE '\\')")
        params.append(_like_kw(host))
    if keyword:
        kw = _like_kw(keyword)
        conds.append("(r.url_id IN (SELECT id FROM dict_urls WHERE value LIKE ? ESCAPE '\\')"
                     " OR r.ua_id IN (SELECT id FROM dict_uas WHERE value LIKE ? ESCAPE '\\')"
                     " OR r.referer_id IN (SELECT id FROM dict_referers WHERE value LIKE ? ESCAPE '\\'))")
        params.extend([kw, kw, kw])
    if status is not None:
        conds.append("r.status=?"); params.append(status)
    if statuses:
        vals = []
        for s in str(statuses).split(","):
            s = s.strip()
            if s.isdigit():
                vals.append(int(s))
        if vals:
            conds.append(f"r.status IN ({','.join('?' * len(vals))})")
            params.extend(vals)
    if status_class:
        sc = str(status_class).strip().lower().replace("xx", "").replace("x", "")
        if sc.isdigit() and 1 <= int(sc) <= 5:
            lo = int(sc) * 100
            conds.append("r.status>=? AND r.status<=?")
            params.extend([lo, lo + 99])
    if method:
        conds.append("r.method=?"); params.append(method.upper())
    if file_id:
        conds.append("r.file_id=?"); params.append(file_id)
    if from_ts:
        conds.append("r.ts>=?"); params.append(int(from_ts))
    if to_ts:
        conds.append("r.ts<=?"); params.append(int(to_ts))
    if risk:
        conds.append("r.id IN (SELECT h.record_id FROM security_event_hits h"
                     " JOIN security_events se ON se.id=h.event_id"
                     " WHERE se.task_id=? AND se.severity=?)")
        params.extend([tid, risk])
    if sec_only:
        conds.append("r.id IN (SELECT h.record_id FROM security_event_hits h"
                     " WHERE h.task_id=?)")
        params.append(tid)
    return " AND ".join(conds), params


_RECORD_SELECT = (
    "SELECT r.id, r.ts, r.line_no, r.file_id, r.method, r.status, r.bytes_in,"
    " r.bytes_out, r.time_taken_ms, di.value ip, du.value url, dua.value ua,"
    " dr.value referer, dh.value host, sf.file_name"
    " FROM records r"
    " LEFT JOIN dict_ips di ON di.id=r.ip_id"
    " LEFT JOIN dict_urls du ON du.id=r.url_id"
    " LEFT JOIN dict_uas dua ON dua.id=r.ua_id"
    " LEFT JOIN dict_referers dr ON dr.id=r.referer_id"
    " LEFT JOIN dict_hosts dh ON dh.id=r.host_id"
    " JOIN source_files sf ON sf.id=r.file_id")

_SORT_COLS = {"ts": "r.ts", "status": "r.status", "method": "r.method",
             "bytes_out": "r.bytes_out", "bytes_in": "r.bytes_in"}


def _record_query_args(request, tid, **kw):
    """搜索与导出共用的参数集（保留兼容）。"""
    return _build_record_filters(request, tid, **kw)


@router.get("/tasks/{tid}/records")
def search_records(request: Request, tid: int, ip: str | None = None,
                   ip_id: int | None = None, url_id: int | None = None,
                   ua_id: int | None = None, url_kw: str | None = None,
                   ua_kw: str | None = None, referer_kw: str | None = None,
                   host: str | None = None, keyword: str | None = None,
                   status: int | None = None, statuses: str | None = None,
                   status_class: str | None = None,
                   method: str | None = None,
                   file_id: int | None = None, from_ts: int | None = None,
                   to_ts: int | None = None,
                   risk: str | None = None, sec_only: bool = False,
                   sort: str = "ts", order: str = "desc",
                   page: int = 1, page_size: int = 50):
    _get_task(request, tid)
    where, params = _build_record_filters(
        request, tid, ip=ip, ip_id=ip_id, url_id=url_id, ua_id=ua_id,
        url_kw=url_kw, ua_kw=ua_kw, referer_kw=referer_kw, host=host,
        keyword=keyword, status=status, statuses=statuses,
        status_class=status_class, method=method, file_id=file_id,
        from_ts=from_ts, to_ts=to_ts, risk=risk, sec_only=sec_only)
    sort_col = _SORT_COLS.get(sort, "r.ts")
    order = "ASC" if order.lower() == "asc" else "DESC"
    page = max(1, page)
    page_size = max(1, min(page_size, 200))
    conn = _conn(request)
    try:
        total = conn.execute(
            f"SELECT COUNT(*) FROM records r WHERE {where}", params).fetchone()[0]
        rows = conn.execute(
            _RECORD_SELECT + f" WHERE {where} ORDER BY {sort_col} {order}, r.id {order}"
            f" LIMIT ? OFFSET ?",
            params + [page_size, (page - 1) * page_size]).fetchall()
        mf = _mask(request)
        items = []
        for r in rows:
            d = dict(r)
            if d.get("ts"):
                d["ts_iso"] = time.strftime(
                    "%Y-%m-%d %H:%M:%S", time.gmtime(d["ts"] / 1000)) + " UTC"
            items.append(mf.mask_record(d))
        return {"total": total, "page": page, "page_size": page_size, "items": items}
    finally:
        conn.close()


@router.get("/tasks/{tid}/records/export")
def export_records(request: Request, tid: int, ip: str | None = None,
                   ip_id: int | None = None, url_id: int | None = None,
                   ua_id: int | None = None, url_kw: str | None = None,
                   ua_kw: str | None = None, referer_kw: str | None = None,
                   host: str | None = None, keyword: str | None = None,
                   status: int | None = None, statuses: str | None = None,
                   status_class: str | None = None,
                   method: str | None = None,
                   file_id: int | None = None, from_ts: int | None = None,
                   to_ts: int | None = None,
                   risk: str | None = None, sec_only: bool = False,
                   sort: str = "ts", order: str = "desc"):
    """按当前筛选条件导出 CSV（服务端筛选与脱敏，默认上限 20 万行）。"""
    import csv
    import io
    _get_task(request, tid)
    where, params = _build_record_filters(
        request, tid, ip=ip, ip_id=ip_id, url_id=url_id, ua_id=ua_id,
        url_kw=url_kw, ua_kw=ua_kw, referer_kw=referer_kw, host=host,
        keyword=keyword, status=status, statuses=statuses,
        status_class=status_class, method=method, file_id=file_id,
        from_ts=from_ts, to_ts=to_ts, risk=risk, sec_only=sec_only)
    sort_col = _SORT_COLS.get(sort, "r.ts")
    order = "ASC" if order.lower() == "asc" else "DESC"
    conn = _conn(request)
    mf = _mask(request)

    def rows():
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["时间(UTC)", "IP", "方法", "URL", "状态码", "请求字节",
                    "响应字节", "耗时ms", "Referer", "User-Agent", "Host",
                    "文件名", "行号"])
        yield "\ufeff" + buf.getvalue()
        buf.seek(0); buf.truncate(0)
        cur = conn.execute(
            _RECORD_SELECT + f" WHERE {where} ORDER BY {sort_col} {order}, r.id {order}"
            f" LIMIT 200000", params)
        n = 0
        for r in cur:
            d = dict(r)
            d = mf.mask_record(d)
            ts = d.get("ts")
            ts_s = (time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(ts / 1000))
                    if ts else "")
            w.writerow([ts_s, d.get("ip") or "", d.get("method") or "",
                        d.get("url") or "", d.get("status") if d.get("status") is not None else "",
                        d.get("bytes_in") if d.get("bytes_in") is not None else "",
                        d.get("bytes_out") if d.get("bytes_out") is not None else "",
                        d.get("time_taken_ms") if d.get("time_taken_ms") is not None else "",
                        d.get("referer") or "", d.get("ua") or "", d.get("host") or "",
                        d.get("file_name") or "", d.get("line_no") or ""])
            n += 1
            if n % 500 == 0:
                yield buf.getvalue()
                buf.seek(0); buf.truncate(0)
        if buf.tell():
            yield buf.getvalue()
        conn.close()

    return StreamingResponse(
        rows(), media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f"attachment; filename=records_{tid}.csv"})


def _dict_match_count(request: Request, table: str, kw: str) -> int:
    conn = _conn(request)
    try:
        return conn.execute(
            f"SELECT COUNT(*) FROM {table} WHERE value LIKE ? ESCAPE '\\'", (kw,)).fetchone()[0]
    finally:
        conn.close()


@router.get("/tasks/{tid}/records/{rid}")
def record_detail(request: Request, tid: int, rid: int):
    _get_task(request, tid)
    conn = _conn(request)
    try:
        row = conn.execute(
            "SELECT r.*, sf.file_name, sf.original_path, sf.encoding, sf.is_gz"
            " FROM records r JOIN source_files sf ON sf.id=r.file_id"
            " WHERE r.id=? AND r.task_id=?", (rid, tid)).fetchone()
    finally:
        conn.close()
    if row is None:
        raise HTTPException(404, "记录不存在")
    d = dict(row)
    fi = {"id": d["file_id"], "original_path": d["original_path"],
          "is_gz": d["is_gz"], "encoding": d["encoding"],
          "size_bytes": 0, "mtime_utc": 0, "sha256": "", "file_name": d["file_name"]}
    fi.update({k: v for k, v in _src_file_row(request, d["file_id"]).items()})
    raw_reader: RawReader = request.app.state.raw
    try:
        raw = raw_reader.read_line(fi, d["line_offset"], d["line_len"], d["line_no"])
    except SourceChangedError as e:
        raise HTTPException(409, f"SOURCE_CHANGED: {e}")
    except SourceMissingError as e:
        raise HTTPException(410, f"SOURCE_MISSING: {e}")
    mf = _mask(request)
    out = mf.mask_record({
        "id": d["id"], "ts": d["ts"], "line_no": d["line_no"],
        "method": d["method"], "status": d["status"], "bytes_in": d["bytes_in"],
        "bytes_out": d["bytes_out"], "time_taken_ms": d["time_taken_ms"],
        "ip": _val(request, "dict_ips", d["ip_id"]),
        "url": _val(request, "dict_urls", d["url_id"]),
        "ua": _val(request, "dict_uas", d["ua_id"]),
        "referer": _val(request, "dict_referers", d["referer_id"]),
        "host": _val(request, "dict_hosts", d["host_id"]),
        "file_name": d["file_name"], "is_gz": bool(d["is_gz"]),
    })
    return {"record": out,
            "raw_line": mf.mask_line(raw, out.get("ip")),
            "stat_note": "原始行为导入时快照；IP/URL 按脱敏配置处理后展示"}


def _src_file_row(request: Request, fid: int) -> dict:
    conn = _conn(request)
    try:
        r = conn.execute(
            "SELECT original_path, size_bytes, mtime_utc, sha256, encoding, is_gz,"
            " file_name FROM source_files WHERE id=?", (fid,)).fetchone()
        return dict(r) if r else {}
    finally:
        conn.close()


def _val(request: Request, table: str, vid) -> str | None:
    if vid is None:
        return None
    conn = _conn(request)
    try:
        r = conn.execute(f"SELECT value FROM {table} WHERE id=?", (vid,)).fetchone()
        return r[0] if r else None
    finally:
        conn.close()


@router.get("/tasks/{tid}/errors")
def task_errors(request: Request, tid: int, page: int = 1, page_size: int = 50):
    _get_task(request, tid)
    page = max(1, page)
    page_size = max(1, min(page_size, 200))
    conn = _conn(request)
    try:
        total = conn.execute("SELECT COUNT(*) FROM parse_errors WHERE task_id=?",
                             (tid,)).fetchone()[0]
        rows = conn.execute(
            "SELECT e.line_no, e.reason, e.sample, sf.file_name FROM parse_errors e"
            " JOIN source_files sf ON sf.id=e.file_id WHERE e.task_id=?"
            " ORDER BY e.line_no LIMIT ? OFFSET ?",
            (tid, page_size, (page - 1) * page_size)).fetchall()
        mf = _mask(request)
        return {"total": total, "page": page, "page_size": page_size,
                "items": [{**dict(r), "sample": mf.mask_line(r["sample"])} for r in rows]}
    finally:
        conn.close()


@router.post("/tasks/{tid}/files/{fid}/verify")
def verify_file(request: Request, tid: int, fid: int):
    conn = _conn(request)
    try:
        r = conn.execute("SELECT * FROM source_files WHERE id=? AND task_id=?",
                         (fid, tid)).fetchone()
    finally:
        conn.close()
    if r is None:
        raise HTTPException(404, "文件不存在")
    ok = request.app.state.raw.full_verify(dict(r))
    status = "parsed" if ok else "changed"
    request.app.state.writer.submit(
        lambda c, w: _mark_file_status(c, w, fid, status)).result(30)
    return {"ok": ok, "file": r["file_name"], "status": status}


def _mark_file_status(conn, w, fid, status):
    cur = conn.cursor()
    cur.execute("UPDATE source_files SET status=? WHERE id=?", (status, fid))
    conn.commit()


# ============================================================ 安全审计（第二批）

SEV_RANK = "CASE severity WHEN 'high' THEN 0 WHEN 'suspicious' THEN 1 " \
           "WHEN 'undetermined' THEN 2 ELSE 3 END"


@router.get("/tasks/{tid}/security/overview")
def security_overview(request: Request, tid: int):
    _get_task(request, tid)
    conn = _conn(request)
    try:
        events = conn.execute(
            "SELECT id, severity, event_type, ip_id, first_ts, last_ts, hit_count"
            " FROM security_events WHERE task_id=?", (tid,)).fetchall()
        mf = _mask(request)
        by_sev = defaultdict(int)
        by_type = defaultdict(int)
        by_hour = defaultdict(int)
        ip_agg = defaultdict(lambda: {"events": 0, "hits": 0, "worst": "info"})
        ip_types = defaultdict(lambda: defaultdict(int))
        for e in events:
            by_sev[e["severity"]] += 1
            by_type[e["event_type"]] += 1
            ip_types[e["ip_id"]][e["event_type"]] += 1
            if e["first_ts"]:
                by_hour[(e["first_ts"] // 3600000) * 3600000] += 1
            agg = ip_agg[e["ip_id"]]
            agg["events"] += 1
            agg["hits"] += e["hit_count"] or 0
            if RANK_NUM.get(e["severity"], 0) > RANK_NUM.get(agg["worst"], 0):
                agg["worst"] = e["severity"]
        top = sorted(ip_agg.items(), key=lambda kv: (-RANK_NUM.get(kv[1]["worst"], 0),
                                                     -kv[1]["hits"]))[:15]
        top_ips = []
        for ip_id, agg in top:
            ip_text = conn.execute("SELECT value FROM dict_ips WHERE id=?",
                                   (ip_id,)).fetchone()
            top_ips.append({"ip": mask_ip(ip_text[0] if ip_text else None, mf.ip_mode),
                            "ip_id": ip_id,
                            "types": dict(ip_types.get(ip_id, {})), **agg})
        return {
            "total": len(events),
            "by_severity": by_sev,
            "by_type": dict(by_type),
            "timeline": [{"bucket": b, "cnt": c} for b, c in sorted(by_hour.items())],
            "top_ips": top_ips,
            "stat_note": "特征命中≠攻击成功；定级为检测到的攻击特征与行为强度，需结合业务核实"}
    finally:
        conn.close()


RANK_NUM = {"high": 4, "suspicious": 3, "undetermined": 2, "info": 1}


@router.get("/tasks/{tid}/security/events")
def security_events_list(request: Request, tid: int, page: int = 1,
                         page_size: int = 20, severity: str | None = None,
                         event_type: str | None = None):
    _get_task(request, tid)
    page = max(1, page)
    page_size = max(1, min(page_size, 100))
    conds = ["task_id=?"]
    params = [tid]
    if severity:
        conds.append("severity=?"); params.append(severity)
    if event_type:
        conds.append("event_type=?"); params.append(event_type)
    where = " AND ".join(conds)
    conn = _conn(request)
    try:
        total = conn.execute(
            f"SELECT COUNT(*) FROM security_events WHERE {where}", params).fetchone()[0]
        rows = conn.execute(
            f"SELECT e.*, di.value ip FROM security_events e"
            f" LEFT JOIN dict_ips di ON di.id=e.ip_id"
            f" WHERE {where} ORDER BY {SEV_RANK}, e.last_ts DESC LIMIT ? OFFSET ?",
            params + [page_size, (page - 1) * page_size]).fetchall()
        mf = _mask(request)
        items = []
        for r in rows:
            d = dict(r)
            d["ip"] = mask_ip(d.get("ip"), mf.ip_mode)
            items.append(d)
        return {"total": total, "page": page, "page_size": page_size, "items": items}
    finally:
        conn.close()


@router.get("/tasks/{tid}/security/events/{eid}")
def security_event_detail(request: Request, tid: int, eid: int):
    _get_task(request, tid)
    conn = _conn(request)
    try:
        row = conn.execute(
            "SELECT e.*, di.value ip FROM security_events e"
            " LEFT JOIN dict_ips di ON di.id=e.ip_id"
            " WHERE e.id=? AND e.task_id=?", (eid, tid)).fetchone()
        if row is None:
            raise HTTPException(404, "事件不存在")
        d = dict(row)
        evidence = json.loads(d.pop("evidence_json") or "[]")
        basis_wrapper = json.loads(d.pop("basis_json") or "{}")
        basis = basis_wrapper.get("basis", {})
        advice = basis_wrapper.get("advice", "")
        description = basis_wrapper.get("description", "")
        related = json.loads(d.pop("related_json") or "{}")
        # 证据记录补充文件/行号信息（可下钻原始日志）
        rec_ids = [s.get("record_id") for g in evidence
                   for s in g.get("samples", []) if s.get("record_id")]
        rec_map = {}
        if rec_ids:
            marks = ",".join("?" * len(rec_ids))
            for r in conn.execute(
                    f"SELECT r.id, r.line_no, sf.file_name FROM records r"
                    f" JOIN source_files sf ON sf.id=r.file_id WHERE r.id IN ({marks})",
                    rec_ids):
                rec_map[r["id"]] = {"file_name": r["file_name"], "line_no": r["line_no"]}
    finally:
        conn.close()
    mf = _mask(request)
    d["ip"] = mask_ip(d.get("ip"), mf.ip_mode)
    for g in evidence:
        for s in g.get("samples", []):
            s["url"] = mask_url(s.get("url"), mf.conf.get("url_param_mask", True))
            info = rec_map.get(s.get("record_id"))
            if info:
                s["file_name"] = info["file_name"]
                s["line_no"] = info["line_no"]
    rule_info = []
    for c in basis.get("contributions", []):
        rr = conn = _conn(request)
        try:
            r = rr.execute(
                "SELECT name,description,advice,category FROM security_rules WHERE rule_key=?",
                (c["rule_key"],)).fetchone()
        finally:
            rr.close()
        rule_info.append({"rule_key": c["rule_key"],
                          "name": r["name"] if r else c.get("rule_name", c["rule_key"]),
                          "description": r["description"] if r else "",
                          "advice": r["advice"] if r else "",
                          "category": r["category"] if r else c.get("category"),
                          "count": c["count"], "contribution": c["contribution"]})
    return {"event": d, "evidence": evidence, "basis": basis,
            "related": related, "rules": rule_info,
            "advice": advice, "description": description}


class EventStatusBody(BaseModel):
    status: str


@router.post("/tasks/{tid}/security/events/{eid}/status")
def security_event_status(request: Request, tid: int, eid: int, body: EventStatusBody):
    if body.status not in ("open", "confirmed", "false_positive", "ignored"):
        raise HTTPException(400, "status 仅支持 open/confirmed/false_positive/ignored")
    conn = connect(request.app.state.cfg.db_path)
    try:
        cur = conn.execute(
            "UPDATE security_events SET status=? WHERE id=? AND task_id=?",
            (body.status, eid, tid))
        conn.commit()
        if cur.rowcount == 0:
            raise HTTPException(404, "事件不存在")
    finally:
        conn.close()
    return {"ok": True, "status": body.status}


@router.get("/security/rules")
def security_rules_list(request: Request):
    conn = _conn(request)
    try:
        rows = conn.execute(
            "SELECT rule_key,name,tier,category,engine,weight,severity_default,"
            "enabled,is_builtin,description,advice FROM security_rules"
            " ORDER BY tier, category, weight DESC").fetchall()
        return {"total": len(rows), "rules": [dict(r) for r in rows]}
    finally:
        conn.close()


class RuleToggleBody(BaseModel):
    enabled: bool


@router.put("/security/rules/{rule_key}/enabled")
def security_rule_toggle(request: Request, rule_key: str, body: RuleToggleBody):
    conn = connect(request.app.state.cfg.db_path)
    try:
        cur = conn.execute(
            "UPDATE security_rules SET enabled=? WHERE rule_key=?",
            (1 if body.enabled else 0, rule_key))
        conn.commit()
        if cur.rowcount == 0:
            raise HTTPException(404, "规则不存在")
    finally:
        conn.close()
    return {"ok": True, "rule_key": rule_key, "enabled": body.enabled}


@router.post("/tasks/{tid}/security/run")
def security_run(request: Request, tid: int):
    """手动重跑安全分析（规则更新后可重新定级；历史任务同样适用）。"""
    task = _get_task(request, tid)
    if task["status"] != "done":
        raise HTTPException(400, "任务未完成，无法执行安全分析")
    if tid in request.app.state.tasks.running():
        raise HTTPException(400, "任务正在运行")
    from ..security.engine import run_security_analysis
    summary = run_security_analysis(request.app.state.cfg,
                                    request.app.state.writer, tid, None)
    return {"ok": True, "summary": summary}


# ============================================================ 报告导出（第三批）

class ReportBody(BaseModel):
    report_name: str | None = None
    project_name: str | None = None
    from_ts: int | None = None
    to_ts: int | None = None
    mask: dict | None = None
    report_type: str = "full"
    modules: list[str] | None = None


@router.post("/tasks/{tid}/report")
def generate_report_api(request: Request, tid: int, body: ReportBody):
    task = _get_task(request, tid)
    if task["status"] != "done":
        raise HTTPException(400, "任务未完成，无法生成报告")
    from ..reporting.engine import REPORT_TYPES, generate_report
    if body.report_type not in REPORT_TYPES:
        raise HTTPException(400, f"未知报告类型：{body.report_type}")
    params = body.model_dump()
    cfg = request.app.state.cfg
    conn = connect(cfg.db_path)
    try:
        try:
            result = generate_report(cfg, request.app.state.filter, task, params)
        except Exception as e:
            # 生成失败也保留记录，便于在列表中看到失败状态
            conn.execute(
                "INSERT INTO reports(task_id,name,project,file,params_json,created_at,"
                "status,report_type,modules_json) VALUES(?,?,?,?,?,?,?,?,?)",
                (tid, body.report_name or f"报告-{time.strftime('%Y%m%d-%H%M%S')}",
                 body.project_name or "", "", json.dumps(params, ensure_ascii=False),
                 int(time.time() * 1000), "failed", body.report_type,
                 json.dumps(body.modules or [], ensure_ascii=False)))
            conn.commit()
            raise HTTPException(500, f"报告生成失败：{e}")
        cur = conn.execute(
            "INSERT INTO reports(task_id,name,project,file,params_json,created_at,"
            "status,report_type,modules_json) VALUES(?,?,?,?,?,?,?,?,?)",
            (tid, result["report_name"], body.project_name or "", result["file"],
             json.dumps(params, ensure_ascii=False), int(time.time() * 1000),
             "active", body.report_type,
             json.dumps(result.get("modules", []), ensure_ascii=False)))
        rid = cur.lastrowid
        conn.commit()
    finally:
        conn.close()
    return {"report_id": rid, "file": result["file"],
            "report_type": result.get("report_type"),
            "download_url": f"/api/tasks/{tid}/reports/{rid}/download",
            **(({"raw_read_errors": result["raw_read_errors"]})
               if "raw_read_errors" in result else {})}


@router.get("/tasks/{tid}/reports")
def list_reports(request: Request, tid: int):
    _get_task(request, tid)
    conn = _conn(request)
    try:
        rows = conn.execute(
            "SELECT id, name, project, file, created_at, status, deleted_at,"
            " report_type FROM reports WHERE task_id=? ORDER BY id DESC",
            (tid,)).fetchall()
        return {"reports": [dict(r) for r in rows]}
    finally:
        conn.close()


@router.get("/tasks/{tid}/reports/{rid}/download")
def download_report(request: Request, tid: int, rid: int):
    conn = _conn(request)
    try:
        r = conn.execute("SELECT * FROM reports WHERE id=? AND task_id=?",
                         (rid, tid)).fetchone()
    finally:
        conn.close()
    if r is None:
        raise HTTPException(404, "报告记录不存在")
    status = r["status"] or "active"
    if status == "deleted":
        raise HTTPException(
            410, "该报告已删除（保留记录用于追溯），无法打开；如需重新查看请重新生成")
    if status == "failed":
        raise HTTPException(409, "该报告生成失败，无可用文件")
    path = Path(request.app.state.cfg.reports_dir) / r["file"]
    if not path.exists():
        raise HTTPException(410, "报告文件已不存在（可能被手动清理），记录状态保留")
    # 禁止缓存：报告一旦删除/重建，浏览器不得继续持有旧副本
    return FileResponse(str(path), media_type="text/html; charset=utf-8",
                        filename=r["file"],
                        headers={"Cache-Control": "no-store, must-revalidate",
                                 "Pragma": "no-cache"})


@router.delete("/tasks/{tid}/reports/{rid}")
def delete_report(request: Request, tid: int, rid: int):
    """软删除：保留报告记录并标记 deleted，删除实际 HTML 文件；
    不影响原始日志、分析数据与其他任务。"""
    conn = connect(request.app.state.cfg.db_path)
    try:
        r = conn.execute("SELECT file, status FROM reports WHERE id=? AND task_id=?",
                         (rid, tid)).fetchone()
        if r is None:
            raise HTTPException(404, "报告记录不存在")
        file_name, cur_status = r[0], r[1]
        if (cur_status or "active") == "deleted":
            return {"ok": True, "status": "deleted", "note": "报告已是删除状态"}
        conn.execute("UPDATE reports SET status='deleted', deleted_at=? WHERE id=?",
                     (int(time.time() * 1000), rid))
        conn.commit()
    finally:
        conn.close()
    if file_name:
        (Path(request.app.state.cfg.reports_dir) / file_name).unlink(missing_ok=True)
    return {"ok": True, "status": "deleted"}


@router.get("/tasks/{tid}/security/events/{eid}/hits")
def security_event_hits(request: Request, tid: int, eid: int,
                        page: int = 1, page_size: int = 50):
    """事件命中明细：逐条规则命中，关联原始记录与 URL，可下钻原始日志。"""
    _get_task(request, tid)
    page = max(1, page)
    page_size = max(1, min(page_size, 200))
    conn = _conn(request)
    try:
        total = conn.execute(
            "SELECT COUNT(*) FROM security_event_hits WHERE event_id=? AND task_id=?",
            (eid, tid)).fetchone()[0]
        rows = conn.execute(
            "SELECT h.id, h.rule_key, h.record_id, h.hit_ts, h.evidence_json,"
            " r.line_no, r.status, r.file_id, du.value AS url, sf.file_name"
            " FROM security_event_hits h"
            " LEFT JOIN records r ON r.id=h.record_id"
            " LEFT JOIN dict_urls du ON du.id=r.url_id"
            " LEFT JOIN source_files sf ON sf.id=r.file_id"
            " WHERE h.event_id=? AND h.task_id=? ORDER BY h.hit_ts, h.id"
            " LIMIT ? OFFSET ?",
            (eid, tid, page_size, (page - 1) * page_size)).fetchall()
        mf = _mask(request)
        items = []
        for r in rows:
            d = dict(r)
            d["url"] = mask_url(d.get("url"), mf.conf.get("url_param_mask", True))
            try:
                ev = json.loads(d.pop("evidence_json") or "{}")
            except Exception:
                ev = {}
            d["hit_status"] = ev.get("status")
            items.append(d)
        return {"total": total, "page": page, "page_size": page_size, "items": items}
    finally:
        conn.close()


# ============================================================ 备份与恢复（第三批）

@router.post("/maintenance/backup")
def maintenance_backup(request: Request):
    """在线备份数据库到 backups/ 目录（SQLite backup API，任务运行中也可用）。"""
    import sqlite3 as _sq
    cfg = request.app.state.cfg
    ts = time.strftime("%Y%m%d%H%M%S")
    bak_dir = Path(cfg.backups_dir) / f"backup-{ts}"
    bak_dir.mkdir(parents=True, exist_ok=True)
    src = _sq.connect(str(cfg.db_path))
    dst = _sq.connect(str(bak_dir / "analyzer.db"))
    src.backup(dst)
    dst.close()
    src.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    src.close()
    return {"ok": True, "backup": str(bak_dir / "analyzer.db")}


class RestoreBody(BaseModel):
    backup_path: str


@router.get("/maintenance/backups")
def maintenance_backups(request: Request):
    cfg = request.app.state.cfg
    out = []
    bak_root = Path(cfg.backups_dir)
    if bak_root.exists():
        for d in sorted(bak_root.iterdir(), reverse=True):
            f = d / "analyzer.db"
            if f.exists():
                out.append({"path": str(f), "name": d.name,
                            "size": f.stat().st_size,
                            "mtime": f.stat().st_mtime})
    return {"backups": out}


@router.post("/maintenance/restore")
def maintenance_restore(request: Request, body: RestoreBody):
    """从备份恢复数据库：恢复前自动备份当前库，恢复后 integrity_check。"""
    cfg = request.app.state.cfg
    if request.app.state.tasks.running():
        raise HTTPException(400, "存在运行中的任务，请先停止再恢复")
    bak = Path(body.backup_path)
    if not bak.exists():
        raise HTTPException(404, f"备份不存在：{bak}")
    import sqlite3 as _sq
    chk = _sq.connect(str(bak))
    ok = chk.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    chk.close()
    if not ok:
        raise HTTPException(400, "备份文件完整性校验失败")
    pre = cfg.backups_dir / f"pre-restore-{time.strftime('%Y%m%d%H%M%S')}"
    pre.mkdir(parents=True, exist_ok=True)
    src = _sq.connect(str(cfg.db_path))
    dst = _sq.connect(str(pre / "analyzer.db"))
    src.backup(dst)
    dst.close()
    src.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    src.close()
    old_writer = request.app.state.writer
    old_writer.stop()
    try:
        shutil.copy2(bak, cfg.db_path)
        request.app.state.writer = WriterQueue(str(cfg.db_path), cfg.get("dict_cache_cap"))
        return {"ok": True, "pre_restore_backup": str(pre / "analyzer.db")}
    except Exception as e:
        request.app.state.writer = WriterQueue(str(cfg.db_path), cfg.get("dict_cache_cap"))
        raise HTTPException(500, f"恢复失败：{e}")


# ============================================================ 设置与维护

@router.get("/settings")
def get_settings(request: Request):
    cfg = request.app.state.cfg
    return {**cfg.as_public(), "sensitive": cfg.get("sensitive_defaults"),
            "gz_cache": request.app.state.raw.cache_usage()}


class SettingsBody(BaseModel):
    display_timezone: str | None = None
    gz_cache_limit_mb: int | None = None
    batch_size: int | None = None
    read_block: int | None = None
    sensitive: dict | None = None


@router.put("/settings")
def put_settings(request: Request, body: SettingsBody):
    cfg = request.app.state.cfg
    if body.display_timezone:
        cfg.cfg["display_timezone"] = body.display_timezone
    if body.gz_cache_limit_mb:
        cfg.cfg["gz_cache_limit_mb"] = max(64, body.gz_cache_limit_mb)
    if body.batch_size:
        cfg.cfg["batch_size"] = max(500, min(body.batch_size, 50000))
    if body.read_block:
        cfg.cfg["read_block"] = max(65536, min(body.read_block, 8 * 1048576))
    if body.sensitive is not None:
        cfg.cfg["sensitive_defaults"] = {**cfg.get("sensitive_defaults"), **body.sensitive}
        request.app.state.filter = SensitiveFilter(cfg.get("sensitive_defaults"))
    cfg.save()
    return {"ok": True}


class DataDirBody(BaseModel):
    path: str


@router.post("/settings/data-dir")
def set_data_dir(request: Request, body: DataDirBody):
    """迁移数据目录：校验 → 自动备份 → 复制 → 校验 → 切换（要求无运行中任务）。"""
    cfg = request.app.state.cfg
    if request.app.state.tasks.running():
        raise HTTPException(400, "存在运行中的任务，请先暂停/取消再迁移")
    if Path(body.path).resolve() == cfg.data_dir.resolve():
        return {"ok": True, "note": "路径未变化"}
    from pathlib import Path as _P
    target = _P(body.path)
    probe = target / f".la_probe_{int(time.time())}"
    try:
        target.mkdir(parents=True, exist_ok=True)
        probe.write_text("x", encoding="utf-8")
        probe.unlink()
    except Exception as e:
        raise HTTPException(400, f"目标目录不可用：{e}")
    free = shutil.disk_usage(target).free
    need = sum(f.stat().st_size for f in cfg.data_dir.rglob("*") if f.is_file())
    if free < need * 1.2:
        raise HTTPException(400, f"目标磁盘空间不足：需要约 {need * 1.2 / 1e6:.0f}MB，剩余 {free / 1e6:.0f}MB")
    # 1) 备份当前库
    import sqlite3 as _sq
    bak = cfg.backups_dir / f"pre-migrate-{time.strftime('%Y%m%d%H%M%S')}"
    bak.mkdir(parents=True, exist_ok=True)
    src_conn = _sq.connect(str(cfg.db_path))
    dst_conn = _sq.connect(str(bak / "analyzer.db"))
    src_conn.backup(dst_conn)
    dst_conn.close()
    src_conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    src_conn.close()
    # 2) 停写队列 → 复制 → 校验 → 切换
    old_db = cfg.db_path
    old_writer: WriterQueue = request.app.state.writer
    old_writer.stop()
    try:
        target_db = target / "database" / "analyzer.db"
        target_db.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(old_db, target_db)
        for sub in ("cache", "reports", "runtime"):
            s, d = cfg.data_dir / sub, target / sub
            if s.exists():
                shutil.copytree(s, d, dirs_exist_ok=True)
        chk = _sq.connect(str(target_db))
        ok = chk.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        n1 = chk.execute("SELECT COUNT(*) FROM tasks").fetchone()[0]
        chk.close()
        if not ok:
            raise HTTPException(500, "迁移后完整性校验失败，已保留原数据目录")
        cfg.set_data_dir(str(target))
        cfg.save()
        request.app.state.writer = WriterQueue(str(cfg.db_path), cfg.get("dict_cache_cap"))
        return {"ok": True, "new_data_dir": str(target), "tasks": n1,
                "note": "迁移完成；原目录已保留为备份"}
    except HTTPException:
        request.app.state.writer = WriterQueue(str(old_db), cfg.get("dict_cache_cap"))
        raise
    except Exception as e:
        request.app.state.writer = WriterQueue(str(old_db), cfg.get("dict_cache_cap"))
        raise HTTPException(500, f"迁移失败（原数据目录未受影响）：{e}")


@router.post("/maintenance/clean-cache")
def clean_cache(request: Request):
    request.app.state.raw.clean_cache()
    return {"ok": True}


@router.post("/maintenance/shutdown")
def shutdown(request: Request):
    """退出程序：排空写队列后安全退出进程（UI“退出程序”按钮）。"""
    import os
    import threading as _t
    request.app.state.writer.submit(lambda c, w: True).result(30)  # 等待写队列全部提交
    _t.Timer(0.3, os._exit, (0,)).start()
    return {"ok": True, "note": "服务即将安全退出"}
