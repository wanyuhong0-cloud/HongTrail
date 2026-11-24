"""写入批次定义与事务提交。

核心保证：records 插入 + 字典解析 + 聚合增量 + 任务/文件计数 + cursor 推进
在同一个事务内完成——只有提交成功，游标才推进（断点续析一致性）。
"""
from dataclasses import dataclass, field

import urllib.parse

from ..parsers.base import ParsedLine, ErrorLine
from ..core.db import WriterQueue

INSERT_RECORDS_SQL = (
    "INSERT INTO records(task_id,file_id,line_no,line_offset,line_len,ts,ip_id,method,"
    "url_id,status,bytes_in,bytes_out,referer_id,ua_id,host_id,time_taken_ms)"
    " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")

INSERT_ERR_SQL = (
    "INSERT INTO parse_errors(task_id,file_id,line_no,line_offset,line_len,reason,sample)"
    " VALUES(?,?,?,?,?,?,?)")

UPSERT_TIME = ("INSERT INTO agg_time(task_id,bucket,requests,s4xx,s5xx,bytes_out)"
               " VALUES(?,?,?,?,?,?) ON CONFLICT(task_id,bucket) DO UPDATE SET"
               " requests=agg_time.requests+excluded.requests,"
               " s4xx=agg_time.s4xx+excluded.s4xx, s5xx=agg_time.s5xx+excluded.s5xx,"
               " bytes_out=agg_time.bytes_out+excluded.bytes_out")

UPSERT_STATUS = ("INSERT INTO agg_status(task_id,status,cnt) VALUES(?,?,?)"
                 " ON CONFLICT(task_id,status) DO UPDATE SET cnt=agg_status.cnt+excluded.cnt")

UPSERT_METHOD = ("INSERT INTO agg_method(task_id,method,cnt) VALUES(?,?,?)"
                 " ON CONFLICT(task_id,method) DO UPDATE SET cnt=agg_method.cnt+excluded.cnt")

_UPSERT_DIM = (
    "INSERT INTO {t}(task_id,{k},requests,s4xx,s5xx,bytes_out,first_ts,last_ts)"
    " VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(task_id,{k}) DO UPDATE SET"
    " requests={t}.requests+excluded.requests, s4xx={t}.s4xx+excluded.s4xx,"
    " s5xx={t}.s5xx+excluded.s5xx, bytes_out={t}.bytes_out+excluded.bytes_out,"
    " first_ts=CASE WHEN {t}.first_ts IS NULL THEN excluded.first_ts"
    " ELSE min({t}.first_ts,excluded.first_ts) END,"
    " last_ts=CASE WHEN {t}.last_ts IS NULL THEN excluded.last_ts"
    " ELSE max({t}.last_ts,excluded.last_ts) END")
UPSERT_IP = _UPSERT_DIM.format(t="agg_ip", k="ip_id")
UPSERT_URL = _UPSERT_DIM.format(t="agg_url", k="url_id")

_UPSERT_CNT = ("INSERT INTO {t}(task_id,{k},requests) VALUES(?,?,?)"
               " ON CONFLICT(task_id,{k}) DO UPDATE SET requests={t}.requests+excluded.requests")
UPSERT_UA = _UPSERT_CNT.format(t="agg_ua", k="ua_id")
UPSERT_REF = _UPSERT_CNT.format(t="agg_referer", k="referer_id")
UPSERT_HOST = _UPSERT_CNT.format(t="agg_host", k="host_id")


@dataclass
class Batch:
    task_id: int
    file_id: int
    records: list = field(default_factory=list)
    errors: list = field(default_factory=list)
    first_line: int = 0
    last_line: int = 0
    cursor_offset: int | None = None   # 普通文件：下一未提交行起始字节偏移；GZ：None
    cursor_line: int = 0               # 已提交行数
    final: bool = False


def split_url(url: str) -> tuple[str, str]:
    i = url.find("?")
    if i < 0:
        return url, ""
    return url[:i], url[i + 1:]


def commit_batch(conn, w: WriterQueue, b: Batch) -> int:
    cur = conn.cursor()
    cur.execute("BEGIN IMMEDIATE")
    try:
        rows = []
        agg_ip, agg_url, agg_time = {}, {}, {}
        agg_status, agg_method = {}, {}
        agg_ua, agg_ref, agg_host = {}, {}, {}
        tmin = tmax = None
        for r in b.records:
            ip_id = w.dict_id(cur, "dict_ips", r.ip) if r.ip else None
            url_id = None
            if r.url:
                path, q = split_url(r.url)
                url_id = w.dict_id(
                    cur, "dict_urls", r.url,
                    extra_cols=",path_norm,query_raw",
                    extra_vals=(urllib.parse.unquote(path, errors="replace"), q))
            ua_id = w.dict_id(cur, "dict_uas", r.ua) if r.ua else None
            ref_id = w.dict_id(cur, "dict_referers", r.referer) if r.referer else None
            host_id = w.dict_id(cur, "dict_hosts", r.host) if r.host else None
            rows.append((b.task_id, b.file_id, r.line_no, r.line_offset, r.line_len,
                         r.ts, ip_id, r.method, url_id, r.status, r.bytes_in,
                         r.bytes_out, ref_id, ua_id, host_id, r.time_taken_ms))
            ts = r.ts
            if ts is not None:
                tmin = ts if tmin is None else min(tmin, ts)
                tmax = ts if tmax is None else max(tmax, ts)
                bucket = ts // 3600000 * 3600000
                t = agg_time.setdefault(bucket, [0, 0, 0, 0])
                t[0] += 1
                t[3] += r.bytes_out or 0
                if r.status is not None:
                    if 400 <= r.status < 500:
                        t[1] += 1
                    elif r.status >= 500:
                        t[2] += 1
            s4 = 1 if (r.status is not None and 400 <= r.status < 500) else 0
            s5 = 1 if (r.status is not None and r.status >= 500) else 0
            if r.status is not None:
                agg_status[r.status] = agg_status.get(r.status, 0) + 1
            if r.method:
                agg_method[r.method] = agg_method.get(r.method, 0) + 1
            if ip_id is not None:
                e = agg_ip.setdefault(ip_id, [0, 0, 0, 0, None, None])
                e[0] += 1; e[1] += s4; e[2] += s5; e[3] += r.bytes_out or 0
                if ts is not None:
                    e[4] = ts if e[4] is None else min(e[4], ts)
                    e[5] = ts if e[5] is None else max(e[5], ts)
            if url_id is not None:
                e = agg_url.setdefault(url_id, [0, 0, 0, 0, None, None])
                e[0] += 1; e[1] += s4; e[2] += s5; e[3] += r.bytes_out or 0
                if ts is not None:
                    e[4] = ts if e[4] is None else min(e[4], ts)
                    e[5] = ts if e[5] is None else max(e[5], ts)
            if ua_id is not None:
                agg_ua[ua_id] = agg_ua.get(ua_id, 0) + 1
            if ref_id is not None:
                agg_ref[ref_id] = agg_ref.get(ref_id, 0) + 1
            if host_id is not None:
                agg_host[host_id] = agg_host.get(host_id, 0) + 1

        if rows:
            cur.executemany(INSERT_RECORDS_SQL, rows)
        if b.errors:
            cur.executemany(INSERT_ERR_SQL, [
                (b.task_id, b.file_id, e.line_no, e.offset, e.length, e.reason, e.sample)
                for e in b.errors])
        if agg_time:
            cur.executemany(UPSERT_TIME, [(b.task_id, k, v[0], v[1], v[2], v[3])
                                          for k, v in agg_time.items()])
        if agg_status:
            cur.executemany(UPSERT_STATUS, [(b.task_id, k, v) for k, v in agg_status.items()])
        if agg_method:
            cur.executemany(UPSERT_METHOD, [(b.task_id, k, v) for k, v in agg_method.items()])
        if agg_ip:
            cur.executemany(UPSERT_IP, [(b.task_id, k, v[0], v[1], v[2], v[3], v[4], v[5])
                                        for k, v in agg_ip.items()])
        if agg_url:
            cur.executemany(UPSERT_URL, [(b.task_id, k, v[0], v[1], v[2], v[3], v[4], v[5])
                                         for k, v in agg_url.items()])
        if agg_ua:
            cur.executemany(UPSERT_UA, [(b.task_id, k, v) for k, v in agg_ua.items()])
        if agg_ref:
            cur.executemany(UPSERT_REF, [(b.task_id, k, v) for k, v in agg_ref.items()])
        if agg_host:
            cur.executemany(UPSERT_HOST, [(b.task_id, k, v) for k, v in agg_host.items()])

        cur.execute(
            "UPDATE tasks SET parsed_lines=parsed_lines+?, error_lines=error_lines+?,"
            " time_min=CASE WHEN time_min IS NULL OR ?<time_min THEN ? ELSE time_min END,"
            " time_max=CASE WHEN time_max IS NULL OR ?>time_max THEN ? ELSE time_max END"
            " WHERE id=?",
            (len(b.records), len(b.errors), tmin, tmin, tmax, tmax, b.task_id))

        if b.cursor_offset is not None:
            cur.execute(
                "UPDATE source_files SET parsed_lines=parsed_lines+?,"
                " error_line_count=error_line_count+?, cursor_offset=?, cursor_line=?,"
                " status='parsing' WHERE id=?",
                (len(b.records), len(b.errors), b.cursor_offset, b.cursor_line, b.file_id))
        else:
            cur.execute(
                "UPDATE source_files SET parsed_lines=parsed_lines+?,"
                " error_line_count=error_line_count+?, cursor_line=?, status='parsing'"
                " WHERE id=?",
                (len(b.records), len(b.errors), b.cursor_line, b.file_id))
        if b.final:
            cur.execute("UPDATE source_files SET status='parsed', line_count=? WHERE id=?",
                        (b.last_line, b.file_id))
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return len(b.records), len(b.errors)


# ---------- 任务/文件级别的写操作（也经由单写队列） ----------

def fn_create_task(conn, w, name, files_meta, display_tz, options):
    import json
    import time as _time
    cur = conn.cursor()
    cur.execute("BEGIN IMMEDIATE")
    try:
        now = int(_time.time() * 1000)
        cur.execute(
            "INSERT INTO tasks(name,status,display_tz,created_at,options_json)"
            " VALUES(?,?,?,?,?)",
            (name, "pending", display_tz or "local", now,
             json.dumps(options or {}, ensure_ascii=False)))
        task_id = cur.lastrowid
        for m in files_meta:
            cur.execute(
                "INSERT INTO source_files(task_id,original_path,file_name,size_bytes,"
                "mtime_utc,sha256,format_key,format_version,parser_version,encoding,"
                "encoding_conf,is_gz,status,imported_at)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (task_id, m["original_path"], m["file_name"], m["size_bytes"],
                 m["mtime_utc"], m["sha256"], m["format_key"], m["format_version"],
                 m["parser_version"], m["encoding"], m["encoding_conf"],
                 1 if m["is_gz"] else 0, "pending", now))
            fid = cur.lastrowid
            cur.execute("INSERT INTO task_files(task_id,file_id,added_at) VALUES(?,?,?)",
                        (task_id, fid, now))
        conn.commit()
        return task_id
    except Exception:
        conn.rollback()
        raise


def fn_set_task_status(conn, w, task_id, status, error=None, stage=None):
    cur = conn.cursor()
    cur.execute("BEGIN IMMEDIATE")
    try:
        import time as _time
        now = int(_time.time() * 1000)
        if status == "running":
            cur.execute("UPDATE tasks SET status=?, stage=COALESCE(?, stage), started_at=?"
                        " WHERE id=?", (status, stage, now, task_id))
        elif status in ("done", "failed", "cancelled"):
            if status == "done":
                cur.execute(
                    "UPDATE tasks SET status=?, stage=COALESCE(?, 'done'), finished_at=?,"
                    " total_lines=(SELECT COALESCE(SUM(line_count),0) FROM source_files"
                    " WHERE task_id=?) WHERE id=?", (status, stage, now, task_id, task_id))
            else:
                cur.execute("UPDATE tasks SET status=?, stage=COALESCE(?, stage), finished_at=?"
                            " WHERE id=?", (status, stage, now, task_id))
        else:
            cur.execute("UPDATE tasks SET status=?, stage=COALESCE(?, stage) WHERE id=?",
                        (status, stage, task_id))
        if error:
            cur.execute("UPDATE tasks SET options_json=json_set(options_json,'$.last_error',?)"
                        " WHERE id=?", (error, task_id))
        conn.commit()
    except Exception:
        conn.rollback()
        raise


def fn_set_stage(conn, w, task_id, stage):
    """持久化任务阶段（解析/安全分析等），刷新页面后仍可恢复阶段展示。"""
    cur = conn.cursor()
    cur.execute("UPDATE tasks SET stage=? WHERE id=?", (stage, task_id))
    conn.commit()


def fn_mark_file(conn, w, file_id, status):
    cur = conn.cursor()
    cur.execute("UPDATE source_files SET status=? WHERE id=?", (status, file_id))
    conn.commit()
