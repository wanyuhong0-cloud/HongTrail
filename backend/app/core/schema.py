"""SQLite 模式定义与迁移锚点。所有写操作经由单写队列执行。"""

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS meta(
  key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS projects(
  id INTEGER PRIMARY KEY,
  name TEXT UNIQUE NOT NULL,
  note TEXT DEFAULT '',
  created_at INTEGER NOT NULL);

CREATE TABLE IF NOT EXISTS tasks(
  id INTEGER PRIMARY KEY,
  project_id INTEGER NOT NULL DEFAULT 1,
  name TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',  -- pending/running/paused/done/failed/cancelled/interrupted
  stage TEXT DEFAULT '',                    -- 当前阶段：parsing/security/done 等（后端持久化）
  display_tz TEXT DEFAULT 'local',
  created_at INTEGER, started_at INTEGER, finished_at INTEGER,
  total_lines INTEGER DEFAULT 0,
  parsed_lines INTEGER DEFAULT 0,
  error_lines INTEGER DEFAULT 0,
  time_min INTEGER, time_max INTEGER,      -- UTC ms
  options_json TEXT DEFAULT '{}');

CREATE TABLE IF NOT EXISTS source_files(
  id INTEGER PRIMARY KEY,
  task_id INTEGER NOT NULL,
  original_path TEXT NOT NULL,
  file_name TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  mtime_utc REAL NOT NULL,
  sha256 TEXT NOT NULL,
  format_key TEXT,
  format_version INTEGER DEFAULT 1,
  parser_version TEXT,
  encoding TEXT, encoding_conf REAL,
  is_gz INTEGER DEFAULT 0,
  line_count INTEGER DEFAULT 0,
  parsed_lines INTEGER DEFAULT 0,
  error_line_count INTEGER DEFAULT 0,
  status TEXT DEFAULT 'pending',   -- pending/parsing/parsed/partial/missing/changed/failed
  cursor_offset INTEGER DEFAULT 0, -- 普通文件：下一未提交行的起始字节偏移；GZ：NULL
  cursor_line INTEGER DEFAULT 0,   -- 下一未提交行号(1起)
  gz_cache_path TEXT, gz_cache_state TEXT,
  imported_at INTEGER);

CREATE INDEX IF NOT EXISTS ix_sf_task ON source_files(task_id);

CREATE TABLE IF NOT EXISTS task_files(
  task_id INTEGER NOT NULL, file_id INTEGER NOT NULL, added_at INTEGER,
  PRIMARY KEY(task_id, file_id)) WITHOUT ROWID;

-- 行级索引表：每行一条，只存索引列；原始行通过 (file_id, offset/len) 或 GZ 行号回读
CREATE TABLE IF NOT EXISTS records(
  id INTEGER PRIMARY KEY,
  task_id INTEGER NOT NULL,
  file_id INTEGER NOT NULL,
  line_no INTEGER NOT NULL,
  line_offset INTEGER,             -- GZ 为 NULL
  line_len INTEGER,
  ts INTEGER,                      -- UTC ms
  ip_id INTEGER, method TEXT, url_id INTEGER,
  status INTEGER, bytes_in INTEGER, bytes_out INTEGER,
  referer_id INTEGER, ua_id INTEGER, host_id INTEGER,
  time_taken_ms REAL);

CREATE INDEX IF NOT EXISTS ix_rec_task_ts     ON records(task_id, ts);
CREATE INDEX IF NOT EXISTS ix_rec_task_ip     ON records(task_id, ip_id, ts);
CREATE INDEX IF NOT EXISTS ix_rec_task_url    ON records(task_id, url_id);
CREATE INDEX IF NOT EXISTS ix_rec_task_status_ts ON records(task_id, status, ts);
CREATE INDEX IF NOT EXISTS ix_rec_task_ua     ON records(task_id, ua_id);
CREATE INDEX IF NOT EXISTS ix_rec_task_ip_status ON records(task_id, ip_id, status);
CREATE INDEX IF NOT EXISTS ix_rec_task_ip_url ON records(task_id, ip_id, url_id);
CREATE INDEX IF NOT EXISTS ix_rec_task_ip_ua  ON records(task_id, ip_id, ua_id);
CREATE INDEX IF NOT EXISTS ix_rec_file_line   ON records(file_id, line_no);

-- 字典表：去重原始值；URL 保留原始值 + 规范化路径副本（不覆盖原始值）
CREATE TABLE IF NOT EXISTS dict_ips(id INTEGER PRIMARY KEY, value TEXT UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS dict_urls(
  id INTEGER PRIMARY KEY, value TEXT UNIQUE NOT NULL,
  path_norm TEXT, query_raw TEXT);
CREATE INDEX IF NOT EXISTS ix_dict_urls_path ON dict_urls(path_norm);
CREATE TABLE IF NOT EXISTS dict_uas(id INTEGER PRIMARY KEY, value TEXT UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS dict_referers(id INTEGER PRIMARY KEY, value TEXT UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS dict_hosts(id INTEGER PRIMARY KEY, value TEXT UNIQUE NOT NULL);

-- 预聚合（流式增量更新）
CREATE TABLE IF NOT EXISTS agg_time(
  task_id INTEGER NOT NULL, bucket INTEGER NOT NULL,   -- UTC ms，小时对齐
  requests INTEGER DEFAULT 0, s4xx INTEGER DEFAULT 0,
  s5xx INTEGER DEFAULT 0, bytes_out INTEGER DEFAULT 0,
  PRIMARY KEY(task_id, bucket)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS agg_status(
  task_id INTEGER NOT NULL, status INTEGER NOT NULL, cnt INTEGER DEFAULT 0,
  PRIMARY KEY(task_id, status)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS agg_method(
  task_id INTEGER NOT NULL, method TEXT NOT NULL, cnt INTEGER DEFAULT 0,
  PRIMARY KEY(task_id, method)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS agg_ip(
  task_id INTEGER NOT NULL, ip_id INTEGER NOT NULL,
  requests INTEGER DEFAULT 0, s4xx INTEGER DEFAULT 0, s5xx INTEGER DEFAULT 0,
  bytes_out INTEGER DEFAULT 0, first_ts INTEGER, last_ts INTEGER,
  PRIMARY KEY(task_id, ip_id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS agg_url(
  task_id INTEGER NOT NULL, url_id INTEGER NOT NULL,
  requests INTEGER DEFAULT 0, s4xx INTEGER DEFAULT 0, s5xx INTEGER DEFAULT 0,
  bytes_out INTEGER DEFAULT 0, first_ts INTEGER, last_ts INTEGER,
  PRIMARY KEY(task_id, url_id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS agg_ua(
  task_id INTEGER NOT NULL, ua_id INTEGER NOT NULL, requests INTEGER DEFAULT 0,
  PRIMARY KEY(task_id, ua_id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS agg_referer(
  task_id INTEGER NOT NULL, referer_id INTEGER NOT NULL, requests INTEGER DEFAULT 0,
  PRIMARY KEY(task_id, referer_id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS agg_host(
  task_id INTEGER NOT NULL, host_id INTEGER NOT NULL, requests INTEGER DEFAULT 0,
  PRIMARY KEY(task_id, host_id)) WITHOUT ROWID;

-- 解析错误台账
CREATE TABLE IF NOT EXISTS parse_errors(
  id INTEGER PRIMARY KEY,
  task_id INTEGER NOT NULL, file_id INTEGER NOT NULL,
  line_no INTEGER NOT NULL, line_offset INTEGER, line_len INTEGER,
  reason TEXT, sample TEXT);
CREATE INDEX IF NOT EXISTS ix_pe_task ON parse_errors(task_id, line_no);

-- 日志格式注册表（内置 + 自定义）
CREATE TABLE IF NOT EXISTS log_formats(
  id INTEGER PRIMARY KEY,
  key TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  family TEXT DEFAULT 'web',
  parser_type TEXT NOT NULL,   -- clf_combined/clf_common/nginx_error/apache_error/iis_w3c/
                               -- nginx_template/apache_template/iis_fields
  template TEXT,               -- 自定义格式模板（nginx $var / apache %token）
  fields_json TEXT,            -- iis 自定义字段列表
  is_builtin INTEGER DEFAULT 0,
  version INTEGER DEFAULT 1);

-- 明文规则库（内置规则来自 rules_builtin.json，可禁用/自定义）
CREATE TABLE IF NOT EXISTS security_rules(
  rule_key TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  tier INTEGER NOT NULL DEFAULT 1,          -- 1=特征 2=行为 3=关联
  category TEXT NOT NULL,
  engine TEXT NOT NULL,                     -- regex/static_post/url_anomaly/behavior
  patterns_json TEXT DEFAULT '[]',
  match_fields TEXT DEFAULT '[]',
  params_json TEXT DEFAULT '{}',
  weight INTEGER DEFAULT 1,
  severity_default TEXT DEFAULT 'suspicious',
  floor_on_200 INTEGER DEFAULT 0,
  description TEXT DEFAULT '',
  advice TEXT DEFAULT '',
  enabled INTEGER DEFAULT 1,
  is_builtin INTEGER DEFAULT 0,
  version INTEGER DEFAULT 1);

CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value_json TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS reports(
  id INTEGER PRIMARY KEY,
  task_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  project TEXT DEFAULT '',
  file TEXT NOT NULL,
  params_json TEXT DEFAULT '{}',
  created_at INTEGER,
  status TEXT DEFAULT 'active',        -- active / deleted / failed
  deleted_at INTEGER,
  report_type TEXT DEFAULT 'full',     -- full / security / traffic / attack
  modules_json TEXT DEFAULT '');

-- 第二批安全事件（先建结构，本批不写入）
CREATE TABLE IF NOT EXISTS security_events(
  id INTEGER PRIMARY KEY,
  task_id INTEGER NOT NULL, rule_key TEXT, event_type TEXT,
  severity TEXT,   -- high/suspicious/info/undetermined
  ip_id INTEGER, first_ts INTEGER, last_ts INTEGER, hit_count INTEGER DEFAULT 0,
  evidence_json TEXT, basis_json TEXT, related_json TEXT DEFAULT '{}',
  status TEXT DEFAULT 'open',
  created_at INTEGER);
CREATE INDEX IF NOT EXISTS ix_sev_task ON security_events(task_id, severity);
CREATE INDEX IF NOT EXISTS ix_sev_type ON security_events(task_id, event_type);

CREATE TABLE IF NOT EXISTS security_event_hits(
  id INTEGER PRIMARY KEY,
  task_id INTEGER NOT NULL, event_id INTEGER NOT NULL, rule_key TEXT,
  record_id INTEGER NOT NULL, hit_ts INTEGER, evidence_json TEXT);
CREATE INDEX IF NOT EXISTS ix_sehit_event ON security_event_hits(event_id);
"""

BUILTIN_FORMATS = [
    ("clf_combined", "Nginx/Apache Combined（通用组合格式）", "web", "clf_combined"),
    ("clf_common",   "Apache/Nginx Common（CLF 基础格式）",  "web", "clf_common"),
    ("nginx_error",  "Nginx error.log",                      "web", "nginx_error"),
    ("apache_error", "Apache error.log",                     "web", "apache_error"),
    ("iis_w3c",      "IIS W3C（#Fields 自动解析）",           "web", "iis_w3c"),
]


def ensure_schema(conn) -> None:
    conn.executescript(SCHEMA_SQL)
    cur = conn.cursor()
    # 轻量迁移：已存在的库补缺失列（如 security_events.related_json）
    existing = {r[1] for r in cur.execute("PRAGMA table_info(security_events)").fetchall()}
    if existing and "related_json" not in existing:
        cur.execute("ALTER TABLE security_events ADD COLUMN related_json TEXT DEFAULT '{}'")
    # 报告生命周期字段（第三批 UI 优化）
    rep_cols = {r[1] for r in cur.execute("PRAGMA table_info(reports)").fetchall()}
    for col, ddl in (
            ("status", "ALTER TABLE reports ADD COLUMN status TEXT DEFAULT 'active'"),
            ("deleted_at", "ALTER TABLE reports ADD COLUMN deleted_at INTEGER"),
            ("report_type", "ALTER TABLE reports ADD COLUMN report_type TEXT DEFAULT 'full'"),
            ("modules_json", "ALTER TABLE reports ADD COLUMN modules_json TEXT DEFAULT ''")):
        if rep_cols and col not in rep_cols:
            cur.execute(ddl)
    # 任务阶段字段（阶段2：进度与阶段持久化，刷新后可恢复）
    task_cols = {r[1] for r in cur.execute("PRAGMA table_info(tasks)").fetchall()}
    if task_cols and "stage" not in task_cols:
        cur.execute("ALTER TABLE tasks ADD COLUMN stage TEXT DEFAULT ''")
    # 索引评审：status 单列索引并入 (task_id,status,ts) 复合索引
    cur.execute("DROP INDEX IF EXISTS ix_rec_task_status")
    cur.execute("SELECT value FROM meta WHERE key='schema_version'")
    if cur.fetchone() is None:
        cur.executemany("INSERT INTO meta(key,value) VALUES(?,?)",
                        [("schema_version", "1"),
                         ("parser_version", "1.0"),
                         ("created_at", "0")])
    for key, name, family, ptype in BUILTIN_FORMATS:
        cur.execute(
            "INSERT INTO log_formats(key,name,family,parser_type,is_builtin,version)"
            " VALUES(?,?,?,?,1,1) ON CONFLICT(key) DO NOTHING", (key, name, family, ptype))
    cur.execute("INSERT INTO projects(id,name,note,created_at) VALUES(1,'默认项目','',0)"
                " ON CONFLICT(id) DO NOTHING")
    conn.commit()
