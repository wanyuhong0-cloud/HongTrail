"""数据库连接与单写队列。

- 读连接：WAL 快照读，可并发；写操作全部经 WriterQueue 串行执行。
- WriterQueue：后台线程 + 有界队列（天然背压），字典 ID 缓存有上限。
- 每个批次（records/字典/聚合/游标推进）在同一个事务中提交。
"""
import collections
import queue
import sqlite3
import threading


def connect(db_path: str, readonly: bool = False) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, timeout=15, check_same_thread=False)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA temp_store=FILE")
    conn.execute("PRAGMA cache_size=-16000")  # 16MB 页缓存/连接，受控内存
    # 长期运行控制：WAL 自动 checkpoint（约 4MB 阈值间）+ WAL 文件上限 64MB（超限自动回收）
    conn.execute("PRAGMA wal_autocheckpoint=1000")
    conn.execute("PRAGMA journal_size_limit=67108864")
    if readonly:
        conn.execute("PRAGMA query_only=1")
    return conn


def checkpoint(db_path: str, mode: str = "PASSIVE") -> None:
    """将 WAL 回写主库并回收空间（TRUNCATE 会阻塞读，仅在使用 PASSIVE 时安全）。"""
    try:
        conn = sqlite3.connect(db_path, timeout=10)
        conn.execute(f"PRAGMA wal_checkpoint({mode})")
        conn.close()
    except Exception:
        pass


class Future:
    """极简 Future：写入线程执行结果回传。"""
    def __init__(self):
        self._ev = threading.Event()
        self._result = None
        self._exc = None

    def set_result(self, r):
        self._result = r
        self._ev.set()

    def set_exception(self, e):
        self._exc = e
        self._ev.set()

    def result(self, timeout=None):
        if not self._ev.wait(timeout):
            raise TimeoutError("writer queue timeout")
        if self._exc is not None:
            raise self._exc
        return self._result

    def done(self) -> bool:
        return self._ev.is_set()

    def exception(self):
        return self._exc


class WriterQueue:
    """所有数据库写入的唯一通道。fn(conn, writer) 自行 BEGIN/COMMIT。"""

    def __init__(self, db_path: str, dict_cache_cap: int = 100000):
        self.conn = connect(db_path)
        self.q: queue.Queue = queue.Queue(maxsize=8)
        self.dict_cache: dict[str, collections.OrderedDict] = {}
        self.cap = dict_cache_cap
        self._thread = threading.Thread(target=self._worker, name="db-writer", daemon=True)
        self._thread.start()

    def submit(self, fn) -> Future:
        fut = Future()
        self.q.put((fn, fut), block=True)  # 队列满则阻塞 → 背压
        return fut

    def _worker(self):
        while True:
            item = self.q.get()
            if item is None:
                try:
                    self.conn.commit()
                    self.conn.close()
                finally:
                    break
            fn, fut = item
            try:
                r = fn(self.conn, self)
                if fut is not None:
                    fut.set_result(r)
            except Exception as e:  # 事务内部已回滚
                if fut is not None:
                    fut.set_exception(e)

    def stop(self, timeout: float = 10.0):
        try:
            self.q.put(None, timeout=timeout)
            self._thread.join(timeout=timeout)
        except Exception:
            pass

    # ---------- 字典 ID 解析（写线程内调用） ----------
    def dict_id(self, cur, table: str, value: str,
                extra_cols: str = "", extra_vals: tuple = ()) -> int:
        cache = self.dict_cache.setdefault(table, collections.OrderedDict())
        vid = cache.get(value)
        if vid is not None:
            cache.move_to_end(value)
            return vid
        if extra_cols:
            cur.execute(
                f"INSERT INTO {table}(value{extra_cols}) VALUES(?{',?' * len(extra_vals)})"
                f" ON CONFLICT(value) DO NOTHING", (value, *extra_vals))
        else:
            cur.execute(f"INSERT INTO {table}(value) VALUES(?)"
                        f" ON CONFLICT(value) DO NOTHING", (value,))
        if cur.rowcount:
            vid = cur.lastrowid
        else:
            cur.execute(f"SELECT id FROM {table} WHERE value=?", (value,))
            vid = cur.fetchone()[0]
        cache[value] = vid
        if len(cache) > self.cap:
            cache.popitem(last=False)
        return vid

    def cache_clear(self):
        self.dict_cache.clear()
