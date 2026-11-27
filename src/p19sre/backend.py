import sqlite3
import time
from contextlib import closing
from pathlib import Path

from .events import COLUMNS
from .outcomes import InputError

DDL = """CREATE TABLE events (
  event_id TEXT NOT NULL PRIMARY KEY,
  source_product TEXT NOT NULL,
  source_category TEXT NOT NULL,
  event_code INTEGER,
  image TEXT COLLATE NOCASE,
  parent_image TEXT COLLATE NOCASE,
  command_line TEXT COLLATE NOCASE,
  user_name TEXT COLLATE NOCASE
) STRICT"""

INSERT = f"INSERT INTO events ({', '.join(COLUMNS)}) VALUES ({', '.join('?' * len(COLUMNS))})"
READBACK = (
    "SELECT " + ", ".join(COLUMNS) + ", " + ", ".join(f"typeof({c})" for c in COLUMNS)
    + " FROM events ORDER BY event_id"
)
ALLOWED_FUNCTIONS = {"like", "coalesce"}
_COLUMN_SET = set(COLUMNS)


class IngestError(InputError):
    pass


def sql_type(value):
    if value is None:
        return "null"
    return "integer" if isinstance(value, int) else "text"


def read_rows(conn):
    n = len(COLUMNS)
    return [
        {"values": dict(zip(COLUMNS, r[:n])), "types": dict(zip(COLUMNS, r[n:]))}
        for r in conn.execute(READBACK)
    ]


def row_problems(rows, projections):
    want = {p["event_id"]: p for p in projections}
    problems = []
    if len(rows) != len(want):
        problems.append(f"row count {len(rows)} != {len(want)}")
    got = set()
    for row in rows:
        eid = row["values"]["event_id"]
        if eid in got:
            problems.append(f"duplicate row {eid}")
        got.add(eid)
        p = want.get(eid)
        if p is None:
            problems.append(f"unexpected row {eid}")
            continue
        if row["values"] != p:
            problems.append(f"value mismatch {eid}")
        if row["types"] != {c: sql_type(p[c]) for c in COLUMNS}:
            problems.append(f"type mismatch {eid}")
    for eid in sorted(set(want) - got):
        problems.append(f"missing row {eid}")
    return problems


def _remove(path):
    for p in (path, Path(str(path) + "-journal"), Path(str(path) + "-wal"), Path(str(path) + "-shm")):
        if p.exists():
            p.unlink()


def build(path, projections):
    path = Path(path)
    if path.exists():
        raise IngestError("database_exists", str(path.name))
    conn = sqlite3.connect(path, isolation_level=None)
    try:
        mode = conn.execute("PRAGMA journal_mode=DELETE").fetchone()[0]
        conn.execute(DDL)
        conn.execute("BEGIN")
        try:
            conn.executemany(INSERT, [tuple(p[c] for c in COLUMNS) for p in projections])
        except sqlite3.Error:
            conn.execute("ROLLBACK")
            raise
        conn.execute("COMMIT")
        integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
        rows = read_rows(conn)
        schema = conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='events'").fetchone()[0]
    except BaseException:
        conn.close()
        _remove(path)
        raise
    conn.close()
    problems = row_problems(rows, projections)
    if integrity != "ok":
        problems.append(f"integrity_check {integrity}")
    if mode != "delete":
        problems.append(f"journal_mode {mode}")
    leftovers = [s for s in ("-journal", "-wal", "-shm") if Path(str(path) + s).exists()]
    if leftovers:
        problems.append(f"leftover files {leftovers}")
    if problems:
        _remove(path)
        raise IngestError("ingestion_check_failed", "; ".join(problems[:5]))
    return {"journal_mode": mode, "integrity_check": integrity, "row_count": len(rows), "rows": rows, "schema_sql": schema}


def _authorizer(action, arg1, arg2, dbname, source):
    if action == sqlite3.SQLITE_SELECT:
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_READ and arg1 == "events" and arg2 in _COLUMN_SET:
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_FUNCTION and arg2 and arg2.lower() in ALLOWED_FUNCTIONS:
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def open_readonly(path):
    conn = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True)
    try:
        conn.execute("PRAGMA query_only=ON")
        conn.set_authorizer(_authorizer)
    except BaseException:
        conn.close()
        raise
    return conn


def execute(path, sql, bounds):
    res = {"status": "ok", "returned_ids": None, "columns": None, "error": None, "elapsed_ms": None, "progress_calls": 0}
    calls = 0

    def progress():
        nonlocal calls
        calls += 1
        return 1 if calls > bounds["progress_budget_calls"] else 0

    start = time.perf_counter()
    try:
        with closing(open_readonly(path)) as conn:
            conn.set_progress_handler(progress, bounds["progress_interval_ops"])
            cur = conn.execute(sql)
            res["columns"] = [d[0] for d in cur.description or []]
            rows = cur.fetchmany(bounds["max_result_rows"] + 1)
            cur.close()
        if res["columns"] != COLUMNS:
            res["status"] = "execution_error"
            res["error"] = "unexpected result columns"
        elif len(rows) > bounds["max_result_rows"]:
            res["status"] = "execution_error"
            res["error"] = "too many rows"
        elif not all(isinstance(r[0], str) for r in rows):
            res["status"] = "execution_error"
            res["error"] = "returned event id is not text"
        else:
            res["returned_ids"] = [r[0] for r in rows]
    except sqlite3.OperationalError as e:
        res["status"] = "incomplete" if "interrupt" in str(e) else "execution_error"
        res["error"] = f"OperationalError: {e}"
    except sqlite3.Error as e:
        res["status"] = "execution_error"
        res["error"] = f"{type(e).__name__}: {e}"
    res["elapsed_ms"] = round((time.perf_counter() - start) * 1000, 3)
    res["progress_calls"] = calls
    return res


def probes():
    out = []

    def rec(name, observed, expected, note):
        out.append({"probe": name, "observed": observed, "expected": expected, "ok": observed == expected, "note": note})

    with closing(sqlite3.connect(":memory:")) as c:
        one = lambda q, *a: c.execute(q, a).fetchone()[0]
        rec("like_ascii_case", one("SELECT 'C:\\LAB\\PROBE.EXE' LIKE 'c:\\lab\\probe.exe'"), 1, "LIKE folds ASCII letters")
        rec("like_non_ascii_case", one("SELECT ? LIKE ?", "\u00c9", "\u00e9"), 0, "LIKE does not fold non ASCII letters")
        c.execute("CREATE TABLE t (x TEXT COLLATE NOCASE) STRICT")
        c.execute("INSERT INTO t VALUES ('LAB\\Operator'), (?)", ("\u00c9",))
        rec("nocase_eq_ascii", one("SELECT count(*) FROM t WHERE x = 'lab\\operator'"), 1, "= on a NOCASE column folds ASCII")
        rec("nocase_eq_non_ascii", one("SELECT count(*) FROM t WHERE x = ?", "\u00e9"), 0, "NOCASE is ASCII only")
        pat = "%\\%stage\\_1%"
        rec("like_escape_hit", one("SELECT 'x %stage_1' LIKE ? ESCAPE '\\'", pat), 1, "escaped % and _ match themselves")
        rec("like_escape_percent", one("SELECT 'x Xstage_1' LIKE ? ESCAPE '\\'", pat), 0, "escaped % is not a wildcard")
        rec("like_escape_underscore", one("SELECT 'x %stageX1' LIKE ? ESCAPE '\\'", pat), 0, "escaped _ is not a wildcard")
        rec("not_null_drops_row", one("SELECT count(*) FROM (SELECT NULL AS u) WHERE NOT (u LIKE 'x')"), 0, "plain NOT over NULL loses the row")
        rec("not_coalesce_keeps_row", one("SELECT count(*) FROM (SELECT NULL AS u) WHERE NOT COALESCE((u LIKE 'x'), 0)"), 1, "COALESCE folds NULL to false first")
        rec("null_eq_empty", one("SELECT count(*) FROM (SELECT NULL AS u) WHERE u = ''"), 0, "NULL is not empty text")
        c.execute("CREATE TABLE s (n INTEGER) STRICT")
        try:
            c.execute("INSERT INTO s VALUES ('abc')")
            rec("strict_rejects_text", "accepted", "rejected", "STRICT integer column")
        except sqlite3.IntegrityError:
            rec("strict_rejects_text", "rejected", "rejected", "STRICT integer column")
        c.execute("INSERT INTO s VALUES ('7')")
        rec("strict_coerces_numeric_text", one("SELECT typeof(n) FROM s"), "integer", "STRICT still converts '7', so the app checks types itself")
        c.execute("DELETE FROM s")
        c.execute("INSERT INTO s VALUES (?)", (True,))
        rec("python_bool_binds_as_int", one("SELECT typeof(n) || ':' || n FROM s"), "integer:1", "python True binds as 1, so booleans are rejected before insert")
        try:
            c.execute("SELECT 1; SELECT 2")
            rec("single_statement", "accepted", "rejected", "execute takes one statement")
        except sqlite3.ProgrammingError:
            rec("single_statement", "rejected", "rejected", "execute takes one statement")
        options = [r[0] for r in c.execute("PRAGMA compile_options")]
    return out, options
