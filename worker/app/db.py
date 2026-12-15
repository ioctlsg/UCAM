import psycopg2
import psycopg2.extras

from .config import settings

_conn = None


def get_conn():
    """One long-lived connection per worker process (concurrency = 1)."""
    global _conn
    if _conn is None or _conn.closed:
        _conn = psycopg2.connect(settings.DATABASE_URL)
        _conn.autocommit = False
    return _conn


def query(sql: str, params=None, one: bool = False):
    conn = get_conn()
    try:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(sql, params or ())
            rows = cur.fetchall()
        conn.commit()
        return (rows[0] if rows else None) if one else rows
    except Exception:
        conn.rollback()
        raise


def execute(sql: str, params=None, returning: str | None = None):
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            cur.execute(sql, params or ())
            result = None
            if returning:
                row = cur.fetchone()
                result = row[0] if row else None
        conn.commit()
        return result
    except Exception:
        conn.rollback()
        raise
