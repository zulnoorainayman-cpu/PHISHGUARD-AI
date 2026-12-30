
"""SQLite storage. Every dashboard number is computed from this table."""

import json
import sqlite3
import uuid
from datetime import datetime
from config import DB_PATH


def _conn():
    DB_PATH.parent.mkdir(exist_ok=True)
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    return c


def init_db():
    with _conn() as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS scans(
                id TEXT PRIMARY KEY,
                scan_type TEXT,
                target TEXT,
                created_at TEXT,
                classification TEXT,
                summary TEXT,
                evidence TEXT,
                details TEXT
            )
        """)


def save_scan(scan_type, target, classification, summary, evidence, details):
    scan_id = uuid.uuid4().hex[:10].upper()

    with _conn() as c:
        c.execute(
            "INSERT INTO scans VALUES(?,?,?,?,?,?,?,?)",
            (
                scan_id,
                scan_type,
                target,
                datetime.now().isoformat(timespec="seconds"),
                classification,
                summary,
                json.dumps(evidence),
                json.dumps(details)
            )
        )

    return scan_id


def _row(r):
    d = dict(r)
    d["evidence"] = json.loads(d["evidence"] or "{}")
    d["details"] = json.loads(d["details"] or "{}")
    return d


def get_scan(scan_id):
    with _conn() as c:
        r = c.execute(
            "SELECT * FROM scans WHERE id=?",
            (scan_id,)
        ).fetchone()

    return _row(r) if r else None


def list_scans(q="", scan_type="", classification=""):
    sql = "SELECT * FROM scans WHERE 1=1"
    args = []

    if q:
        sql += " AND (target LIKE ? OR id LIKE ?)"
        args += [f"%{q}%", f"%{q}%"]

    if scan_type:
        sql += " AND scan_type=?"
        args.append(scan_type)

    if classification:
        sql += " AND classification=?"
        args.append(classification)

    with _conn() as c:
        rows = c.execute(
            sql + " ORDER BY created_at DESC",
            args
        ).fetchall()

    return [_row(r) for r in rows]


def get_previous_website_scans(exclude_id=None):
    """Return previous website scans, excluding the current scan."""
    sql = """
        SELECT * FROM scans
        WHERE scan_type='website'
    """
    args = []

    if exclude_id:
        sql += " AND id != ?"
        args.append(exclude_id)

    sql += " ORDER BY created_at DESC"

    with _conn() as c:
        rows = c.execute(sql, args).fetchall()

    return [_row(r) for r in rows]


def stats():
    with _conn() as c:
        one = lambda s, a=(): c.execute(s, a).fetchone()[0]

        by_class = {
            r[0]: r[1]
            for r in c.execute("""
                SELECT classification, COUNT(*)
                FROM scans
                WHERE scan_type='website'
                GROUP BY classification
            """)
        }

        return {
            "total": one(
                "SELECT COUNT(*) FROM scans WHERE scan_type='website'"
            ),
            "website": one(
                "SELECT COUNT(*) FROM scans WHERE scan_type='website'"
            ),
            "cloned": by_class.get("Potentially Cloned", 0),
            "brand_misuse": by_class.get("Suspected Brand Misuse", 0),
            "suspicious": by_class.get("Suspicious", 0),
            "by_class": by_class
        }


def delete_scan(scan_id):
    """Delete one scan and return whether a row was removed."""
    with _conn() as c:
        cur = c.execute(
            "DELETE FROM scans WHERE id=?",
            (scan_id,)
        )

    return cur.rowcount > 0
