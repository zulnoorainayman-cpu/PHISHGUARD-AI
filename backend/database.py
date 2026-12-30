
"""SQLite storage. Every dashboard number is computed from this table."""

import json
import sqlite3
import uuid
from datetime import datetime

from config import DB_PATH


def _conn():
    DB_PATH.parent.mkdir(exist_ok=True)
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def init_db():
    with _conn() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS scans (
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

    with _conn() as connection:
        connection.execute(
            "INSERT INTO scans VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                scan_id,
                scan_type,
                target,
                datetime.now().isoformat(timespec="seconds"),
                classification,
                summary,
                json.dumps(evidence),
                json.dumps(details),
            ),
        )

    return scan_id


def _row(row):
    data = dict(row)
    data["evidence"] = json.loads(data["evidence"] or "{}")
    data["details"] = json.loads(data["details"] or "{}")
    return data


def get_scan(scan_id):
    with _conn() as connection:
        row = connection.execute(
            "SELECT * FROM scans WHERE id = ?",
            (scan_id,),
        ).fetchone()

    return _row(row) if row else None


def list_scans(q="", scan_type="", classification=""):
    sql = "SELECT * FROM scans WHERE 1=1"
    args = []

    if q:
        sql += " AND (target LIKE ? OR id LIKE ?)"
        args.extend([f"%{q}%", f"%{q}%"])

    if scan_type:
        sql += " AND scan_type = ?"
        args.append(scan_type)

    if classification:
        sql += " AND classification = ?"
        args.append(classification)

    sql += " ORDER BY created_at DESC"

    with _conn() as connection:
        rows = connection.execute(sql, args).fetchall()

    return [_row(row) for row in rows]


def get_previous_website_scans(exclude_id=None):
    """Return previous website scans, excluding the current scan if provided."""

    sql = """
        SELECT *
        FROM scans
        WHERE scan_type = 'website'
    """
    args = []

    if exclude_id:
        sql += " AND id != ?"
        args.append(exclude_id)

    sql += " ORDER BY created_at DESC"

    with _conn() as connection:
        rows = connection.execute(sql, args).fetchall()

    return [_row(row) for row in rows]


def stats():
    with _conn() as connection:
        one = lambda sql: connection.execute(sql).fetchone()[0]

        by_class = {
            row[0]: row[1]
            for row in connection.execute("""
                SELECT classification, COUNT(*)
                FROM scans
                WHERE scan_type = 'website'
                GROUP BY classification
            """)
        }

        total = one(
            "SELECT COUNT(*) FROM scans WHERE scan_type = 'website'"
        )

        return {
            "total": total,
            "website": total,
            "cloned": by_class.get("Potentially Cloned", 0),
            "brand_misuse": by_class.get("Suspected Brand Misuse", 0),
            "suspicious": by_class.get("Suspicious", 0),
            "by_class": by_class,
        }


def delete_scan(scan_id):
    """Delete one scan and return whether a row was removed."""

    with _conn() as connection:
        cursor = connection.execute(
            "DELETE FROM scans WHERE id = ?",
            (scan_id,),
        )

    return cursor.rowcount > 0
