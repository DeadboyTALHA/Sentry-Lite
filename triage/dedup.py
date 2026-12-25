import sqlite3
import time

WINDOW_SECONDS = 30


def _get_conn():
    return sqlite3.connect("triage/tickets.db")


def _ensure_table():
    conn = _get_conn()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS correlation (
            ip TEXT,
            rule_id TEXT,
            ticket_id TEXT,
            last_seen REAL,
            hit_count INTEGER,
            PRIMARY KEY (ip, rule_id)
        )
    """)
    conn.commit()
    conn.close()


def correlate(ip: str, rule_id: str):
    _ensure_table()
    now = time.time()
    conn = _get_conn()
    row = conn.execute(
        "SELECT ticket_id, last_seen, hit_count FROM correlation WHERE ip = ? AND rule_id = ?",
        (ip, rule_id),
    ).fetchone()

    if row:
        ticket_id, last_seen, hit_count = row
        if (now - last_seen) <= WINDOW_SECONDS:
            new_count = hit_count + 1
            conn.execute(
                "UPDATE correlation SET last_seen = ?, hit_count = ? WHERE ip = ? AND rule_id = ?",
                (now, new_count, ip, rule_id),
            )
            conn.commit()
            conn.close()
            return True, ticket_id, new_count

    conn.close()
    return False, None, 1


def register_new(ip: str, rule_id: str, ticket_id: str):
    _ensure_table()
    conn = _get_conn()
    conn.execute(
        "INSERT OR REPLACE INTO correlation (ip, rule_id, ticket_id, last_seen, hit_count) VALUES (?, ?, ?, ?, 1)",
        (ip, rule_id, ticket_id, time.time()),
    )
    conn.commit()
    conn.close()