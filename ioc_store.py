"""
IOC (Indicator of Compromise) yonetim deposu.
Analistin, statik tehdit istihbaratı veritabanında (threat_intel.py) olmayan
bir IP'yi manuel olarak "kötü niyetli" diye işaretleyebilmesini sağlar.
SQLite kullanır, feedback_store.py ile aynı desendedir.
"""

import sqlite3
from pathlib import Path
from datetime import datetime

DB_PATH = Path(__file__).parent / "data" / "ioc.db"


def init_db():
    DB_PATH.parent.mkdir(exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS ioc (
            ip TEXT PRIMARY KEY,
            reason TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()


def add_ioc(ip: str, reason: str):
    init_db()
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "INSERT OR REPLACE INTO ioc (ip, reason, created_at) VALUES (?, ?, ?)",
        (ip.strip(), reason.strip(), datetime.now().isoformat()),
    )
    conn.commit()
    conn.close()


def remove_ioc(ip: str):
    init_db()
    conn = sqlite3.connect(DB_PATH)
    conn.execute("DELETE FROM ioc WHERE ip = ?", (ip,))
    conn.commit()
    conn.close()


def list_iocs() -> list:
    init_db()
    conn = sqlite3.connect(DB_PATH)
    cur = conn.execute("SELECT ip, reason, created_at FROM ioc ORDER BY created_at DESC")
    rows = cur.fetchall()
    conn.close()
    return [{"ip": r[0], "reason": r[1], "created_at": r[2]} for r in rows]


def get_ioc(ip: str):
    init_db()
    conn = sqlite3.connect(DB_PATH)
    cur = conn.execute("SELECT ip, reason, created_at FROM ioc WHERE ip = ?", (ip,))
    row = cur.fetchone()
    conn.close()
    if row:
        return {"ip": row[0], "reason": row[1], "created_at": row[2]}
    return None
