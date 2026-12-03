"""
Analist geri bildirim (feedback) mekanizmasi. SQLite kullanir.
Dashboard'daki "Dogru Tespit / Yanlis Alarm (False-Positive)" butonlarinin
verisini burada saklariz. Ileride fine-tuning/degerlendirme icin kullanilabilir.
"""

import sqlite3
from pathlib import Path
from datetime import datetime

DB_PATH = Path(__file__).parent / "data" / "feedback.db"


def init_db():
    DB_PATH.parent.mkdir(exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS feedback (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id TEXT NOT NULL,
            feedback_label TEXT NOT NULL,
            analyst_note TEXT,
            created_at TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()


def save_feedback(event_id: str, feedback_label: str, analyst_note: str = ""):
    """feedback_label: 'dogru_tespit' | 'yanlis_alarm'"""
    init_db()
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "INSERT INTO feedback (event_id, feedback_label, analyst_note, created_at) VALUES (?, ?, ?, ?)",
        (event_id, feedback_label, analyst_note, datetime.now().isoformat()),
    )
    conn.commit()
    conn.close()


def get_feedback_summary():
    init_db()
    conn = sqlite3.connect(DB_PATH)
    cur = conn.execute("""
        SELECT feedback_label, COUNT(*) FROM feedback GROUP BY feedback_label
    """)
    rows = cur.fetchall()
    conn.close()
    return {label: count for label, count in rows}


def get_feedback_for_event(event_id: str):
    init_db()
    conn = sqlite3.connect(DB_PATH)
    cur = conn.execute(
        "SELECT feedback_label, created_at FROM feedback WHERE event_id = ? ORDER BY created_at DESC LIMIT 1",
        (event_id,),
    )
    row = cur.fetchone()
    conn.close()
    return row
