import sqlite3
import json
import os

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "audits.db")

def get_db_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS audits (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target_url TEXT NOT NULL,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            score INTEGER NOT NULL,
            score_delta INTEGER DEFAULT 0,
            findings_json TEXT NOT NULL,
            summary_json TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()

def get_previous_score(target_url):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT score FROM audits
        WHERE target_url = ?
        ORDER BY id DESC
        LIMIT 1
    """, (target_url,))
    row = cursor.fetchone()
    conn.close()
    if row:
        return row['score']
    return None

def save_audit(target_url, score, score_delta, findings, summary):
    conn = get_db_connection()
    cursor = conn.cursor()
    findings_str = json.dumps(findings)
    summary_str = json.dumps(summary)
    cursor.execute("""
        INSERT INTO audits (target_url, score, score_delta, findings_json, summary_json)
        VALUES (?, ?, ?, ?, ?)
    """, (target_url, score, score_delta, findings_str, summary_str))
    conn.commit()
    new_id = cursor.lastrowid
    conn.close()
    return new_id

def get_recent_audits(limit=50):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT id, target_url, timestamp, score, score_delta, summary_json
        FROM audits
        ORDER BY id DESC
        LIMIT ?
    """, (limit,))
    rows = cursor.fetchall()
    conn.close()
    audits = []
    for row in rows:
        audits.append({
            "id": row["id"],
            "target_url": row["target_url"],
            "timestamp": row["timestamp"],
            "score": row["score"],
            "score_delta": row["score_delta"],
            "summary": json.loads(row["summary_json"]) if row["summary_json"] else {}
        })
    return audits

def get_audit_by_id(audit_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT id, target_url, timestamp, score, score_delta, findings_json, summary_json
        FROM audits
        WHERE id = ?
    """, (audit_id,))
    row = cursor.fetchone()
    conn.close()
    if not row:
        return None
    return {
        "id": row["id"],
        "target_url": row["target_url"],
        "timestamp": row["timestamp"],
        "score": row["score"],
        "score_delta": row["score_delta"],
        "findings": json.loads(row["findings_json"]) if row["findings_json"] else [],
        "summary": json.loads(row["summary_json"]) if row["summary_json"] else {}
    }

def delete_audit_by_id(audit_id):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM audits WHERE id = ?", (audit_id,))
    deleted = cursor.rowcount > 0
    conn.commit()
    conn.close()
    return deleted
