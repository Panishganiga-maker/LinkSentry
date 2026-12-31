
import sqlite3
import json
from datetime import datetime


DB_PATH = "linksentry.db"


def initialize_database(db_path=DB_PATH):
    """Create the scan history table if it does not exist."""

    connection = sqlite3.connect(db_path)

    connection.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            message TEXT,
            score INTEGER NOT NULL,
            level TEXT NOT NULL,
            findings TEXT,
            scanned_at TEXT NOT NULL
        )
    """)

    connection.commit()
    connection.close()


def save_scan(result, message="", db_path=DB_PATH):
    """Save one completed scan to the database."""

    connection = sqlite3.connect(db_path)

    cursor = connection.execute("""
        INSERT INTO scan_history
        (url, message, score, level, findings, scanned_at)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        result["url"],
        message,
        result["score"],
        result["level"],
        json.dumps(result["findings"]),
        datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ))

    scan_id = cursor.lastrowid

    connection.commit()
    connection.close()

    return scan_id


def get_history(limit=50, db_path=DB_PATH):
    """Retrieve the latest scan records."""

    connection = sqlite3.connect(db_path)
    connection.row_factory = sqlite3.Row

    rows = connection.execute("""
        SELECT * FROM scan_history
        ORDER BY id DESC
        LIMIT ?
    """, (limit,)).fetchall()

    connection.close()

    history = []

    for row in rows:
        record = dict(row)
        record["findings"] = json.loads(record["findings"])
        history.append(record)

    return history


def get_statistics(db_path=DB_PATH):
    """Calculate statistics from saved scans."""

    connection = sqlite3.connect(db_path)

    result = connection.execute("""
        SELECT
            COUNT(*),
            COALESCE(ROUND(AVG(score), 1), 0),
            SUM(CASE WHEN level IN ('High Risk', 'Very High Risk')
                THEN 1 ELSE 0 END),
            SUM(CASE WHEN level = 'Moderate Risk'
                THEN 1 ELSE 0 END),
            SUM(CASE WHEN level = 'Low Risk'
                THEN 1 ELSE 0 END)
        FROM scan_history
    """).fetchone()

    connection.close()

    return {
        "total_scans": result[0],
        "average_score": result[1],
        "high_risk_scans": result[2] or 0,
        "moderate_risk_scans": result[3] or 0,
        "low_risk_scans": result[4] or 0
    }

def delete_scan(scan_id, db_path=DB_PATH):
    """Delete one scan using its database ID."""

    connection = sqlite3.connect(db_path)

    cursor = connection.execute(
        "DELETE FROM scan_history WHERE id = ?",
        (scan_id,)
    )

    connection.commit()
    deleted = cursor.rowcount > 0
    connection.close()

    return deleted


def clear_history(db_path=DB_PATH):
    """Delete all saved scan records."""

    connection = sqlite3.connect(db_path)

    connection.execute("DELETE FROM scan_history")

    connection.commit()
    connection.close()
