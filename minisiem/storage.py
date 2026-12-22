"""SQLite storage for events."""
import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id     INTEGER PRIMARY KEY,
    time   TEXT NOT NULL,
    source TEXT NOT NULL,
    host   TEXT NOT NULL,
    action TEXT NOT NULL,
    user   TEXT,
    ip     TEXT,
    raw    TEXT NOT NULL,
    UNIQUE (source, time, raw)
);
CREATE INDEX IF NOT EXISTS events_ip_time ON events (ip, time);
"""


def connect(path):
    db = sqlite3.connect(path)
    db.executescript(SCHEMA)
    return db


def add_events(db, events):
    """Insert events, skipping ones already stored. Return the number added."""
    before = db.total_changes
    with db:
        db.executemany(
            "INSERT OR IGNORE INTO events (time, source, host, action, user, ip, raw) "
            "VALUES (:time, :source, :host, :action, :user, :ip, :raw)",
            events,
        )
    return db.total_changes - before


def top_failures(db, limit=5):
    """Return (ip, failures, distinct users) for the noisiest addresses."""
    return db.execute(
        "SELECT ip, COUNT(*), COUNT(DISTINCT user) FROM events WHERE action = 'login_failure' "
        "GROUP BY ip ORDER BY COUNT(*) DESC, ip LIMIT ?",
        (limit,),
    ).fetchall()
