"""SQLite storage for events and alerts."""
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
    path   TEXT,
    status INTEGER,
    UNIQUE (source, time, raw)
);
CREATE INDEX IF NOT EXISTS events_ip_time ON events (ip, time);
CREATE TABLE IF NOT EXISTS alerts (
    id       INTEGER PRIMARY KEY,
    rule     TEXT NOT NULL,
    severity TEXT NOT NULL,
    ip       TEXT NOT NULL,
    first    TEXT NOT NULL,
    last     TEXT NOT NULL,
    count    INTEGER NOT NULL,
    detail   TEXT NOT NULL,
    status   TEXT NOT NULL DEFAULT 'open',
    UNIQUE (rule, ip, first)
);
"""

STATUSES = ("open", "investigating", "closed", "false_positive")
SEVERITY_ORDER = "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END"


def connect(path):
    db = sqlite3.connect(path)
    db.executescript(SCHEMA)
    # databases created by the first version have no web columns
    columns = {row[1] for row in db.execute("PRAGMA table_info(events)")}
    for name, kind in (("path", "TEXT"), ("status", "INTEGER")):
        if name not in columns:
            db.execute(f"ALTER TABLE events ADD COLUMN {name} {kind}")
    return db


def add_events(db, events):
    """Insert events, skipping ones already stored. Return the number added."""
    before = db.total_changes
    with db:
        db.executemany(
            "INSERT OR IGNORE INTO events (time, source, host, action, user, ip, raw, path, status) "
            "VALUES (:time, :source, :host, :action, :user, :ip, :raw, :path, :status)",
            [{"path": None, "status": None, **event} for event in events],
        )
    return db.total_changes - before


def save_alerts(db, alerts):
    """Store alerts and return the new ones. A known burst is updated and keeps its triage status."""
    new = []
    with db:
        for alert in alerts:
            known = db.execute(
                "SELECT id FROM alerts WHERE rule = :rule AND ip = :ip AND first = :first", alert
            ).fetchone()
            if known:
                db.execute(
                    "UPDATE alerts SET last = ?, count = ?, detail = ? WHERE id = ?",
                    (alert["last"], alert["count"], alert["detail"], known[0]),
                )
            else:
                db.execute(
                    "INSERT INTO alerts (rule, severity, ip, first, last, count, detail) "
                    "VALUES (:rule, :severity, :ip, :first, :last, :count, :detail)",
                    alert,
                )
                new.append(alert)
    return new


def list_alerts(db, status=None):
    query = "SELECT id, severity, status, rule, ip, first, last, count, detail FROM alerts"
    if status:
        query += " WHERE status = ?"
    query += f" ORDER BY {SEVERITY_ORDER}, first, id"
    return db.execute(query, (status,) if status else ()).fetchall()


def set_status(db, alert_id, status):
    """Return False if there is no alert with that id."""
    if status not in STATUSES:
        raise ValueError(f"status must be one of {', '.join(STATUSES)}")
    with db:
        return db.execute("UPDATE alerts SET status = ? WHERE id = ?", (status, alert_id)).rowcount == 1


def top_failures(db, limit=5):
    """Return (ip, failures, distinct users) for the noisiest addresses."""
    return db.execute(
        "SELECT ip, COUNT(*), COUNT(DISTINCT user) FROM events WHERE action = 'login_failure' "
        "GROUP BY ip ORDER BY COUNT(*) DESC, ip LIMIT ?",
        (limit,),
    ).fetchall()
