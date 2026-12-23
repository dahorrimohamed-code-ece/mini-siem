"""A self-contained HTML report. Log content is attacker-controlled, so everything is escaped."""
from html import escape

from .storage import list_alerts, top_failures

STYLE = """
body{font:15px system-ui,sans-serif;margin:2rem auto;max-width:70rem;padding:0 1rem;color:#1c2330}
table{border-collapse:collapse;width:100%;margin-bottom:2rem}
th,td{text-align:left;padding:.45rem .6rem;border-bottom:1px solid #dde1e8;vertical-align:top}
td.detail{font-family:ui-monospace,monospace;font-size:13px;word-break:break-all}
.critical{color:#a3001b;font-weight:700}.high{color:#c2410c;font-weight:600}.medium{color:#8a6d00}
"""


def _table(headers, rows):
    head = "".join(f"<th>{escape(h)}</th>" for h in headers)
    body = "".join(f"<tr>{''.join(row)}</tr>" for row in rows)
    return f"<table><tr>{head}</tr>{body}</table>"


def _cell(value, css=""):
    attribute = f' class="{escape(css)}"' if css else ""
    return f"<td{attribute}>{escape(str(value))}</td>"


def render(db):
    events = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    alerts = list_alerts(db)
    alert_rows = [
        [_cell(i), _cell(sev, sev), _cell(state), _cell(rule), _cell(ip),
         _cell(first), _cell(count), _cell(detail, "detail")]
        for i, sev, state, rule, ip, first, last, count, detail in alerts
    ]
    ip_rows = [[_cell(v) for v in row] for row in top_failures(db, 10)]
    return (
        "<!doctype html><html lang='en'><meta charset='utf-8'>"
        "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        f"<title>mini-siem report</title><style>{STYLE}</style>"
        f"<h1>mini-siem report</h1><p>{events} events, {len(alerts)} alerts</p><h2>Alerts</h2>"
        + _table(["id", "severity", "status", "rule", "source IP", "first seen", "events", "detail"], alert_rows)
        + "<h2>Most failed logins</h2>"
        + _table(["source IP", "failures", "users"], ip_rows)
    )
