"""Run the rules over stored events. One alert per burst, not one per event."""
from collections import deque
from datetime import datetime, timedelta
from itertools import groupby
from urllib.parse import unquote_plus


def _events(db, source):
    cursor = db.execute(
        "SELECT ip, time, action, user, path, status FROM events "
        "WHERE source = ? ORDER BY ip, time, id",
        (source,),
    )
    names = [column[0] for column in cursor.description]
    for row in cursor:
        event = dict(zip(names, row))
        event["at"] = datetime.fromisoformat(event["time"])
        yield event


def _matches(rule, event):
    if "action" in rule and event["action"] != rule["action"]:
        return False
    if "status" in rule and event["status"] != rule["status"]:
        return False
    if "regex" in rule:
        # decode twice so double encoding such as %252e is still caught
        path = unquote_plus(unquote_plus(event["path"] or ""))
        return bool(rule["regex"].search(path))
    return True


def _alert(rule, ip, first, last, count, detail):
    return {
        "rule": rule["name"], "severity": rule["severity"], "ip": ip,
        "first": first, "last": last, "count": count, "detail": detail,
    }


def _threshold(rule, ip, events):
    """Count events (or distinct values) inside a sliding time window."""
    span = timedelta(seconds=rule["window"])
    field = rule.get("distinct")
    recent, burst = deque(), []
    for event in events:
        if not _matches(rule, event):
            continue
        if burst and event["at"] - burst[-1]["at"] > span:
            yield _summary(rule, ip, burst)
            burst = []
        recent.append(event)
        while event["at"] - recent[0]["at"] > span:
            recent.popleft()
        if burst:
            burst.append(event)
        elif (len({e[field] for e in recent}) if field else len(recent)) >= rule["threshold"]:
            burst = list(recent)
    if burst:
        yield _summary(rule, ip, burst)


def _summary(rule, ip, burst):
    field = rule.get("distinct")
    if field:
        values = sorted({e[field] or "" for e in burst})
        detail = f"{len(values)} {field}s: " + ", ".join(values[:5])
    elif "regex" in rule:
        detail = burst[0]["path"]
    else:
        detail = f"{len(burst)} matching events"
    return _alert(rule, ip, burst[0]["time"], burst[-1]["time"], len(burst), detail)


def _sequence(rule, ip, events):
    """Several `first` events followed by one `then` event."""
    span = timedelta(seconds=rule["window"])
    recent = deque()
    for event in events:
        while recent and event["at"] - recent[0]["at"] > span:
            recent.popleft()
        if event["action"] == rule["first"]:
            recent.append(event)
        elif event["action"] == rule["then"]:
            if len(recent) >= rule["threshold"]:
                detail = f"{event['user']} logged in after {len(recent)} failures"
                yield _alert(rule, ip, recent[0]["time"], event["time"], len(recent) + 1, detail)
            recent.clear()


def detect(db, rules):
    """Return every alert the rules raise on the stored events."""
    runners = {"threshold": _threshold, "sequence": _sequence}
    alerts = []
    for rule in rules:
        for ip, events in groupby(_events(db, rule["source"]), key=lambda e: e["ip"]):
            alerts.extend(runners[rule["type"]](rule, ip, events))
    return alerts
