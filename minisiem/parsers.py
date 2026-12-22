"""Turn raw log lines into normalised events."""
import re
from datetime import datetime

SSH = re.compile(
    r"^(?P<time>\d{4}-\d\d-\d\dT\S+|[A-Z][a-z]{2}\s+\d+ \d\d:\d\d:\d\d)\s+(?P<host>\S+)\s+sshd(?:-session)?\[\d+\]:\s+"
    r"(?P<result>Failed|Accepted) (?:password|publickey) for (?:invalid user )?(?P<user>.*) "
    r"from (?P<ip>[0-9a-fA-F.:]+) port \d+"
)


def parse_time(text, year):
    if text[0].isdigit():
        return datetime.fromisoformat(text).replace(tzinfo=None)
    return datetime.strptime(f"{year} {text}", "%Y %b %d %H:%M:%S")


def parse_ssh(line, year):
    """Return an event dict, or None if the line is not an SSH login attempt."""
    line = line.rstrip("\n")
    match = SSH.match(line)
    if not match:
        return None
    return {
        "time": parse_time(match["time"], year).isoformat(),
        "source": "ssh",
        "host": match["host"],
        "action": "login_success" if match["result"] == "Accepted" else "login_failure",
        "user": match["user"],
        "ip": match["ip"],
        "raw": line,
    }
