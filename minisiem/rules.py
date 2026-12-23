"""Load detection rules from a JSON file and reject mistakes early."""
import json
import re
from pathlib import Path

DEFAULT = Path(__file__).resolve().parent.parent / "rules.json"
COMMON = {"name", "severity", "type", "source", "threshold", "window"}
TYPES = {
    "threshold": (set(), {"action", "status", "pattern", "distinct"}),
    "sequence": ({"first", "then"}, set()),
}


def load_rules(path=DEFAULT):
    with open(path, encoding="utf-8") as file:
        rules = json.load(file)
    names = set()
    for rule in rules:
        name = rule.get("name", "?")
        if rule.get("type") not in TYPES:
            raise ValueError(f"rule {name}: unknown type {rule.get('type')!r}")
        required, optional = TYPES[rule["type"]]
        missing = (COMMON | required) - rule.keys()
        unknown = rule.keys() - COMMON - required - optional
        if missing or unknown:
            raise ValueError(f"rule {name}: missing {sorted(missing)}, unknown {sorted(unknown)}")
        if rule["threshold"] < 1 or rule["window"] < 1:
            raise ValueError(f"rule {name}: threshold and window must be at least 1")
        if rule.get("distinct") not in (None, "user", "path"):
            raise ValueError(f"rule {name}: distinct must be 'user' or 'path'")
        if name in names:
            raise ValueError(f"rule {name}: duplicate name")
        names.add(name)
        if "pattern" in rule:
            rule["regex"] = re.compile(rule["pattern"], re.IGNORECASE)
    return rules
