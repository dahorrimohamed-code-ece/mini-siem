"""Command line: python3 -m minisiem --help"""
import argparse
from datetime import datetime
from pathlib import Path

from .detections import detect
from .parsers import PARSERS
from .report import render
from .rules import DEFAULT, load_rules
from .storage import STATUSES, add_events, connect, list_alerts, save_alerts, set_status, top_failures
from .watch import watch


def clean(text):
    """Stop control characters from a log line reaching the terminal."""
    return "".join(c if c.isprintable() else "?" for c in str(text))


def show(alert):
    print(clean(f"[{alert['severity'].upper()}] {alert['rule']} from {alert['ip']} "
                f"at {alert['first']}: {alert['detail']}"), flush=True)


def ingest(db, lines, kind, year):
    events = [e for line in lines if (e := PARSERS[kind](line, year))]
    return len(events), add_events(db, events)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="minisiem")
    parser.add_argument("--db", default="minisiem.db")
    commands = parser.add_subparsers(dest="command", required=True)
    for name, text in (("ingest", "load a log file"), ("watch", "follow a log file and alert live")):
        command = commands.add_parser(name, help=text)
        command.add_argument("file")
        command.add_argument("--type", choices=PARSERS, default="ssh")
        command.add_argument("--year", type=int, default=datetime.now().year)
        if name == "watch":
            command.add_argument("--rules", default=DEFAULT)
    commands.add_parser("stats", help="show the noisiest source addresses")
    commands.add_parser("detect", help="run the rules").add_argument("--rules", default=DEFAULT)
    commands.add_parser("alerts", help="list alerts").add_argument("--status", choices=STATUSES)
    triage = commands.add_parser("triage", help="change the status of an alert")
    triage.add_argument("id", type=int)
    triage.add_argument("status", choices=STATUSES)
    commands.add_parser("report", help="write an HTML report").add_argument("output")
    args = parser.parse_args(argv)

    db = connect(args.db)
    if args.command == "ingest":
        with open(args.file, encoding="utf-8", errors="replace") as log:
            read, new = ingest(db, log, args.type, args.year)
        print(f"{read} events read, {new} new")
    elif args.command == "watch":
        rules = load_rules(args.rules)

        def handle(lines):
            ingest(db, lines, args.type, args.year)
            for alert in save_alerts(db, detect(db, rules)):
                show(alert)

        print(f"watching {args.file} (Ctrl-C to stop)", flush=True)
        try:
            watch(args.file, handle)
        except KeyboardInterrupt:
            pass
    elif args.command == "detect":
        new = save_alerts(db, detect(db, load_rules(args.rules)))
        for alert in new:
            show(alert)
        print(f"{len(new)} new alerts")
    elif args.command == "alerts":
        for i, severity, status, rule, ip, first, last, count, detail in list_alerts(db, args.status):
            print(clean(f"{i:>3}  {severity:8} {status:14} {rule:28} {ip:16} {first}  {detail}"))
    elif args.command == "triage":
        if not set_status(db, args.id, args.status):
            parser.error(f"no alert with id {args.id}")
        print(f"alert {args.id} is now {args.status}")
    elif args.command == "report":
        Path(args.output).write_text(render(db), encoding="utf-8")
        print(f"report written to {args.output}")
    else:
        print(f"{'source IP':18}{'failures':>9}{'users':>7}")
        for ip, failures, users in top_failures(db):
            print(f"{clean(ip):18}{failures:>9}{users:>7}")


if __name__ == "__main__":
    main()
