"""Command line: python3 -m minisiem ingest FILE | stats"""
import argparse
from datetime import datetime

from .parsers import parse_ssh
from .storage import add_events, connect, top_failures


def main(argv=None):
    parser = argparse.ArgumentParser(prog="minisiem")
    parser.add_argument("--db", default="minisiem.db")
    commands = parser.add_subparsers(dest="command", required=True)
    ingest = commands.add_parser("ingest", help="load an SSH auth log")
    ingest.add_argument("file")
    ingest.add_argument("--year", type=int, default=datetime.now().year)
    commands.add_parser("stats", help="show the noisiest source addresses")
    args = parser.parse_args(argv)

    db = connect(args.db)
    if args.command == "ingest":
        with open(args.file, encoding="utf-8", errors="replace") as log:
            events = [e for line in log if (e := parse_ssh(line, args.year))]
        print(f"{len(events)} events read, {add_events(db, events)} new")
    else:
        print(f"{'source IP':18}{'failures':>9}{'users':>7}")
        for ip, failures, users in top_failures(db):
            print(f"{ip:18}{failures:>9}{users:>7}")


if __name__ == "__main__":
    main()
