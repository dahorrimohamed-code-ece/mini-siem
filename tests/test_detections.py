import json
import os
import tempfile
import unittest
from pathlib import Path

from minisiem.detections import detect
from minisiem.parsers import parse_ssh, parse_web
from minisiem.report import render
from minisiem.rules import load_rules
from minisiem.storage import add_events, connect, list_alerts, save_alerts, set_status
from minisiem.watch import Follower

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
RULES = load_rules()


def failure(second, user="root", ip="198.51.100.1"):
    minute, second = divmod(second, 60)
    return parse_ssh(
        f"Jan 12 10:{minute:02}:{second:02} srv sshd[{minute * 60 + second}]: "
        f"Failed password for {user} from {ip} port 4000 ssh2", 2026)


def raised(events):
    db = connect(":memory:")
    add_events(db, events)
    return [(a["rule"], a["ip"]) for a in detect(db, RULES)]


class BruteForce(unittest.TestCase):
    def test_five_failures_in_a_minute(self):
        self.assertEqual(raised([failure(s) for s in range(0, 50, 10)]),
                         [("ssh-brute-force", "198.51.100.1")])

    def test_four_is_not_enough(self):
        self.assertEqual(raised([failure(s) for s in range(4)]), [])

    def test_slow_failures_are_ignored(self):
        self.assertEqual(raised([failure(s) for s in range(0, 750, 150)]), [])

    def test_one_alert_per_burst(self):
        self.assertEqual(len(raised([failure(s) for s in range(30)])), 1)

    def test_two_bursts_two_alerts(self):
        events = [failure(s) for s in range(5)] + [failure(s) for s in range(600, 605)]
        self.assertEqual(len(raised(events)), 2)


class Spraying(unittest.TestCase):
    def test_many_users_one_address(self):
        events = [failure(i * 40, user=f"user{i}") for i in range(4)]
        self.assertEqual(raised(events), [("ssh-password-spraying", "198.51.100.1")])


class Samples(unittest.TestCase):
    def setUp(self):
        self.db = connect(":memory:")
        with open(SAMPLES / "auth.log") as log:
            add_events(self.db, [e for line in log if (e := parse_ssh(line, 2026))])
        with open(SAMPLES / "access.log") as log:
            add_events(self.db, [e for line in log if (e := parse_web(line))])
        save_alerts(self.db, detect(self.db, RULES))

    def test_expected_alerts(self):
        found = {(row[3], row[4]) for row in list_alerts(self.db)}
        self.assertEqual(found, {
            ("ssh-success-after-failures", "198.51.100.7"),
            ("ssh-brute-force", "198.51.100.7"),
            ("ssh-password-spraying", "203.0.113.9"),
            ("web-scanning", "198.51.100.23"),
            ("web-sql-injection", "203.0.113.50"),
            ("web-path-traversal", "203.0.113.50"),
            ("web-xss", "203.0.113.50"),
        })

    def test_rerun_adds_nothing_and_keeps_triage(self):
        first = list_alerts(self.db)[0][0]
        self.assertTrue(set_status(self.db, first, "closed"))
        self.assertEqual(save_alerts(self.db, detect(self.db, RULES)), [])
        self.assertEqual(len(list_alerts(self.db, "closed")), 1)

    def test_unknown_alert(self):
        self.assertFalse(set_status(self.db, 999, "closed"))

    def test_report_escapes_log_content(self):
        line = ('203.0.113.77 - - [12/Jan/2026:13:00:00 +0000] '
                '"GET /<script>alert(1)</script> HTTP/1.1" 404 1')  + " "
        add_events(self.db, [parse_web(line)])
        save_alerts(self.db, detect(self.db, RULES))
        page = render(self.db)
        self.assertNotIn("<script>", page)
        self.assertIn("&lt;script&gt;", page)


class Config(unittest.TestCase):
    def test_typo_is_rejected(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as file:
            json.dump([{**{k: v for k, v in RULES[0].items()}, "treshold": 3}], file)
        self.addCleanup(os.unlink, file.name)
        with self.assertRaises(ValueError):
            load_rules(file.name)


class Watching(unittest.TestCase):
    def test_partial_lines_and_rotation(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "auth.log")
            follower = Follower(path)
            self.assertEqual(follower.read(), [])
            path.write_text("one\ntw")
            self.assertEqual(follower.read(), ["one"])
            with path.open("a") as log:
                log.write("o\n")
            self.assertEqual(follower.read(), ["two"])
            path.rename(Path(folder, "auth.log.1"))
            path.write_text("new file\n")
            self.assertEqual(follower.read(), ["new file"])


if __name__ == "__main__":
    unittest.main()
