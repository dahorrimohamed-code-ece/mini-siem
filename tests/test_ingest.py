import unittest

from minisiem.parsers import parse_ssh
from minisiem.storage import add_events, connect, top_failures


def sample_events():
    with open("samples/auth.log", encoding="utf-8") as log:
        return [e for line in log if (e := parse_ssh(line, 2026))]


class IngestTests(unittest.TestCase):
    def test_parse_and_store(self):
        db = connect(":memory:")
        self.assertEqual(add_events(db, sample_events()), 12)
        self.assertEqual(top_failures(db)[0], ("198.51.100.7", 5, 1))

    def test_importing_twice_adds_nothing(self):
        db = connect(":memory:")
        add_events(db, sample_events())
        self.assertEqual(add_events(db, sample_events()), 0)

    def test_unrelated_line_is_skipped(self):
        self.assertIsNone(parse_ssh("Jan 12 10:00:00 srv cron[1]: job started", 2026))


if __name__ == "__main__":
    unittest.main()
