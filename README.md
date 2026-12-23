# mini-siem

A small security event manager written in Python (standard library only). It reads SSH and
web server logs, stores them in SQLite, runs detection rules and tracks the alerts.

```
log files ──> parsers ──> SQLite events ──> rules.json ──> alerts ──> terminal / HTML report
```

## Demo

![Loading logs, detecting attacks and triaging an alert](docs/demo.gif)

The HTML report:

![HTML report listing seven alerts by severity](docs/report.png)

```bash
./demo.sh              # sample logs, throwaway database
```

```
[CRITICAL] ssh-success-after-failures from 198.51.100.7 at 2026-01-12T10:00:00: root logged in after 5 failures
[HIGH] ssh-password-spraying from 203.0.113.9 at 2026-01-12T11:00:00: 4 users: backup, oracle, postgres, test
[MEDIUM] web-scanning from 198.51.100.23 at 2026-01-12T12:01:00: 6 paths: /.env, /.git/config, /admin, /backup.zip, /phpmyadmin/
[HIGH] web-path-traversal from 203.0.113.50 at 2026-01-12T12:05:30: /download?file=..%2F..%2Fetc%2Fpasswd
```

The sample logs are synthetic and use documentation IP ranges.

## Usage

```bash
python3 -m minisiem ingest /var/log/auth.log
python3 -m minisiem ingest access.log --type web
python3 -m minisiem detect                      # run the rules
python3 -m minisiem alerts --status open
python3 -m minisiem triage 3 investigating      # open, investigating, closed, false_positive
python3 -m minisiem report report.html
python3 -m minisiem watch /var/log/auth.log     # alert while the log grows
python3 -m minisiem stats
python3 -m unittest -v
```

`--db FILE` goes before the command. The default is `minisiem.db`.

## Rules

Rules live in [`rules.json`](rules.json). There are two types:

| type | raises an alert when |
|---|---|
| `threshold` | one address matches at least `threshold` events within `window` seconds. Filter with `action`, `status` or a `pattern` on the URL; `distinct` counts different users or paths instead of events |
| `sequence` | at least `threshold` `first` events are followed by a `then` event within `window` seconds |

| rule | detects |
|---|---|
| ssh-brute-force | 5 failed logins in 60 s |
| ssh-password-spraying | 4 different users in 5 min |
| ssh-success-after-failures | a login that works after 5 failures |
| web-scanning | 5 different missing pages in 60 s |
| web-sql-injection, web-path-traversal, web-xss | suspicious text in the URL |

A burst produces one alert. Running `detect` again updates it and keeps its triage status.

## Roadmap

- [x] 1. Parse SSH logs and store events
- [x] 2. Detection rule: brute force
- [x] 3. Detection rules: password spraying, success after failures
- [x] 4. Rules defined in a configuration file
- [x] 5. Second log source: web server access logs
- [x] 6. Web attack rules (scanning, injection patterns)
- [x] 7. Alert storage and triage status
- [x] 8. HTML report
- [x] 9. Watch a log file live
- [x] 10. Demo, documentation and limits

## Design notes

- Log content is written by attackers, so the report escapes it and the terminal output
  drops control characters.
- A rule file with a misspelled key is refused instead of being silently ignored.

## Limits

- Addresses are judged one at a time: an attack spread over many addresses goes unnoticed.
- Web rules see the URL only, not request bodies or headers. The patterns are simple, so
  expect both false positives and easy bypasses.
- Time zones are dropped, and classic syslog lines have no year (use `--year`).
- Identical web log lines within the same second are stored once, which lowers counts.
- `detect` and `watch` re-read every stored event, which is fine for a lab but slow at scale.
- A learning project, not a replacement for a real SIEM.
