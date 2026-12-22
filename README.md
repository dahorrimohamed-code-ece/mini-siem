# mini-siem

A small security event manager written in Python (standard library only), built one step at a time.

## Today

SSH authentication logs are parsed into normalised events and stored in SQLite.

```bash
python3 -m minisiem ingest samples/auth.log --year 2026
python3 -m minisiem stats
python3 -m unittest -v
```

The sample log is synthetic and uses documentation IP ranges.

## Roadmap

- [x] 1. Parse SSH logs and store events
- [ ] 2. Detection rule: brute force
- [ ] 3. Detection rules: password spraying, success after failures
- [ ] 4. Rules defined in a configuration file
- [ ] 5. Second log source: web server access logs
- [ ] 6. Web attack rules (scanning, injection patterns)
- [ ] 7. Alert storage and triage status
- [ ] 8. HTML report
- [ ] 9. Watch a log file live
- [ ] 10. Demo, documentation and limits
