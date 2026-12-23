#!/bin/sh
# Run the whole pipeline on the sample logs, in a throwaway database.
set -e
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
siem() { python3 -m minisiem --db "$work/demo.db" "$@"; }

echo '$ ingest';  siem ingest samples/auth.log --year 2026
                  siem ingest samples/access.log --type web
echo '$ detect';  siem detect
echo '$ triage';  siem triage 1 investigating
echo '$ alerts';  siem alerts
siem report "${1:-$work/report.html}"
