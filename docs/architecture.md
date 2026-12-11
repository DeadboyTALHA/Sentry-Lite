# Architecture

Sentry-Lite is a lightweight attack-detection pipeline. A scenario YAML
defines an attack command and the expected log source. The orchestrator
(`orchestrator/run.py`) launches the attack, tails the log via
`engine/ingest.py`, and runs each line through detectors in
`engine/rules.py` (SQLi, XSS, SSH bruteforce, port scan, dir-bruteforce).

On a match, `engine/enrich.py` optionally enriches the attacker IP via
AbuseIPDB (with graceful fallback to ti_score=0 on failure),
`triage/score.py` computes a risk label, and `triage/ticketing.py` writes
a ticket to `triage/tickets.db` while `triage/dedup.py` correlates
repeated hits from the same (IP, rule) within a 30-second window.
`reports/shift_summary.py` rolls all tickets into an HTML summary.