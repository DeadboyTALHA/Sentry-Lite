# Roadmap

- [x] Feature 1–4: SQLi / XSS / port-scan / dir-bruteforce detection rules
- [x] Fix: run orchestrator as a module (`python -m orchestrator.run`)
- [x] Feature 9: alert deduplication via (ip, rule_id) correlation window
- [x] Feature 10: HTML shift summary report

## Planned
- Persistent dedup store (currently in-memory only; resets per process)
- More detection rules (C2 beaconing, web shell upload)
- Live dashboard instead of static HTML snapshot