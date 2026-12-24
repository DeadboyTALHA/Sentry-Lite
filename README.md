# 🛡️ Sentry-Lite

**A lightweight, custom-built SOC triage pipeline — no Wazuh, no ELK, just Python.**

Sentry-Lite watches live logs for real attacks (SQL injection, XSS, SSH brute-force, port scans, directory brute-force), enriches detections with threat intelligence, scores them by risk, deduplicates repeated hits into single incidents, and writes out analyst-ready Markdown tickets — all from a detection engine the team built from scratch.

Built for **CSE496 Ethical Hacking**, scoped to two domains on purpose: **Web Security** and **Network Recon**, with depth over breadth.

---

## ✨ Features

| # | Feature | What it does |
|---|---|---|
| 1 | **Multi-variant SQLi detection** | Classifies attacks into 4 real sub-types — boolean-blind, UNION-based, time-based, error-based — each with its own rule ID, not one generic "SQLi happened" flag |
| 2 | **XSS detection** | Flags `<script>`, `onerror=`, `javascript:` payloads in web traffic |
| 3 | **Nmap port scan detection** | Frequency-based: fires when one IP touches many distinct ports in a short window |
| 4 | **Directory brute-force detection** | Flags rapid repeated "not found" responses from one IP — the signature of `gobuster`/`dirb`. The expected status code is configurable per scenario, since not every target signals "not found" with a conventional 404 (see note below) |
| 5 | **SSH brute-force detection** | Fires after N failed logins from one IP within a time window |
| 6 | **MITRE ATT&CK mapping** | Every scenario is tagged with its real technique ID (T1190, T1110, T1046, etc.) |
| 7 | **Severity trend report** | One command, instant terminal summary — counts by severity, domain, and SQLi sub-type |
| 8 | **Threat intel enrichment** | Every attacker IP is checked against AbuseIPDB's reputation database |
| 9 | **Alert deduplication** | Repeated hits from the same IP+rule collapse into ONE ticket with a rising hit-count, instead of flooding your queue |
| 10 | **Shift summary report** | A single HTML page rolling up every incident — stat cards, severity colors, a full table |
| — | **Risk scoring** | Combines rule severity (70%) + threat intel score (30%) into one 0–100 risk score and label |
| — | **Clean attack termination** | Kills the live attack process the instant a detection fires — no trailing noise in your demo |
| — | **Coverage scorecard** | Exports every result to CSV: scenario, detected (Y/N), time-to-detect, risk score |

---

## 🏗️ Architecture

```
sentry-lite/
├── orchestrator/     # CLI entrypoint — reads a scenario, runs the attack, watches for detection
├── engine/           # ingest.py (log tailer), rules.py (regex/frequency detectors), enrich.py (AbuseIPDB)
├── triage/           # score.py (risk scoring), dedup.py (correlation), ticketing.py (ticket writer)
├── scenarios/        # One YAML per attack — the contract the orchestrator reads
├── reports/          # Jinja2 ticket template + generated/ output + shift_summary.py
├── scorecard/        # build_scorecard.py (CSV) + severity_report.py (terminal summary)
├── lab/              # docker-compose.yml (Juice Shop + nginx proxy), conn_logger.py, wordlist.txt
└── docs/             # architecture, ethics/scope, roadmap
```

**Pipeline:** `attack fires → nginx logs the full request → Python tails the log → regex/frequency rule matches → AbuseIPDB enriches the IP → risk is scored → ticket is written (or an existing one's hit-count goes up)`

No SIEM, no Elastic stack — every piece of detection logic here is something the team wrote and can explain line by line.

---

## ⚙️ Setup

### 1. Clone and enter the project

```bash
git clone <your-repo-url>
cd Sentry-Lite
```

### 2. Python environment

```bash
python3 -m venv venv
source venv/bin/activate        # every new terminal session
pip install -r requirements.txt
```

### 3. Lab environment (Juice Shop + logging proxy)

```bash
cd lab
touch juiceshop_access.log      # create before first docker-compose up
docker-compose up -d
cd ..
```

Confirm it's up (wait a few seconds after `up -d` — Juice Shop's Node backend needs a moment to finish booting, or you'll briefly see `502 Bad Gateway` instead of a real response):
```bash
docker ps        # expect: juiceshop AND juiceshop-proxy, both "Up"
curl -i http://localhost:3000/rest/user/login -X POST -H "Content-Type: application/json" -d '{"email":"a","password":"a"}'
# expect: HTTP/1.1 401 Unauthorized  (server responded, correctly rejected)
```

> **Why a proxy in front of Juice Shop?** Juice Shop's own container logs only show app startup messages — never actual HTTP request bodies. The nginx proxy in `lab/` sits in front of it and logs every request (including the JSON body where the SQLi payload lives), which is what the detection engine actually reads.

### 4. Database

```bash
sqlite3 triage/tickets.db < triage/schema.sql
sqlite3 triage/tickets.db < triage/migration_add_hit_count.sql
```

### 5. Threat intel API key

Get a free key (1,000 checks/day, no card required):

1. Sign up at [abuseipdb.com](https://www.abuseipdb.com)
2. Go to **Account → API → Create Key**
3. Copy it into a `.env` file in the project root:

```bash
cp .env.example .env
# then edit .env and paste your real key in
```

See [`.env.example`](#-envexample) below for the exact format.

---

## ▶️ Running a Scenario

Always run from the **project root** (not from inside `lab/` or `orchestrator/`) — this matters because of how Python resolves the project's internal modules:

```bash
python -m orchestrator.run scenarios/web_sqli_juiceshop.yaml
```

Available scenarios:

```bash
python -m orchestrator.run scenarios/web_sqli_juiceshop.yaml       # SQLi (all 4 sub-types)
python -m orchestrator.run scenarios/web_xss_juiceshop.yaml        # XSS
python -m orchestrator.run scenarios/web_dir_bruteforce.yaml       # Directory brute-force
python -m orchestrator.run scenarios/recon_ssh_bruteforce.yaml     # SSH brute-force (see note below)
python -m orchestrator.run scenarios/recon_nmap_scan.yaml          # Nmap port scan (see note below)
```

**Expected output:**
```
Running scenario: SQLi Login Bypass - Juice Shop
Watching log: lab/juiceshop_access.log (timeout 120s)
DETECTED (boolean_blind) — new ticket WEB-20261212-180749-07a7
DETECTED in 3.6s — ticket WEB-20261212-180749-07a7
Stopping attack process...
```

### Note on the directory brute-force scenario

Juice Shop's `/rest/` API does not return a conventional `404` for unmatched routes — it throws an unhandled `500` instead (confirmed directly by probing the live API, not assumed). `match_dir_bruteforce` accepts a configurable `not_found_status` so this scenario correctly watches for `500`, while a different, more conventional target could use `404`. The scenario's gobuster command also needs `--exclude-length 2484` — this excludes Juice Shop's one genuine wildcard-length response, which otherwise makes gobuster refuse to run (it correctly detects that every guessed path appears to "match").

### Note on the Nmap scenario

This scenario needs a listener on the target to register connection attempts, since standard tools like `iptables` logging don't produce output in a format our regex expects. Start it first, in the background:

```bash
python3 lab/conn_logger.py &
```

Then replace `REPLACE_WITH_UBUNTU_IP` in `scenarios/recon_nmap_scan.yaml` with your Ubuntu target VM's real IP (find it with `ip addr show` on the Ubuntu VM — look for the Host-Only adapter's `inet` address, usually `192.168.56.x`) before running the scenario. Confirm connectivity first with `ping <ubuntu-ip>` from Kali.

### Note on the SSH brute-force scenario

This one is different from the others: it reads `/var/log/auth.log`, which only exists on the Ubuntu target itself, not on the Kali attacker machine. The orchestrator must be run **on the Ubuntu VM directly** for this specific scenario — running it from Kali will always fail with `FileNotFoundError`, since that log file genuinely doesn't exist there.

---

## 🧪 Testing

### Quick regex sanity check (no attack needed)

```bash
python3 -c "
from engine.rules import match_sqli
print(match_sqli(\"' UNION SELECT username,password FROM users--\"))
# expect: (matched_text, 'union_based', '100101b')
"
```

### Confirm a ticket was written

```bash
cat reports/generated/*.md | tail -10
```

### Confirm deduplication (Feature 9)

```bash
python -m orchestrator.run scenarios/web_sqli_juiceshop.yaml
python -m orchestrator.run scenarios/web_sqli_juiceshop.yaml
python -m orchestrator.run scenarios/web_sqli_juiceshop.yaml
```
First run creates a new ticket; the next two should say `Correlated into existing ticket ... (hit #2)` / `(hit #3)` — same ticket, not three. Note: dedup only collapses hits within a short correlation window (30s) — runs spaced further apart will correctly create separate tickets.

```bash
sqlite3 triage/tickets.db "SELECT ticket_id, attacker_ip, hit_count FROM tickets ORDER BY created_at DESC LIMIT 1;"
```

### Severity report (Feature 7)

```bash
python scorecard/severity_report.py
```

### Shift summary (Feature 10)

```bash
python reports/shift_summary.py
xdg-open reports/generated/shift_summary.html
```

### Coverage scorecard

```bash
python scorecard/build_scorecard.py
cat scorecard/coverage_scorecard.csv
```

### Health check

```bash
docker ps                                  # both containers "Up"?
tail -5 lab/juiceshop_access.log           # requests actually logging?
sqlite3 triage/tickets.db "SELECT COUNT(*) FROM tickets;"
```

### Resetting the database for a clean demo count

`tickets.db` accumulates history across every session by design. For a clean count during a live demo or viva, reset it first:

```bash
rm triage/tickets.db
sqlite3 triage/tickets.db < triage/schema.sql
sqlite3 triage/tickets.db < triage/migration_add_hit_count.sql
```

---

## 🔑 `.env.example`

Copy this to `.env` and fill in your real key — **never commit `.env` itself**.

```bash
# .env.example
# Get a free key at https://www.abuseipdb.com (Account → API → Create Key)
# Free tier: 1,000 checks/day
ABUSEIPDB_KEY=your-abuseipdb-key-here
```

---

## 🧹 Shutting Down

```bash
cd lab && docker-compose down && cd ..
deactivate
```

---

## 👥 Team

| Member | Owns |
|---|---|
| **Minhaz** | Orchestrator, log ingestion, lab environment |
| **Farhan** | Detection rules, threat intel integration, risk scoring |
| **Rakib** | Lab setup, attack scenarios, documentation |

---

## ⚠️ Ethics & Scope

All testing is performed exclusively against self-owned, isolated lab infrastructure (VirtualBox VMs on a Host-Only network, local Docker containers). No external or production systems are targeted. See [`docs/ethics_scope.md`](docs/ethics_scope.md) for the full statement.

---

## 🗺️ Roadmap

Deferred intentionally to keep this project tightly scoped — see [`docs/roadmap.md`](docs/roadmap.md):

- Live Streamlit dashboard
- PDF ticket export
- Automated active response (auto-blocking malicious IPs)
- Additional domains (forensics, password security, traffic analysis)