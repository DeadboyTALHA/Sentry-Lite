"""
scorecard/severity_report.py — Feature 7: a one-command severity trend
summary, printed straight to the terminal. This is the "SOC analyst
glances at the console" view — not a file, just instant console output.

Run any time after your scenarios have produced tickets:
    python scorecard/severity_report.py
"""

import sqlite3
from collections import Counter

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
SEVERITY_BAR_CHAR = {"CRITICAL": "#", "HIGH": "=", "MEDIUM": "-", "LOW": "."}


def print_severity_report():
    conn = sqlite3.connect("triage/tickets.db")
    rows = conn.execute(
        "SELECT risk_label, domain, mitre_technique FROM tickets"
    ).fetchall()
    conn.close()

    if not rows:
        print("No tickets found yet — run a scenario first.")
        return

    total = len(rows)
    severity_counts = Counter(r[0] for r in rows)
    domain_counts = Counter(r[1] for r in rows)
    subtype_counts = Counter(r[2] for r in rows if r[2])

    print("=" * 50)
    print(f"  SENTRY-LITE SEVERITY REPORT  ({total} total incidents)")
    print("=" * 50)

    print("\nBy severity:")
    for label in SEVERITY_ORDER:
        count = severity_counts.get(label, 0)
        bar = SEVERITY_BAR_CHAR[label] * count
        print(f"  {label:<10} {count:>3}  {bar}")

    print("\nBy domain:")
    for domain, count in domain_counts.most_common():
        print(f"  {domain:<10} {count:>3}")

    if subtype_counts:
        print("\nBy SQLi sub-type (feature 1):")
        for sub_type, count in subtype_counts.most_common():
            print(f"  {sub_type:<16} {count:>3}")

    print("\n" + "=" * 50)


if __name__ == "__main__":
    print_severity_report()
