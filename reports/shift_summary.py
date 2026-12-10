import sqlite3
from jinja2 import Template
from datetime import datetime

SUMMARY_TEMPLATE = """
<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>Sentry-Lite Shift Summary</title>
<style>
    body { font-family: -apple-system, Arial, sans-serif; max-width: 800px; margin: 40px auto; color: #1c1f24; }
    h1 { border-bottom: 3px solid #2563eb; padding-bottom: 8px; }
    .stat-row { display: flex; gap: 16px; margin: 20px 0; }
    .stat-box { flex: 1; background: #f3f4f6; border-radius: 8px; padding: 16px; text-align: center; }
    .stat-box .num { font-size: 28px; font-weight: bold; color: #1e3a8a; }
    .stat-box .label { font-size: 12px; color: #64748b; text-transform: uppercase; }
    table { width: 100%; border-collapse: collapse; margin-top: 20px; }
    th { background: #2563eb; color: white; padding: 8px; text-align: left; font-size: 13px; }
    td { padding: 8px; border-bottom: 1px solid #e5e7eb; font-size: 13px; }
    .CRITICAL { color: #b91c1c; font-weight: bold; }
    .HIGH { color: #d97706; font-weight: bold; }
    .MEDIUM { color: #2563eb; }
    .LOW { color: #16a34a; }
</style>
</head>
<body>
    <h1>Sentry-Lite Shift Summary</h1>
    <p>Generated: {{ generated_at }}</p>
    <div class="stat-row">
        <div class="stat-box"><div class="num">{{ total }}</div><div class="label">Total Incidents</div></div>
        <div class="stat-box"><div class="num">{{ critical_count }}</div><div class="label">Critical</div></div>
        <div class="stat-box"><div class="num">{{ high_count }}</div><div class="label">High</div></div>
        <div class="stat-box"><div class="num">{{ total_hits }}</div><div class="label">Total Raw Hits</div></div>
    </div>
    <table>
        <tr><th>Ticket</th><th>Domain</th><th>Attacker IP</th><th>Risk</th><th>Hits</th><th>Time to Detect</th></tr>
        {% for row in rows %}
        <tr>
            <td>{{ row.ticket_id }}</td>
            <td>{{ row.domain }}</td>
            <td>{{ row.attacker_ip }}</td>
            <td class="{{ row.risk_label }}">{{ row.risk_label }} ({{ row.risk_score }})</td>
            <td>{{ row.hit_count }}</td>
            <td>{{ row.time_to_detect_s }}s</td>
        </tr>
        {% endfor %}
    </table>
</body>
</html>
"""


def generate_summary():
    conn = sqlite3.connect("triage/tickets.db")
    conn.row_factory = sqlite3.Row
    rows = [dict(r) for r in conn.execute("SELECT * FROM tickets ORDER BY created_at DESC").fetchall()]
    conn.close()

    total = len(rows)
    critical_count = sum(1 for r in rows if r.get("risk_label") == "CRITICAL")
    high_count = sum(1 for r in rows if r.get("risk_label") == "HIGH")
    total_hits = sum(r.get("hit_count", 1) for r in rows)

    tpl = Template(SUMMARY_TEMPLATE)
    html = tpl.render(
        generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        total=total, critical_count=critical_count,
        high_count=high_count, total_hits=total_hits, rows=rows,
    )

    with open("reports/generated/shift_summary.html", "w") as f:
        f.write(html)

    print(f"Shift summary written: reports/generated/shift_summary.html ({total} incidents)")


if __name__ == "__main__":
    generate_summary()