import sqlite3, uuid
from jinja2 import Template
from datetime import datetime

def write_ticket(rule_id, attacker_ip, risk_score, risk_label, time_to_detect):
    ticket_id = f"WEB- {datetime.now().strftime('%Y%m%d-%H%M%S')}"

    conn = sqlite3.connect('triage/tickets.db')
    conn.execute("""
        INSERT INTO tickets (ticket_id, scenario_id, domain, attacker_ip,
            wazuh_rule_id, risk_score, risk_label, detected, time_to_detect_s, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
    """, (ticket_id, "WEB-001", "web", attacker_ip, rule_id,
          risk_score, risk_label, time_to_detect, datetime.now().isoformat()))
    conn.commit()
    conn.close()

    tpl = Template(open("reports/template.md.j2").read())
    output = tpl.render(ticket_id=ticket_id, attacker_ip=attacker_ip,
                         risk_score=risk_score, risk_label=risk_label,
                         time_to_detect_s=round(time_to_detect, 1), detected=True)
    with open(f"reports/generated/{ticket_id}.md", "w") as f:
        f.write(output)
    return ticket_id