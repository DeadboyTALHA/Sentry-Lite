import sqlite3
import uuid
from jinja2 import Template
from datetime import datetime
from triage.dedup import correlate, register_new


def update_hit_count(ticket_id: str, hit_count: int):
    conn = sqlite3.connect("triage/tickets.db")
    conn.execute(
        "UPDATE tickets SET hit_count = ? WHERE ticket_id = ?",
        (hit_count, ticket_id),
    )
    conn.commit()
    conn.close()


def write_ticket(rule_id, attacker_ip, risk_score, risk_label, time_to_detect,
                  sub_type=None, scenario_id="WEB-001", domain="web"):
    is_duplicate, existing_ticket_id, hit_count = correlate(attacker_ip, rule_id)

    if is_duplicate:
        update_hit_count(existing_ticket_id, hit_count)
        print(f"Correlated into existing ticket {existing_ticket_id} (hit #{hit_count})")
        return existing_ticket_id

    ticket_id = f"{domain.upper()}-{datetime.now().strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:4]}"

    conn = sqlite3.connect("triage/tickets.db")
    conn.execute(
        """
        INSERT INTO tickets (ticket_id, scenario_id, domain, attacker_ip,
            wazuh_rule_id, risk_score, risk_label, detected, time_to_detect_s,
            hit_count, mitre_technique, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, 1, ?, ?)
        """,
        (ticket_id, scenario_id, domain, attacker_ip, rule_id,
         risk_score, risk_label, time_to_detect, sub_type or "", datetime.now().isoformat()),
    )
    conn.commit()
    conn.close()

    register_new(attacker_ip, rule_id, ticket_id)

    tpl = Template(open("reports/template.md.j2").read())
    output = tpl.render(ticket_id=ticket_id, attacker_ip=attacker_ip,
                         risk_score=risk_score, risk_label=risk_label,
                         time_to_detect_s=round(time_to_detect, 1), detected=True,
                         hit_count=1, sub_type=sub_type or "n/a", rule_id=rule_id)
    with open(f"reports/generated/{ticket_id}.md", "w") as f:
        f.write(output)

    print(f"DETECTED ({sub_type or rule_id}) — new ticket {ticket_id}")
    return ticket_id
