from engine.ingest import tail_file
from engine.rules import match_sqli
from engine.enrich import check_ip
from triage.score import compute_risk
from triage.ticketing import write_ticket
import subprocess,time,re
def extract_ip(log_line:str):
    ip_match=re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b",log_line)
    return ip_match.group(0) if ip_match else "unknown"
def run_scenario(log_path,attack_command,rule_id="100101",timeout=120):
    #1.Launch the attack in the background
    subprocess.Popen(attack_command,shell=True)
    #2.Watch the log for a matching line
    start=time.time()
    for line in tail_file(log_path):
        if time.time()-start>timeout:
            print("NOT DETECTED - timeout reached")
            return None
        matched=match_sqli(line)
        if matched:
            ip=extract_ip(line)
            ti_score=check_ip(ip)
            risk_score,risk_label=compute_risk(wazuh_severity=10,ti_score=ti_score)
            ticket=write_ticket(
                rule_id=rule_id,attacker_ip=ip,
                risk_score=risk_score,risk_label=risk_label,
                time_to_detect=time.time()-start
            )
            print(f"DETECTED in {time.time()-start:.1f}s — ticket {ticket}")
            return ticket