"""
orchestrator/run.py — reads a scenario.yaml, launches the attack,
watches the log for a match, and writes a ticket if detected.

Usage:
    python orchestrator/run.py scenarios/web_sqli_juiceshop.yaml
"""

import sys
import subprocess
import time
import re
import yaml

from engine.ingest import tail_file
from engine.rules import (
    match_sqli, match_xss, match_ssh_bruteforce,
    match_port_scan, match_dir_bruteforce,
)
from engine.enrich import check_ip
from triage.score import compute_risk
from triage.ticketing import write_ticket


def extract_ip(log_line: str):
    ip_match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", log_line)
    return ip_match.group(0) if ip_match else "unknown"


def run_scenario(scenario_path: str):
    with open(scenario_path, "r") as f:
        scenario = yaml.safe_load(f)

    if not scenario:
        print(f"ERROR: {scenario_path} is empty or invalid YAML.")
        sys.exit(1)

    domain = scenario["domain"]  # "web" or "recon"
    attack_type = scenario["attack"]["type"]  # "sqli" | "xss" | "ssh_bruteforce" | "port_scan" | "dir_bruteforce"
    log_path = scenario["detection"]["expect_log_source"]
    rule_id = scenario["detection"]["expect_rule_id"]
    timeout = scenario["detection"].get("timeout_seconds", 120)
    attack_command = scenario["attack"]["command"]

    # Maps the scenario's declared attack type to the matching detection function.
    # This is the one place you add a line when a new rule is added to rules.py.
    DETECTORS = {
        "sqli": match_sqli,
        "xss": match_xss,
        "ssh_bruteforce": match_ssh_bruteforce,
        "port_scan": match_port_scan,
        "dir_bruteforce": match_dir_bruteforce,
    }
    detector = DETECTORS.get(attack_type)
    if detector is None:
        print(f"ERROR: unknown attack.type '{attack_type}' — check {scenario_path}")
        sys.exit(1)

    print(f"Running scenario: {scenario.get('name', scenario_path)}")
    print(f"Watching log: {log_path} (timeout {timeout}s)")

    # 1. Launch the attack in the background
    subprocess.Popen(attack_command, shell=True)

    # 2. Watch the log for a matching line
    start = time.time()
    for line in tail_file(log_path):
        if time.time() - start > timeout:
            print("NOT DETECTED - timeout reached")
            return None

        matched = detector(line)

        if matched:
            ip = extract_ip(line)
            ti_score = check_ip(ip)
            risk_score, risk_label = compute_risk(wazuh_severity=10, ti_score=ti_score)
            ticket = write_ticket(
                rule_id=rule_id, attacker_ip=ip,
                risk_score=risk_score, risk_label=risk_label,
                time_to_detect=time.time() - start,
            )
            print(f"DETECTED in {time.time()-start:.1f}s — ticket {ticket}")
            return ticket


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python orchestrator/run.py scenarios/<file>.yaml")
        sys.exit(1)
    run_scenario(sys.argv[1])
