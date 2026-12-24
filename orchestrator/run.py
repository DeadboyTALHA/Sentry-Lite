"""
orchestrator/run.py — reads a scenario.yaml, launches the attack,
watches the log for a match, and writes a ticket if detected.

UPDATED: kills the attack subprocess (sqlmap, hydra, nmap, etc.) the
moment a detection fires, instead of letting it run to completion in
the background. Cleaner for live demos — no more trailing console
output after "DETECTED" appears.

Usage (run from project root):
    python -m orchestrator.run scenarios/web_sqli_juiceshop.yaml
"""

import sys
import subprocess
import time
import re
import signal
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


def stop_attack_process(proc):
    """
    Stops the background attack process cleanly.
    Tries a polite SIGTERM first (gives the tool a chance to clean up),
    and only force-kills with SIGKILL if it's still alive after 2 seconds.
    shell=True means Popen's own PID is actually the shell, not sqlmap
    itself, so we signal the whole process GROUP to make sure the real
    attack tool dies too, not just its parent shell.
    """
    if proc.poll() is not None:
        return  # already finished on its own, nothing to do

    try:
        import os
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        return

    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        try:
            import os
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass


def run_scenario(scenario_path: str):
    with open(scenario_path, "r") as f:
        scenario = yaml.safe_load(f)

    if not scenario:
        print(f"ERROR: {scenario_path} is empty or invalid YAML.")
        sys.exit(1)

    attack_type = scenario["attack"]["type"]
    log_path = scenario["detection"]["expect_log_source"]
    default_rule_id = scenario["detection"]["expect_rule_id"]
    timeout = scenario["detection"].get("timeout_seconds", 120)
    attack_command = scenario["attack"]["command"]

    print(f"Running scenario: {scenario.get('name', scenario_path)}")
    print(f"Watching log: {log_path} (timeout {timeout}s)")

    # start_new_session=True puts the attack in its own process group,
    # which is what makes a clean group-kill possible in stop_attack_process
    attack_proc = subprocess.Popen(attack_command, shell=True, start_new_session=True)

    start = time.time()
    try:
        for line in tail_file(log_path):
            if time.time() - start > timeout:
                print("NOT DETECTED - timeout reached")
                stop_attack_process(attack_proc)
                return None

            if line is None:
                # heartbeat tick from tail_file — no new log line yet,
                # just a chance to re-check the timeout above. Nothing to match.
                continue

            sub_type = None
            rule_id = default_rule_id

            if attack_type == "sqli":
                matched, sub_type, detected_rule_id = match_sqli(line)
                if detected_rule_id:
                    rule_id = detected_rule_id
            elif attack_type == "xss":
                matched = match_xss(line)
            elif attack_type == "ssh_bruteforce":
                matched = match_ssh_bruteforce(line)
            elif attack_type == "port_scan":
                matched = match_port_scan(line)
            elif attack_type == "dir_bruteforce":
                not_found_status = scenario.get("not_found_status", 404)
                matched = match_dir_bruteforce(line, not_found_status=not_found_status)
            else:
                print(f"ERROR: unknown attack.type '{attack_type}'")
                sys.exit(1)

            if matched:
                ip = extract_ip(line)
                ti_score = check_ip(ip)
                risk_score, risk_label = compute_risk(wazuh_severity=10, ti_score=ti_score)
                ticket = write_ticket(
                    rule_id=rule_id, attacker_ip=ip,
                    risk_score=risk_score, risk_label=risk_label,
                    time_to_detect=time.time() - start,
                    sub_type=sub_type,
                )
                print(f"DETECTED in {time.time()-start:.1f}s — ticket {ticket}")

                print("Stopping attack process...")
                stop_attack_process(attack_proc)

                return ticket
    except KeyboardInterrupt:
        print("\nInterrupted — stopping attack process...")
        stop_attack_process(attack_proc)
        raise


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python -m orchestrator.run scenarios/<file>.yaml")
        sys.exit(1)
    run_scenario(sys.argv[1])
