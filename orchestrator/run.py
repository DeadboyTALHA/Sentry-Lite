import sys
import subprocess
import time
import re
import signal
import yaml

from engine.ingest import tail_file
from engine.rules import (
    match_sqli, match_xss,
    match_port_scan, match_dir_bruteforce,
)
from engine.enrich import check_ip
from triage.score import compute_risk
from triage.ticketing import write_ticket

SEVERITY_BY_TYPE = {
    "sqli": 13,
    "xss": 10,
    "port_scan": 7,
    "dir_bruteforce": 6,
}

VALID_TECHNIQUES = {"B", "U", "T"}

def prompt_for_technique():
    raw = input("Which SQLi technique to test? (B/b = boolean-blind, U/u = UNION-based, T/t = time-based): ").strip()
    technique = raw.upper()
    if technique not in VALID_TECHNIQUES:
        print(f"ERROR: '{raw}' is not a valid technique. Expected one of: B, b, U, u, T, t.")
        sys.exit(1)
    return technique

def extract_ip(log_line: str):
    ip_match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", log_line)
    return ip_match.group(0) if ip_match else "unknown"


def stop_attack_process(proc):
    if proc.poll() is not None:
        return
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
    # attack_command = scenario["attack"]["command"]
    # not_found_status = scenario.get("not_found_status", 404)
    # scenario_id = scenario.get("scenario_id", "WEB-001")
    # domain = scenario.get("domain", "web")

    commands_by_technique = scenario["attack"].get("commands_by_technique")
    attack_command = scenario["attack"].get("command", "")
    not_found_status = scenario.get("not_found_status", 404)
    scenario_id = scenario.get("scenario_id", "WEB-001")
    domain = scenario.get("domain", "web")

    if attack_type == "sqli" and commands_by_technique:
        technique = prompt_for_technique()
        attack_command = commands_by_technique.get(technique, attack_command)
        print(f"Using --technique={technique}")
    elif attack_type == "sqli" and "TECHNIQUE_PLACEHOLDER" in attack_command:
        technique = prompt_for_technique()
        attack_command = attack_command.replace("TECHNIQUE_PLACEHOLDER", technique)
        print(f"Using --technique={technique}")
    
    # if attack_type == "sqli" and "TECHNIQUE_PLACEHOLDER" in attack_command:
    #     technique = prompt_for_technique()
    #     attack_command = attack_command.replace("TECHNIQUE_PLACEHOLDER", technique)
    #     print(f"Using --technique={technique}")
    print(f"Running scenario: {scenario.get('name', scenario_path)}")
    print(f"Watching log: {log_path} (timeout {timeout}s)")

    attack_proc = subprocess.Popen(attack_command, shell=True, start_new_session=True)

    start = time.time()
    try:
        for line in tail_file(log_path):
            if time.time() - start > timeout:
                print("NOT DETECTED - timeout reached")
                stop_attack_process(attack_proc)
                return None

            # if line is None:
            #     continue
            # if line is None:
            #     if attack_proc.poll() is not None:
            #         print("NOT DETECTED - attack process exited")
            #         return None
            #     continue
            if line is None:
                if attack_proc.poll() is not None and not getattr(run_scenario, "_grace_used", False):
                    # process already exited - give the log tailer one more
                    # heartbeat's worth of time to catch up before giving up,
                    # since a fast attack (e.g. a single curl) can finish and
                    # exit before its own log line has even been read yet.
                    run_scenario._grace_used = True
                    continue
                elif attack_proc.poll() is not None:
                    print("NOT DETECTED - attack process exited")
                    return None
                continue

            sub_type = None
            rule_id = default_rule_id

            if attack_type == "sqli":
                matched, sub_type, detected_rule_id = match_sqli(line)
                if detected_rule_id:
                    rule_id = detected_rule_id
            elif attack_type == "xss":
                matched = match_xss(line)
            elif attack_type == "port_scan":
                matched = match_port_scan(line)
            elif attack_type == "dir_bruteforce":
                matched = match_dir_bruteforce(line, not_found_status=not_found_status)
            else:
                print(f"ERROR: unknown attack.type '{attack_type}'")
                sys.exit(1)

            if matched:
                ip = extract_ip(line)
                ti_score = check_ip(ip)
                severity = SEVERITY_BY_TYPE.get(attack_type, 10)
                risk_score, risk_label = compute_risk(wazuh_severity=severity, ti_score=ti_score)
                ticket = write_ticket(
                    rule_id=rule_id, attacker_ip=ip,
                    risk_score=risk_score, risk_label=risk_label,
                    time_to_detect=time.time() - start,
                    sub_type=sub_type,
                    scenario_id=scenario_id,
                    domain=domain,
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
