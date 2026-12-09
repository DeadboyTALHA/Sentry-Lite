import re
import time
from collections import defaultdict

# ----- Scenario 1: Web SQLi -----

SQLI_PATTERN = re.compile(
    r"(UNION\s+SELECT|OR\s+1=1|information_schema|SLEEP\()",
    re.IGNORECASE
)

def match_sqli(log_line: str):
    """Returns the matched substring if the line looks like a SQLi attempt, else None."""
    match = SQLI_PATTERN.search(log_line)
    return match.group(0) if match else None


# ----- Scenario 2: SSH Brute-Force -----

_failed_attempts = defaultdict(list)

SSH_FAIL_PATTERN = re.compile(r"Failed password .* from (\d+\.\d+\.\d+\.\d+)")

def match_ssh_bruteforce(log_line: str, threshold=5, window_seconds=30):
    """Returns the attacker IP if >= threshold failures from it within window_seconds."""
    match = SSH_FAIL_PATTERN.search(log_line)
    if not match:
        return None
    ip = match.group(1)
    now = time.time()
    _failed_attempts[ip].append(now)
    _failed_attempts[ip] = [t for t in _failed_attempts[ip] if now - t <= window_seconds]
    if len(_failed_attempts[ip]) >= threshold:
        return ip
    return None