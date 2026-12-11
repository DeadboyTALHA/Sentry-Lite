import re
import time
from collections import defaultdict

# ----- Scenario 1: Web SQLi -----
# UPDATED: old pattern only matched literal "OR 1=1". sqlmap generates
# dynamic payloads like "OR 6985=6985" (random numbers each run), which
# the old pattern missed entirely. This version matches OR <num>=<num>
# generically, plus comment-terminator patterns (-- , #) used in auth bypass.
SQLI_PATTERN = re.compile(
    r"(UNION\s+SELECT|OR\s+\d+\s*=\s*\d+|information_schema|SLEEP\(|'\s*--)",
    re.IGNORECASE
)

def match_sqli(log_line: str):
    """Returns the matched substring if the line looks like a SQLi attempt, else None."""
    match = SQLI_PATTERN.search(log_line)
    return match.group(0) if match else None


# ----- Feature 2: XSS -----
XSS_PATTERN = re.compile(
    r"(<script|onerror\s*=|onload\s*=|javascript:)",
    re.IGNORECASE
)

def match_xss(log_line: str):
    """Returns the matched substring if the line looks like an XSS attempt, else None."""
    match = XSS_PATTERN.search(log_line)
    return match.group(0) if match else None


# ----- Scenario 2: SSH Brute-Force -----
_failed_attempts = defaultdict(list)
SSH_FAIL_PATTERN = re.compile(r"Failed password .* from (\d+\.\d+\.\d+\.\d+)")

def match_ssh_bruteforce(log_line: str, threshold=5, window_seconds=30):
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


# ----- Feature 3: Nmap Port Scan -----
_connection_attempts = defaultdict(list)
CONN_PATTERN = re.compile(r"from (\d+\.\d+\.\d+\.\d+).*?port (\d+)")

def match_port_scan(log_line: str, port_threshold=10, window_seconds=10):
    match = CONN_PATTERN.search(log_line)
    if not match:
        return None
    ip, port = match.group(1), match.group(2)
    now = time.time()
    _connection_attempts[ip].append((now, port))
    _connection_attempts[ip] = [
        (t, p) for t, p in _connection_attempts[ip] if now - t <= window_seconds
    ]
    distinct_ports = {p for _, p in _connection_attempts[ip]}
    if len(distinct_ports) >= port_threshold:
        return ip
    return None


# ----- Feature 4: Directory Brute-Force -----
_404_attempts = defaultdict(list)
NOT_FOUND_PATTERN = re.compile(r"(\d+\.\d+\.\d+\.\d+).*?\" 404 ")

def match_dir_bruteforce(log_line: str, threshold=10, window_seconds=15):
    match = NOT_FOUND_PATTERN.search(log_line)
    if not match:
        return None
    ip = match.group(1)
    now = time.time()
    _404_attempts[ip].append(now)
    _404_attempts[ip] = [t for t in _404_attempts[ip] if now - t <= window_seconds]
    if len(_404_attempts[ip]) >= threshold:
        return ip
    return None
