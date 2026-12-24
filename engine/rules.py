import re
import time
from collections import defaultdict

SQLI_PATTERNS = {
    "boolean_blind": re.compile(
        r"(OR\s+\d+\s*=\s*\d+|'\s*--|AND\s+\d+\s*=\s*\d+)",
        re.IGNORECASE
    ),
    "union_based": re.compile(
        r"(UNION\s+SELECT|UNION\s+ALL\s+SELECT)",
        re.IGNORECASE
    ),
    "time_based": re.compile(
        r"(SLEEP\(|WAITFOR\s+DELAY|BENCHMARK\()",
        re.IGNORECASE
    ),
    "error_based": re.compile(
        r"(information_schema|CONVERT\(|EXTRACTVALUE\()",
        re.IGNORECASE
    ),
}

SQLI_RULE_IDS = {
    "boolean_blind": "100101a",
    "union_based": "100101b",
    "time_based": "100101c",
    "error_based": "100101d",
}

def match_sqli(log_line: str):
    for sub_type, pattern in SQLI_PATTERNS.items():
        match = pattern.search(log_line)
        if match:
            return match.group(0), sub_type, SQLI_RULE_IDS[sub_type]
    return None, None, None

XSS_PATTERN = re.compile(r"(<script|onerror\s*=|onload\s*=|javascript:)", re.IGNORECASE)

def match_xss(log_line: str):
    match = XSS_PATTERN.search(log_line)
    return match.group(0) if match else None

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

_connection_attempts = defaultdict(list)
CONN_PATTERN = re.compile(r"from (\d+\.\d+\.\d+\.\d+).*?port (\d+)")

def match_port_scan(log_line: str, port_threshold=7, window_seconds=10):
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

_404_attempts = defaultdict(list)
# NOT_FOUND_PATTERN is configurable per-status-code because not every
# target returns a conventional 404 for unmatched paths. Juice Shop's
# /rest/ API throws an unhandled 500 for unmatched routes instead of a
# clean 404 - confirmed directly against its real behavior, not assumed.
def _not_found_pattern(status_code):
    return re.compile(r'(\d+\.\d+\.\d+\.\d+).*?" ' + str(status_code) + r' ')

def match_dir_bruteforce(log_line: str, threshold=10, window_seconds=15, not_found_status=404):
    pattern = _not_found_pattern(not_found_status)
    match = pattern.search(log_line)
    if not match:
        return None
    ip = match.group(1)
    now = time.time()
    _404_attempts[ip].append(now)
    _404_attempts[ip] = [t for t in _404_attempts[ip] if now - t <= window_seconds]
    if len(_404_attempts[ip]) >= threshold:
        return ip
    return None