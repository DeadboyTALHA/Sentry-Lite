import re

SQLI_PATTERN = re.compile(
    r"(UNION\s+SELECT|OR\s+1=1|information_schema|SLEEP\()",
    re.IGNORECASE
)

def match_sqli(log_line: str):
    """Returns the matched substring if the line looks like a SQLi attempt, else None."""
    match = SQLI_PATTERN.search(log_line)
    return match.group(0) if match else None