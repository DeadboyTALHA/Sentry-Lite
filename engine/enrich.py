import os, requests
from dotenv import load_dotenv

load_dotenv()
ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_KEY")

def check_ip(ip):
    if ip == "unknown" or not ABUSEIPDB_KEY:
        return 0
    try:
        r = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90},
            timeout=5,
        )
        r.raise_for_status()
        return r.json().get("data", {}).get("abuseConfidenceScore", 0)
    except requests.RequestException as e:
        print(f"WARNING: AbuseIPDB lookup failed ({e}) — scoring with ti_score=0")
        return 0