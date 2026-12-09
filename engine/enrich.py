import os, requests
from dotenv import load_dotenv

load_dotenv()
ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_KEY")

def check_ip(ip):
    if ip == "unknown":
        return 0
    r = requests.get(
        "https://api.abuseipdb.com/api/v2/check",
        headers={"Key": ABUSEIPDB_KEY, "Accept": "application/json"},
        params={"ipAddress": ip, "maxAgeInDays": 90}
    )
    return r.json().get("data", {}).get("abuseConfidenceScore", 0)