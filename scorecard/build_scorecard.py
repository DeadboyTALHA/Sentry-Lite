import sqlite3,csv
conn=sqlite3.connect("triage/tickets.db")
rows=conn.execute("""
SELECT scenario_id,domain,detected,time_to_detect_s,risk_score
FROM tickets ORDER BY scenario_id
""").fetchall()
with open("scorecard/coverage_scorecard.csv","w",newline="") as f:
    writer=csv.writer(f)
    writer.writerow(["Scenario","Domain","Detected","Time to Detect (s)","Risk Score"])
    for row in rows:
        writer.writerow(row)
print(f"Scorecard written: {len(rows)} rows")