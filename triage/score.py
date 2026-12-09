def compute_risk(wazuh_severity,ti_score):
    """
    wazuh_severity:0-15,a fixed constant per rule (set by you,not a SIEM)
    ti_score:0-100 (AbuseIPDB confidence)
    """
    normalized_rule=(wazuh_severity/15)*70 #rule weighted 70%
    normalized_ti=(ti_score/100)*30 #threat intel weighted 30%
    risk_score=round(normalized_rule+normalized_ti)
    if risk_score>=80:
        label="CRITICAL"
    elif risk_score>=60:
        label="HIGH"
    elif risk_score>=30:
        label="MEDIUM"
    else:
        label="LOW"
    return risk_score,label