-- triage/schema.sql

CREATE TABLE IF NOT EXISTS tickets (
    ticket_id        TEXT PRIMARY KEY,
    scenario_id       TEXT NOT NULL,
    domain            TEXT NOT NULL,
    attacker_ip       TEXT,
    target            TEXT,
    wazuh_rule_id     TEXT,
    wazuh_severity    INTEGER,
    ti_abuse_score    INTEGER,
    risk_score        INTEGER,
    risk_label        TEXT,
    detected          INTEGER,
    time_to_detect_s  REAL,
    mitre_technique   TEXT,
    raw_alert_json    TEXT,
    report_path       TEXT,
    created_at        TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS scorecard (
    scenario_id       TEXT PRIMARY KEY,
    name              TEXT,
    domain            TEXT,
    detected          INTEGER,
    time_to_detect_s  REAL,
    risk_score        INTEGER,
    run_at            TEXT DEFAULT (datetime('now'))
);