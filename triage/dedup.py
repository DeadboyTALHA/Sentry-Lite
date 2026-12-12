"""
dedup.py — Alert deduplication / correlation

Problem it solves: without this, 50 sqlmap requests from the same IP
within 10 seconds = 50 separate tickets. Real SOCs call this "alert
fatigue" and it's one of the top reasons analysts miss real incidents.

How it works: keep a small in-memory record per (ip, rule_id) pair.
If a new hit arrives within WINDOW_SECONDS of the last one for that
same pair, bump the hit_count on the EXISTING ticket instead of
creating a new one. Otherwise, start a fresh ticket.
"""

import time

WINDOW_SECONDS = 30  # hits from the same IP+rule within this window = same incident

# in-memory correlation table: { (ip, rule_id): {"ticket_id": str, "last_seen": float, "hit_count": int} }
_active_incidents = {}


def correlate(ip: str, rule_id: str):
    """
    Call this BEFORE writing a new ticket.
    Returns:
        (is_duplicate, ticket_id_or_None, hit_count)

    is_duplicate=True  -> update the existing ticket's hit_count instead of inserting a new row
    is_duplicate=False -> this is a new incident, go ahead and create a ticket
    """
    key = (ip, rule_id)
    now = time.time()
    existing = _active_incidents.get(key)

    if existing and (now - existing["last_seen"]) <= WINDOW_SECONDS:
        existing["last_seen"] = now
        existing["hit_count"] += 1
        return True, existing["ticket_id"], existing["hit_count"]

    # no existing incident, or it expired — caller will create a new ticket
    # and register it via register_new() right after
    return False, None, 1


def register_new(ip: str, rule_id: str, ticket_id: str):
    """Call this AFTER creating a new ticket, so future hits correlate to it."""
    key = (ip, rule_id)
    _active_incidents[key] = {
        "ticket_id": ticket_id,
        "last_seen": time.time(),
        "hit_count": 1,
    }
