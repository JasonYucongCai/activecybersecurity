"""
database — Decentralized Database Schema
========================================
SQLite schema for the findings store. The database runs in its OWN
process (database/server.py) so every tier, tool script, agent and
portal talks to it over HTTP — fully parallel and decentralized.

Concurrency model (SQLite WAL):
  • journal_mode=WAL   — readers do NOT block the writer and vice versa
  • thread-local read connections — unlimited concurrent reads
  • single write connection behind a lock — serialized writes

Tables:
  findings       — one row per finding (tier_results stored as JSON)
  system_state   — shared header metrics (CPU/RAM/hostname...)
  monitor_status — per-tier continuous-monitoring state
"""

SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
    id              TEXT PRIMARY KEY,
    category        TEXT NOT NULL,
    key             TEXT NOT NULL,
    severity        TEXT DEFAULT 'medium',
    flag_level      INTEGER DEFAULT 1,
    status          TEXT DEFAULT 'unreviewed',
    mitre_techniques TEXT DEFAULT '[]',
    tier_results    TEXT DEFAULT '{}',
    created         TEXT,
    last_updated    TEXT
);
CREATE INDEX IF NOT EXISTS idx_findings_level ON findings(flag_level);
CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
CREATE INDEX IF NOT EXISTS idx_findings_category ON findings(category);

CREATE TABLE IF NOT EXISTS system_state (
    key     TEXT PRIMARY KEY,
    value   TEXT,
    updated TEXT
);

CREATE TABLE IF NOT EXISTS monitor_status (
    tier_id     TEXT PRIMARY KEY,
    mode        TEXT DEFAULT 'idle',
    last_run    TEXT,
    last_results TEXT DEFAULT '{}'
);
"""

DB_NAME = "findings.db"
