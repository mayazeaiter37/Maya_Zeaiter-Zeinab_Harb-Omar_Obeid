-- Security Incident Detection and Response Management System
-- Database schema (SQLite)
-- Users, Assets, Incidents, Investigation Notes: Maya Zeaiter
-- The remaining tables are created here so the shared database is complete;
-- their services are implemented by the other team members.

PRAGMA foreign_keys = ON;

-- ---------------------------------------------------------------- Users (Maya Zeaiter)
CREATE TABLE IF NOT EXISTS users (
    user_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name       TEXT NOT NULL,
    username        TEXT NOT NULL UNIQUE,
    email           TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,
    department      TEXT NOT NULL,
    role            TEXT NOT NULL CHECK (role IN ('Security Administrator', 'Security Analyst',
                                                  'Regular User', 'Auditor')),
    account_status  TEXT NOT NULL DEFAULT 'Active'
                    CHECK (account_status IN ('Active', 'Inactive', 'Suspended')),
    created_date    TEXT NOT NULL DEFAULT (datetime('now')),
    last_login_date TEXT
);

-- ---------------------------------------------------------------- Assets (Maya Zeaiter)
CREATE TABLE IF NOT EXISTS assets (
    asset_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_name        TEXT NOT NULL,
    asset_type        TEXT NOT NULL CHECK (asset_type IN ('Server', 'Workstation', 'Database',
                                                          'Application', 'Network Device', 'Cloud Resource')),
    ip_address        TEXT NOT NULL,
    operating_system  TEXT,
    owner_id          INTEGER NOT NULL REFERENCES users(user_id) ON DELETE RESTRICT,
    department        TEXT NOT NULL,
    location          TEXT,
    criticality_level TEXT NOT NULL CHECK (criticality_level IN ('Low', 'Medium', 'High', 'Critical')),
    status            TEXT NOT NULL DEFAULT 'Active'
                      CHECK (status IN ('Active', 'Inactive', 'Under Maintenance')),
    created_date      TEXT NOT NULL DEFAULT (datetime('now'))
);

-- ---------------------------------------------------------------- Incidents (Maya Zeaiter)
CREATE TABLE IF NOT EXISTS incidents (
    incident_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    title               TEXT NOT NULL,
    description         TEXT NOT NULL,
    category            TEXT NOT NULL,
    severity            TEXT NOT NULL CHECK (severity IN ('Low', 'Medium', 'High', 'Critical')),
    reporter_id         INTEGER NOT NULL REFERENCES users(user_id),
    asset_id            INTEGER REFERENCES assets(asset_id) ON DELETE SET NULL,
    assigned_analyst_id INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
    status              TEXT NOT NULL DEFAULT 'Open'
                        CHECK (status IN ('Open', 'Under Investigation', 'Mitigated', 'Resolved', 'Closed')),
    creation_date       TEXT NOT NULL DEFAULT (datetime('now')),
    resolution_date     TEXT
);

-- ---------------------------------------------------------------- Investigation notes (Maya Zeaiter)
CREATE TABLE IF NOT EXISTS investigation_notes (
    note_id            INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id        INTEGER NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    analyst_id         INTEGER NOT NULL REFERENCES users(user_id),
    note_content       TEXT NOT NULL,
    creation_timestamp TEXT NOT NULL DEFAULT (datetime('now'))
);

-- ---------------------------------------------------------------- Threats (teammate)
CREATE TABLE IF NOT EXISTS threats (
    threat_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    threat_type    TEXT NOT NULL CHECK (threat_type IN ('IP Address', 'Domain', 'File Hash',
                                                        'Malware Signature', 'Other')),
    threat_value   TEXT NOT NULL,
    description    TEXT NOT NULL,
    severity_level TEXT NOT NULL CHECK (severity_level IN ('Low', 'Medium', 'High', 'Critical')),
    source         TEXT NOT NULL,
    date_added     TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE (threat_type, threat_value)
);

-- ---------------------------------------------------------------- Logs (teammate; written to by all services)
CREATE TABLE IF NOT EXISTS logs (
    log_id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id          INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
    action_performed TEXT NOT NULL,
    description      TEXT NOT NULL,
    timestamp        TEXT NOT NULL DEFAULT (datetime('now')),
    severity_level   TEXT NOT NULL CHECK (severity_level IN ('Information', 'Warning', 'Error', 'Critical')),
    related_service  TEXT NOT NULL
);

-- ---------------------------------------------------------------- Vulnerabilities (teammate)
CREATE TABLE IF NOT EXISTS vulnerabilities (
    vulnerability_id  INTEGER PRIMARY KEY AUTOINCREMENT,
    title             TEXT NOT NULL,
    description       TEXT NOT NULL,
    cve_identifier    TEXT NOT NULL,
    cvss_score        REAL NOT NULL CHECK (cvss_score BETWEEN 0 AND 10),
    severity_level    TEXT NOT NULL CHECK (severity_level IN ('Low', 'Medium', 'High', 'Critical')),
    affected_asset_id INTEGER NOT NULL REFERENCES assets(asset_id) ON DELETE CASCADE,
    discovery_source  TEXT NOT NULL,
    status            TEXT NOT NULL DEFAULT 'Open'
                      CHECK (status IN ('Open', 'Under Investigation', 'In Progress', 'Resolved', 'Closed')),
    creation_date     TEXT NOT NULL DEFAULT (datetime('now')),
    resolution_date   TEXT
);

-- ---------------------------------------------------------------- Notifications (teammate)
CREATE TABLE IF NOT EXISTS notifications (
    notification_id   INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id           INTEGER NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    title             TEXT NOT NULL,
    message           TEXT NOT NULL,
    notification_type TEXT NOT NULL CHECK (notification_type IN ('Incident Assignment', 'Security Alert',
                                                                 'System Notification', 'Threat Alert',
                                                                 'Vulnerability Alert')),
    severity_level    TEXT NOT NULL CHECK (severity_level IN ('Low', 'Medium', 'High', 'Critical')),
    status            TEXT NOT NULL DEFAULT 'Unread' CHECK (status IN ('Unread', 'Read')),
    creation_date     TEXT NOT NULL DEFAULT (datetime('now')),
    read_date         TEXT
);

-- ---------------------------------------------------------------- Playbooks (teammate)
CREATE TABLE IF NOT EXISTS playbooks (
    playbook_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    playbook_name     TEXT NOT NULL,
    description       TEXT NOT NULL,
    incident_category TEXT NOT NULL,
    severity_level    TEXT NOT NULL CHECK (severity_level IN ('Low', 'Medium', 'High', 'Critical')),
    created_by        INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
    creation_date     TEXT NOT NULL DEFAULT (datetime('now'))
);

-- ---------------------------------------------------------------- Response actions (teammate)
CREATE TABLE IF NOT EXISTS response_actions (
    action_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    playbook_id        INTEGER NOT NULL REFERENCES playbooks(playbook_id) ON DELETE CASCADE,
    action_description TEXT NOT NULL,
    step_number        INTEGER NOT NULL,
    status             TEXT NOT NULL DEFAULT 'Pending' CHECK (status IN ('Pending', 'In Progress', 'Completed')),
    assigned_user_id   INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
    completion_date    TEXT,
    UNIQUE (playbook_id, step_number)
);

-- ---------------------------------------------------------------- Sprint II: MFA enrollment (Maya Zeaiter)
-- One row per user who started TOTP enrollment. enabled = 1 only after a first code was verified.
-- last_used_step stops the same 30-second code from being replayed.
CREATE TABLE IF NOT EXISTS user_mfa (
    user_id        INTEGER PRIMARY KEY REFERENCES users(user_id) ON DELETE CASCADE,
    totp_secret    TEXT NOT NULL,
    enabled        INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    created_date   TEXT NOT NULL DEFAULT (datetime('now')),
    enabled_date   TEXT,
    last_used_step INTEGER
);

-- ---------------------------------------------------------------- Sprint II: Incomplete Workflow Alerts (Omar Obeid)
-- When each response action entered the Pending state. Filled by a trigger, so the Sprint I
-- response_actions table and its INSERT code stay unchanged. The INSERT OR IGNORE backfills older rows.
CREATE TABLE IF NOT EXISTS response_action_tracking (
    action_id     INTEGER PRIMARY KEY REFERENCES response_actions(action_id) ON DELETE CASCADE,
    pending_since TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TRIGGER IF NOT EXISTS trg_response_action_pending_since AFTER INSERT ON response_actions
BEGIN
    INSERT OR IGNORE INTO response_action_tracking (action_id) VALUES (NEW.action_id);
END;
INSERT OR IGNORE INTO response_action_tracking (action_id) SELECT action_id FROM response_actions;

-- One alert per overdue action: UNIQUE (action_id) is what stops duplicate alerts, even when two scans
-- run at the same time.
CREATE TABLE IF NOT EXISTS workflow_alerts (
    alert_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    action_id       INTEGER NOT NULL UNIQUE REFERENCES response_actions(action_id) ON DELETE CASCADE,
    playbook_id     INTEGER NOT NULL REFERENCES playbooks(playbook_id) ON DELETE CASCADE,
    user_id         INTEGER NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    notification_id INTEGER REFERENCES notifications(notification_id) ON DELETE SET NULL,
    pending_since   TEXT NOT NULL,
    threshold_minutes INTEGER NOT NULL,
    alerted_date    TEXT NOT NULL DEFAULT (datetime('now'))
);

-- ---------------------------------------------------------------- Sprint II: Third-Party Notification Provider (Omar Obeid)
-- Delivery status of every external (email) alert sent through the provider.
CREATE TABLE IF NOT EXISTS notification_deliveries (
    delivery_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    notification_id     INTEGER REFERENCES notifications(notification_id) ON DELETE SET NULL,
    vulnerability_id    INTEGER REFERENCES vulnerabilities(vulnerability_id) ON DELETE SET NULL,
    channel             TEXT NOT NULL CHECK (channel IN ('email', 'sms')),
    recipient           TEXT NOT NULL,
    subject             TEXT NOT NULL,
    body                TEXT NOT NULL,
    provider            TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'Pending' CHECK (status IN ('Pending', 'Sent', 'Failed', 'Skipped')),
    attempts            INTEGER NOT NULL DEFAULT 0,
    provider_message_id TEXT,
    last_error          TEXT,
    created_date        TEXT NOT NULL DEFAULT (datetime('now')),
    updated_date        TEXT NOT NULL DEFAULT (datetime('now'))
);

-- ================================================================ Sprint II additions (Zeinab Harb)

-- ---------------------------------------------------------------- External threat-intelligence feed (Service 4)
-- One row per feed synchronisation attempt, successful or not.
CREATE TABLE IF NOT EXISTS threat_feed_imports (
    import_id           INTEGER PRIMARY KEY AUTOINCREMENT,
    feed_name           TEXT NOT NULL,
    feed_url            TEXT NOT NULL,
    started_at          TEXT NOT NULL DEFAULT (datetime('now')),
    status              TEXT NOT NULL CHECK (status IN ('Success', 'Partial', 'Failed')),
    indicators_received INTEGER NOT NULL DEFAULT 0,
    indicators_added    INTEGER NOT NULL DEFAULT 0,
    indicators_enriched INTEGER NOT NULL DEFAULT 0,
    indicators_rejected INTEGER NOT NULL DEFAULT 0,
    duration_ms         INTEGER,
    error_message       TEXT,
    requested_by        INTEGER REFERENCES users(user_id) ON DELETE SET NULL
);

-- Extra context the feed knows about an indicator (one row per threat and feed).
CREATE TABLE IF NOT EXISTS threat_enrichments (
    enrichment_id  INTEGER PRIMARY KEY AUTOINCREMENT,
    threat_id      INTEGER NOT NULL REFERENCES threats(threat_id) ON DELETE CASCADE,
    feed_name      TEXT NOT NULL,
    confidence     INTEGER CHECK (confidence BETWEEN 0 AND 100),
    tags           TEXT,
    first_seen     TEXT,
    last_seen      TEXT,
    feed_reference TEXT,
    import_id      INTEGER REFERENCES threat_feed_imports(import_id) ON DELETE SET NULL,
    updated_at     TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE (threat_id, feed_name)
);

-- ---------------------------------------------------------------- Report caching (Service 6)
-- A counter per table, bumped by triggers on every change. A cached report stays valid only while the
-- counters of the tables it reads are unchanged, so any insert/update/delete clears it automatically,
-- even when the change is made by another service container sharing the database volume.
CREATE TABLE IF NOT EXISTS data_versions (
    table_name TEXT PRIMARY KEY,
    version    INTEGER NOT NULL DEFAULT 0
);
INSERT OR IGNORE INTO data_versions (table_name, version) VALUES
    ('users', 0), ('assets', 0), ('incidents', 0), ('threats', 0), ('logs', 0), ('vulnerabilities', 0);
CREATE TRIGGER IF NOT EXISTS trg_users_insert_version AFTER INSERT ON users
BEGIN UPDATE data_versions SET version = version + 1 WHERE table_name = 'users'; END;
CREATE TRIGGER IF NOT EXISTS trg_users_update_version AFTER UPDATE ON users
BEGIN UPDATE data_versions SET version = version + 1 WHERE table_name = 'users'; END;
CREATE TRIGGER IF NOT EXISTS trg_users_delete_version AFTER DELETE ON users
BEGIN UPDATE data_versions SET version = version + 1 WHERE table_name = 'users'; END;
CREATE TRIGGER IF NOT EXISTS trg_assets_insert_version AFTER INSERT ON assets
BEGIN UPDATE data_versions SET version = version + 1 WHERE table_name = 'assets'; END;
CREATE TRIGGER IF NOT EXISTS trg_assets_update_version AFTER UPDATE ON assets
BEGIN UPDATE data_versions SET version = version + 1 WHERE table_name = 'assets'; END;
CREATE TRIGGER IF NOT EXISTS trg_assets_delete_version AFTER DELETE ON assets
BEGIN UPDATE data_versions SET version = version + 1 WHERE table_name = 'assets'; END;
CREATE TRIGGER IF NOT EXISTS trg_incidents_insert_version AFTER INSERT ON incidents
BEGIN UPDATE data_versions SET version = version + 1 WHERE table_name = 'incidents'; END;
CREATE TRIGGER IF NOT EXISTS trg_incidents_update_version AFTER UPDATE ON incidents
BEGIN UPDATE data_versions SET version = version + 1 WHERE table_name = 'incidents'; END;
CREATE TRIGGER IF NOT EXISTS trg_incidents_delete_version AFTER DELETE ON incidents
BEGIN UPDATE data_versions SET version = version + 1 WHERE table_name = 'incidents'; END;
CREATE TRIGGER IF NOT EXISTS trg_threats_insert_version AFTER INSERT ON threats
BEGIN UPDATE data_versions SET version = version + 1 WHERE table_name = 'threats'; END;
CREATE TRIGGER IF NOT EXISTS trg_threats_update_version AFTER UPDATE ON threats
BEGIN UPDATE data_versions SET version = version + 1 WHERE table_name = 'threats'; END;
CREATE TRIGGER IF NOT EXISTS trg_threats_delete_version AFTER DELETE ON threats
BEGIN UPDATE data_versions SET version = version + 1 WHERE table_name = 'threats'; END;
CREATE TRIGGER IF NOT EXISTS trg_logs_insert_version AFTER INSERT ON logs
BEGIN UPDATE data_versions SET version = version + 1 WHERE table_name = 'logs'; END;
CREATE TRIGGER IF NOT EXISTS trg_logs_update_version AFTER UPDATE ON logs
BEGIN UPDATE data_versions SET version = version + 1 WHERE table_name = 'logs'; END;
CREATE TRIGGER IF NOT EXISTS trg_logs_delete_version AFTER DELETE ON logs
BEGIN UPDATE data_versions SET version = version + 1 WHERE table_name = 'logs'; END;
CREATE TRIGGER IF NOT EXISTS trg_vulnerabilities_insert_version AFTER INSERT ON vulnerabilities
BEGIN UPDATE data_versions SET version = version + 1 WHERE table_name = 'vulnerabilities'; END;
CREATE TRIGGER IF NOT EXISTS trg_vulnerabilities_update_version AFTER UPDATE ON vulnerabilities
BEGIN UPDATE data_versions SET version = version + 1 WHERE table_name = 'vulnerabilities'; END;
CREATE TRIGGER IF NOT EXISTS trg_vulnerabilities_delete_version AFTER DELETE ON vulnerabilities
BEGIN UPDATE data_versions SET version = version + 1 WHERE table_name = 'vulnerabilities'; END;

-- ---------------------------------------------------------------- Indexes on high-use fields (Database Indexing)
-- Justified with EXPLAIN QUERY PLAN and timings in services/reports/profiling/index_benchmark.py
CREATE INDEX IF NOT EXISTS idx_threats_severity        ON threats (severity_level);
CREATE INDEX IF NOT EXISTS idx_threats_date_added      ON threats (date_added);
CREATE INDEX IF NOT EXISTS idx_logs_timestamp          ON logs (timestamp);
CREATE INDEX IF NOT EXISTS idx_logs_user               ON logs (user_id);
CREATE INDEX IF NOT EXISTS idx_logs_action             ON logs (action_performed);
CREATE INDEX IF NOT EXISTS idx_logs_severity           ON logs (severity_level);
CREATE INDEX IF NOT EXISTS idx_logs_service            ON logs (related_service);
CREATE INDEX IF NOT EXISTS idx_incidents_status_sev    ON incidents (status, severity);
CREATE INDEX IF NOT EXISTS idx_incidents_creation_date ON incidents (creation_date);
CREATE INDEX IF NOT EXISTS idx_vulns_cve               ON vulnerabilities (cve_identifier);
CREATE INDEX IF NOT EXISTS idx_vulns_severity_status   ON vulnerabilities (severity_level, status);
