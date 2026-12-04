# Entity classes and repositories for Users, Assets, Incidents and Investigation Notes
# Maya Zeaiter
from dataclasses import asdict, dataclass, field, fields
from typing import List, Optional

from database import connect_to_db


def shallow_dict(obj):
    """Sprint II optimization (Maya Zeaiter): dataclasses.asdict() deep-copies every value recursively,
    which profiling showed was ~75% of GET /users. Our entities only hold flat str/int/None values, so a
    plain field-to-value dict gives the same JSON at a fraction of the cost. Field names are cached per class."""
    names = _FIELD_NAMES.get(type(obj))
    if names is None:
        names = _FIELD_NAMES[type(obj)] = tuple(f.name for f in fields(obj))
    return {name: getattr(obj, name) for name in names}


_FIELD_NAMES = {}


def _field_names(cls):
    """Dataclass field names in declaration order (cached). (Omar Obeid)"""
    names = _FIELD_NAMES.get(cls)
    if names is None:
        names = _FIELD_NAMES[cls] = tuple(f.name for f in fields(cls))
    return names


# ---------------------------------------------------------------- entities
@dataclass
class User:
    user_id: int
    full_name: str
    username: str
    email: str
    password_hash: str
    department: str
    role: str
    account_status: str
    created_date: str
    last_login_date: Optional[str]

    def to_dict(self):
        data = shallow_dict(self)
        data.pop("password_hash")  # never returned by the API
        return data


@dataclass
class Asset:
    asset_id: int
    asset_name: str
    asset_type: str
    ip_address: str
    operating_system: Optional[str]
    owner_id: int
    department: str
    location: Optional[str]
    criticality_level: str
    status: str
    created_date: str

    def to_dict(self):
        return shallow_dict(self)


@dataclass
class InvestigationNote:
    note_id: int
    incident_id: int
    analyst_id: int
    note_content: str
    creation_timestamp: str

    def to_dict(self):
        return shallow_dict(self)


@dataclass
class Incident:
    STATUS_FLOW = ["Open", "Under Investigation", "Mitigated", "Resolved", "Closed"]

    incident_id: int
    title: str
    description: str
    category: str
    severity: str
    reporter_id: int
    asset_id: Optional[int]
    assigned_analyst_id: Optional[int]
    status: str
    creation_date: str
    resolution_date: Optional[str]
    notes: List[InvestigationNote] = field(default_factory=list)

    def next_status(self):
        """The only status this incident may move to, or None if already Closed."""
        index = self.STATUS_FLOW.index(self.status)
        return self.STATUS_FLOW[index + 1] if index + 1 < len(self.STATUS_FLOW) else None

    def can_transition_to(self, new_status):
        return new_status == self.next_status()

    def to_dict(self):
        data = shallow_dict(self)
        data["notes"] = [n.to_dict() for n in self.notes]
        return data


# ---------------------------------------------------------------- repositories
class BaseRepository:
    """Shared CRUD plumbing. Subclasses set table, pk, entity and the searchable columns."""

    table = ""
    pk = ""
    entity = None

    def _query(self, sql, params=()):
        conn = connect_to_db()
        try:
            return conn.execute(sql, params).fetchall()
        finally:
            conn.close()

    def _execute(self, sql, params=()):
        conn = connect_to_db()
        try:
            cur = conn.execute(sql, params)
            conn.commit()
            return cur
        finally:
            conn.close()

    def _to_entity(self, row):
        return self.entity(**dict(row)) if row is not None else None

    def get_by_id(self, record_id):
        rows = self._query(f"SELECT * FROM {self.table} WHERE {self.pk} = ?", (record_id,))
        return self._to_entity(rows[0]) if rows else None

    def get_all(self):
        return [self._to_entity(r) for r in self._query(f"SELECT * FROM {self.table} ORDER BY {self.pk}")]

    def insert(self, values):
        columns = ", ".join(values)
        placeholders = ", ".join("?" for _ in values)
        cur = self._execute(f"INSERT INTO {self.table} ({columns}) VALUES ({placeholders})", tuple(values.values()))
        return self.get_by_id(cur.lastrowid)

    def update(self, record_id, values):
        if values:
            assignments = ", ".join(f"{col} = ?" for col in values)
            self._execute(f"UPDATE {self.table} SET {assignments} WHERE {self.pk} = ?",
                          tuple(values.values()) + (record_id,))
        return self.get_by_id(record_id)

    def delete(self, record_id):
        return self._execute(f"DELETE FROM {self.table} WHERE {self.pk} = ?", (record_id,)).rowcount > 0

    def search(self, exact=None, partial=None):
        """Parameterised filter: exact {column: value} matches and partial (LIKE) matches."""
        clauses, params = [], []
        for column, value in (exact or {}).items():
            clauses.append(f"{column} = ?")
            params.append(value)
        for column, value in (partial or {}).items():
            clauses.append(f"{column} LIKE ? COLLATE NOCASE")
            params.append(f"%{value}%")
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        rows = self._query(f"SELECT * FROM {self.table}{where} ORDER BY {self.pk}", tuple(params))
        return [self._to_entity(r) for r in rows]


class UserRepository(BaseRepository):
    table, pk, entity = "users", "user_id", User

    def get_by_username(self, username):
        rows = self._query("SELECT * FROM users WHERE username = ?", (username,))
        return self._to_entity(rows[0]) if rows else None

    def get_by_username_or_email(self, identifier):
        rows = self._query("SELECT * FROM users WHERE username = ? OR email = ?", (identifier, identifier))
        return self._to_entity(rows[0]) if rows else None

    def is_taken(self, column, value, exclude_id=None):
        rows = self._query(f"SELECT user_id FROM users WHERE {column} = ? COLLATE NOCASE AND user_id != ?",
                           (value, exclude_id or 0))
        return bool(rows)

    def touch_last_login(self, user_id):
        self._execute("UPDATE users SET last_login_date = datetime('now') WHERE user_id = ?", (user_id,))

    def usernames_for(self, user_ids):
        """Sprint II optimization: {user_id: username} for many users in ONE query (avoids N+1 lookups)."""
        ids = sorted({uid for uid in user_ids if uid})
        names = {}
        for start in range(0, len(ids), 900):  # stay below SQLite's bound-parameter limit
            chunk = ids[start:start + 900]
            rows = self._query(f"SELECT user_id, username FROM users WHERE user_id IN "
                               f"({', '.join('?' for _ in chunk)})", tuple(chunk))
            names.update({r["user_id"]: r["username"] for r in rows})
        return names


class AssetRepository(BaseRepository):
    table, pk, entity = "assets", "asset_id", Asset

    def has_incidents(self, asset_id):
        return bool(self._query("SELECT 1 FROM incidents WHERE asset_id = ? LIMIT 1", (asset_id,)))


class NoteRepository(BaseRepository):
    table, pk, entity = "investigation_notes", "note_id", InvestigationNote

    def for_incident(self, incident_id):
        rows = self._query("SELECT * FROM investigation_notes WHERE incident_id = ? ORDER BY note_id",
                           (incident_id,))
        return [self._to_entity(r) for r in rows]


class IncidentRepository(BaseRepository):
    table, pk, entity = "incidents", "incident_id", Incident

    def __init__(self):
        self.notes = NoteRepository()

    def get_by_id(self, record_id, with_notes=True):
        incident = super().get_by_id(record_id)
        if incident and with_notes:
            incident.notes = self.notes.for_incident(record_id)
        return incident

    def summaries_for_asset(self, asset_id):
        """Sprint II optimization: only the 4 columns GET /assets/<id> shows, as plain dicts, instead of
        SELECT * + a full Incident object (with its long description) per related incident."""
        rows = self._query("SELECT incident_id, title, severity, status FROM incidents WHERE asset_id = ? "
                           "ORDER BY incident_id", (asset_id,))
        return [dict(r) for r in rows]


# ---------------------------------------------------------------- Services 4-5 entities (Zeinab Harb)
@dataclass
class Threat:
    """A threat-intelligence indicator (malicious IP, domain, file hash, ...). (Zeinab Harb)"""

    TYPES = ["IP Address", "Domain", "File Hash", "Malware Signature", "Other"]
    SEVERITIES = ["Low", "Medium", "High", "Critical"]

    threat_id: int
    threat_type: str
    threat_value: str
    description: str
    severity_level: str
    source: str
    date_added: str

    def to_dict(self):
        return asdict(self)


@dataclass
class AuditLog:
    """One security audit record. Logs are append-only: there is no update method. (Zeinab Harb)"""

    SEVERITIES = ["Information", "Warning", "Error", "Critical"]

    log_id: int
    user_id: Optional[int]
    action_performed: str
    description: str
    timestamp: str
    severity_level: str
    related_service: str

    def to_dict(self):
        return asdict(self)


# ---------------------------------------------------------------- Services 4-5 repositories (Zeinab Harb)
class ThreatRepository(BaseRepository):
    table, pk, entity = "threats", "threat_id", Threat

    def find_duplicate(self, threat_type, threat_value):
        """Existing indicator with the same type and value (case-insensitive), or None."""
        rows = self._query("SELECT * FROM threats WHERE threat_type = ? AND threat_value = ? COLLATE NOCASE",
                           (threat_type, threat_value))
        return self._to_entity(rows[0]) if rows else None


class LogRepository(BaseRepository):
    table, pk, entity = "logs", "log_id", AuditLog

    def update(self, record_id, values):
        raise NotImplementedError("Audit logs are append-only and cannot be modified")

    def get_all(self):
        """Newest first, which is how auditors read activity."""
        return [self._to_entity(r) for r in self._query("SELECT * FROM logs ORDER BY log_id DESC")]

    def for_user(self, user_id):
        rows = self._query("SELECT * FROM logs WHERE user_id = ? ORDER BY log_id DESC", (user_id,))
        return [self._to_entity(r) for r in rows]

    # Sprint II optimization (Zeinab Harb): the username is fetched with a LEFT JOIN in the same query instead of
    # one extra users query (and connection) per log record (N+1 queries before).
    WITH_USER = "SELECT l.*, u.username FROM logs l LEFT JOIN users u ON u.user_id = l.user_id"

    def get_all_with_users(self):
        """Every log as a dict with the acting user's username, newest first, in a single query."""
        return [dict(r) for r in self._query(f"{self.WITH_USER} ORDER BY l.log_id DESC")]

    def get_with_user(self, log_id):
        rows = self._query(f"{self.WITH_USER} WHERE l.log_id = ?", (log_id,))
        return dict(rows[0]) if rows else None

    def filter(self, user_id=None, username=None, date=None, action=None, severity=None, service=None):
        """Combine any of the filters with AND. Every value is a bound parameter, never part of the SQL text.
        Returns dicts that include the username (single JOIN query)."""
        clauses, params = [], []
        if user_id is not None:
            clauses.append("l.user_id = ?")
            params.append(user_id)
        if username is not None:
            clauses.append("u.username = ? COLLATE NOCASE")
            params.append(username)
        if date is not None:
            # range on the raw column instead of date(timestamp) = ?, so idx_logs_timestamp can be used
            clauses.append("l.timestamp >= ? AND l.timestamp < date(?, '+1 day')")
            params.extend([date, date])
        if action is not None:
            clauses.append("l.action_performed LIKE ? COLLATE NOCASE")
            params.append(f"%{action}%")
        if severity is not None:
            clauses.append("l.severity_level = ?")
            params.append(severity)
        if service is not None:
            clauses.append("l.related_service LIKE ? COLLATE NOCASE")
            params.append(f"%{service}%")
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        return [dict(r) for r in self._query(f"{self.WITH_USER}{where} ORDER BY l.log_id DESC", tuple(params))]


# ---------------------------------------------------------------- Services 7-9 entities (Omar Obeid)
@dataclass
class Vulnerability:
    """A known weakness (CVE) on an asset. Its status only moves forward through STATUS_FLOW. (Omar Obeid)"""

    STATUS_FLOW = ["Open", "Under Investigation", "In Progress", "Resolved", "Closed"]
    SEVERITIES = ["Low", "Medium", "High", "Critical"]

    vulnerability_id: int
    title: str
    description: str
    cve_identifier: str
    cvss_score: float
    severity_level: str
    affected_asset_id: int
    discovery_source: str
    status: str
    creation_date: str
    resolution_date: Optional[str]

    @staticmethod
    def severity_for_score(score):
        """CVSS v3 qualitative rating: 0.0-3.9 Low, 4.0-6.9 Medium, 7.0-8.9 High, 9.0-10.0 Critical."""
        if score >= 9.0:
            return "Critical"
        if score >= 7.0:
            return "High"
        if score >= 4.0:
            return "Medium"
        return "Low"

    def next_status(self):
        index = self.STATUS_FLOW.index(self.status)
        return self.STATUS_FLOW[index + 1] if index + 1 < len(self.STATUS_FLOW) else None

    def can_transition_to(self, new_status):
        return new_status == self.next_status()

    def to_dict(self):
        return shallow_dict(self)  # Sprint II (Omar Obeid): no recursive deep copy


@dataclass
class Notification:
    """A message delivered to one user. Starts Unread; read_date is set when the user reads it. (Omar Obeid)"""

    TYPES = ["Incident Assignment", "Security Alert", "System Notification", "Threat Alert", "Vulnerability Alert"]
    SEVERITIES = ["Low", "Medium", "High", "Critical"]
    STATUSES = ["Unread", "Read"]

    notification_id: int
    user_id: int
    title: str
    message: str
    notification_type: str
    severity_level: str
    status: str
    creation_date: str
    read_date: Optional[str]

    def to_dict(self):
        return shallow_dict(self)  # Sprint II (Omar Obeid): no recursive deep copy


@dataclass
class ResponseAction:
    """One numbered step of a playbook. Pending -> In Progress -> Completed. (Omar Obeid)"""

    STATUS_FLOW = ["Pending", "In Progress", "Completed"]

    action_id: int
    playbook_id: int
    action_description: str
    step_number: int
    status: str
    assigned_user_id: Optional[int]
    completion_date: Optional[str]

    def next_status(self):
        index = self.STATUS_FLOW.index(self.status)
        return self.STATUS_FLOW[index + 1] if index + 1 < len(self.STATUS_FLOW) else None

    def can_transition_to(self, new_status):
        return new_status == self.next_status()

    def to_dict(self):
        return shallow_dict(self)  # Sprint II (Omar Obeid): no recursive deep copy


@dataclass
class Playbook:
    """A predefined incident response procedure made of ordered ResponseActions. (Omar Obeid)"""

    SEVERITIES = ["Low", "Medium", "High", "Critical"]

    playbook_id: int
    playbook_name: str
    description: str
    incident_category: str
    severity_level: str
    created_by: Optional[int]
    creation_date: str
    actions: List[ResponseAction] = field(default_factory=list)

    def progress(self):
        done = sum(1 for a in self.actions if a.status == "Completed")
        return {"total_steps": len(self.actions), "completed_steps": done,
                "percent_complete": round(100 * done / len(self.actions)) if self.actions else 0}

    def to_dict(self):
        data = shallow_dict(self)  # Sprint II: actions are converted once, below
        data["actions"] = [a.to_dict() for a in self.actions]
        data["progress"] = self.progress()
        return data


# ---------------------------------------------------------------- Services 7-9 repositories (Omar Obeid)
class VulnerabilityRepository(BaseRepository):
    table, pk, entity = "vulnerabilities", "vulnerability_id", Vulnerability

    def search_with_assets(self, exact=None, partial=None):
        """Sprint II optimization (Omar Obeid): the filters AND the affected-asset summary in ONE SQL query.
        Before, every listed vulnerability ran its own SELECT on assets (N+1: 35,000 extra queries in the
        profiling workload). Returns [(Vulnerability, asset summary dict or None)]."""
        clauses, params = [], []
        for column, value in (exact or {}).items():
            clauses.append(f"v.{column} = ?")
            params.append(value)
        for column, value in (partial or {}).items():
            clauses.append(f"v.{column} LIKE ? COLLATE NOCASE")
            params.append(f"%{value}%")
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        rows = self._query("SELECT v.*, a.asset_id AS a_asset_id, a.asset_name AS a_asset_name, "
                           "a.ip_address AS a_ip_address, a.criticality_level AS a_criticality_level "
                           f"FROM vulnerabilities v LEFT JOIN assets a ON a.asset_id = v.affected_asset_id{where} "
                           "ORDER BY v.vulnerability_id", tuple(params))
        names = _field_names(Vulnerability)
        return [(Vulnerability(*(r[n] for n in names)),
                 {"asset_id": r["a_asset_id"], "asset_name": r["a_asset_name"], "ip_address": r["a_ip_address"],
                  "criticality_level": r["a_criticality_level"]} if r["a_asset_id"] is not None else None)
                for r in rows]

    def find_duplicate(self, cve_identifier, asset_id):
        """The same CVE already recorded on the same asset, or None."""
        rows = self._query("SELECT * FROM vulnerabilities WHERE cve_identifier = ? COLLATE NOCASE "
                           "AND affected_asset_id = ?", (cve_identifier, asset_id))
        return self._to_entity(rows[0]) if rows else None


class NotificationRepository(BaseRepository):
    table, pk, entity = "notifications", "notification_id", Notification

    def get_all(self):
        """Newest first, like an inbox."""
        return [self._to_entity(r) for r in self._query("SELECT * FROM notifications ORDER BY notification_id DESC")]

    def for_user(self, user_id):
        rows = self._query("SELECT * FROM notifications WHERE user_id = ? ORDER BY notification_id DESC", (user_id,))
        return [self._to_entity(r) for r in rows]

    def filter(self, user_id=None, username=None, notification_type=None, severity=None, status=None):
        """Combine any of the filters with AND; every value is a bound parameter.
        Sprint II optimization (Omar Obeid): returns [(Notification, username)] from ONE query that joins users,
        instead of one SELECT on users per result (N+1: 20,000 extra queries in the profiling workload)."""
        clauses, params = [], []
        if user_id is not None:
            clauses.append("n.user_id = ?")
            params.append(user_id)
        if username is not None:
            clauses.append("u.username = ? COLLATE NOCASE")
            params.append(username)
        for column, value in (("notification_type", notification_type), ("severity_level", severity),
                              ("status", status)):
            if value is not None:
                clauses.append(f"n.{column} = ?")
                params.append(value)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        rows = self._query(f"SELECT n.*, u.username AS u_username FROM notifications n "
                           f"LEFT JOIN users u ON u.user_id = n.user_id{where} ORDER BY n.notification_id DESC",
                           tuple(params))
        names = _field_names(Notification)
        return [(Notification(*(r[n] for n in names)), r["u_username"]) for r in rows]

    def mark_read(self, notification_id):
        self._execute("UPDATE notifications SET status = 'Read', read_date = datetime('now') "
                      "WHERE notification_id = ?", (notification_id,))
        return self.get_by_id(notification_id)


class ActionRepository(BaseRepository):
    table, pk, entity = "response_actions", "action_id", ResponseAction

    def for_playbook(self, playbook_id):
        rows = self._query("SELECT * FROM response_actions WHERE playbook_id = ? ORDER BY step_number",
                           (playbook_id,))
        return [self._to_entity(r) for r in rows]

    def step_taken(self, playbook_id, step_number):
        return bool(self._query("SELECT 1 FROM response_actions WHERE playbook_id = ? AND step_number = ?",
                                (playbook_id, step_number)))

    def unfinished_before(self, playbook_id, step_number):
        """Earlier steps of the playbook that are not Completed yet."""
        rows = self._query("SELECT * FROM response_actions WHERE playbook_id = ? AND step_number < ? "
                           "AND status != 'Completed' ORDER BY step_number", (playbook_id, step_number))
        return [self._to_entity(r) for r in rows]


class PlaybookRepository(BaseRepository):
    table, pk, entity = "playbooks", "playbook_id", Playbook

    def __init__(self):
        self.actions = ActionRepository()

    def _with_actions(self, where="", params=()):
        """Sprint II optimization (Omar Obeid): playbooks and their response actions from ONE LEFT JOIN query.
        Before: 1 query for the playbook(s) + 1 query per playbook for its actions (GET /playbooks was N+1)."""
        rows = self._query("SELECT p.*, ra.action_id AS ra_action_id, ra.action_description AS ra_action_description, "
                           "ra.step_number AS ra_step_number, ra.status AS ra_status, "
                           "ra.assigned_user_id AS ra_assigned_user_id, ra.completion_date AS ra_completion_date "
                           f"FROM playbooks p LEFT JOIN response_actions ra ON ra.playbook_id = p.playbook_id{where} "
                           "ORDER BY p.playbook_id, ra.step_number", params)
        names = _field_names(Playbook)[:-1]  # every column except the "actions" list
        playbooks = {}
        for r in rows:
            playbook = playbooks.get(r["playbook_id"])
            if playbook is None:
                playbook = playbooks[r["playbook_id"]] = Playbook(*(r[n] for n in names))
            if r["ra_action_id"] is not None:
                playbook.actions.append(ResponseAction(r["ra_action_id"], r["playbook_id"], r["ra_action_description"],
                                                       r["ra_step_number"], r["ra_status"], r["ra_assigned_user_id"],
                                                       r["ra_completion_date"]))
        return list(playbooks.values())

    def get_by_id(self, record_id, with_actions=True):
        if not with_actions:
            return super().get_by_id(record_id)
        found = self._with_actions(" WHERE p.playbook_id = ?", (record_id,))
        return found[0] if found else None

    def get_all(self):
        return self._with_actions()

    def find_by_name(self, name):
        rows = self._query("SELECT * FROM playbooks WHERE playbook_name = ? COLLATE NOCASE", (name,))
        return self._to_entity(rows[0]) if rows else None
