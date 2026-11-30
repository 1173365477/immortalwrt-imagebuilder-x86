"""SQLite persistence, authentication, idempotency, quotas, and state transitions."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path

from .errors import ErrorCode, GatewayError
from .evidence import EvidenceVerdict
from .models import BuildRequest
from .state import TaskStatus, ensure_t14a_transition, ensure_t14b_transition


SCHEMA_VERSION = 4
SCRYPT_N = 1 << 14
SCRYPT_R = 8
SCRYPT_P = 1


@dataclass(frozen=True)
class DeviceIdentity:
    device_id: str
    credential_id: str


@dataclass(frozen=True)
class TaskRecord:
    internal_task_id: str
    device_id: str
    request_id: str
    build_input_id: str
    build_input_digest: str
    repository: str
    evidence_commit_sha: str
    status: TaskStatus
    created_at: int
    updated_at: int
    expires_at: int
    failure_code: str | None
    failure_detail: str | None
    github_run_id: int | None
    github_run_attempt: int | None
    version: int

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> "TaskRecord":
        values = dict(row)
        values["status"] = TaskStatus(values["status"])
        return cls(**values)


@dataclass(frozen=True)
class DispatchIntent:
    dispatch_intent_id: str
    internal_task_id: str
    device_id: str
    request_id: str
    external_task_id: str
    build_input_digest: str
    evidence_commit_sha: str
    trusted_code_commit_sha: str
    trusted_workflow_id: str
    dispatch_ref: str
    expected_runtime_sha: str
    snapshot_digest: str
    plan_digest: str
    target_version: str
    dispatch_state: str
    github_run_id: int | None
    github_run_attempt: int | None
    dispatch_requested_at: int | None
    last_reconciled_at: int | None
    retry_count: int
    failure_code: str | None
    version: int

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> "DispatchIntent":
        return cls(**dict(row))


class GatewayStore:
    def __init__(self, path: Path, *, busy_timeout_ms: int = 1_000):
        self.path = path.resolve()
        self.busy_timeout_ms = busy_timeout_ms

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(
            self.path,
            timeout=self.busy_timeout_ms / 1000,
            isolation_level=None,
            check_same_thread=False,
        )
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute(f"PRAGMA busy_timeout={int(self.busy_timeout_ms)}")
        return connection

    @staticmethod
    def _storage_error(exc: BaseException) -> GatewayError:
        return GatewayError(ErrorCode.STORAGE_UNAVAILABLE, 503, internal_detail=type(exc).__name__)

    def initialize(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with self._connect() as connection:
                connection.execute("PRAGMA journal_mode=WAL")
                connection.execute("PRAGMA synchronous=FULL")
                connection.executescript(
                    """
                    BEGIN IMMEDIATE;
                    CREATE TABLE IF NOT EXISTS gateway_meta (
                        key TEXT PRIMARY KEY,
                        value TEXT NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS device_credentials (
                        credential_id TEXT PRIMARY KEY,
                        device_id TEXT NOT NULL,
                        token_salt BLOB NOT NULL,
                        token_hash BLOB NOT NULL,
                        created_at INTEGER NOT NULL,
                        expires_at INTEGER NOT NULL,
                        revoked_at INTEGER
                    );
                    CREATE INDEX IF NOT EXISTS credentials_device_idx
                        ON device_credentials(device_id);
                    CREATE TABLE IF NOT EXISTS build_tasks (
                        internal_task_id TEXT PRIMARY KEY,
                        device_id TEXT NOT NULL,
                        request_id TEXT NOT NULL,
                        build_input_id TEXT NOT NULL,
                        build_input_digest TEXT NOT NULL,
                        repository TEXT NOT NULL,
                        evidence_commit_sha TEXT NOT NULL,
                        status TEXT NOT NULL,
                        created_at INTEGER NOT NULL,
                        updated_at INTEGER NOT NULL,
                        expires_at INTEGER NOT NULL,
                        failure_code TEXT,
                        failure_detail TEXT,
                        github_run_id INTEGER,
                        github_run_attempt INTEGER,
                        version INTEGER NOT NULL DEFAULT 0,
                        UNIQUE(device_id, request_id)
                    );
                    CREATE INDEX IF NOT EXISTS tasks_device_status_idx
                        ON build_tasks(device_id, status, expires_at);
                    CREATE TABLE IF NOT EXISTS task_transitions (
                        transition_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        internal_task_id TEXT NOT NULL REFERENCES build_tasks(internal_task_id),
                        from_status TEXT,
                        to_status TEXT NOT NULL,
                        changed_at INTEGER NOT NULL,
                        failure_code TEXT
                    );
                    CREATE TABLE IF NOT EXISTS rate_limits (
                        device_id TEXT NOT NULL,
                        endpoint TEXT NOT NULL,
                        window_start INTEGER NOT NULL,
                        count INTEGER NOT NULL,
                        PRIMARY KEY(device_id, endpoint, window_start)
                    );
                    CREATE TABLE IF NOT EXISTS dispatch_intents (
                        dispatch_intent_id TEXT PRIMARY KEY,
                        internal_task_id TEXT NOT NULL UNIQUE REFERENCES build_tasks(internal_task_id),
                        device_id TEXT NOT NULL,
                        request_id TEXT NOT NULL,
                        external_task_id TEXT NOT NULL UNIQUE,
                        build_input_digest TEXT NOT NULL,
                        evidence_commit_sha TEXT NOT NULL,
                        trusted_code_commit_sha TEXT NOT NULL,
                        trusted_workflow_id TEXT NOT NULL,
                        dispatch_ref TEXT NOT NULL,
                        expected_runtime_sha TEXT NOT NULL,
                        snapshot_digest TEXT NOT NULL,
                        plan_digest TEXT NOT NULL,
                        target_version TEXT NOT NULL,
                        dispatch_state TEXT NOT NULL,
                        github_run_id INTEGER UNIQUE,
                        github_run_attempt INTEGER,
                        dispatch_requested_at INTEGER,
                        last_reconciled_at INTEGER,
                        retry_count INTEGER NOT NULL DEFAULT 0,
                        failure_code TEXT,
                        version INTEGER NOT NULL DEFAULT 0,
                        UNIQUE(device_id, request_id)
                    );
                    CREATE TABLE IF NOT EXISTS verified_artifacts (
                        internal_task_id TEXT PRIMARY KEY REFERENCES build_tasks(internal_task_id),
                        metadata_json TEXT NOT NULL,
                        verified_at INTEGER NOT NULL
                    );
                    CREATE TABLE IF NOT EXISTS admitted_snapshots (
                        snapshot_ref TEXT PRIMARY KEY,
                        device_id TEXT NOT NULL,
                        snapshot_id TEXT NOT NULL,
                        snapshot_sha256 TEXT NOT NULL,
                        scan_generation TEXT NOT NULL,
                        collected_at INTEGER NOT NULL,
                        admitted_at INTEGER NOT NULL,
                        expires_at INTEGER NOT NULL,
                        payload BLOB,
                        UNIQUE(device_id, snapshot_sha256),
                        UNIQUE(device_id, scan_generation)
                    );
                    CREATE TABLE IF NOT EXISTS analysis_receipts (
                        analysis_id TEXT PRIMARY KEY,
                        device_id TEXT NOT NULL,
                        binding_json TEXT NOT NULL,
                        expires_at INTEGER NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS analysis_receipts_expiry
                        ON analysis_receipts(expires_at);
                    CREATE TABLE IF NOT EXISTS build_admissions (
                        admission_id TEXT PRIMARY KEY,
                        analysis_id TEXT NOT NULL,
                        device_id TEXT NOT NULL,
                        request_id TEXT NOT NULL,
                        build_input_id TEXT NOT NULL,
                        build_input_digest TEXT NOT NULL,
                        repository TEXT NOT NULL,
                        evidence_commit_sha TEXT NOT NULL,
                        trusted_code_commit_sha TEXT NOT NULL,
                        workflow_id TEXT NOT NULL,
                        snapshot_digest TEXT NOT NULL,
                        plan_digest TEXT NOT NULL,
                        target_version TEXT NOT NULL,
                        evidence_json TEXT NOT NULL,
                        expires_at INTEGER NOT NULL,
                        UNIQUE(device_id, request_id)
                    );
                    CREATE TABLE IF NOT EXISTS build_dispatch_grants (
                        grant_id TEXT PRIMARY KEY,
                        admission_id TEXT UNIQUE NOT NULL REFERENCES build_admissions(admission_id),
                        workflow_id TEXT NOT NULL,
                        issued_at INTEGER NOT NULL,
                        expires_at INTEGER NOT NULL,
                        revoked_at INTEGER
                    );
                    CREATE TABLE IF NOT EXISTS dispatch_intent_grants (
                        intent_id TEXT PRIMARY KEY REFERENCES dispatch_intents(dispatch_intent_id),
                        grant_id TEXT UNIQUE NOT NULL REFERENCES build_dispatch_grants(grant_id),
                        attempted_at INTEGER,
                        credential_id TEXT REFERENCES device_credentials(credential_id)
                    );
                    INSERT INTO gateway_meta(key, value) VALUES('schema_version', '4')
                        ON CONFLICT(key) DO NOTHING;
                    COMMIT;
                    """
                )
                version = connection.execute(
                    "SELECT value FROM gateway_meta WHERE key='schema_version'"
                ).fetchone()
                if version is not None and int(version["value"]) == 1:
                    connection.execute(
                        "UPDATE gateway_meta SET value='2' WHERE key='schema_version' AND value='1'"
                    )
                    version = connection.execute(
                        "SELECT value FROM gateway_meta WHERE key='schema_version'"
                    ).fetchone()
                if version is not None and int(version["value"]) == 2:
                    columns = {
                        row["name"] for row in connection.execute(
                            "PRAGMA table_info(dispatch_intents)"
                        ).fetchall()
                    }
                    if "external_task_id" not in columns:
                        connection.execute(
                            "ALTER TABLE dispatch_intents ADD COLUMN external_task_id TEXT"
                        )
                    connection.execute(
                        """UPDATE dispatch_intents
                           SET external_task_id='gw-' || replace(internal_task_id, '-', '')
                           WHERE external_task_id IS NULL"""
                    )
                    connection.execute(
                        """CREATE UNIQUE INDEX IF NOT EXISTS
                           dispatch_intents_external_task_idx
                           ON dispatch_intents(external_task_id)"""
                    )
                    connection.execute(
                        """CREATE UNIQUE INDEX IF NOT EXISTS
                           dispatch_intents_github_run_idx
                           ON dispatch_intents(github_run_id)
                           WHERE github_run_id IS NOT NULL"""
                    )
                    connection.execute(
                        "UPDATE gateway_meta SET value='3' WHERE key='schema_version' AND value='2'"
                    )
                    version = connection.execute(
                        "SELECT value FROM gateway_meta WHERE key='schema_version'"
                    ).fetchone()
                if version is not None and int(version["value"]) == 3:
                    connection.execute("BEGIN IMMEDIATE")
                    columns = {
                        row["name"] for row in connection.execute(
                            "PRAGMA table_info(dispatch_intent_grants)"
                        )
                    }
                    if "credential_id" not in columns:
                        connection.execute(
                            """ALTER TABLE dispatch_intent_grants ADD COLUMN credential_id TEXT
                               REFERENCES device_credentials(credential_id)"""
                        )
                    connection.execute(
                        "UPDATE gateway_meta SET value='4' WHERE key='schema_version' AND value='3'"
                    )
                    connection.commit()
                    version = connection.execute(
                        "SELECT value FROM gateway_meta WHERE key='schema_version'"
                    ).fetchone()
                if version is None or int(version["value"]) != SCHEMA_VERSION:
                    raise sqlite3.DatabaseError("unsupported schema version")
                integrity = connection.execute("PRAGMA quick_check").fetchone()
                if integrity is None or integrity[0] != "ok":
                    raise sqlite3.DatabaseError("database integrity check failed")
            os.chmod(self.path, 0o600)
        except (OSError, sqlite3.Error, ValueError) as exc:
            raise self._storage_error(exc) from exc

    @staticmethod
    def _token_hash(secret: str, salt: bytes) -> bytes:
        return hashlib.scrypt(
            secret.encode("utf-8"), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=32
        )

    @staticmethod
    def external_task_id(internal_task_id: str) -> str:
        try:
            value = uuid.UUID(internal_task_id)
        except ValueError as exc:
            raise GatewayError(ErrorCode.INTERNAL_ERROR, 500) from exc
        return f"gw-{value.hex}"

    def admit_snapshot(self, raw: bytes, record: bytes, key: bytes, *, ttl: int) -> str:
        from .admission import verify_collector_record

        if ttl <= 0:
            raise ValueError("invalid snapshot TTL")
        claims = verify_collector_record(raw, record, key)
        device_id = claims["device_id"]
        sha = claims["snapshot_sha256"]
        generation = claims["scan_generation"]
        try:
            with self._connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                now = int(time.time())
                enrolled = connection.execute(
                    """SELECT 1 FROM device_credentials WHERE device_id=?
                       AND revoked_at IS NULL AND expires_at>? LIMIT 1""", (device_id, now)
                ).fetchone()
                if enrolled is None:
                    raise GatewayError(ErrorCode.ACCESS_DENIED, 403)
                collected = claims["collected_at"]
                existing = connection.execute(
                    """SELECT snapshot_ref, snapshot_sha256, scan_generation, collected_at,
                              expires_at, payload IS NOT NULL AS retained
                       FROM admitted_snapshots WHERE device_id=?
                         AND (snapshot_sha256=? OR scan_generation=?)""",
                    (device_id, sha, generation),
                ).fetchall()
                if existing:
                    row = existing[0]
                    if (len(existing) != 1 or row["snapshot_sha256"] != sha
                            or row["scan_generation"] != generation or row["collected_at"] != collected):
                        raise GatewayError(ErrorCode.ANALYSIS_MISMATCH, 409)
                    if not row["retained"] or now >= row["expires_at"]:
                        raise GatewayError(ErrorCode.ANALYSIS_EXPIRED, 410)
                    return row["snapshot_ref"]
                expiry = collected + ttl
                if collected > now:
                    raise GatewayError(ErrorCode.ACCESS_DENIED, 403)
                if now >= expiry:
                    raise GatewayError(ErrorCode.ANALYSIS_EXPIRED, 410)
                ref = secrets.token_hex(24)
                connection.execute(
                    """INSERT INTO admitted_snapshots
                       (snapshot_ref, device_id, snapshot_id, snapshot_sha256, scan_generation,
                        collected_at, admitted_at, expires_at, payload)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (ref, device_id, claims["snapshot_id"], sha, generation, collected,
                     now, expiry, raw),
                )
                return ref
        except sqlite3.Error as exc:
            raise self._storage_error(exc) from exc

    def get_admitted_snapshot(self, device_id: str, ref: str) -> sqlite3.Row:
        try:
            with self._connect() as connection:
                row = connection.execute(
                    "SELECT * FROM admitted_snapshots WHERE device_id=? AND snapshot_ref=?",
                    (device_id, ref),
                ).fetchone()
                if row is None:
                    raise GatewayError(ErrorCode.ANALYSIS_NOT_FOUND, 404)
                if row["payload"] is None or row["expires_at"] <= int(time.time()):
                    raise GatewayError(ErrorCode.ANALYSIS_EXPIRED, 410)
                return row
        except sqlite3.Error as exc:
            raise self._storage_error(exc) from exc

    def purge_expired_snapshots(self) -> int:
        """Clear expired payloads while keeping permanent per-device replay tombstones."""
        try:
            with self._connect() as connection:
                return connection.execute(
                    """UPDATE admitted_snapshots SET payload=NULL
                       WHERE expires_at<=? AND payload IS NOT NULL""", (int(time.time()),)
                ).rowcount
        except sqlite3.Error as exc:
            raise self._storage_error(exc) from exc

    def _limit_analysis_lock_wait(self, connection: sqlite3.Connection, deadline: float) -> int:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise GatewayError(ErrorCode.ANALYSIS_UNAVAILABLE, 503)
        busy_ms = min(self.busy_timeout_ms, int(remaining * 1000))
        connection.execute(f"PRAGMA busy_timeout={busy_ms}")
        return busy_ms

    def _analysis_sqlite_error(
        self, exc: sqlite3.Error, deadline: float, busy_ms: int,
    ) -> GatewayError:
        lock_error = (getattr(exc, "sqlite_errorcode", 0) & 0xff) in (
            sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED,
        )
        if time.monotonic() >= deadline or (lock_error and busy_ms < self.busy_timeout_ms):
            return GatewayError(ErrorCode.ANALYSIS_UNAVAILABLE, 503)
        return self._storage_error(exc)

    def record_analysis(self, identity: DeviceIdentity, binding: dict, expires_at: int,
                        deadline: float) -> str:
        analysis_id = secrets.token_hex(24)
        serialized = json.dumps(binding, separators=(",", ":"))
        busy_ms = self.busy_timeout_ms
        try:
            with self._connect() as connection:
                busy_ms = self._limit_analysis_lock_wait(connection, deadline)
                connection.execute("BEGIN IMMEDIATE")
                now = int(time.time())
                if time.monotonic() >= deadline:
                    raise GatewayError(ErrorCode.ANALYSIS_UNAVAILABLE, 503)
                if expires_at <= now:
                    raise GatewayError(ErrorCode.ANALYSIS_EXPIRED, 410)
                credential = connection.execute(
                    """SELECT 1 FROM device_credentials WHERE credential_id=? AND device_id=?
                       AND revoked_at IS NULL AND expires_at>?""",
                    (identity.credential_id, identity.device_id, now),
                ).fetchone()
                if credential is None:
                    raise GatewayError(ErrorCode.AUTH_INVALID, 401)
                connection.execute(
                    "INSERT INTO analysis_receipts VALUES (?, ?, ?, ?)",
                    (analysis_id, identity.device_id, serialized, expires_at),
                )
                if time.monotonic() >= deadline:
                    raise GatewayError(ErrorCode.ANALYSIS_UNAVAILABLE, 503)
                if expires_at <= int(time.time()):
                    raise GatewayError(ErrorCode.ANALYSIS_EXPIRED, 410)
                connection.commit()
                return analysis_id
        except sqlite3.Error as exc:
            raise self._analysis_sqlite_error(exc, deadline, busy_ms) from exc

    def purge_expired_analysis(self) -> int:
        try:
            with self._connect() as connection:
                return connection.execute(
                    "DELETE FROM analysis_receipts WHERE expires_at<=?", (int(time.time()),)
                ).rowcount
        except sqlite3.Error as exc:
            raise self._storage_error(exc) from exc

    @staticmethod
    def _build_receipt(connection, identity: DeviceIdentity, analysis_id: str, now: int):
        credential = connection.execute(
            """SELECT 1 FROM device_credentials WHERE credential_id=? AND device_id=?
               AND revoked_at IS NULL AND expires_at>?""",
            (identity.credential_id, identity.device_id, now),
        ).fetchone()
        if credential is None:
            raise GatewayError(ErrorCode.AUTH_INVALID, 401)
        row = connection.execute(
            "SELECT * FROM analysis_receipts WHERE analysis_id=? AND device_id=?",
            (analysis_id, identity.device_id),
        ).fetchone()
        if row is None:
            raise GatewayError(ErrorCode.ANALYSIS_NOT_FOUND, 404)
        if row["expires_at"] <= now:
            raise GatewayError(ErrorCode.ANALYSIS_EXPIRED, 410)
        try:
            binding = json.loads(row["binding_json"])
        except (ValueError, RecursionError) as exc:
            raise GatewayError(ErrorCode.BUILD_BLOCKED, 409) from exc
        if not isinstance(binding, dict):
            raise GatewayError(ErrorCode.BUILD_BLOCKED, 409)
        result = binding.get("result")
        if (binding.get("internal_contract") != "t14-analysis-v1"
                or binding.get("device_id") != identity.device_id or not isinstance(result, dict)
                or result.get("status") != "eligible" or result.get("blockers") != []
                or result.get("dispatch_allowed") is not False or result.get("flash_ready") is not False
                or result.get("expires_at") != row["expires_at"]):
            raise GatewayError(ErrorCode.BUILD_BLOCKED, 409)
        return row["expires_at"], binding

    def check_build_receipt(self, identity: DeviceIdentity, analysis_id: str) -> None:
        try:
            with self._connect() as connection:
                connection.execute("BEGIN")
                self._build_receipt(connection, identity, analysis_id, int(time.time()))
        except sqlite3.Error as exc:
            raise self._storage_error(exc) from exc

    def record_build_admission(
        self, identity: DeviceIdentity, analysis_id: str, request: BuildRequest,
        verdict: EvidenceVerdict,
    ) -> str:
        facts = verdict.admission
        if (not verdict.trusted or facts is None or not verdict.trusted_code_commit_sha
                or verdict.evidence_commit_sha != request.evidence_commit_sha
                or not verdict.target_version or not verdict.snapshot_digest):
            raise GatewayError(ErrorCode.BUILD_BLOCKED, 409)
        try:
            with self._connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                expires, receipt = self._build_receipt(
                    connection, identity, analysis_id, int(time.time()),
                )
                result = receipt["result"]
                expected = {
                    **{key: result.get(key) for key in (
                        "snapshot_id", "snapshot_sha256", "scan_generation", "plan_id",
                        "plan_digest", "resolution_digest",
                    )},
                    "device_id": identity.device_id, "analysis_id": analysis_id,
                    "request_id": request.request_id, "repository": request.repository,
                    "build_input_id": request.build_input_id, "build_input_digest": request.build_input_digest,
                    "official_index_digest": receipt.get("official_index_digest"),
                    "rules_digest": receipt.get("rules_digest"),
                }
                if (any(not isinstance(value, str) or not value or getattr(facts, key) != value
                        for key, value in expected.items())
                        or facts.snapshot_id != f"urn:sha256:{verdict.snapshot_digest}"
                        or facts.plan_digest != verdict.plan_digest):
                    raise GatewayError(ErrorCode.ANALYSIS_MISMATCH, 409)
                values = (analysis_id, identity.device_id, request.request_id, request.build_input_id,
                          request.build_input_digest, request.repository, request.evidence_commit_sha,
                          verdict.trusted_code_commit_sha, facts.workflow_id, verdict.snapshot_digest,
                          facts.plan_digest, verdict.target_version,
                          json.dumps(asdict(facts), sort_keys=True, separators=(",", ":")), expires)
                old = connection.execute(
                    "SELECT * FROM build_admissions WHERE device_id=? AND request_id=?",
                    (identity.device_id, request.request_id),
                ).fetchone()
                if old is not None:
                    if tuple(old)[1:] != values:
                        raise GatewayError(ErrorCode.IDEMPOTENCY_CONFLICT, 409)
                    return old["admission_id"]
                admission_id = secrets.token_hex(24)
                connection.execute(
                    "INSERT INTO build_admissions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (admission_id, *values),
                )
                return admission_id
        except sqlite3.Error as exc:
            raise self._storage_error(exc) from exc

    def admitted_build_verdict(self, device_id: str, request: BuildRequest) -> EvidenceVerdict:
        try:
            with self._connect() as connection:
                row = connection.execute(
                    "SELECT * FROM build_admissions WHERE device_id=? AND request_id=?",
                    (device_id, request.request_id),
                ).fetchone()
                if (row is None or row["expires_at"] <= int(time.time())
                        or any(row[key] != getattr(request, key) for key in (
                            "build_input_id", "build_input_digest", "repository", "evidence_commit_sha",
                        ))):
                    raise GatewayError(ErrorCode.DISPATCH_NOT_AUTHORIZED, 403)
                return EvidenceVerdict(True, **{field: row[field] for field in (
                    "trusted_code_commit_sha", "evidence_commit_sha", "target_version",
                    "snapshot_digest", "plan_digest",
                )})
        except sqlite3.Error as exc:
            raise self._storage_error(exc) from exc

    def grant_build_dispatch(self, admission_id: str, workflow_id: str, expires_at: int) -> str:
        try:
            with self._connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                now = int(time.time())
                admission = connection.execute(
                    "SELECT * FROM build_admissions WHERE admission_id=?", (admission_id,),
                ).fetchone()
                if (admission is None or admission["workflow_id"] != workflow_id
                        or type(expires_at) is not int or not now < expires_at <= admission["expires_at"]):
                    raise GatewayError(ErrorCode.DISPATCH_NOT_AUTHORIZED, 403)
                existing = connection.execute(
                    "SELECT * FROM build_dispatch_grants WHERE admission_id=?", (admission_id,),
                ).fetchone()
                if existing is not None:
                    if existing["revoked_at"] is not None or existing["expires_at"] != expires_at:
                        raise GatewayError(ErrorCode.DISPATCH_NOT_AUTHORIZED, 403)
                    return existing["grant_id"]
                grant_id = secrets.token_hex(24)
                connection.execute(
                    "INSERT INTO build_dispatch_grants VALUES (?, ?, ?, ?, ?, NULL)",
                    (grant_id, admission_id, workflow_id, now, expires_at),
                )
                return grant_id
        except sqlite3.Error as exc:
            raise self._storage_error(exc) from exc

    def revoke_build_dispatch(self, grant_id: str) -> None:
        try:
            with self._connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                connection.execute(
                    "UPDATE build_dispatch_grants SET revoked_at=? WHERE grant_id=? AND revoked_at IS NULL",
                    (int(time.time()), grant_id),
                )
        except sqlite3.Error as exc:
            raise self._storage_error(exc) from exc

    @staticmethod
    def _require_dispatch_grant(connection, task: TaskRecord, now: int, *, credential_id: str,
                                code: str, workflow: str, snapshot_digest: str,
                                plan_digest: str, target_version: str) -> str:
        row = connection.execute(
            """SELECT g.grant_id FROM build_dispatch_grants g
               JOIN build_admissions a USING (admission_id)
               WHERE a.device_id=? AND a.request_id=? AND a.build_input_id=?
                 AND a.build_input_digest=? AND a.repository=? AND a.evidence_commit_sha=?
                 AND a.trusted_code_commit_sha=? AND a.workflow_id=? AND g.workflow_id=?
                 AND a.snapshot_digest=? AND a.plan_digest=? AND a.target_version=?
                 AND a.expires_at>? AND g.issued_at<=? AND g.expires_at>? AND g.revoked_at IS NULL
                 AND EXISTS (SELECT 1 FROM device_credentials d WHERE d.device_id=a.device_id
                             AND d.credential_id=? AND d.revoked_at IS NULL AND d.expires_at>?)""",
            (task.device_id, task.request_id, task.build_input_id, task.build_input_digest,
             task.repository, task.evidence_commit_sha, code, workflow, workflow,
             snapshot_digest, plan_digest, target_version, now, now, now, credential_id, now),
        ).fetchone()
        if row is None:
            raise GatewayError(ErrorCode.DISPATCH_NOT_AUTHORIZED, 403)
        return row["grant_id"]

    def _require_intent_grant(self, connection, task: TaskRecord,
                              intent: sqlite3.Row, now: int, *,
                              expected_credential_id: str | None = None) -> None:
        linked = connection.execute(
            "SELECT grant_id, credential_id FROM dispatch_intent_grants WHERE intent_id=?",
            (intent["dispatch_intent_id"],),
        ).fetchone()
        if (linked is None or linked["credential_id"] is None
                or expected_credential_id is not None and linked["credential_id"] != expected_credential_id
                or any(intent[key] != getattr(task, key) for key in (
                    "device_id", "request_id", "build_input_digest", "evidence_commit_sha",
                )) or intent["expected_runtime_sha"] != task.evidence_commit_sha):
            raise GatewayError(ErrorCode.DISPATCH_NOT_AUTHORIZED, 403)
        grant = self._require_dispatch_grant(
            connection, task, now, credential_id=linked["credential_id"], code=intent["trusted_code_commit_sha"],
            workflow=intent["trusted_workflow_id"], snapshot_digest=intent["snapshot_digest"],
            plan_digest=intent["plan_digest"], target_version=intent["target_version"],
        )
        if linked["grant_id"] != grant:
            raise GatewayError(ErrorCode.DISPATCH_NOT_AUTHORIZED, 403)

    def issue_credential(self, device_id: str, *, ttl_seconds: int, now: int | None = None) -> str:
        if not device_id or len(device_id) > 128 or ttl_seconds <= 0:
            raise ValueError("invalid device credential parameters")
        timestamp = int(time.time() if now is None else now)
        credential_id = secrets.token_hex(16)
        secret = secrets.token_urlsafe(32)
        salt = secrets.token_bytes(16)
        token_hash = self._token_hash(secret, salt)
        try:
            with self._connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                connection.execute(
                    """INSERT INTO device_credentials
                       (credential_id, device_id, token_salt, token_hash, created_at, expires_at)
                       VALUES (?, ?, ?, ?, ?, ?)""",
                    (credential_id, device_id, salt, token_hash, timestamp, timestamp + ttl_seconds),
                )
                connection.commit()
        except sqlite3.Error as exc:
            raise self._storage_error(exc) from exc
        return f"{credential_id}.{secret}"

    def revoke_credential(self, credential_id: str, *, now: int | None = None) -> None:
        timestamp = int(time.time() if now is None else now)
        try:
            with self._connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                changed = connection.execute(
                    "UPDATE device_credentials SET revoked_at=? WHERE credential_id=? AND revoked_at IS NULL",
                    (timestamp, credential_id),
                ).rowcount
                if changed != 1:
                    connection.rollback()
                    raise GatewayError(ErrorCode.AUTH_INVALID, 401)
                connection.commit()
        except GatewayError:
            raise
        except sqlite3.Error as exc:
            raise self._storage_error(exc) from exc

    def revoke_device_credentials(self, device_id: str, *, now: int | None = None) -> int:
        timestamp = int(time.time() if now is None else now)
        try:
            with self._connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                changed = connection.execute(
                    """UPDATE device_credentials SET revoked_at=?
                       WHERE device_id=? AND revoked_at IS NULL""",
                    (timestamp, device_id),
                ).rowcount
                connection.commit()
                return changed
        except sqlite3.Error as exc:
            raise self._storage_error(exc) from exc

    def authenticate(self, token: str, *, now: int | None = None) -> DeviceIdentity:
        timestamp = int(time.time() if now is None else now)
        try:
            credential_id, secret = token.split(".", 1)
        except ValueError as exc:
            raise GatewayError(ErrorCode.AUTH_INVALID, 401) from exc
        if len(credential_id) != 32 or not secret or len(secret) > 128:
            raise GatewayError(ErrorCode.AUTH_INVALID, 401)
        try:
            with self._connect() as connection:
                row = connection.execute(
                    """SELECT credential_id, device_id, token_salt, token_hash, expires_at, revoked_at
                       FROM device_credentials WHERE credential_id=?""",
                    (credential_id,),
                ).fetchone()
        except sqlite3.Error as exc:
            raise self._storage_error(exc) from exc
        if row is None:
            # Equalize the expensive part of unknown and known credential checks.
            self._token_hash(secret, b"\0" * 16)
            raise GatewayError(ErrorCode.AUTH_INVALID, 401)
        actual = self._token_hash(secret, row["token_salt"])
        if not hmac.compare_digest(actual, row["token_hash"]) or row["revoked_at"] is not None:
            raise GatewayError(ErrorCode.AUTH_INVALID, 401)
        if timestamp >= row["expires_at"]:
            raise GatewayError(ErrorCode.AUTH_EXPIRED, 401)
        return DeviceIdentity(row["device_id"], row["credential_id"])

    def consume_rate_limit(
        self, device_id: str, endpoint: str, *, limit: int, window_seconds: int,
        now: int | None = None, deadline: float | None = None,
    ) -> None:
        timestamp = int(time.time() if now is None else now)
        window_start = timestamp - (timestamp % window_seconds)
        busy_ms = self.busy_timeout_ms
        try:
            with self._connect() as connection:
                if deadline is not None:
                    busy_ms = self._limit_analysis_lock_wait(connection, deadline)
                connection.execute("BEGIN IMMEDIATE")
                if deadline is not None and time.monotonic() >= deadline:
                    raise GatewayError(ErrorCode.ANALYSIS_UNAVAILABLE, 503)
                connection.execute(
                    """INSERT INTO rate_limits(device_id, endpoint, window_start, count)
                       VALUES (?, ?, ?, 1)
                       ON CONFLICT(device_id, endpoint, window_start)
                       DO UPDATE SET count=count+1""",
                    (device_id, endpoint, window_start),
                )
                count = connection.execute(
                    """SELECT count FROM rate_limits
                       WHERE device_id=? AND endpoint=? AND window_start=?""",
                    (device_id, endpoint, window_start),
                ).fetchone()["count"]
                connection.execute(
                    "DELETE FROM rate_limits WHERE window_start < ?", (window_start - window_seconds,)
                )
                if deadline is not None and time.monotonic() >= deadline:
                    raise GatewayError(ErrorCode.ANALYSIS_UNAVAILABLE, 503)
                if count > limit:
                    connection.rollback()
                    raise GatewayError(ErrorCode.RATE_LIMITED, 429)
                connection.commit()
        except GatewayError:
            raise
        except sqlite3.Error as exc:
            if deadline is not None:
                raise self._analysis_sqlite_error(exc, deadline, busy_ms) from exc
            raise self._storage_error(exc) from exc

    @staticmethod
    def _same_identity(task: TaskRecord, request: BuildRequest) -> bool:
        return (
            task.build_input_id,
            task.build_input_digest,
            task.repository,
            task.evidence_commit_sha,
        ) == (
            request.build_input_id,
            request.build_input_digest,
            request.repository,
            request.evidence_commit_sha,
        )

    def create_or_get_task(
        self,
        device_id: str,
        request: BuildRequest,
        *,
        ttl_seconds: int,
        task_quota: int,
        now: int | None = None,
    ) -> tuple[TaskRecord, bool]:
        timestamp = int(time.time() if now is None else now)
        try:
            with self._connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                row = connection.execute(
                    "SELECT * FROM build_tasks WHERE device_id=? AND request_id=?",
                    (device_id, request.request_id),
                ).fetchone()
                if row is not None:
                    task = TaskRecord.from_row(row)
                    if not self._same_identity(task, request):
                        connection.rollback()
                        raise GatewayError(ErrorCode.IDEMPOTENCY_CONFLICT, 409)
                    if timestamp >= task.expires_at:
                        connection.rollback()
                        raise GatewayError(ErrorCode.REQUEST_EXPIRED, 410)
                    connection.commit()
                    return task, False
                active = connection.execute(
                    "SELECT COUNT(*) AS count FROM build_tasks WHERE device_id=? AND expires_at>?",
                    (device_id, timestamp),
                ).fetchone()["count"]
                if active >= task_quota:
                    connection.rollback()
                    raise GatewayError(ErrorCode.RATE_LIMITED, 429, internal_detail="task quota exceeded")
                task_id = str(uuid.uuid4())
                expires_at = timestamp + ttl_seconds
                connection.execute(
                    """INSERT INTO build_tasks
                       (internal_task_id, device_id, request_id, build_input_id,
                        build_input_digest, repository, evidence_commit_sha, status,
                        created_at, updated_at, expires_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        task_id, device_id, request.request_id, request.build_input_id,
                        request.build_input_digest, request.repository, request.evidence_commit_sha,
                        TaskStatus.RECEIVED.value, timestamp, timestamp, expires_at,
                    ),
                )
                connection.execute(
                    """INSERT INTO task_transitions
                       (internal_task_id, from_status, to_status, changed_at)
                       VALUES (?, NULL, ?, ?)""",
                    (task_id, TaskStatus.RECEIVED.value, timestamp),
                )
                row = connection.execute(
                    "SELECT * FROM build_tasks WHERE internal_task_id=?", (task_id,)
                ).fetchone()
                connection.commit()
                return TaskRecord.from_row(row), True
        except GatewayError:
            raise
        except sqlite3.Error as exc:
            raise self._storage_error(exc) from exc

    def get_task(self, device_id: str, request_id: str, *, now: int | None = None) -> TaskRecord:
        timestamp = int(time.time() if now is None else now)
        try:
            with self._connect() as connection:
                row = connection.execute(
                    "SELECT * FROM build_tasks WHERE device_id=? AND request_id=?",
                    (device_id, request_id),
                ).fetchone()
        except sqlite3.Error as exc:
            raise self._storage_error(exc) from exc
        if row is None:
            raise GatewayError(ErrorCode.EVIDENCE_NOT_FOUND, 404)
        task = TaskRecord.from_row(row)
        if timestamp >= task.expires_at:
            raise GatewayError(ErrorCode.REQUEST_EXPIRED, 410)
        return task

    def get_task_for_recovery(self, internal_task_id: str) -> TaskRecord:
        """Read durable task state for startup audit without reviving expiry.

        This internal-only path deliberately does not make an expired task
        client-accessible. Recovery uses it to isolate the record and retain
        its dispatch/run identities without performing another dispatch.
        """
        try:
            with self._connect() as connection:
                row = connection.execute(
                    "SELECT * FROM build_tasks WHERE internal_task_id=?",
                    (internal_task_id,),
                ).fetchone()
            if row is None:
                raise sqlite3.DatabaseError("recovery task missing")
            return TaskRecord.from_row(row)
        except (sqlite3.Error, ValueError, TypeError) as exc:
            raise self._storage_error(exc) from exc

    def transition_task(
        self,
        internal_task_id: str,
        target: TaskStatus,
        *,
        failure_code: ErrorCode | None = None,
        failure_detail: str | None = None,
        allow_t14b: bool = False,
        now: int | None = None,
    ) -> TaskRecord:
        timestamp = int(time.time() if now is None else now)
        try:
            with self._connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                row = connection.execute(
                    "SELECT * FROM build_tasks WHERE internal_task_id=?", (internal_task_id,)
                ).fetchone()
                if row is None:
                    connection.rollback()
                    raise GatewayError(ErrorCode.INTERNAL_ERROR, 500, internal_detail="task missing")
                task = TaskRecord.from_row(row)
                transition_check = ensure_t14b_transition if allow_t14b else ensure_t14a_transition
                if not transition_check(task.status, target):
                    connection.commit()
                    return task
                changed = connection.execute(
                    """UPDATE build_tasks
                       SET status=?, updated_at=?, failure_code=?, failure_detail=?, version=version+1
                       WHERE internal_task_id=? AND version=?""",
                    (
                        target.value, timestamp, failure_code.value if failure_code else None,
                        failure_detail, internal_task_id, task.version,
                    ),
                ).rowcount
                if changed != 1:
                    connection.rollback()
                    raise GatewayError(ErrorCode.INTERNAL_ERROR, 500, internal_detail="state compare-and-swap failed")
                connection.execute(
                    """INSERT INTO task_transitions
                       (internal_task_id, from_status, to_status, changed_at, failure_code)
                       VALUES (?, ?, ?, ?, ?)""",
                    (
                        internal_task_id, task.status.value, target.value, timestamp,
                        failure_code.value if failure_code else None,
                    ),
                )
                row = connection.execute(
                    "SELECT * FROM build_tasks WHERE internal_task_id=?", (internal_task_id,)
                ).fetchone()
                connection.commit()
                return TaskRecord.from_row(row)
        except GatewayError:
            raise
        except sqlite3.Error as exc:
            raise self._storage_error(exc) from exc

    @staticmethod
    def _transition_in_transaction(
        connection: sqlite3.Connection, task: TaskRecord, target: TaskStatus,
        timestamp: int, *, failure_code: ErrorCode | None = None,
    ) -> None:
        if not ensure_t14b_transition(task.status, target):
            return
        changed = connection.execute(
            """UPDATE build_tasks SET status=?, updated_at=?, failure_code=?, version=version+1
               WHERE internal_task_id=? AND version=?""",
            (target.value, timestamp, failure_code.value if failure_code else None,
             task.internal_task_id, task.version),
        ).rowcount
        if changed != 1:
            raise sqlite3.DatabaseError("task transition compare-and-swap failed")
        connection.execute(
            """INSERT INTO task_transitions
               (internal_task_id, from_status, to_status, changed_at, failure_code)
               VALUES (?, ?, ?, ?, ?)""",
            (task.internal_task_id, task.status.value, target.value, timestamp,
             failure_code.value if failure_code else None),
        )

    def create_dispatch_intent(
        self, task: TaskRecord, *, credential_id: str, trusted_code_commit_sha: str,
        workflow_id: str, dispatch_ref: str, snapshot_digest: str,
        plan_digest: str, target_version: str, now: int | None = None,
    ) -> tuple[DispatchIntent, bool]:
        if not credential_id:
            raise GatewayError(ErrorCode.DISPATCH_NOT_AUTHORIZED, 403)
        external_task_id = self.external_task_id(task.internal_task_id)
        try:
            with self._connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                # Production time is sampled only after the SQLite write lock
                # is held. An explicit `now` is a fixed deterministic test time.
                timestamp = int(time.time() if now is None else now)
                current_row = connection.execute(
                    "SELECT * FROM build_tasks WHERE internal_task_id=?", (task.internal_task_id,)
                ).fetchone()
                if current_row is None:
                    connection.rollback()
                    raise GatewayError(ErrorCode.INTERNAL_ERROR, 500)
                current = TaskRecord.from_row(current_row)
                if any(getattr(current, key) != getattr(task, key) for key in (
                    "device_id", "request_id", "build_input_id", "build_input_digest",
                    "repository", "evidence_commit_sha",
                )):
                    raise GatewayError(ErrorCode.IDEMPOTENCY_CONFLICT, 409)
                if timestamp >= current.expires_at:
                    connection.rollback()
                    raise GatewayError(ErrorCode.REQUEST_EXPIRED, 410)
                row = connection.execute(
                    "SELECT * FROM dispatch_intents WHERE internal_task_id=?",
                    (task.internal_task_id,),
                ).fetchone()
                if row is not None:
                    intent = DispatchIntent.from_row(row)
                    expected = (external_task_id, task.build_input_digest, task.evidence_commit_sha,
                                trusted_code_commit_sha, workflow_id, dispatch_ref,
                                snapshot_digest, plan_digest, target_version)
                    actual = (intent.external_task_id, intent.build_input_digest,
                              intent.evidence_commit_sha,
                              intent.trusted_code_commit_sha, intent.trusted_workflow_id,
                              intent.dispatch_ref, intent.snapshot_digest, intent.plan_digest,
                              intent.target_version)
                    if actual != expected:
                        connection.rollback()
                        raise GatewayError(ErrorCode.IDEMPOTENCY_CONFLICT, 409)
                    if intent.dispatch_state == "PENDING":
                        self._require_intent_grant(
                            connection, current, row, timestamp, expected_credential_id=credential_id,
                        )
                    connection.commit()
                    return intent, False
                if current.status != TaskStatus.VALIDATED:
                    connection.rollback()
                    raise GatewayError(ErrorCode.BUILD_BLOCKED, 409)
                grant = self._require_dispatch_grant(
                    connection, current, timestamp, credential_id=credential_id, code=trusted_code_commit_sha,
                    workflow=workflow_id, snapshot_digest=snapshot_digest,
                    plan_digest=plan_digest, target_version=target_version,
                )
                intent_id = str(uuid.uuid4())
                connection.execute(
                    """INSERT INTO dispatch_intents
                       (dispatch_intent_id, internal_task_id, device_id, request_id,
                        external_task_id, build_input_digest, evidence_commit_sha,
                        trusted_code_commit_sha,
                        trusted_workflow_id, dispatch_ref, expected_runtime_sha,
                        snapshot_digest, plan_digest, target_version, dispatch_state)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING')""",
                    (intent_id, current.internal_task_id, current.device_id, current.request_id,
                     external_task_id, current.build_input_digest, current.evidence_commit_sha,
                     trusted_code_commit_sha, workflow_id, dispatch_ref,
                     current.evidence_commit_sha, snapshot_digest, plan_digest,
                     target_version),
                )
                connection.execute(
                    "INSERT INTO dispatch_intent_grants (intent_id, grant_id, credential_id) VALUES (?, ?, ?)",
                    (intent_id, grant, credential_id),
                )
                self._transition_in_transaction(
                    connection, current, TaskStatus.DISPATCH_PENDING, timestamp
                )
                row = connection.execute(
                    "SELECT * FROM dispatch_intents WHERE dispatch_intent_id=?", (intent_id,)
                ).fetchone()
                connection.commit()
                return DispatchIntent.from_row(row), True
        except GatewayError:
            raise
        except sqlite3.Error as exc:
            raise self._storage_error(exc) from exc

    def get_dispatch_intent(self, internal_task_id: str) -> DispatchIntent | None:
        try:
            with self._connect() as connection:
                row = connection.execute(
                    "SELECT * FROM dispatch_intents WHERE internal_task_id=?", (internal_task_id,)
                ).fetchone()
                return DispatchIntent.from_row(row) if row else None
        except sqlite3.Error as exc:
            raise self._storage_error(exc) from exc

    def list_recoverable_intents(self) -> list[DispatchIntent]:
        """Return external-work states without changing or retrying them."""
        try:
            with self._connect() as connection:
                rows = connection.execute(
                    """SELECT dispatch_intents.* FROM dispatch_intents
                       JOIN build_tasks USING (internal_task_id)
                       WHERE build_tasks.status IN
                           ('DISPATCH_PENDING', 'DISPATCHING', 'DISPATCH_UNKNOWN',
                            'QUEUED', 'RUNNING', 'VERIFYING_ARTIFACT')
                       ORDER BY dispatch_requested_at, dispatch_intent_id"""
                ).fetchall()
                return [DispatchIntent.from_row(row) for row in rows]
        except sqlite3.Error as exc:
            raise self._storage_error(exc) from exc

    def claim_dispatch(self, intent_id: str, *, now: int | None = None) -> DispatchIntent | None:
        try:
            with self._connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                timestamp = int(time.time() if now is None else now)
                row = connection.execute(
                    "SELECT * FROM dispatch_intents WHERE dispatch_intent_id=?", (intent_id,)
                ).fetchone()
                if row is None or row["dispatch_state"] != "PENDING":
                    connection.commit()
                    return None
                task = TaskRecord.from_row(connection.execute(
                    "SELECT * FROM build_tasks WHERE internal_task_id=?", (row["internal_task_id"],)
                ).fetchone())
                if timestamp >= task.expires_at:
                    connection.rollback()
                    raise GatewayError(ErrorCode.REQUEST_EXPIRED, 410)
                self._require_intent_grant(connection, task, row, timestamp)
                connection.execute(
                    """UPDATE dispatch_intents SET dispatch_state='DISPATCHING',
                       dispatch_requested_at=?, version=version+1
                       WHERE dispatch_intent_id=? AND dispatch_state='PENDING'""",
                    (timestamp, intent_id),
                )
                self._transition_in_transaction(connection, task, TaskStatus.DISPATCHING, timestamp)
                result = connection.execute(
                    "SELECT * FROM dispatch_intents WHERE dispatch_intent_id=?", (intent_id,)
                ).fetchone()
                connection.commit()
                return DispatchIntent.from_row(result)
        except sqlite3.Error as exc:
            raise self._storage_error(exc) from exc

    def authorize_dispatch_attempt(
        self, intent_id: str, *, now: int | None = None,
    ) -> DispatchIntent:
        """Consume the independently approved attempt immediately before dispatch."""
        failure = None
        try:
            with self._connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                timestamp = int(time.time() if now is None else now)
                row = connection.execute(
                    "SELECT * FROM dispatch_intents WHERE dispatch_intent_id=?", (intent_id,)
                ).fetchone()
                if row is None or row["dispatch_state"] != "DISPATCHING":
                    connection.rollback()
                    raise GatewayError(ErrorCode.DISPATCH_UNKNOWN, 409)
                attempted = connection.execute(
                    "SELECT attempted_at FROM dispatch_intent_grants WHERE intent_id=?", (intent_id,),
                ).fetchone()
                if attempted is not None and attempted["attempted_at"] is not None:
                    raise GatewayError(ErrorCode.DISPATCH_UNKNOWN, 409)
                task = TaskRecord.from_row(connection.execute(
                    "SELECT * FROM build_tasks WHERE internal_task_id=?",
                    (row["internal_task_id"],),
                ).fetchone())
                if timestamp >= task.expires_at:
                    failure = GatewayError(ErrorCode.REQUEST_EXPIRED, 410)
                else:
                    try:
                        self._require_intent_grant(connection, task, row, timestamp)
                    except GatewayError as exc:
                        failure = exc
                if failure is not None:
                    connection.execute(
                        """UPDATE dispatch_intents
                           SET dispatch_state='FAILED', failure_code=?, version=version+1
                           WHERE dispatch_intent_id=? AND dispatch_state='DISPATCHING'""",
                        (failure.code.value, intent_id),
                    )
                    self._transition_in_transaction(
                        connection, task, TaskStatus.FAILED, timestamp,
                        failure_code=failure.code,
                    )
                else:
                    connection.execute(
                        "UPDATE dispatch_intent_grants SET attempted_at=? WHERE intent_id=?",
                        (timestamp, intent_id),
                    )
                result = connection.execute(
                    "SELECT * FROM dispatch_intents WHERE dispatch_intent_id=?", (intent_id,)
                ).fetchone()
                connection.commit()
            if failure is not None:
                raise failure
            return DispatchIntent.from_row(result)
        except GatewayError:
            raise
        except sqlite3.Error as exc:
            raise self._storage_error(exc) from exc

    def mark_dispatch_unknown(
        self, intent_id: str, *, failure_code: ErrorCode = ErrorCode.DISPATCH_UNKNOWN,
        now: int | None = None,
    ) -> DispatchIntent:
        timestamp = int(time.time() if now is None else now)
        return self._update_intent_and_task(
            intent_id, "UNKNOWN", TaskStatus.DISPATCH_UNKNOWN, timestamp,
            failure_code=failure_code,
        )

    def bind_dispatch_run(
        self, intent_id: str, run_id: int, run_attempt: int, *, now: int | None = None,
    ) -> DispatchIntent:
        if run_id <= 0 or run_attempt <= 0:
            raise GatewayError(ErrorCode.RUN_IDENTITY_MISMATCH, 409)
        timestamp = int(time.time() if now is None else now)
        return self._update_intent_and_task(
            intent_id, "BOUND", TaskStatus.QUEUED, timestamp,
            run_id=run_id, run_attempt=run_attempt,
        )

    def record_reconciliation(
        self, intent_id: str, *, increment_retry: bool = False,
        now: int | None = None,
    ) -> None:
        timestamp = int(time.time() if now is None else now)
        try:
            with self._connect() as connection:
                changed = connection.execute(
                    """UPDATE dispatch_intents
                       SET last_reconciled_at=?,
                           retry_count=retry_count+?,
                           version=version+1
                       WHERE dispatch_intent_id=?""",
                    (timestamp, 1 if increment_retry else 0, intent_id),
                ).rowcount
                if changed != 1:
                    raise sqlite3.DatabaseError("dispatch intent missing")
        except sqlite3.Error as exc:
            raise self._storage_error(exc) from exc

    def _update_intent_and_task(
        self, intent_id: str, intent_state: str, task_state: TaskStatus, timestamp: int,
        *, failure_code: ErrorCode | None = None, run_id: int | None = None,
        run_attempt: int | None = None,
    ) -> DispatchIntent:
        try:
            with self._connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                row = connection.execute(
                    "SELECT * FROM dispatch_intents WHERE dispatch_intent_id=?", (intent_id,)
                ).fetchone()
                if row is None:
                    connection.rollback()
                    raise GatewayError(ErrorCode.INTERNAL_ERROR, 500)
                task = TaskRecord.from_row(connection.execute(
                    "SELECT * FROM build_tasks WHERE internal_task_id=?", (row["internal_task_id"],)
                ).fetchone())
                connection.execute(
                    """UPDATE dispatch_intents SET dispatch_state=?, github_run_id=?,
                       github_run_attempt=?, last_reconciled_at=?, failure_code=?, version=version+1
                       WHERE dispatch_intent_id=?""",
                    (intent_state, run_id, run_attempt, timestamp,
                     failure_code.value if failure_code else None, intent_id),
                )
                self._transition_in_transaction(
                    connection, task, task_state, timestamp, failure_code=failure_code
                )
                if run_id is not None:
                    connection.execute(
                        """UPDATE build_tasks SET github_run_id=?, github_run_attempt=?
                           WHERE internal_task_id=?""",
                        (run_id, run_attempt, task.internal_task_id),
                    )
                result = connection.execute(
                    "SELECT * FROM dispatch_intents WHERE dispatch_intent_id=?", (intent_id,)
                ).fetchone()
                connection.commit()
                return DispatchIntent.from_row(result)
        except GatewayError:
            raise
        except sqlite3.Error as exc:
            raise self._storage_error(exc) from exc

    def store_verified_artifact(
        self, task: TaskRecord, metadata_json: str, *, now: int | None = None,
    ) -> TaskRecord:
        timestamp = int(time.time() if now is None else now)
        try:
            with self._connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                current = TaskRecord.from_row(connection.execute(
                    "SELECT * FROM build_tasks WHERE internal_task_id=?", (task.internal_task_id,)
                ).fetchone())
                if current.status != TaskStatus.VERIFYING_ARTIFACT:
                    connection.rollback()
                    raise GatewayError(ErrorCode.ARTIFACT_UNVERIFIED, 409)
                connection.execute(
                    """INSERT INTO verified_artifacts(internal_task_id, metadata_json, verified_at)
                       VALUES (?, ?, ?) ON CONFLICT(internal_task_id) DO NOTHING""",
                    (current.internal_task_id, metadata_json, timestamp),
                )
                self._transition_in_transaction(connection, current, TaskStatus.SUCCEEDED, timestamp)
                row = connection.execute(
                    "SELECT * FROM build_tasks WHERE internal_task_id=?", (current.internal_task_id,)
                ).fetchone()
                connection.commit()
                return TaskRecord.from_row(row)
        except GatewayError:
            raise
        except sqlite3.Error as exc:
            raise self._storage_error(exc) from exc

    def get_verified_artifact(self, internal_task_id: str) -> str | None:
        try:
            with self._connect() as connection:
                row = connection.execute(
                    "SELECT metadata_json FROM verified_artifacts WHERE internal_task_id=?",
                    (internal_task_id,),
                ).fetchone()
                return str(row["metadata_json"]) if row else None
        except sqlite3.Error as exc:
            raise self._storage_error(exc) from exc

    def recover_incomplete_tasks(self, *, now: int | None = None) -> int:
        """Fail closed after a restart; T14-B will add external reconciliation."""
        timestamp = int(time.time() if now is None else now)
        recovered = 0
        try:
            with self._connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                rows = connection.execute(
                    "SELECT internal_task_id, status FROM build_tasks WHERE status IN (?, ?)",
                    (TaskStatus.RECEIVED.value, TaskStatus.VALIDATING.value),
                ).fetchall()
                for row in rows:
                    connection.execute(
                        """UPDATE build_tasks SET status=?, updated_at=?, failure_code=?,
                           failure_detail=?, version=version+1 WHERE internal_task_id=?""",
                        (
                            TaskStatus.FAILED.value, timestamp, ErrorCode.INTERNAL_ERROR.value,
                            "gateway restarted before evidence validation completed", row["internal_task_id"],
                        ),
                    )
                    connection.execute(
                        """INSERT INTO task_transitions
                           (internal_task_id, from_status, to_status, changed_at, failure_code)
                           VALUES (?, ?, ?, ?, ?)""",
                        (
                            row["internal_task_id"], row["status"], TaskStatus.FAILED.value,
                            timestamp, ErrorCode.INTERNAL_ERROR.value,
                        ),
                    )
                    recovered += 1
                connection.commit()
        except sqlite3.Error as exc:
            raise self._storage_error(exc) from exc
        return recovered

    def task_count(self, device_id: str | None = None) -> int:
        try:
            with self._connect() as connection:
                if device_id is None:
                    return int(connection.execute("SELECT COUNT(*) FROM build_tasks").fetchone()[0])
                return int(
                    connection.execute(
                        "SELECT COUNT(*) FROM build_tasks WHERE device_id=?", (device_id,)
                    ).fetchone()[0]
                )
        except sqlite3.Error as exc:
            raise self._storage_error(exc) from exc

    def transition_count(self, internal_task_id: str) -> int:
        try:
            with self._connect() as connection:
                return int(
                    connection.execute(
                        "SELECT COUNT(*) FROM task_transitions WHERE internal_task_id=?",
                        (internal_task_id,),
                    ).fetchone()[0]
                )
        except sqlite3.Error as exc:
            raise self._storage_error(exc) from exc
