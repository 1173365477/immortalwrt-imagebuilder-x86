from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from dataclasses import replace
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from gateway.app import GatewaySettings, create_app
from gateway.build_admission import BuildAdmissionService
from gateway.database import GatewayStore
from gateway.errors import ErrorCode, GatewayError
from gateway.evidence import AdmissionEvidence, CommitBoundT13Verifier
from gateway.models import BuildRequest
from gateway.resolver import EvidenceResolver, LocalRepositoryFetcher
from gateway.state import TaskStatus
from scripts.migration_plan import generate_plan
from test_build_evidence import canonical_digest, frozen_request, rewrite_input, sha256_file, write_json
from test_gateway_analysis import KEY as COLLECTOR_KEY, frozen_catalog, publish, record as collector_record
from test_gateway_t14b import (
    CODE, EVIDENCE, REPOSITORY, WORKFLOW, LockWaitClock, TrustedVerifier,
    dispatch_fixture, fixture_credential_id,
    record_mock_receipt, request, run_after_sqlite_write_lock_wait, seed_mock_admission, service,
)

ROOT = Path(__file__).resolve().parents[1]


def app_client(store, worker):
    # An admitted build uses the prior real or fixture T13 verification. The public
    # request is never allowed to select another verifier or an arbitrary checkout.
    return TestClient(create_app(GatewaySettings(
        database_path=store.path, dispatch_enabled=True,
    ), t14b_service=worker), base_url="https://gateway.test")


def header(token):
    return {"Authorization": f"Bearer {token}"}


def create_validated(store, device_id="router-a", candidate=None):
    task, _ = store.create_or_get_task(device_id, candidate or request(), ttl_seconds=3600,
                                      task_quota=100)
    store.transition_task(task.internal_task_id, TaskStatus.VALIDATING)
    return store.transition_task(task.internal_task_id, TaskStatus.VALIDATED)


def intent_for(store, task, *, credential_id=None):
    return store.create_dispatch_intent(
        task, credential_id=credential_id or fixture_credential_id(store, task),
        trusted_code_commit_sha=CODE, workflow_id=WORKFLOW,
        dispatch_ref=f"evidence/{store.external_task_id(task.internal_task_id)}",
        snapshot_digest="1" * 64, plan_digest="2" * 64, target_version="25.12.2",
    )[0]


def test_legacy_and_unapproved_build_paths_cannot_dispatch(tmp_path):
    store, _, github, worker = service(tmp_path)
    token = store.issue_credential("router-a", ttl_seconds=1800)
    task = create_validated(store)
    with app_client(store, worker) as client:
        rejected = client.post("/builds", json=request().model_dump(), headers=header(token))
        assert rejected.status_code == 403
        assert rejected.json()["error"]["code"] == "DISPATCH_NOT_AUTHORIZED"
        assert client.get("/builds/request-001", headers=header(token)).json()["dispatch_allowed"] is False
        with pytest.raises(GatewayError) as direct:
            dispatch_fixture(worker, task, TrustedVerifier().verify(request()))
        assert direct.value.code == ErrorCode.DISPATCH_NOT_AUTHORIZED
        admission_id, _ = seed_mock_admission(store, "router-a", request(), token=token, grant=False)
        assert client.post("/builds", json=request().model_dump(), headers=header(token)).status_code == 403
        assert store.get_dispatch_intent(task.internal_task_id) is None
        assert github.dispatch_calls == 0
        store.grant_build_dispatch(admission_id, WORKFLOW, int(time.time()) + 900)
        accepted = client.post("/builds", json=request().model_dump(), headers=header(token))
        assert accepted.status_code == 200
        assert accepted.json()["status"] == "QUEUED"
        assert accepted.json()["flash_ready"] is False
        assert client.post("/builds", json=request().model_dump(), headers=header(token)).status_code == 200
    assert github.dispatch_calls == 1


@pytest.mark.parametrize("field", [
    "device_id", "analysis_id", "snapshot_id", "snapshot_sha256", "scan_generation", "plan_id",
    "plan_digest", "resolution_digest", "official_index_digest", "rules_digest",
    "evidence_commit_sha", "trusted_code_commit_sha", "workflow_id",
    "repository", "request_id", "build_input_id", "build_input_digest",
])
def test_trusted_adapter_evidence_still_has_to_match_receipt_and_request(tmp_path, field):
    store, _, github, _ = service(tmp_path)
    token = store.issue_credential("router-a", ttl_seconds=1800)
    identity = store.authenticate(token)
    fields = {
        "snapshot_id": "urn:sha256:" + "1" * 64, "snapshot_sha256": "6" * 64,
        "scan_generation": "1" * 64 + "-123-1", "plan_id": "urn:sha256:" + "2" * 64,
        "plan_digest": "2" * 64, "resolution_digest": "3" * 64,
        "official_index_digest": "4" * 64, "rules_digest": "5" * 64,
    }
    analysis_id = record_mock_receipt(store, identity, fields, int(time.time()) + 900)
    facts = AdmissionEvidence(
        device_id=identity.device_id, analysis_id=analysis_id, workflow_id=WORKFLOW,
        request_id=request().request_id, repository=request().repository,
        build_input_id=request().build_input_id, build_input_digest=request().build_input_digest, **fields,
    )
    verdict = TrustedVerifier().verify(request())
    if field in ("evidence_commit_sha", "trusted_code_commit_sha"):
        verdict = replace(verdict, **{field: "e" * 40})
    else:
        facts = replace(facts, **{field: "different"})
    verdict = replace(verdict, admission=facts)

    class Verifier:
        def verify_admission(self, candidate, approved):
            return verdict

    gate = BuildAdmissionService(store, Verifier(), repository=REPOSITORY,
                                 approved_code_shas=frozenset({CODE}))
    with pytest.raises(GatewayError) as rejected:
        gate.admit(identity, analysis_id, request(), code_sha=CODE)
    assert rejected.value.code in {ErrorCode.ANALYSIS_MISMATCH, ErrorCode.BUILD_BLOCKED}
    with store._connect() as db:
        assert db.execute("SELECT count(*) FROM build_admissions").fetchone()[0] == 0
    assert github.dispatch_calls == 0


def test_unknown_code_and_foreign_or_expired_receipts_do_not_run_verifier(tmp_path):
    store, _, _, _ = service(tmp_path)
    alice = store.authenticate(store.issue_credential("router-a", ttl_seconds=1800))
    bob = store.authenticate(store.issue_credential("router-b", ttl_seconds=1800))
    seeded = seed_mock_admission(store, "router-a", request(), grant=False)[0]
    with store._connect() as db:
        analysis_id = db.execute(
            "SELECT analysis_id FROM build_admissions WHERE admission_id=?", (seeded,)
        ).fetchone()[0]

    class NeverExecuted:
        def verify_admission(self, candidate, approved):
            pytest.fail("unapproved evidence reached the verifier")

    gate = BuildAdmissionService(store, NeverExecuted(), repository=REPOSITORY,
                                 approved_code_shas=frozenset({CODE}))
    for identity, code, expected in (
        (alice, "e" * 40, ErrorCode.EVIDENCE_UNVERIFIED),
        (bob, CODE, ErrorCode.ANALYSIS_NOT_FOUND),
    ):
        with pytest.raises(GatewayError) as rejected:
            gate.admit(identity, analysis_id, request(), code_sha=code)
        assert rejected.value.code == expected
    with store._connect() as db:
        db.execute("UPDATE analysis_receipts SET expires_at=1 WHERE analysis_id=?", (analysis_id,))
    with pytest.raises(GatewayError) as rejected:
        gate.admit(alice, analysis_id, request(), code_sha=CODE)
    assert rejected.value.code == ErrorCode.ANALYSIS_EXPIRED


@pytest.mark.parametrize("defect", ["revoked", "expired", "legacy", "device_revoked"])
def test_startup_recovery_rechecks_approval_for_pending_intent(tmp_path, defect):
    store, _, github, worker = service(tmp_path)
    _, grant = seed_mock_admission(store, "router-a", request())
    task = create_validated(store)
    intent = intent_for(store, task)
    if defect == "revoked":
        store.revoke_build_dispatch(grant)
    elif defect == "device_revoked":
        store.revoke_device_credentials("router-a")
    else:
        with store._connect() as db:
            if defect == "legacy":
                db.execute("DELETE FROM dispatch_intent_grants WHERE intent_id=?", (intent.dispatch_intent_id,))
            else:
                db.execute("UPDATE build_dispatch_grants SET expires_at=1 WHERE grant_id=?", (grant,))
    restarted_store = GatewayStore(store.path)
    restarted_store.initialize()
    worker.store = restarted_store
    assert worker.recover_startup()["deferred"] == 1
    assert restarted_store.get_dispatch_intent(task.internal_task_id).dispatch_state == "PENDING"
    assert github.dispatch_calls == 0


@pytest.mark.parametrize("phase", ["create", "final"])
def test_grant_expires_during_real_sqlite_lock_wait(tmp_path, monkeypatch, phase):
    store, _, github, worker = service(tmp_path)
    _, grant = seed_mock_admission(store, "router-a", request())
    task = create_validated(store)
    if phase == "final":
        intent = intent_for(store, task)
        claimed = store.claim_dispatch(intent.dispatch_intent_id)
        operation = lambda: worker._dispatch_claimed(task, claimed)
    else:
        operation = lambda: intent_for(store, task)
    with store._connect() as db:
        db.execute("UPDATE build_dispatch_grants SET issued_at=90, expires_at=101 WHERE grant_id=?", (grant,))
    clock = LockWaitClock(100)
    pool, future = run_after_sqlite_write_lock_wait(store, monkeypatch, clock, operation)
    try:
        if phase == "create":
            with pytest.raises(GatewayError) as denied:
                future.result(timeout=2)
            assert denied.value.code == ErrorCode.DISPATCH_NOT_AUTHORIZED
            assert store.get_dispatch_intent(task.internal_task_id) is None
        else:
            result = future.result(timeout=2)
            assert result.status == TaskStatus.FAILED
            assert result.failure_code == ErrorCode.DISPATCH_NOT_AUTHORIZED
    finally:
        pool.shutdown()
    assert clock.calls[-1:] == [101]
    assert github.dispatch_calls == 0


def test_revocation_during_ref_resolution_is_checked_before_mock_dispatch(tmp_path):
    store, _, github, worker = service(tmp_path)
    _, grant = seed_mock_admission(store, "router-a", request())
    task = create_validated(store)
    original = github.resolve_ref

    def revoke(*args):
        store.revoke_build_dispatch(grant)
        return original(*args)

    github.resolve_ref = revoke
    outcome = dispatch_fixture(worker, task, TrustedVerifier().verify(request()))
    assert outcome.status == TaskStatus.FAILED
    assert outcome.failure_code == ErrorCode.DISPATCH_NOT_AUTHORIZED
    assert github.dispatch_calls == 0


def invalidate_credential(store, credential_id, reason):
    if reason == "revoked":
        store.revoke_credential(credential_id)
    else:
        with store._connect() as db:
            db.execute("UPDATE device_credentials SET expires_at=1 WHERE credential_id=?", (credential_id,))


@pytest.mark.parametrize("reason", ["revoked", "expired"])
@pytest.mark.parametrize("backup", [False, True])
def test_dispatch_checks_the_http_credential_after_ref_resolution(tmp_path, reason, backup):
    store, _, github, worker = service(tmp_path)
    token = store.issue_credential("router-a", ttl_seconds=1800)
    identity = store.authenticate(token)
    backup_token = store.issue_credential("router-a", ttl_seconds=1800) if backup else None
    seed_mock_admission(store, identity.device_id, request(), token=token)
    resolve_ref = github.resolve_ref

    def invalidate_then_resolve(*args):
        invalidate_credential(store, identity.credential_id, reason)
        return resolve_ref(*args)

    github.resolve_ref = invalidate_then_resolve
    with app_client(store, worker) as client:
        response = client.post("/builds", json=request().model_dump(), headers=header(token))
        assert response.status_code == 201
        assert response.json()["status"] == "FAILED"
        assert response.json()["failure_code"] == "DISPATCH_NOT_AUTHORIZED"
        assert response.json()["dispatch_allowed"] is response.json()["flash_ready"] is False
        assert identity.credential_id not in response.text
        assert client.get("/builds/request-001", headers=header(token)).status_code == 401
        if backup_token is not None:
            retry = client.post("/builds", json=request().model_dump(), headers=header(backup_token))
            assert retry.status_code == 200
            assert retry.json()["internal_task_id"] == response.json()["internal_task_id"]
            assert retry.json()["status"] == "FAILED"
    assert github.dispatch_calls == 0
    with store._connect() as db:
        binding = db.execute("SELECT credential_id, attempted_at FROM dispatch_intent_grants").fetchone()
        assert tuple(binding) == (identity.credential_id, None)


def test_credential_revoked_after_authentication_cannot_create_intent(tmp_path, monkeypatch):
    store, _, github, worker = service(tmp_path)
    token = store.issue_credential("router-a", ttl_seconds=1800)
    identity = store.authenticate(token)
    store.issue_credential("router-a", ttl_seconds=1800)
    seed_mock_admission(store, identity.device_id, request(), token=token)
    dispatch = worker.dispatch

    def dispatch_after_revocation(task, verdict, credential_id):
        assert credential_id == identity.credential_id
        store.revoke_credential(credential_id)
        return dispatch(task, verdict, credential_id)

    monkeypatch.setattr(worker, "dispatch", dispatch_after_revocation)
    with app_client(store, worker) as client:
        response = client.post("/builds", json=request().model_dump(), headers=header(token))
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "DISPATCH_NOT_AUTHORIZED"
    task = store.get_task(identity.device_id, request().request_id)
    assert store.get_dispatch_intent(task.internal_task_id) is None
    assert github.dispatch_calls == 0


@pytest.mark.parametrize("reason", ["revoked", "expired", "legacy_unbound"])
def test_startup_never_substitutes_another_device_credential(tmp_path, reason):
    store, _, github, worker = service(tmp_path)
    token = store.issue_credential("router-a", ttl_seconds=1800)
    identity = store.authenticate(token)
    backup = store.issue_credential(identity.device_id, ttl_seconds=1800)
    _, grant = seed_mock_admission(store, identity.device_id, request(), token=token)
    task = create_validated(store, identity.device_id)
    intent = intent_for(store, task, credential_id=identity.credential_id)
    if reason == "legacy_unbound":
        with store._connect() as db:
            db.execute("ALTER TABLE dispatch_intent_grants DROP COLUMN credential_id")
            db.execute("UPDATE gateway_meta SET value='3' WHERE key='schema_version'")
    else:
        invalidate_credential(store, identity.credential_id, reason)

    restarted = GatewayStore(store.path)
    restarted.initialize()
    worker.store = restarted
    backup_identity = restarted.authenticate(backup)
    assert worker.recover_startup()["deferred"] == 1
    assert restarted.get_dispatch_intent(task.internal_task_id) == intent
    with pytest.raises(GatewayError, match="DISPATCH_NOT_AUTHORIZED"):
        intent_for(restarted, task, credential_id=backup_identity.credential_id)
    with restarted._connect() as db:
        binding = db.execute("SELECT grant_id, credential_id, attempted_at FROM dispatch_intent_grants").fetchone()
        assert tuple(binding) == (grant, None if reason == "legacy_unbound" else identity.credential_id, None)
    assert github.dispatch_calls == 0


def test_real_t13_local_commits_then_distinct_mock_dispatch_grant(tmp_path, monkeypatch):
    path, build_input = frozen_request(tmp_path)
    repo = path.parents[3]
    for filename in ("verify-build-input.py", "build_evidence.py", "migration_plan.py"):
        (repo / "scripts").mkdir(exist_ok=True)
        shutil.copy2(ROOT / "scripts" / filename, repo / "scripts" / filename)
    shutil.copy2(ROOT / "config/package-rules.yml", repo / "config")
    repo_git = lambda *args: subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()
    repo_git("init", "-q")
    repo_git("config", "user.email", "test@example.invalid")
    repo_git("config", "user.name", "Device Evidence Fixture")
    repo_git("add", "config", "schemas", "scripts")
    repo_git("commit", "-qm", "approved fixture code")
    code = repo_git("rev-parse", "HEAD")

    store, _, github, worker = service(tmp_path)
    token = store.issue_credential("router-a", ttl_seconds=1800)
    identity = store.authenticate(token)
    catalog = frozen_catalog()
    caps, index = catalog["capabilities"], catalog["packages"]
    publish(tmp_path / "target-catalog.json", catalog)
    snapshot_path = repo / build_input["snapshot"]["path"]
    raw = snapshot_path.read_bytes()
    snapshot_ref = store.admit_snapshot(raw, collector_record(raw, device="router-a"),
                                        COLLECTOR_KEY, ttl=1800)
    with app_client(store, worker) as client:
        response = client.post("/analysis", headers=header(token), json={
            "snapshot_ref": snapshot_ref, "target_ref": catalog["target_ref"],
        })
    assert response.status_code == 200 and response.json()["status"] == "eligible"
    receipt = response.json()
    analysis_id = receipt["analysis_id"]
    expires = receipt["expires_at"]

    plan = generate_plan(
        json.loads(raw), caps, index, yaml.safe_load((repo / "config/thirdparty.yml").read_bytes()),
        package_rules=yaml.safe_load((repo / "config/package-rules.yml").read_bytes()),
        strict_mode=True,
    )
    assert plan["plan_id"] == receipt["plan_id"] and plan["digest"] == receipt["plan_digest"]
    plan_path = repo / build_input["migration_plan"]["path"]
    write_json(plan_path, plan)
    build_input["migration_plan"].update(
        plan_id=plan["plan_id"], plan_digest=plan["digest"], file_sha256=sha256_file(plan_path),
    )
    release = build_input["release"]
    caps_path = repo / release["capabilities_path"]
    index_path = repo / release["official_index_path"]
    write_json(caps_path, caps)
    write_json(index_path, index)
    release.update({key: caps[key] for key in (
        "resolution_digest", "official_index_digest", "profiles_sha256", "package_index_sources",
        "imagebuilder_filename", "imagebuilder_url", "imagebuilder_sha256",
    )})
    release.update(capabilities_file_sha256=sha256_file(caps_path),
                   official_index_file_sha256=sha256_file(index_path))
    build_input["target"]["expected_image_name"] = caps["expected_image_name"]
    write_json(path.with_name("admission-v1.json"), {
        "device_id": identity.device_id, "analysis_id": analysis_id,
        "scan_generation": receipt["scan_generation"],
    })
    build_input["build"]["git_commit_sha"] = code
    build_input["build"]["config_digest"] = canonical_digest(build_input["build"], ("config_digest",))
    rewrite_input(path, build_input)
    repo_git("add", "evidence")
    repo_git("commit", "-qm", "synthetic snapshot evidence")
    evidence = repo_git("rev-parse", "HEAD")
    candidate = BuildRequest(request_id="request-1", build_input_id=build_input["build_input_id"],
                             build_input_digest=build_input["digest"], repository=REPOSITORY,
                             evidence_commit_sha=evidence)
    monkeypatch.setenv("PATH", f"{Path(sys.executable).parent}:{os.environ['PATH']}")
    gate = BuildAdmissionService(store, EvidenceResolver(
        LocalRepositoryFetcher(REPOSITORY, repo), repository=REPOSITORY,
    ), repository=REPOSITORY, approved_code_shas=frozenset({code}))
    admission = gate.admit(identity, analysis_id, candidate, code_sha=code)
    stored = store.admitted_build_verdict(identity.device_id, candidate)
    assert stored.trusted_code_commit_sha == code
    with app_client(store, worker) as client:
        assert client.post("/builds", json=candidate.model_dump(), headers=header(token)).status_code == 403
        assert github.dispatch_calls == 0
        grant = gate.authorize(admission, workflow_id=WORKFLOW, expires_at=expires)
        assert grant == gate.authorize(admission, workflow_id=WORKFLOW, expires_at=expires)
        github.ref_sha = evidence
        github.code_sha = code
        response = client.post("/builds", json=candidate.model_dump(), headers=header(token))
        assert response.status_code == 200
        assert response.json()["status"] == "QUEUED"
        assert response.json()["flash_ready"] is False
        assert github.dispatch_calls == 1
    (repo / "scripts/verify-build-input.py").write_text("# Dirty checkout fixture")
    assert not CommitBoundT13Verifier(repo, REPOSITORY, approved_code_sha=code).verify(candidate).trusted


def test_foreign_device_cannot_reuse_an_authorized_request(tmp_path):
    store, _, github, worker = service(tmp_path)
    seed_mock_admission(store, "router-a", request())
    other_token = store.issue_credential("router-b", ttl_seconds=600)
    with app_client(store, worker) as client:
        response = client.post("/builds", json=request().model_dump(), headers=header(other_token))
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "DISPATCH_NOT_AUTHORIZED"
    assert store.task_count("router-b") == github.dispatch_calls == 0
