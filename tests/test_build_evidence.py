from __future__ import annotations

import copy
import importlib.util
import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from build_evidence import EvidenceError, canonical_digest, sha256_file, tree_digest, verify_build_input
from gateway.evidence import CommitBoundT13Verifier, SubprocessT13Verifier
from gateway.models import BuildRequest
from gateway.resolver import EvidenceResolver, LocalRepositoryFetcher


ROOT = Path(__file__).resolve().parents[1]
COMMIT = "b" * 40
REPOSITORY = "1173365477/immortalwrt-imagebuilder-x86"


def write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def frozen_request(tmp_path: Path) -> tuple[Path, dict]:
    repo = tmp_path / "repo"
    (repo / "schemas").mkdir(parents=True)
    (repo / "config").mkdir()
    for name in ("build-input-v1.json", "system-snapshot-v1.json", "migration-plan-v1.json", "build-provenance-v1.json", "build-provenance-v2.json"):
        shutil.copy2(ROOT / "schemas" / name, repo / "schemas" / name)
    shutil.copy2(ROOT / "config/thirdparty.yml", repo / "config/thirdparty.yml")
    shutil.copy2(ROOT / "config/apk-tools-policy.json", repo / "config/apk-tools-policy.json")
    (repo / "config/base-packages.txt").write_text("# fixture baseline is intentionally empty\n")
    request = repo / "evidence/requests/request-1"
    request.mkdir(parents=True)
    snapshot = json.loads((ROOT / "tests/fixtures/system-snapshot-sprint2a.json").read_text())
    snapshot_path = request / "system-snapshot-v1.json"
    write_json(snapshot_path, snapshot)

    index = {"curl": {"version": "8.16.0"}}
    index_path = request / "official-package-index.json"
    write_json(index_path, index)
    plan = json.loads((ROOT / "examples/migration-plan-v1.example.json").read_text())
    plan["release"]["official_index_digest"] = canonical_digest(index)
    capabilities = {
        "distribution": "immortalwrt", "channel": "release", "target_version": "25.12.2",
        "target": "x86/64", "profile": "generic", "arch": "x86_64", "package_manager": "apk",
        "filesystem": "ext4", "image_type": "combined-efi",
        "expected_image_name": plan["target"]["image_name"],
        "profiles_sha256": plan["release"]["profiles_sha256"],
        "package_index_sources": plan["release"]["package_index_sources"],
        "imagebuilder_filename": "immortalwrt-imagebuilder-25.12.2-x86-64.Linux-x86_64.tar.zst",
        "imagebuilder_url": plan["release"]["imagebuilder_url"],
        "imagebuilder_sha256": plan["release"]["imagebuilder_sha256"],
        "official_index_digest": canonical_digest(index),
    }
    capabilities["resolution_digest"] = canonical_digest(capabilities)
    plan["release"]["resolution_digest"] = capabilities["resolution_digest"]
    plan["digest"] = ""
    plan["plan_id"] = ""
    plan_digest = canonical_digest(plan, ("plan_id", "digest"))
    plan["digest"] = plan_digest
    plan["plan_id"] = f"urn:sha256:{plan_digest}"
    plan_path = request / "migration-plan-v1.json"
    write_json(plan_path, plan)
    capabilities_path = request / "release-capabilities.json"
    write_json(capabilities_path, capabilities)

    packages_path = request / "final-packages.txt"
    packages_path.write_text("curl\n", encoding="utf-8")
    files_path = request / "files"
    files_path.mkdir()
    (files_path / "README").write_text("frozen build overlay\n", encoding="utf-8")
    build_input = {
        "schema_version": "1.0.0", "build_input_id": "", "digest": "",
        "request_id": "request-1", "created_at": "2026-11-09T00:00:00Z",
        "snapshot": {"path": snapshot_path.relative_to(repo).as_posix(),
                     "snapshot_id": snapshot["snapshot_id"],
                     "snapshot_digest": snapshot["digest"]["value"],
                     "file_sha256": sha256_file(snapshot_path)},
        "migration_plan": {"path": plan_path.relative_to(repo).as_posix(),
                           "plan_id": plan["plan_id"], "plan_digest": plan["digest"],
                           "file_sha256": sha256_file(plan_path)},
        "target": {"distribution": "immortalwrt", "version": "25.12.2", "target": "x86", "subtarget": "64",
                   "profile": "generic", "architecture": "x86_64", "package_manager": "apk",
                   "filesystem": "ext4", "image_type": "combined-efi",
                   "expected_image_name": plan["target"]["image_name"]},
        "release": {"identity": "immortalwrt:25.12.2:release",
                    "resolution_digest": plan["release"]["resolution_digest"],
                    "capabilities_path": capabilities_path.relative_to(repo).as_posix(),
                    "capabilities_file_sha256": sha256_file(capabilities_path),
                    "profiles_sha256": plan["release"]["profiles_sha256"],
                    "official_index_digest": canonical_digest(index),
                    "official_index_path": index_path.relative_to(repo).as_posix(),
                    "official_index_file_sha256": sha256_file(index_path),
                    "package_index_sources": plan["release"]["package_index_sources"],
                    "imagebuilder_url": plan["release"]["imagebuilder_url"],
                    "imagebuilder_filename": "immortalwrt-imagebuilder-25.12.2-x86-64.Linux-x86_64.tar.zst",
                    "imagebuilder_sha256": plan["release"]["imagebuilder_sha256"]},
        "thirdparty": [],
        "build": {"repository": REPOSITORY, "git_commit_sha": COMMIT,
                  "workflow": ".github/workflows/build.yml", "rootfs_size_mib": 8192,
                  "packages_path": packages_path.relative_to(repo).as_posix(),
                  "packages_sha256": sha256_file(packages_path), "base_packages": [],
                  "files_path": files_path.relative_to(repo).as_posix(),
                  "files_digest": tree_digest(files_path), "apk_tools_version": "3.0.9",
                  "config_digest": ""},
        "safety": {"strict_mode": True, "build_allowed": True,
                   "compatibility_validated": False, "flash_ready": False},
    }
    build_input["build"]["config_digest"] = canonical_digest(build_input["build"], ("config_digest",))
    digest = canonical_digest(build_input, ("build_input_id", "digest"))
    build_input["digest"] = digest
    build_input["build_input_id"] = f"urn:sha256:{digest}"
    input_path = request / "build-input-v1.json"
    write_json(input_path, build_input)
    return input_path, build_input


def rewrite_input(path: Path, value: dict) -> None:
    value["digest"] = ""
    value["build_input_id"] = ""
    digest = canonical_digest(value, ("build_input_id", "digest"))
    value["digest"] = digest
    value["build_input_id"] = f"urn:sha256:{digest}"
    write_json(path, value)


def add_openclash_provider(path: Path, value: dict) -> None:
    repo = path.parents[3]
    request = path.parent
    apk = request / "files/root/thirdparty/openclash/luci-app-openclash.apk"
    apk.parent.mkdir(parents=True)
    apk.write_bytes(b"ADBfrozen-test-apk")
    check = {"file": "openclash/luci-app-openclash.apk", "sha256": sha256_file(apk),
             "magic_verified": True, "metadata_status": "verified", "architecture": "noarch",
             "package": "luci-app-openclash", "version": "0.48.002", "dependencies": ["curl"]}
    asset = {"provider": "openclash", "release": "v0.48.002", "asset_id": 22,
             "asset": "luci-app-openclash-0.48.002.apk", "sha256": sha256_file(apk),
             "url": "https://github.com/vernesong/OpenClash/releases/download/v0.48.002/luci-app-openclash-0.48.002.apk"}
    status = {"status": "compatible", "provider": "openclash", "rule_version": 1,
              "repository": "vernesong/OpenClash", "packages": ["luci-app-openclash"],
              "target": {"distribution": "immortalwrt", "version": "25.12.2", "target": "x86/64",
                         "profile": "generic", "architecture": "x86_64", "package_manager": "apk",
                         "resolution_digest": value["release"]["resolution_digest"],
                         "official_index_digest": value["release"]["official_index_digest"]},
              "release_id": 11, "upstream_release": "v0.48.002", "assets": [asset],
              "apk_checks": [check],
              "official_dependencies": {"required": ["curl"], "missing": [],
                                        "index_digest": value["release"]["official_index_digest"]},
              "warnings": []}
    status["evidence_digest"] = canonical_digest(status)
    add_plan_thirdparty_keep(path, value, status["evidence_digest"])
    status_path = request / "thirdparty-status.json"
    write_json(status_path, {"openclash": status})
    value["thirdparty"] = [{
        "provider": "openclash", "repository": "vernesong/OpenClash", "rule_version": 1,
        "release_id": 11, "release_tag": "v0.48.002", "evidence_digest": status["evidence_digest"],
        "status_path": status_path.relative_to(repo).as_posix(),
        "assets": [{"asset_id": 22, "name": asset["asset"], "url": asset["url"],
                    "sha256": asset["sha256"]}],
        "apks": [{"path": apk.relative_to(repo).as_posix(), "status_file": check["file"],
                  "sha256": check["sha256"], "package": check["package"],
                  "architecture": check["architecture"], "version": check["version"],
                  "dependencies": check["dependencies"]}],
    }]
    value["build"]["files_digest"] = tree_digest(request / "files")
    value["build"]["config_digest"] = canonical_digest(value["build"], ("config_digest",))
    rewrite_input(path, value)


def add_plan_thirdparty_keep(path: Path, value: dict, evidence_digest: str) -> None:
    repo = path.parents[3]
    plan_path = repo / value["migration_plan"]["path"]
    plan = json.loads(plan_path.read_text())
    plan["decisions"].append({
        "package": "luci-app-openclash", "source_version": "0.48.002",
        "origin": "third_party", "install_reason": "manual", "decision": "keep",
        "target_package": "luci-app-openclash", "match_type": "third_party",
        "provider": "openclash", "reason": "trusted fixture decision", "compatible": True,
        "dependencies": ["curl"], "replacements": [], "conflicts": [],
        "evidence": [f"thirdparty-evidence:{evidence_digest}"],
    })
    plan["package_summary"]["installed"] += 1
    plan["package_summary"]["keep"] += 1
    plan["digest"] = ""
    plan["plan_id"] = ""
    plan["digest"] = canonical_digest(plan, ("plan_id", "digest"))
    plan["plan_id"] = f"urn:sha256:{plan['digest']}"
    write_json(plan_path, plan)
    value["migration_plan"].update(
        plan_id=plan["plan_id"], plan_digest=plan["digest"], file_sha256=sha256_file(plan_path)
    )


def assert_build_entry_blocks_before_effects(path: Path, repo: Path, tmp_path: Path) -> None:
    scripts = repo / "scripts"
    scripts.mkdir(exist_ok=True)
    for name in ("build-image.sh", "verify-build-input.py", "build_evidence.py"):
        shutil.copy2(ROOT / "scripts" / name, scripts / name)
    (scripts / "build-image.sh").chmod(0o755)
    (scripts / "verify-build-input.py").chmod(0o755)
    fake_bin = tmp_path / "gate-bin"
    fake_bin.mkdir(exist_ok=True)
    marker = tmp_path / "external-effect-called"
    for command in ("curl", "make"):
        tool = fake_bin / command
        tool.write_text(f"#!/bin/sh\ntouch '{marker}'\nexit 99\n")
        tool.chmod(0o755)
    env = os.environ | {
        "BUILD_INPUT": str(path), "TRUSTED_REPOSITORY": REPOSITORY,
        "TRUSTED_COMMIT": COMMIT, "PATH": f"{fake_bin}:{os.environ['PATH']}",
    }
    result = subprocess.run(["bash", str(scripts / "build-image.sh")], cwd=repo, env=env,
                            text=True, capture_output=True)
    assert result.returncode != 0
    assert not marker.exists(), result.stdout + result.stderr


def test_build_input_positive_stages_exact_bytes(tmp_path):
    path, _ = frozen_request(tmp_path)
    stage = tmp_path / "stage"
    result = verify_build_input(path, tmp_path / "repo", expected_repository=REPOSITORY,
                                expected_commit=COMMIT, stage_dir=stage, revalidate_upstream=False)
    assert result["flash_ready"] is False
    assert result["build_input_id"] == f"urn:sha256:{result['build_input_digest']}"
    assert (stage / "final-packages.txt").read_text() == "curl\n"
    assert tree_digest(stage / "files") == result["staged_files_digest"]


@pytest.mark.parametrize(("identity", "reason"), [
    ({"identity_status": "conflict"}, "source system identity is conflicted"),
    ({"kernel_architecture": "aarch64"}, "source kernel architecture"),
    ({"boot_mode": "unknown", "boot_evidence": "no_affirmative_evidence"}, "boot mode is unknown"),
    ({"boot_evidence": "fixture_override"}, "boot mode is unknown"),
])
def test_build_gate_rechecks_snapshot_identity_even_with_an_approved_plan(tmp_path, identity, reason):
    path, build_input = frozen_request(tmp_path)
    repo = tmp_path / "repo"
    snapshot_ref = build_input["snapshot"]
    snapshot_path = repo / snapshot_ref["path"]
    snapshot = json.loads(snapshot_path.read_text())
    snapshot["system"].update(identity)
    if identity.get("identity_status") == "conflict":
        snapshot["status"] = "partial"
        snapshot["system"]["identity_errors"] = ["target_uname_arch_mismatch"]
    write_json(snapshot_path, snapshot)
    snapshot_ref["file_sha256"] = sha256_file(snapshot_path)
    rewrite_input(path, build_input)

    with pytest.raises(EvidenceError, match=reason):
        verify_build_input(path, repo, expected_repository=REPOSITORY, expected_commit=COMMIT,
                           revalidate_upstream=False)


def test_gateway_binds_real_t13_context_to_requested_digest(tmp_path, monkeypatch):
    path, value = frozen_request(tmp_path)
    repo = tmp_path / "repo"
    scripts = repo / "scripts"
    scripts.mkdir()
    shutil.copy2(ROOT / "scripts/verify-build-input.py", scripts / "verify-build-input.py")
    shutil.copy2(ROOT / "scripts/build_evidence.py", scripts / "build_evidence.py")
    shutil.copy2(ROOT / "scripts/migration_plan.py", scripts / "migration_plan.py")
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Gateway Test"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-qm", "fixture"], cwd=repo, check=True)
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo, text=True, capture_output=True, check=True
    ).stdout.strip()
    value["build"]["git_commit_sha"] = commit
    value["build"]["config_digest"] = canonical_digest(value["build"], ("config_digest",))
    rewrite_input(path, value)
    monkeypatch.setenv("PATH", f"{Path(sys.executable).parent}:{os.environ['PATH']}")

    verifier = SubprocessT13Verifier(repo, REPOSITORY)
    valid = BuildRequest(
        request_id="request-1", build_input_id=value["build_input_id"],
        build_input_digest=value["digest"], repository=REPOSITORY,
        evidence_commit_sha=commit,
    )
    assert verifier.verify(valid).trusted is True

    wrong_digest = "c" * 64
    forged = BuildRequest(
        request_id="request-1", build_input_id=f"urn:sha256:{wrong_digest}",
        build_input_digest=wrong_digest, repository=REPOSITORY,
        evidence_commit_sha=commit,
    )
    verdict = verifier.verify(forged)
    assert verdict.trusted is False


def test_t14b_code_ancestor_and_evidence_commit_are_separate(tmp_path, monkeypatch):
    path, value = frozen_request(tmp_path)
    repo = tmp_path / "repo"
    scripts = repo / "scripts"
    scripts.mkdir()
    shutil.copy2(ROOT / "scripts/verify-build-input.py", scripts / "verify-build-input.py")
    shutil.copy2(ROOT / "scripts/build_evidence.py", scripts / "build_evidence.py")
    shutil.copy2(ROOT / "scripts/migration_plan.py", scripts / "migration_plan.py")
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=repo, check=True)
    subprocess.run(["git", "config", "user.name", "Gateway Test"], cwd=repo, check=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-qm", "trusted code"], cwd=repo, check=True)
    trusted = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo, text=True, capture_output=True, check=True
    ).stdout.strip()
    value["build"]["git_commit_sha"] = trusted
    value["build"]["config_digest"] = canonical_digest(value["build"], ("config_digest",))
    rewrite_input(path, value)
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-qm", "reviewed evidence"], cwd=repo, check=True)
    evidence = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo, text=True, capture_output=True, check=True
    ).stdout.strip()
    monkeypatch.setenv("PATH", f"{Path(sys.executable).parent}:{os.environ['PATH']}")
    request = BuildRequest(
        request_id="request-1", build_input_id=value["build_input_id"],
        build_input_digest=value["digest"], repository=REPOSITORY,
        evidence_commit_sha=evidence,
    )
    verifier = CommitBoundT13Verifier(repo, REPOSITORY, approved_code_sha=trusted)
    verdict = verifier.verify(request)
    assert verdict.trusted is True
    assert verdict.trusted_code_commit_sha == trusted
    assert verdict.evidence_commit_sha == evidence

    resolved = EvidenceResolver(
        LocalRepositoryFetcher(REPOSITORY, repo), repository=REPOSITORY, approved_code_sha=trusted
    ).verify(request)
    assert resolved.trusted is True

    (repo / "README-protected").write_text("changed outside evidence\n")
    subprocess.run(["git", "add", "."], cwd=repo, check=True)
    subprocess.run(["git", "commit", "-qm", "unsafe protected change"], cwd=repo, check=True)
    unsafe = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo, text=True, capture_output=True, check=True
    ).stdout.strip()
    forged = request.model_copy(update={"evidence_commit_sha": unsafe})
    assert verifier.verify(forged).trusted is False


def test_thirdparty_bytes_metadata_dependencies_and_target_are_bound(tmp_path):
    path, value = frozen_request(tmp_path)
    add_openclash_provider(path, value)
    result = verify_build_input(path, tmp_path / "repo", expected_repository=REPOSITORY,
                                expected_commit=COMMIT, revalidate_upstream=False)
    assert result["build_input_digest"] == value["digest"]
    apk = tmp_path / "repo" / value["thirdparty"][0]["apks"][0]["path"]
    apk.write_bytes(b"ADBdifferent")
    with pytest.raises(EvidenceError, match="files tree digest mismatch"):
        verify_build_input(path, tmp_path / "repo", expected_repository=REPOSITORY,
                           expected_commit=COMMIT, revalidate_upstream=False)


def test_self_consistent_provider_status_cannot_hide_missing_official_dependency(tmp_path):
    path, value = frozen_request(tmp_path)
    add_openclash_provider(path, value)
    status_path = tmp_path / "repo" / value["thirdparty"][0]["status_path"]
    document = json.loads(status_path.read_text())
    status = document["openclash"]
    status["official_dependencies"]["missing"] = ["curl"]
    status.pop("evidence_digest")
    status["evidence_digest"] = canonical_digest(status)
    write_json(status_path, document)
    value["thirdparty"][0]["evidence_digest"] = status["evidence_digest"]
    rewrite_input(path, value)
    with pytest.raises(EvidenceError, match="third-party evidence is not bound"):
        verify_build_input(path, tmp_path / "repo", expected_repository=REPOSITORY,
                           expected_commit=COMMIT, revalidate_upstream=False)


def test_plan_thirdparty_keep_cannot_omit_provider_or_apk_from_build(tmp_path):
    path, value = frozen_request(tmp_path)
    add_plan_thirdparty_keep(path, value, "a" * 64)
    rewrite_input(path, value)
    repo = tmp_path / "repo"
    with pytest.raises(EvidenceError, match="Providers do not exactly match"):
        verify_build_input(path, repo, expected_repository=REPOSITORY,
                           expected_commit=COMMIT, revalidate_upstream=False)
    assert_build_entry_blocks_before_effects(path, repo, tmp_path)


def test_self_consistent_extra_base_package_is_not_trusted(tmp_path):
    path, value = frozen_request(tmp_path)
    repo = tmp_path / "repo"
    index_path = repo / value["release"]["official_index_path"]
    index = json.loads(index_path.read_text())
    index["nano"] = {"version": "8.0"}
    write_json(index_path, index)
    index_digest = canonical_digest(index)
    capabilities_path = repo / value["release"]["capabilities_path"]
    capabilities = json.loads(capabilities_path.read_text())
    capabilities["official_index_digest"] = index_digest
    capabilities.pop("resolution_digest")
    capabilities["resolution_digest"] = canonical_digest(capabilities)
    write_json(capabilities_path, capabilities)
    plan_path = repo / value["migration_plan"]["path"]
    plan = json.loads(plan_path.read_text())
    plan["release"]["official_index_digest"] = index_digest
    plan["release"]["resolution_digest"] = capabilities["resolution_digest"]
    plan["digest"] = ""
    plan["plan_id"] = ""
    plan["digest"] = canonical_digest(plan, ("plan_id", "digest"))
    plan["plan_id"] = f"urn:sha256:{plan['digest']}"
    write_json(plan_path, plan)
    packages_path = repo / value["build"]["packages_path"]
    packages_path.write_text("curl\nnano\n")
    value["migration_plan"].update(
        plan_id=plan["plan_id"], plan_digest=plan["digest"], file_sha256=sha256_file(plan_path)
    )
    value["release"].update(
        resolution_digest=capabilities["resolution_digest"], official_index_digest=index_digest,
        official_index_file_sha256=sha256_file(index_path),
        capabilities_file_sha256=sha256_file(capabilities_path),
    )
    value["build"]["base_packages"] = ["nano"]
    value["build"]["packages_sha256"] = sha256_file(packages_path)
    value["build"]["config_digest"] = canonical_digest(value["build"], ("config_digest",))
    rewrite_input(path, value)
    with pytest.raises(EvidenceError, match="trusted versioned baseline"):
        verify_build_input(path, repo, expected_repository=REPOSITORY,
                           expected_commit=COMMIT, revalidate_upstream=False)
    assert_build_entry_blocks_before_effects(path, repo, tmp_path)


@pytest.mark.parametrize("mutation", [
    "strict_false", "wrong_commit", "plan_tamper", "snapshot_tamper", "index_tamper",
    "package_extra", "files_tamper", "storage_unknown", "unsafe_path", "wrong_apk_tools",
])
def test_build_input_fail_closed(tmp_path, mutation):
    path, value = frozen_request(tmp_path)
    repo = tmp_path / "repo"
    expected_commit = COMMIT
    if mutation == "strict_false":
        value["safety"]["strict_mode"] = False
        rewrite_input(path, value)
    elif mutation == "wrong_commit":
        expected_commit = "c" * 40
    elif mutation == "plan_tamper":
        plan = repo / value["migration_plan"]["path"]
        plan.write_text(plan.read_text() + " ")
    elif mutation == "snapshot_tamper":
        snapshot = repo / value["snapshot"]["path"]
        snapshot.write_text(snapshot.read_text() + " ")
    elif mutation == "index_tamper":
        index = repo / value["release"]["official_index_path"]
        index.write_text('{"curl":{"version":"0"}}\n')
    elif mutation == "package_extra":
        packages = repo / value["build"]["packages_path"]
        packages.write_text("curl\nevil\n")
        value["build"]["packages_sha256"] = sha256_file(packages)
        rewrite_input(path, value)
    elif mutation == "files_tamper":
        (repo / value["build"]["files_path"] / "new").write_text("changed")
    elif mutation == "storage_unknown":
        plan_path = repo / value["migration_plan"]["path"]
        plan = json.loads(plan_path.read_text())
        plan["storage_risk"].update(status="unknown", firmware_overwrite_risks=["unknown"])
        plan["digest"] = canonical_digest(plan, ("plan_id", "digest"))
        plan["plan_id"] = f"urn:sha256:{plan['digest']}"
        write_json(plan_path, plan)
        value["migration_plan"].update(plan_id=plan["plan_id"], plan_digest=plan["digest"],
                                      file_sha256=sha256_file(plan_path))
        rewrite_input(path, value)
    elif mutation == "unsafe_path":
        value["snapshot"]["path"] = "../snapshot.json"
        rewrite_input(path, value)
    else:
        value["build"]["apk_tools_version"] = "999"
        rewrite_input(path, value)
    with pytest.raises(EvidenceError):
        verify_build_input(path, repo, expected_repository=REPOSITORY, expected_commit=expected_commit,
                           revalidate_upstream=False)


def test_verifier_cli_and_provenance_use_actual_artifact_bytes(tmp_path):
    path, _ = frozen_request(tmp_path)
    repo = tmp_path / "repo"
    context = tmp_path / "context.json"
    result = subprocess.run([
        sys.executable, str(ROOT / "scripts/verify-build-input.py"), "--input", str(path),
        "--repo-root", str(repo), "--repository", REPOSITORY, "--commit", COMMIT,
        "--output", str(context),
    ], text=True, capture_output=True)
    assert result.returncode == 0, result.stdout + result.stderr
    firmware = repo / "generated/firmware.img.gz"
    firmware.parent.mkdir()
    firmware.write_bytes(b"actual firmware bytes")
    provenance = repo / "generated/build-provenance-v2.json"
    result = subprocess.run([
        sys.executable, str(ROOT / "scripts/generate-build-provenance.py"), "--input", str(path),
        "--repo-root", str(repo), "--repository", REPOSITORY, "--commit", COMMIT,
        "--run-id", "7", "--run-attempt", "2", "--firmware", str(firmware),
        "--output", str(provenance),
    ], text=True, capture_output=True)
    assert result.returncode == 0, result.stdout + result.stderr
    value = json.loads(provenance.read_text())
    Draft202012Validator(json.loads((repo / "schemas/build-provenance-v2.json").read_text())).validate(value)
    assert value["artifact"]["sha256"] == sha256_file(firmware)
    assert value["flash_ready"] is False


def test_create_build_input_cli_produces_verifiable_request(tmp_path):
    source_input, source = frozen_request(tmp_path)
    repo = tmp_path / "repo"
    base = repo / "config/base-packages.txt"
    source_dir = source_input.parent
    output = repo / "evidence/requests/request-2"
    result = subprocess.run([
        sys.executable, str(ROOT / "scripts/create-build-input.py"),
        "--request-id", "request-2", "--snapshot", str(source_dir / "system-snapshot-v1.json"),
        "--plan", str(source_dir / "migration-plan-v1.json"),
        "--release-capabilities", str(source_dir / "release-capabilities.json"),
        "--official-index", str(source_dir / "official-package-index.json"),
        "--files", str(source_dir / "files"), "--base-packages", str(base),
        "--filesystem", "ext4", "--repository", REPOSITORY, "--commit", COMMIT,
        "--created-at", "2026-11-09T00:00:00Z", "--output", str(output),
        "--repo-root", str(repo),
    ], text=True, capture_output=True)
    assert result.returncode == 0, result.stdout + result.stderr
    created = output / "build-input-v1.json"
    context = verify_build_input(created, repo, expected_repository=REPOSITORY, expected_commit=COMMIT,
                                 revalidate_upstream=False)
    assert context["request_id"] == "request-2"
    assert context["flash_ready"] is False


def test_invalid_input_never_reaches_network_or_make(tmp_path):
    path, value = frozen_request(tmp_path)
    value["safety"]["strict_mode"] = False
    rewrite_input(path, value)
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    marker = tmp_path / "called"
    for command in ("curl", "make"):
        tool = fake_bin / command
        tool.write_text(f"#!/bin/sh\ntouch '{marker}'\nexit 99\n")
        tool.chmod(0o755)
    env = os.environ | {"BUILD_INPUT": str(path), "TRUSTED_REPOSITORY": REPOSITORY,
                        "TRUSTED_COMMIT": COMMIT, "PATH": f"{fake_bin}:{os.environ['PATH']}"}
    result = subprocess.run(["bash", str(ROOT / "scripts/build-image.sh")], cwd=ROOT, env=env,
                            text=True, capture_output=True)
    assert result.returncode != 0
    assert not marker.exists()


def test_apk_chroot_wrapper_rejects_commands_and_files_outside_allowlist(tmp_path):
    root = tmp_path / "root"
    (root / "host-apk").mkdir(parents=True)
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    outside = tmp_path / "outside.apk"
    outside.write_bytes(b"ADBoutside")
    env = os.environ | {"APK_CHROOT_ROOT": str(root), "APK_CHROOT_ALLOWED_ROOTS": str(allowed)}
    wrapper = ROOT / "scripts/apk-chroot-wrapper.sh"
    unsupported = subprocess.run([str(wrapper), "add", "package.apk"], env=env,
                                 text=True, capture_output=True)
    assert unsupported.returncode != 0
    denied = subprocess.run([str(wrapper), "adbdump", "--format", "json", str(outside)],
                            env=env, text=True, capture_output=True)
    assert denied.returncode != 0
    assert "outside allowed roots" in denied.stderr


def test_real_apk_tools_version_comparison_when_configured(monkeypatch, tmp_path):
    apk = os.environ.get("APK_REAL_BINARY")
    if not apk:
        pytest.skip("CI provides the pinned real apk-tools wrapper")
    cases = [("2.0", "3.0", "<"), ("3.0", "3.0", "="), ("3.1", "3.0", ">"),
             ("1.0-r1", "1.0-r0", ">")]
    for candidate, required, expected in cases:
        result = subprocess.run([apk, "version", "-t", candidate, required], text=True,
                                capture_output=True, check=True)
        assert result.stdout.strip() == expected
    invalid = subprocess.run([apk, "version", "-t", "3.0"], text=True, capture_output=True)
    assert invalid.returncode != 0
    package = os.environ.get("APK_REAL_PACKAGE")
    assert package, "CI must provide a legal pinned APK for real metadata inspection"
    monkeypatch.setenv("PATH", f"{Path(apk).parent}:{os.environ['PATH']}")
    spec = importlib.util.spec_from_file_location("real_apk_fetch", ROOT / "scripts/fetch-thirdparty.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    metadata, warning = module.inspect_apk_metadata(Path(package))
    assert warning is None
    assert metadata is not None
    assert metadata["name"] == "apk-metadata-fixture"
    assert metadata["arch"] == "x86_64"
    assert metadata["version"] == "1.0-r0"
    assert metadata["dependencies"] == ["musl"]
    _verify_t15_in_pinned_linux_runtime(tmp_path)


def _verify_t15_in_pinned_linux_runtime(tmp_path):
    # The existing APK integration job has already checksum-verified this rootfs.
    root = Path(os.environ["APK_CHROOT_ROOT"])
    loader, binary = root / "lib/ld-musl-x86_64.so.1", root / "bin/busybox"
    busybox = shlex.join([str(loader), str(binary)])
    wrapper = tmp_path / "busybox-setsid"
    wrapper.write_text(f'#!/bin/sh\nexec {busybox} setsid "$@"\n', encoding="utf-8")
    wrapper.chmod(0o700)
    flock = shutil.which("flock")
    assert flock, "Linux test runner must provide flock"
    env = dict(os.environ, T15_RPC_SHELL=f"{busybox} ash", T15_SETSID=str(wrapper),
               T15_FLOCK=flock)
    command = [sys.executable, "-m", "pytest", "-q", "tests/test_luci_smart_upgrade.py"]
    subprocess.run(
        [*command, "-k", "overall_timeout or term_during or supervisor_unavailable or rpcd_early_timeout"],
        cwd=ROOT, env=env, check=True, timeout=90,
    )
    concurrency = (
        "concurrent_first_state or concurrent_acquisition or acquisition_mutex_released or "
        "simultaneous_scan or continues_across_expired_corrupt or lock_registry_keeps_waiters or "
        "concurrent_workers_cannot_claim or sqlite_lock_wait_expiry_prevents"
    )
    for round_number in range(1, 6):
        print(f"Concurrency round {round_number}", flush=True)
        subprocess.run(
            [*command, "tests/test_gateway_t14b.py", "-k", concurrency],
            cwd=ROOT, env=env, check=True, timeout=90,
        )
