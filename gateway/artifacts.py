"""Bounded ZIP and internal provenance verification."""

from __future__ import annotations

import hashlib
import json
import re
import stat
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from jsonschema import Draft202012Validator

from .database import DispatchIntent, TaskRecord
from .errors import ErrorCode, GatewayError
from .github import ArtifactDownload, redact_log_line


@dataclass(frozen=True)
class ArtifactLimits:
    archive_bytes: int = 256 * 1024 * 1024
    expanded_bytes: int = 1024 * 1024 * 1024
    members: int = 256
    compression_ratio: int = 200
    provenance_bytes: int = 1024 * 1024


def _canonical_digest(value: dict[str, object]) -> str:
    copy = dict(value)
    copy["provenance_id"] = ""
    copy["digest"] = ""
    encoded = json.dumps(copy, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False).encode()
    return hashlib.sha256(encoded).hexdigest()


def verify_artifact_zip(download: ArtifactDownload, task: TaskRecord, intent: DispatchIntent,
                        *, output=None, private_values: tuple[str, ...] = (),
                        limits: ArtifactLimits = ArtifactLimits()) -> dict[str, object]:
    try:
        if any(type(value) is not int or value <= 0 for value in (
            task.github_run_id, task.github_run_attempt, intent.github_run_id,
            intent.github_run_attempt, download.run_id, download.run_attempt,
        )):
            raise ValueError("invalid run identity")
        if (intent.internal_task_id != task.internal_task_id or intent.device_id != task.device_id
                or intent.request_id != task.request_id or intent.build_input_digest != task.build_input_digest
                or intent.evidence_commit_sha != task.evidence_commit_sha
                or task.github_run_id != intent.github_run_id or task.github_run_attempt != intent.github_run_attempt):
            raise ValueError("intent identity")
        if (download.expired or download.repository != task.repository
                or download.run_id != intent.github_run_id
                or download.run_attempt != intent.github_run_attempt):
            raise ValueError("artifact identity")
        if download.size_bytes <= 0 or download.size_bytes > limits.archive_bytes:
            raise ValueError("archive size")
        download.archive.seek(0)
        if download.archive.seek(0, 2) != download.size_bytes:
            raise ValueError("truncated archive")
        with zipfile.ZipFile(download.archive) as archive:
            infos = archive.infolist()
            if not infos or len(infos) > limits.members:
                raise ValueError("member count")
            names: set[str] = set()
            total = 0
            files: dict[str, zipfile.ZipInfo] = {}
            for info in infos:
                path = PurePosixPath(info.filename)
                if (info.orig_filename != info.filename or path.is_absolute() or ".." in path.parts or not path.parts
                        or info.filename in names or "\\" in info.filename):
                    raise ValueError("unsafe or duplicate path")
                names.add(info.filename)
                mode = info.external_attr >> 16
                kind = stat.S_IFMT(mode)
                if stat.S_ISLNK(mode) or kind not in {0, stat.S_IFREG, stat.S_IFDIR}:
                    raise ValueError("unsafe member type")
                if info.is_dir():
                    continue
                total += info.file_size
                if total > limits.expanded_bytes:
                    raise ValueError("expanded size")
                if info.compress_size == 0 and info.file_size > 0:
                    raise ValueError("compression ratio")
                if info.compress_size and info.file_size / info.compress_size > limits.compression_ratio:
                    raise ValueError("compression ratio")
                files[info.filename] = info
            provenance_names = [
                name for name in files
                if PurePosixPath(name).name == "build-provenance-v2.json"
            ]
            if len(provenance_names) != 1:
                raise ValueError("provenance count")
            provenance_info = files[provenance_names[0]]
            if provenance_info.file_size > limits.provenance_bytes:
                raise ValueError("provenance size")
            provenance = json.loads(archive.read(provenance_info))
            if not isinstance(provenance, dict) or provenance.get("schema_version") != "2.0.0":
                raise ValueError("provenance schema")
            schema_path = Path(__file__).resolve().parents[1] / "schemas/build-provenance-v2.json"
            schema = json.loads(schema_path.read_text(encoding="utf-8"))
            errors = list(Draft202012Validator(schema).iter_errors(provenance))
            if errors:
                raise ValueError("provenance schema")
            digest = _canonical_digest(provenance)
            if (provenance.get("digest") != digest
                    or provenance.get("provenance_id") != f"urn:sha256:{digest}"):
                raise ValueError("provenance digest")
            trace = provenance.get("trace")
            artifact = provenance.get("artifact")
            if not isinstance(trace, dict) or not isinstance(artifact, dict):
                raise ValueError("provenance fields")
            expected_trace = {
                "repository": task.repository,
                "commit_sha": intent.trusted_code_commit_sha,
                "trusted_code_commit_sha": intent.trusted_code_commit_sha,
                "evidence_commit_sha": intent.evidence_commit_sha,
                "workflow_runtime_sha": intent.expected_runtime_sha,
                "workflow_run_id": intent.github_run_id,
                "workflow_run_attempt": intent.github_run_attempt,
            }
            if any(type(trace.get(key)) is not type(value) or trace[key] != value for key, value in expected_trace.items()):
                raise ValueError("trace identity")
            if (provenance.get("gateway_task_id") != intent.external_task_id
                    or provenance.get("request_id") != task.request_id
                    or provenance.get("build_input_id") != task.build_input_id
                    or provenance.get("build_input_digest") != task.build_input_digest
                    or provenance.get("snapshot_digest") != intent.snapshot_digest
                    or provenance.get("plan_digest") != intent.plan_digest
                    or provenance.get("flash_ready") is not False
                    or provenance.get("build_allowed") is not True):
                raise ValueError("build identity")
            filename = artifact.get("filename")
            matches = [name for name in files if PurePosixPath(name).name == filename]
            if (not isinstance(filename, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,254}", filename)
                    or redact_log_line(filename, private_values) != filename or len(matches) != 1):
                raise ValueError("firmware count")
            digest_state = hashlib.sha256()
            size = 0
            with archive.open(files[matches[0]]) as firmware:
                while chunk := firmware.read(1024 * 1024):
                    if output is not None:
                        output.write(chunk)
                    digest_state.update(chunk)
                    size += len(chunk)
            actual_sha = digest_state.hexdigest()
            if artifact.get("sha256") != actual_sha or artifact.get("size_bytes") != size:
                raise ValueError("firmware bytes")
        return {
            "request_id": task.request_id, "filename": filename, "sha256": actual_sha,
            "size_bytes": size, "github_run_id": intent.github_run_id,
            "github_run_attempt": intent.github_run_attempt, "verified": True,
            "device_id": task.device_id, "internal_task_id": task.internal_task_id,
            "build_input_id": task.build_input_id, "build_input_digest": task.build_input_digest,
            "evidence_commit_sha": intent.evidence_commit_sha,
            "trusted_code_commit_sha": intent.trusted_code_commit_sha,
            "provenance_digest": digest, "dispatch_allowed": False, "flash_ready": False,
        }
    except (OSError, ValueError, KeyError, json.JSONDecodeError, zipfile.BadZipFile) as exc:
        raise GatewayError(
            ErrorCode.ARTIFACT_UNVERIFIED, 409, internal_detail=type(exc).__name__
        ) from exc

