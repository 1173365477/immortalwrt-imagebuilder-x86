"""Operator-side device evidence admission and independent dispatch approval."""

from __future__ import annotations

import re
from typing import Protocol

from .database import DeviceIdentity, GatewayStore
from .errors import ErrorCode, GatewayError
from .evidence import EvidenceVerdict
from .github import WORKFLOW_ID
from .models import BuildRequest, COMMIT_PATTERN


class AdmissionVerifier(Protocol):
    def verify_admission(self, request: BuildRequest, approved_code_sha: str) -> EvidenceVerdict: ...


class BuildAdmissionService:
    """Use from the trusted operator process. No device HTTP admission/approval endpoint."""

    def __init__(self, store: GatewayStore, verifier: AdmissionVerifier, *,
                 repository: str, approved_code_shas: frozenset[str]):
        if any(not re.fullmatch(COMMIT_PATTERN, value) for value in approved_code_shas):
            raise ValueError("invalid approved code commit policy")
        self.store = store
        self.verifier = verifier
        self.repository = repository
        self.approved_code_shas = frozenset(approved_code_shas)

    def admit(self, identity: DeviceIdentity, analysis_id: str, request: BuildRequest, *,
              code_sha: str) -> str:
        if request.repository != self.repository:
            raise GatewayError(ErrorCode.INVALID_REPOSITORY, 400)
        if code_sha not in self.approved_code_shas:
            raise GatewayError(ErrorCode.EVIDENCE_UNVERIFIED, 409)
        self.store.check_build_receipt(identity, analysis_id)
        verdict = self.verifier.verify_admission(request, code_sha)
        if (not verdict.trusted or verdict.trusted_code_commit_sha != code_sha
                or verdict.evidence_commit_sha != request.evidence_commit_sha
                or verdict.admission is None or verdict.admission.workflow_id != WORKFLOW_ID):
            raise GatewayError(ErrorCode.BUILD_BLOCKED, 409)
        return self.store.record_build_admission(identity, analysis_id, request, verdict)

    def authorize(self, admission_id: str, *, workflow_id: str, expires_at: int) -> str:
        if workflow_id != WORKFLOW_ID:
            raise GatewayError(ErrorCode.DISPATCH_NOT_AUTHORIZED, 403)
        return self.store.grant_build_dispatch(admission_id, workflow_id, expires_at)
