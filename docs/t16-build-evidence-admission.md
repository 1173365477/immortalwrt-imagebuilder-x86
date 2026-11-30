# T16 device evidence admission and dispatch grant

This phase verifies the full admission and approval sequence with synthetic
evidence and a Mock dispatch transport. Gateway HTTP exposes no new upload,
admission or approval endpoint. The T13 Build Input v1 schema and existing
`POST /builds` request are the same.

## Trusted operator boundary

The operator process configures `BuildAdmissionService` with the Gateway
store, a trusted repository, a trusted verifier and an allowlist of reviewed
full code commit SHAs. A code SHA is selected from this server-side policy.
It cannot be derived as an approval from the candidate Build Input. The
device subject passed to the service comes from Gateway authentication.
Both admission reads and the final admission write require its active
credential and an owned, eligible, unexpired T14 analysis receipt.

For the fixture, `EvidenceResolver(LocalRepositoryFetcher(...))` checks out
an exact commit from a controlled local Git repository. The evidence commit
contains one additional JSON object at
`evidence/requests/<request_id>/admission-v1.json`. Its exact fields are
`device_id`, `analysis_id`, and `scan_generation`. The sidecar is part of the
immutable evidence commit. It supplies an association for T13 facts which
are absent from Build Input v1. The sidecar alone confers no trust. Snapshots,
sidecars and evidence commits stay local in this phase.

The resolver checks a clean checkout, an approved declared code SHA, code
ancestry, and an evidence-only diff before invoking T13. T13 independently
checks actual Snapshot, Plan, release, index, package and overlay bytes and
the existing build gates. The verifier returns the bound Build Input identity,
evidence and code commits, and admission facts. The store compares Snapshot
ID, generation and file SHA256, Plan ID/digest, resolution digest, official
index digest and policy digest to the receipt before making one immutable
admission per device and request. Policy digest is recomputed from the approved
tree's package and provider rules. A matching repeat returns the same record
within its original lifetime. A conflicting repeat cannot replace it.

## Approval and attempt

1. The operator calls `admit(identity, analysis_id, request, code_sha=...)`.
   A successful admission ends at the receipt's expiry and authorizes no
   dispatch.
2. A separate operator decision calls
   `authorize(admission_id, workflow_id=WORKFLOW_ID, expires_at=...)`.
   The grant binds the device, request, repository, Build Input ID/digest,
   evidence commit and approved code commit through the immutable admission.
   Its exact workflow and expiry are checked. The original grant cannot
   extend its expiry or be reissued after revocation. Use
   `store.revoke_build_dispatch(grant_id)` to revoke it.
3. With dispatch enabled, `POST /builds` requires the exact admission before
   using the stored T13 verification. The same transactional predicate is
   checked before creating a durable intent, when claiming an intent
   including startup recovery, and immediately before the external call.
   The predicate checks live admission and grant deadlines, revocation,
   the specific device credential authenticated for the initiating request,
   workflow and the full task identity. Production time is sampled after
   SQLite acquires its write lock. An intent stores its exact grant and
   credential ID, and its final authorization can be consumed once. Another
   credential for the same device cannot substitute for the initiating one.
4. Startup sends pending work only if its existing grant and initiating
   credential both pass. An unauthorized legacy or revoked pending intent
   remains for audit and never dispatches. Already ambiguous attempts can be reconciled without
   redispatch. Revocation ordered before the final authorization transaction
   blocks the call. Once that transaction commits, the attempt is considered
   started; revocation cannot recall an external request in flight.

An eligible receipt, T13 verification or a global setting does not grant
dispatch rights. Missing, expired, mismatched and revoked evidence fails
closed. `dispatch_allowed=false` and `flash_ready=false` remain public
response values in this phase. Existing completed work stays readable
through the device-scoped GET path.

## Evidence and remaining deployment work

The integrated fixture enrolls a synthetic device, admits a test-signed
Snapshot, obtains a receipt through the actual HTTP analysis route, and uses
two local commits and the real T13 verifier. Only a separately granted
approval reaches the Mock dispatch. Negative tests include foreign devices,
receipt and evidence drift, revocation, expiry during write-lock waits and
startup recovery. SQLite schema v4 adds the credential binding to the grant
mapping without inferring it for older records. Legacy pending intents that
lack either binding have no new dispatch authority.

A production operator interface, approved commit policy distribution, private
evidence storage and deployment review remain separate work. LuCI build
submission and recovery, log display and verified artifact delivery are later
phases. No production token, remote evidence publishing, firmware building,
router access or Workflow Dispatch is required for verification.
