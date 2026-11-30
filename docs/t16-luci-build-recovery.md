# T16 LuCI build request submission and recovery

The LuCI shim separates recording an explicit build request from reading its
status. It uses the existing Gateway HTTPS helper, T13 BuildRequest format and
T14 admission and dispatch gates. End-to-end development tests use synthetic
handoffs and the Gateway test application with a Mock dispatcher. The helper's
TLS transport is also tested against a loopback HTTPS fixture.

## Trusted handoff

A trusted operator process may stage `/etc/smart-upgrade/build-handoff.json` after
the Gateway admits the exact BuildRequest for the device. Publish the file by
atomic rename in the private directory. The directory must be root-owned with
mode 0700. The handoff must be a root-owned regular file with mode 0400 or 0600.
Use this exact shape:

| Field | Source |
| --- | --- |
| `device_id` | Registered device bound to the configured Gateway origin and Bearer |
| `snapshot_id` | ID from the current verified local Snapshot and Gateway admission |
| `scan_generation` | Verified scan generation used for that admission |
| `snapshot_sha256` | SHA256 of the exact Snapshot file bytes |
| `expires_at` | Unix UTC seconds, bounded by the operator's authenticated evidence and the Gateway admission |
| `request` | Exactly `request_id`, `build_input_id`, `build_input_digest`, `repository`, and `evidence_commit_sha` from the admitted BuildRequest |

The operator is responsible for provisioning the registered device and its
matching Bearer to the same HTTPS origin in `gateway.json`. The browser never
receives either file or the input fields. The server checks the current local
Snapshot ID, generation and byte hash and derives a confirmation from the
handoff and configured device and origin. A confirmation is a stale-selection
guard. Access control comes from the RPC session and ACL. The Gateway still
checks the authenticated device, T13 admission, independent grant, and
initiating credential. The handoff creates no grant.

## RPC and recovery

| RPC | ACL | Parameters and effect |
| --- | --- | --- |
| `build_candidate` | Existing Smart Upgrade read group | Empty. Reads local evidence and returns a confirmation and a submit or retry action when current. |
| `build_submit` | Separate `luci-app-smart-upgrade-build` write group | Only `confirmation` and an explicit `action` of `submit` or `retry`. Sends `POST /builds` if all local gates pass. |
| `build_status` | Existing Smart Upgrade read group | Empty. Reads the latest tracked request and queries `GET /builds/{request_id}`. |
| `build_logs` | Existing Smart Upgrade read group | Empty. Reads bounded log text for the latest verified task and run attempt. |

First submission writes the full immutable request, bound to the configured
device and origin, to a mode 0600 journal under the private configuration
directory. Both first submission and explicit retry sync the complete journal
and its directory under lock before POST. If either sync fails, the helper
sends no POST. A journal visible after a failed directory sync retains the
request identity for an explicit retry after storage recovers. The kernel locks
serialize concurrent submissions and prevent local scan acquisition during
verification and the bounded POST. An initial submit for an already tracked ID is rejected.
The separate Retry button requires the same stored request and confirmation and
a current handoff. A changed scan can disqualify retry without removing the
ability to query the last tracked task.

The journal survives rpcd and page restarts. The first version restores the last
explicitly tracked request and retains earlier entries to detect reuse. It
fails closed at 32 distinct recorded IDs and does not evict entries. Task
history selection and a managed retention policy are outside this PR. Preserve
the journal when investigating a lost or ambiguous response. Refresh, 404,
authorization failure, unavailable Gateway and `DISPATCH_UNKNOWN` never create
an ID or issue a POST. A timed-out or interrupted initial submission may have
been accepted remotely. Query the recorded request first.

The helper checks the complete request tuple in each Gateway task response. It
exposes only allowlisted task states, a local tracking reference and fixed
errors. The browser sequences status queries and drops superseded results.
Public render and RPC states retain `flash_ready=false` and
`dispatch_allowed=false`.

## Build logs

An explicit log refresh reads the tracked task over HTTPS and checks the
complete immutable request. The helper requires a bound Run ID and Attempt,
then compares the log response against the configured device and that task's
request ID, internal task ID, Run ID and Attempt. It rechecks the local
tracking entry and Gateway configuration before returning. The browser sends
no identity parameters and renders only the returned lines as text. Starting a newer log or task status
query invalidates older log results.

The Gateway limits redacted output to 1,000 lines and 64 KiB of text and
reports clipping. The helper accepts at most 256 KiB of log-response JSON
and caps the escaped line payload returned to the browser at 24 KiB,
preserving an upstream truncation flag or setting it when it clips locally.
Missing or inconsistent identity, unexpected control characters, and
non-JSON responses are rejected. The raw GitHub archive stays server-side.

## Deployment coverage

Tests do not provision production handoffs or grants, modify a router, or run a
real dispatch or firmware build. Full SDK compilation, a target-device rpcd
permission check and production provisioning remain deployment validation.
Artifact delivery remains outside this scope.

## Querying and downloading verified firmware

The read ACL grants the parameterless `smart_upgrade.build_artifact` operation.
The helper resolves the latest entry in the private request journal, compares
the full immutable request against the authenticated Gateway task, and checks
the device, internal task, positive integer Run/Attempt, trusted code commit,
evidence commit and Build Input against the verified artifact record.
LuCI displays the verified filename, byte count and SHA256. A new status
lookup, submission or artifact lookup invalidates the prior selection. The view
repeats the artifact query immediately before enabling download. Both reads
must match the current task, attempt and selection digest, and the earlier
remaining lifetime applies. Each query checks the live upstream Run/Attempt.
A refresh only performs queries.

An explicit click posts a small form to the fixed same-origin
`/cgi-bin/smart-upgrade-artifact`. Its only fields are the LuCI session ID
and a confirmation digest of the current tracking reference and verified
record. The digest pins the selection. The CGI checks the live session's
ubus read access to `smart_upgrade.build_artifact` before contacting the
Gateway and again before sending the attachment. Keep the LuCI session
and form bodies out of access logs. The Gateway device credential stays
in the server-side HTTPS helper.

Provision a dedicated disk-backed `/mnt/smart-upgrade-delivery` directory,
owned by the CGI user with mode 0700, under an administrator-controlled
parent. The package does not create mounts or choose a router partition.
Without suitable staging, the query can succeed while download fails closed.
A nonblocking directory lock admits one download at a time. The maximum
file size is 256 MiB, with at least 8 MiB reserved free space. Each download
uses an anonymous temporary file, 64 KiB reads, exact Content-Length and
SHA256 validation. The helper rechecks the task, record and session before
sending headers and streams the same open descriptor to the browser.
CGI has a 120-second total deadline including output. A client interruption
can leave a partial attachment, which fails the advertised size/digest.
No archive, internal path or bearer is returned. Both public safety flags
remain false.

Deployment acceptance still needs the complete SDK package install, native
uhttpd CGI execution, rpcd session ACLs, HTTPS configuration and realistic
disk space, rate limits and timeout settings. Automated coverage uses
fixtures and Mock GitHub. No download authorizes installation.
