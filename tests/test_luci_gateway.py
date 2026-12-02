"""T16 server transport and LuCI result binding without a device or live Gateway."""

import hashlib
import io
import importlib.machinery
import importlib.util
import json
from pathlib import Path
import ssl
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "luci-app-smart-upgrade"
CLIENT = APP / "root/usr/libexec/smart-upgrade/gateway-client"
MODEL = APP / "htdocs/luci-static/resources/smart-upgrade/remote.js"
VIEW = APP / "htdocs/luci-static/resources/view/smart-upgrade/overview.js"
BEARER = "d" * 32 + "." + "s" * 43
REF = "e" * 48
TARGET = "a" * 48
RESOLUTION = "b" * 64
SUBJECT = {
    "snapshot_id": "urn:sha256:" + "c" * 64,
    "scan_generation": "c" * 64 + "-1700000000-19",
    "snapshot_sha256": "f" * 64,
}
FLAGS = {"dispatch_allowed": False, "flash_ready": False}


@pytest.fixture
def client():
    loader = importlib.machinery.SourceFileLoader("luci_gateway_client", str(CLIENT))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def write_private(path, obj):
    path.write_text(json.dumps(obj))
    path.chmod(0o600)


@pytest.fixture
def https_gateway(tmp_path, client):
    key, certificate = tmp_path / "key.pem", tmp_path / "certificate.pem"
    config = tmp_path / "openssl.cnf"
    config.write_text(
        "[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=extensions\n"
        "[dn]\nCN=localhost\n[extensions]\nsubjectAltName=DNS:localhost\nbasicConstraints=CA:TRUE\n"
    )
    subprocess.run(["openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-days", "1", "-config", str(config), "-keyout", str(key), "-out", str(certificate)],
                   check=True, capture_output=True, timeout=10)
    calls = []
    reply = {"status": 200, "content_type": "application/json", "body": b"{}"}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def request(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            calls.append((self.command, self.path, self.headers.get("Authorization"), raw))
            self.send_response(reply["status"])
            self.send_header("Content-Type", reply["content_type"])
            if reply.get("redirect"):
                self.send_header("Location", reply["redirect"])
            if not reply.get("unframed"):
                self.send_header("Content-Length", str(len(reply["body"])))
            self.end_headers()
            try:
                if reply.get("drip"):
                    for byte in reply["body"]:
                        self.wfile.write(bytes([byte]))
                        time.sleep(reply["drip"])
                else:
                    self.wfile.write(reply["body"])
            except OSError:
                pass

        do_GET = do_POST = request

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.load_cert_chain(certificate, key)
    server.socket = server_ctx.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    directory = tmp_path / "private"
    directory.mkdir(mode=0o700)
    write_private(directory / "gateway.json", {
        "url": f"https://localhost:{server.server_port}", "device_id": "device-test", "bearer": BEARER,
    })
    write_private(directory / "snapshot-ref.json", {
        "device_id": "device-test", "snapshot_ref": REF, **SUBJECT, "expires_at": int(time.time()) + 360,
    })
    client.CA_BUNDLE = str(certificate)
    try:
        yield directory, calls, reply, server.server_port
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


def targets(now):
    return {**FLAGS, "targets": [{
        "target_ref": TARGET, "resolution_digest": RESOLUTION, "distribution": "immortalwrt",
        "version": "25.12.2", "target": "x86/64", "profile": "generic",
        "filesystem": "ext4", "image_type": "combined-efi", "architecture": "x86_64",
        "package_manager": "apk", "verified_at": now - 1, "expires_at": now + 300,
        "private": BEARER,
    }]}


def analysis(now):
    return {
        **FLAGS, **SUBJECT, "resolution_digest": RESOLUTION, "status": "blocked",
        "blockers": ["BOOT_MODE_UNVERIFIED"], "expires_at": now + 150,
        "package_summary": {"installed": 3, "keep": 1, "replace": 0, "skip": 1, "review": 0, "block": 1},
        "storage_risk": {"status": "partial", "docker_present": True,
                         "firmware_overwrite_risks": ["unknown"], "private": BEARER},
        "private": {"token": BEARER, "ref": REF},
    }


def requested(**overrides):
    return json.dumps({"target_ref": TARGET, **SUBJECT, "ubus_rpc_session": "1" * 32,
                       **overrides}).encode()


def test_fixed_tls_calls_and_sanitized_analysis(client, https_gateway, capsys):
    directory, calls, reply, _ = https_gateway
    now = int(time.time())
    reply["body"] = json.dumps(targets(now)).encode()
    catalog = client.invoke("targets", {}, b'{"ubus_rpc_session":"11111111111111111111111111111111"}', directory)
    assert catalog["available"] and catalog["targets"][0]["target_ref"] == TARGET
    assert 0 < catalog["targets"][0]["remaining_ms"] <= 300_000
    assert calls == [("GET", "/targets", "Bearer " + BEARER, b"")]
    reply["body"] = json.dumps(analysis(now)).encode()
    result = client.invoke("analyze", SUBJECT, requested(), directory)
    assert result["available"] and result["status"] == "blocked"
    assert result["blockers"] == ["BOOT_MODE_UNVERIFIED"]
    assert result["snapshot_sha256"] == SUBJECT["snapshot_sha256"]
    assert 0 < result["remaining_ms"] <= 150_000
    assert result["flash_ready"] is result["dispatch_allowed"] is False
    assert calls[-1][:3] == ("POST", "/analysis", "Bearer " + BEARER)
    assert json.loads(calls[-1][3]) == {"snapshot_ref": REF, "target_ref": TARGET}
    assert BEARER not in json.dumps([catalog, result]) and REF not in json.dumps(result)
    assert capsys.readouterr() == ("", "")


def test_analysis_remaining_time_is_capped_by_local_reference(client):
    now = int(time.time())
    result = client.analysis_output(analysis(now), SUBJECT, {"expires_at": now + 10})
    assert result["expires_at"] == now + 10
    assert 0 < result["remaining_ms"] <= 10_000


@pytest.mark.parametrize("defect", ["missing", "expired", "device", "id", "generation", "bytes", "file_mode", "symlink"])
def test_reference_denied_before_network(client, https_gateway, defect):
    directory, calls, _, _ = https_gateway
    path = directory / "snapshot-ref.json"
    binding = json.loads(path.read_text())
    if defect == "missing":
        path.unlink()
    elif defect == "file_mode":
        path.chmod(0o644)
    elif defect == "symlink":
        path.rename(directory / "old-ref")
        path.symlink_to("old-ref")
    else:
        key = {"expired": "expires_at", "device": "device_id", "id": "snapshot_id",
               "generation": "scan_generation", "bytes": "snapshot_sha256"}[defect]
        binding[key] = 1 if defect == "expired" else "other"
        write_private(path, binding)
    with pytest.raises(client.Unavailable, match="SNAPSHOT_REFERENCE_UNAVAILABLE"):
        client.invoke("analyze", SUBJECT, requested(), directory)
    assert not calls


@pytest.mark.parametrize("field", ["endpoint", "bearer", "snapshot_ref", "raw_body", "path"])
def test_rpc_arguments_cannot_control_gateway_request(client, https_gateway, field):
    directory, calls, _, _ = https_gateway
    with pytest.raises(client.Unavailable, match="INVALID_REQUEST"):
        client.invoke("analyze", SUBJECT, requested(**{field: "synthetic"}), directory)
    assert not calls


@pytest.mark.parametrize("fault,code", [
    ("unavailable", "GATEWAY_UNAVAILABLE"), ("redirect", "GATEWAY_UNAVAILABLE"),
    ("oversize_declared", "GATEWAY_RESPONSE_INVALID"), ("oversize_unframed", "GATEWAY_RESPONSE_INVALID"),
    ("bad_json", "GATEWAY_RESPONSE_INVALID"), ("wrong_type", "GATEWAY_RESPONSE_INVALID"),
    ("wrong_scan", "TARGET_EVIDENCE_UNAVAILABLE"), ("unsafe_flags", "GATEWAY_RESPONSE_INVALID"),
])
def test_failed_gateway_responses_are_not_relayed(client, https_gateway, fault, code):
    directory, calls, reply, port = https_gateway
    body = analysis(int(time.time()))
    if fault == "unavailable":
        reply["status"] = 503
    elif fault == "redirect":
        reply.update(status=307, redirect=f"https://localhost:{port}/elsewhere")
    elif fault.startswith("oversize"):
        reply.update(body=b"x" * (client.MAX_REPLY + 1), unframed=fault.endswith("unframed"))
    elif fault == "bad_json":
        reply["body"] = b'{"available":true,"available":false}'
    elif fault == "wrong_type":
        reply.update(content_type="text/plain", body=json.dumps(body).encode())
    else:
        if fault == "wrong_scan":
            body["snapshot_sha256"] = "0" * 64
        else:
            body["dispatch_allowed"] = True
        reply["body"] = json.dumps(body).encode()
    with pytest.raises(client.Unavailable, match=code) as error:
        client.invoke("analyze", SUBJECT, requested(), directory)
    assert BEARER not in str(error.value) and REF not in str(error.value)
    assert len(calls) == 1


def test_hostname_mismatch_rejects_tls_before_sending_bearer(client, https_gateway):
    directory, calls, _, port = https_gateway
    settings = json.loads((directory / "gateway.json").read_text())
    settings["url"] = f"https://127.0.0.1:{port}"
    write_private(directory / "gateway.json", settings)
    with pytest.raises(ssl.SSLCertVerificationError):
        client.invoke("targets", {}, b"{}", directory)
    assert calls == []


def test_changed_local_scan_is_rejected_before_network(client, https_gateway):
    directory, calls, _, _ = https_gateway
    with pytest.raises(client.Unavailable, match="SNAPSHOT_REFERENCE_UNAVAILABLE"):
        client.invoke("analyze", SUBJECT, requested(scan_generation="b" * 64 + "-1700000000-19"), directory)
    assert not calls


def test_wall_clock_budget_includes_slow_continuous_response(client, https_gateway):
    directory, calls, reply, _ = https_gateway
    reply.update(drip=0.04, body=b" " * 60)
    code = (
        "import runpy,sys;"
        "p=runpy.run_path(sys.argv[1]);m=p['main'];"
        "m.__globals__.update(DIRECTORY=sys.argv[2],CA_BUNDLE=sys.argv[3],DEADLINE=0.7);"
        "sys.argv=['gateway-client','targets'];m()"
    )
    run = subprocess.run([sys.executable, "-I", "-c", code, str(CLIENT), str(directory), client.CA_BUNDLE],
                         input="{}", capture_output=True, text=True, check=True, timeout=2)
    output = json.loads(run.stdout)
    assert output["error_code"] == "GATEWAY_UNAVAILABLE"
    assert BEARER not in run.stdout + run.stderr and REF not in run.stdout + run.stderr
    assert len(calls) == 1


def run_node(program, payload):
    result = subprocess.run(["node", "-e", program, str(MODEL), str(VIEW)], input=json.dumps(payload),
                            capture_output=True, text=True, check=False, timeout=10)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


@pytest.mark.parametrize("event", ["match", "new_scan", "same_id_new_bytes", "target", "refresh",
                                   "out_of_order", "expired_response", "expired_display", "revoked"])
def test_luci_result_binding(event):
    program = r"""
const fs = require('fs'), assert = require('node:assert/strict');
const { event, scan, catalog, analysis } = JSON.parse(fs.readFileSync(0));
const { AnalysisDisplay, withDeadline } = new Function('baseclass', fs.readFileSync(process.argv[1], 'utf8'))({extend:x=>x});
const state = new AnalysisDisplay(), now = 5000;
const target = withDeadline({...catalog.targets[0], remaining_ms:300000}, now);
state.select(target);
const ticket = state.capture(state.begin(), scan, now);
assert(ticket);
let current = scan, response = withDeadline({...analysis, remaining_ms:150000}, now);
if (event === 'new_scan')
  current = {...scan, scan_generation: scan.scan_generation + '1'};
else if (event === 'same_id_new_bytes')
  current = {...scan, snapshot_sha256: '0'.repeat(64)};
else if (event === 'target')
  state.select({...target, target_ref:'1'.repeat(48)});
else if (event === 'refresh')
  state.select(null);
else if (event === 'revoked')
  response = {available:false,error_code:'RPC_UNAVAILABLE'};
else if (event === 'out_of_order') {
  const latest = state.capture(state.begin(), scan, now);
  assert.equal(state.accept(latest, {...response, status:'eligible'}, scan, now), true);
  assert.equal(state.accept(ticket, response, scan, now), false);
  process.stdout.write(JSON.stringify(state.result.status));
  return;
} else if (event === 'expired_response')
  response = {...response, deadline:now};
const accepted = state.accept(ticket, response, current, now);
if (event === 'expired_display') {
  assert.equal(accepted, true);
  assert.equal(state.expire(response.deadline), true);
}
process.stdout.write(JSON.stringify(state.result && state.result.status));
"""
    assert run_node(f"(function(){{{program}}})();", {
        "event": event, "scan": {**SUBJECT, "available": True, "integrity_status": "verified"},
        "catalog": targets(1700000000), "analysis": {**analysis(1700000000), "available": True},
    }) == {"match": "blocked", "out_of_order": "eligible"}.get(event)


@pytest.mark.parametrize("grants,expected", [
    ({"scan": True}, [True, False, False]),
    ({"analyze": True}, [False, True, False]),
    ({"build_submit": True}, [False, False, True]),
    ({"scan": "true", "analyze": 1}, [False, False, False]),
    (None, [False, False, False]),
])
def test_view_loads_independent_session_permissions(grants, expected):
    program = r"""
const fs = require('fs'), assert = require('node:assert/strict');
const grants = JSON.parse(fs.readFileSync(0));
let accessCalls = 0;
const rpc = {declare: spec => async () => {
  if (spec.object === 'session') {
    accessCalls++;
    throw new Error('Permission denied');
  }
  return {};
}};
const L = {env: {nodespec: {smart_upgrade_writes: grants}}};
const view = new Function('L','rpc','view',fs.readFileSync(process.argv[2], 'utf8'))(L, rpc, {extend:x=>x});
view.load().then(data => {
  assert.equal(accessCalls, 0);
  process.stdout.write(JSON.stringify(data.slice(4)));
});
"""
    assert run_node(program, grants) == expected


@pytest.mark.parametrize("event", ["match", "denied", "clock_slow", "clock_fast", "delayed",
                                   "status_denied", "status_unavailable", "late_after_denial"])
def test_panel_shows_only_current_verified_results(event):
    program = r"""
const fs = require('fs'), assert = require('node:assert/strict');
const { event, scan, catalog, analysis } = JSON.parse(fs.readFileSync(0));
const remote = new Function('baseclass', fs.readFileSync(process.argv[1], 'utf8'))({extend:x=>x});
const original = fs.readFileSync(process.argv[2], 'utf8');
const rpcCalls = [];
let clock = 0, statusChanged = false, current = scan, resolveAnalysis;
Date.now = () => (analysis.expires_at - 150) * 1000 +
  (event === 'clock_slow' ? -3600000 : event === 'clock_fast' ? 3600000 : 0);
const rpc = { declare: spec => (...args) => {
  rpcCalls.push({method: spec.method, args});
  if (spec.method === 'targets') return Promise.resolve({available:true,...catalog});
  if (spec.method === 'build_candidate' || spec.method === 'build_status')
    return Promise.resolve({available:false});
  if (spec.method === 'snapshot_identity') return Promise.resolve(current);
  if (spec.method === 'status') {
    if (!statusChanged) return Promise.resolve({scan_status:'completed'});
    if (event === 'status_unavailable') return Promise.resolve({available:false});
    return Promise.reject(new Error('Access denied'));
  }
  if (spec.method === 'analyze') {
    if (event === 'denied') return Promise.reject(new Error('Access denied'));
    if (event === 'late_after_denial') return new Promise(resolve => { resolveAnalysis = resolve; });
    clock += event === 'delayed' ? 150001 : 2500;
    return Promise.resolve(analysis);
  }
  throw new Error('Unexpected RPC method');
}};
const elements = [];
function E(tag, attributes, children) {
  const el = {
    tag, attributes, children: Array.isArray(children) ? children : children == null ? [] : [children],
    events: {}, value: '', text: '',
    get textContent() { return this.text; },
    set textContent(value) { this.text = value; this.children = []; },
    appendChild(child) { this.children.push(child); },
    replaceChildren(...children) { this.children = children; this.text = ''; },
    addEventListener(event, fn) { this.events[event] = fn; },
    querySelector() { return null; },
  };
  elements.push(el);
  return el;
}
let timer, pollOnce;
const window = {
  performance: { now: () => clock },
  clearTimeout() { timer = null; },
  setTimeout(fn, delay) { timer = {fn, delay}; },
};
const model = {display:String, bindEvidence: () => ({report:{available:true}})};
const view = new Function('rpc','model','remote','E','_','window','view','poll','document', original)(
  rpc, model, remote, E, x=>x, window, {extend:x=>x}, {add: fn => { pollOnce = fn; }},
  {querySelector: () => true});
for (const name of ['renderOverview', 'renderScanner', 'renderPackages', 'renderServicesAndStorage', 'renderReport'])
  view[name] = () => E('div', {});
view.render([{}, {}, {}, {}, true, true, true]);
(async function() {
  await new Promise(resolve => setImmediate(resolve));
  const select = elements.find(el => el.tag === 'select'), buttons = elements.filter(el => el.tag === 'button');
  select.value = catalog.targets[0].target_ref;
  select.events.change();
  assert.equal(buttons[1].disabled, false);
  const request = buttons[1].events.click();
  if (event === 'late_after_denial') await new Promise(resolve => setImmediate(resolve));
  else await request;
  const calls = rpcCalls.filter(call => call.method === 'analyze');
  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0].args, [select.value, scan.snapshot_id, scan.scan_generation, scan.snapshot_sha256]);
  const result = elements.find(el => el.attributes.role === 'status');
  if (['match', 'clock_slow', 'clock_fast', 'status_denied', 'status_unavailable'].includes(event))
    assert.equal(result.children[0].children[0], 'Blocked');
  if (event === 'clock_slow' || event === 'clock_fast') {
    assert.equal(timer.delay, 147500);
    clock += timer.delay;
    timer.fn();
  }
  if (['status_denied', 'status_unavailable', 'late_after_denial'].includes(event)) {
    current = {...scan, scan_generation: scan.scan_generation + '1'};
    statusChanged = true;
    await pollOnce();
    if (resolveAnalysis) {
      const identityCalls = rpcCalls.filter(call => call.method === 'snapshot_identity').length;
      resolveAnalysis(analysis);
      await request;
      assert.equal(rpcCalls.filter(call => call.method === 'snapshot_identity').length, identityCalls);
    }
    assert.equal(result.children.length, 0);
  }
  process.stdout.write(JSON.stringify(result.textContent || result.children[0].children[0]));
})().catch(e => { console.error(e); process.exit(1); });
"""
    now = int(time.time())
    catalog = targets(now)
    catalog["targets"][0]["remaining_ms"] = 300_000
    result = run_node(program, {
        "event": event, "scan": {**SUBJECT, "available": True, "integrity_status": "verified"},
        "catalog": catalog, "analysis": {**analysis(now), "available": True, "remaining_ms": 150_000},
    })
    assert result == {
        "match": "Blocked",
        "denied": "Unavailable — check Gateway access and permissions.",
        "clock_slow": "Unavailable — the target or analysis expired.",
        "clock_fast": "Unavailable — the target or analysis expired.",
        "delayed": "Unavailable — the target or analysis expired.",
        "status_denied": "Unavailable — current scan status could not be verified.",
        "status_unavailable": "Unavailable — current scan status could not be verified.",
        "late_after_denial": "Unavailable — current scan status could not be verified.",
    }[event]


class BinaryReply(io.BytesIO):
    def __init__(self, status, headers, data):
        super().__init__(data)
        self.status = status
        self.getheader = headers.get


@pytest.fixture
def build_environment(tmp_path, client, monkeypatch):
    from test_gateway_build_admission import app_client
    from test_gateway_t14b import request, seed_mock_admission, service

    store, _, github, worker = service(tmp_path)
    token = store.issue_credential("router-a", ttl_seconds=1800)
    build = request()
    admission_id, _ = seed_mock_admission(store, "router-a", build, token=token, grant=False)
    directory = tmp_path / "private"
    directory.mkdir(mode=0o700)
    write_private(directory / "gateway.json", {
        "device_id": "router-a", "bearer": token, "url": "https://gateway.test",
    })
    handoff = {
        "device_id": "router-a", "request": build.model_dump(), **SUBJECT,
        "expires_at": int(time.time()) + 120,
    }
    write_private(directory / "build-handoff.json", handoff)
    calls = []
    with app_client(store, worker) as gateway:
        def exchange(endpoint, bearer, path, data):
            assert endpoint == ("gateway.test", 443)
            calls.append((path, data))
            response = gateway.request(
                "GET" if data is None else "POST", path, json=data,
                headers={"Authorization": "Bearer " + bearer},
            )
            if response.status_code == 404:
                raise client.Unavailable("BUILD_TASK_NOT_FOUND")
            if response.status_code in (401, 403):
                raise client.Unavailable("GATEWAY_POLICY")
            if response.status_code in (409, 410) and data is None:
                raise client.Unavailable("GATEWAY_UNAVAILABLE")
            assert response.status_code in (200, 201)
            return response.json()

        class BinaryConnection:
            def request(self, method, path, headers):
                assert method == "GET" and path.endswith("/artifacts/content")
                calls.append((path, None))
                self.response = gateway.get(path, headers=headers)

            def getresponse(self):
                return BinaryReply(self.response.status_code, self.response.headers, self.response.content)

            def close(self):
                pass

        monkeypatch.setattr(client, "https_connection", lambda endpoint: BinaryConnection())
        monkeypatch.setattr(client, "exchange", exchange)
        yield directory, handoff, store, github, admission_id, calls


def build_rpc(client, directory, method, subject=SUBJECT, **params):
    return client.invoke(method, subject if method not in {"build_status", "build_logs"} else {},
                         json.dumps(params).encode(), directory)


def submit_build(client, directory, candidate, action=None):
    return build_rpc(client, directory, "build_submit",
                     confirmation=candidate["confirmation"], action=action or candidate["action"])


def test_build_response_loss_refresh_and_explicit_replay(client, build_environment, monkeypatch):
    from test_gateway_t14b import WORKFLOW

    directory, handoff, store, github, admission, calls = build_environment
    store.grant_build_dispatch(admission, WORKFLOW, int(time.time()) + 120)
    candidate = build_rpc(client, directory, "build_candidate")
    assert candidate["action"] == "submit"
    exchange = client.exchange

    def lose_reply(endpoint, bearer, path, data):
        # The persisted identity is already recoverable when the first POST starts.
        state = json.loads((directory / client.BUILD_STATE).read_text())
        assert state["requests"][state["latest"]]["request"] == handoff["request"]
        exchange(endpoint, bearer, path, data)
        raise TimeoutError

    with monkeypatch.context() as scope:
        scope.setattr(client, "exchange", lose_reply)
        with pytest.raises(TimeoutError):
            submit_build(client, directory, candidate)
    with pytest.raises(client.Unavailable, match="BUILD_ALREADY_TRACKED"):
        submit_build(client, directory, candidate)
    for _ in range(2):
        status = build_rpc(client, directory, "build_status", subject={})
        assert status["status"] in {"QUEUED", "RUNNING"}
        assert status["tracking_ref"] == candidate["confirmation"]
        assert status["flash_ready"] is status["dispatch_allowed"] is False
    assert [bool(data) for _, data in calls] == [True, False, False]
    retry = build_rpc(client, directory, "build_candidate")
    assert retry["action"] == "retry" and retry["confirmation"] == candidate["confirmation"]
    submit_build(client, directory, retry)
    assert calls[-1] == calls[0]
    assert github.dispatch_calls == 1
    assert (directory / client.BUILD_STATE).stat().st_mode & 0o777 == 0o600
    assert "bearer" not in (directory / client.BUILD_STATE).read_text()


def test_concurrent_submission_and_refresh_only_query(client, build_environment, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from test_gateway_t14b import WORKFLOW

    directory, _, store, github, admission, calls = build_environment
    store.grant_build_dispatch(admission, WORKFLOW, int(time.time()) + 120)
    candidate = build_rpc(client, directory, "build_candidate")
    exchange = client.exchange
    entered, resume = threading.Event(), threading.Event()

    def delayed_exchange(*args):
        if args[-1] is not None:
            entered.set()
            assert resume.wait(5)
        return exchange(*args)

    monkeypatch.setattr(client, "exchange", delayed_exchange)
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(submit_build, client, directory, candidate)
        try:
            assert entered.wait(5)
            with pytest.raises(client.Unavailable, match="BUILD_TRACKING_BUSY"):
                submit_build(client, directory, candidate)
            with pytest.raises(client.Unavailable, match="BUILD_TASK_NOT_FOUND"):
                build_rpc(client, directory, "build_status")
            assert calls == [("/builds/request-001", None)]
        finally:
            resume.set()
        assert future.result(timeout=5)["status"] == "QUEUED"
    assert github.dispatch_calls == 1
    assert len([data for _, data in calls if data]) == 1


@pytest.mark.parametrize("reason", ["missing_grant", "revoked", "expired"])
def test_gateway_still_rejects_unapproved_or_invalid_credential(client, build_environment, reason):
    from test_gateway_t14b import WORKFLOW

    directory, _, store, github, admission, calls = build_environment
    if reason != "missing_grant":
        store.grant_build_dispatch(admission, WORKFLOW, int(time.time()) + 120)
        token = json.loads((directory / "gateway.json").read_text())["bearer"]
        credential_id = store.authenticate(token).credential_id
        if reason == "revoked":
            store.revoke_credential(credential_id)
        else:
            with store._connect() as db:
                db.execute("UPDATE device_credentials SET expires_at=1 WHERE credential_id=?", (credential_id,))
    candidate = build_rpc(client, directory, "build_candidate")
    with pytest.raises(client.Unavailable, match="GATEWAY_POLICY"):
        submit_build(client, directory, candidate)
    assert len(calls) == 1 and github.dispatch_calls == 0
    assert build_rpc(client, directory, "build_candidate")["action"] == "retry"


@pytest.mark.parametrize("defect", ["missing", "expired", "device", "snapshot_id", "scan_generation",
                                   "snapshot_sha256", "injected", "replaced_input"])
def test_candidate_mismatch_denies_post(client, build_environment, defect):
    directory, handoff, _, _, _, calls = build_environment
    candidate = build_rpc(client, directory, "build_candidate")
    path = directory / "build-handoff.json"
    scan = SUBJECT.copy()
    if defect == "missing":
        path.unlink()
    elif defect == "injected":
        with pytest.raises(client.Unavailable, match="INVALID_REQUEST"):
            build_rpc(client, directory, "build_submit", confirmation=candidate["confirmation"],
                      action="submit", request_id="different")
    else:
        if defect == "expired":
            handoff["expires_at"] = 1
        elif defect == "device":
            handoff["device_id"] = "router-b"
        elif defect == "replaced_input":
            handoff["request"].update(build_input_digest="b" * 64, build_input_id="urn:sha256:" + "b" * 64)
        else:
            scan[defect] = {"snapshot_id": "urn:sha256:" + "b" * 64,
                            "scan_generation": "c" * 64 + "-1700000001-19",
                            "snapshot_sha256": "b" * 64}[defect]
        write_private(path, handoff)
    pattern = {"injected": None, "replaced_input": "BUILD_REQUEST_CONFLICT"}.get(defect, "BUILD_HANDOFF_UNAVAILABLE")
    if pattern:
        with pytest.raises(client.Unavailable, match=pattern):
            build_rpc(client, directory, "build_submit", scan, confirmation=candidate["confirmation"], action="submit")
    assert not calls and not (directory / client.BUILD_STATE).exists()


def test_scan_change_preserves_status_and_same_id_cannot_change_input(client, build_environment):
    directory, handoff, _, github, _, calls = build_environment
    candidate = build_rpc(client, directory, "build_candidate")
    with pytest.raises(client.Unavailable, match="GATEWAY_POLICY"):
        submit_build(client, directory, candidate)
    scan = {**SUBJECT, "scan_generation": "c" * 64 + "-1700000001-19"}
    with pytest.raises(client.Unavailable, match="BUILD_HANDOFF_UNAVAILABLE"):
        build_rpc(client, directory, "build_candidate", scan)
    assert build_rpc(client, directory, "build_status")["status"] == "VALIDATED"
    handoff.update(scan)
    handoff["request"].update(build_input_digest="b" * 64, build_input_id="urn:sha256:" + "b" * 64)
    write_private(directory / "build-handoff.json", handoff)
    with pytest.raises(client.Unavailable, match="BUILD_REQUEST_CONFLICT"):
        build_rpc(client, directory, "build_candidate", scan)
    config = json.loads((directory / "gateway.json").read_text())
    write_private(directory / "gateway.json", {**config, "device_id": "router-b"})
    with pytest.raises(client.Unavailable, match="BUILD_TRACKING_UNAVAILABLE"):
        build_rpc(client, directory, "build_status")
    assert [bool(data) for _, data in calls] == [True, False]
    assert github.dispatch_calls == 0


def test_tls_build_status_binds_full_request_and_404_never_posts(client, https_gateway):
    from test_gateway_t14b import request

    directory, calls, reply, _ = https_gateway
    build = request().model_dump()
    write_private(directory / "build-handoff.json", {
        "device_id": "device-test", "request": build, **SUBJECT,
        "expires_at": int(time.time()) + 120,
    })
    candidate = build_rpc(client, directory, "build_candidate")
    response = {**build, **FLAGS, "status": "DISPATCH_UNKNOWN", "private": BEARER,
                "internal_task_id": "12345678-1234-1234-1234-123456789012"}
    reply.update(status=201, body=json.dumps(response).encode())
    submitted = submit_build(client, directory, candidate)
    assert submitted == {"available": True, **FLAGS, "status": "DISPATCH_UNKNOWN",
                         "tracking_ref": candidate["confirmation"]}
    assert calls[0][:3] == ("POST", "/builds", "Bearer " + BEARER)
    assert json.loads(calls[0][3]) == build
    assert BEARER not in json.dumps(submitted)

    for http_status, body, code in [
        (404, {}, "BUILD_TASK_NOT_FOUND"),
        (503, {}, "GATEWAY_UNAVAILABLE"),
        (200, {**response, "build_input_digest": "0" * 64}, "GATEWAY_RESPONSE_INVALID"),
        (200, {**response, "dispatch_allowed": True}, "GATEWAY_RESPONSE_INVALID"),
    ]:
        reply.update(status=http_status, body=json.dumps(body).encode())
        with pytest.raises(client.Unavailable, match=code):
            build_rpc(client, directory, "build_status")
    reply.update(status=200, body=json.dumps(response).encode())
    assert build_rpc(client, directory, "build_status") == submitted
    assert [call[:2] for call in calls[1:]] == [("GET", "/builds/request-001")] * 5


def test_handoff_expiry_after_tracking_write_still_blocks_post(client, build_environment, monkeypatch):
    directory, handoff, _, github, _, calls = build_environment
    candidate = build_rpc(client, directory, "build_candidate")
    write = client.write_tracking

    def expire_after_write(directory, state):
        write(directory, state)
        write_private(directory / "build-handoff.json", {**handoff, "expires_at": 1})

    monkeypatch.setattr(client, "write_tracking", expire_after_write)
    with pytest.raises(client.Unavailable, match="BUILD_HANDOFF_UNAVAILABLE"):
        submit_build(client, directory, candidate)
    assert not calls and github.dispatch_calls == 0
    assert (directory / client.BUILD_STATE).exists()


@pytest.mark.parametrize("event", ["lost", "refresh", "unknown", "404", "denied", "out_of_order", "scan_changed",
                                   "log_text", "log_limited", "log_out_of_order", "log_task_switch",
                                   "artifact_new_query", "artifact_new_attempt", "artifact_switch", "artifact_late_attempt"])
def test_build_panel_requires_click_and_ignores_late_status(event):
    exercise_build_panel(event)


def exercise_build_panel(event, captured=None):
    # Evaluate the real view function with controllable RPC promises and DOM nodes.
    program = r"""
const fs = require('fs'), assert = require('node:assert/strict');
const { event, captured } = JSON.parse(fs.readFileSync(0));
const source = fs.readFileSync(process.argv[2], 'utf8');
const rpcCalls = [], nodes = [];
let resolveOld, resolveSubmit, resolveOldLog, statusReads = 0, logReads = 0, scanChanged = false;
const token = 'a'.repeat(64);
const nextToken = 'b'.repeat(64);
const logResult = (tracking_ref, text) => ({available:true, tracking_ref, lines:[text], truncated:true,
  dispatch_allowed:false, flash_ready:false});
const rpc = {declare: spec => (...args) => {
  rpcCalls.push([spec.method, ...args]);
  if (spec.method === 'build_candidate') return Promise.resolve(scanChanged ? {available:false} :
    {available:true, confirmation:token, action:event === 'refresh' ? 'retry' : 'submit'});
  if (captured && spec.method === 'build_status') return Promise.resolve(captured.status);
  if (captured && spec.method === 'build_artifact') return Promise.resolve(captured.artifacts.shift());
  if (spec.method === 'build_artifact') {
    assert.deepEqual(args, []);
    const result = {available:true, verified:true, filename:'verified.img', size_bytes:8192,
      sha256:token, remaining_ms:10000, confirmation:token, tracking_ref:token, attempt_ref:token,
      dispatch_allowed:false, flash_ready:false};
    if (!resolveOldLog) return new Promise(resolve => { resolveOldLog = () => resolve({...result, filename:'stale.img'}); });
    return Promise.resolve(event === 'artifact_late_attempt' ? {...result, attempt_ref:nextToken} : result);
  }
  if (spec.method === 'build_status') {
    ++statusReads;
    if (event.startsWith('artifact_')) return Promise.resolve({available:true, status:'SUCCEEDED',
      dispatch_allowed:false, flash_ready:false,
      tracking_ref:event === 'artifact_switch' && statusReads > 1 ? nextToken : token,
      attempt_ref:['artifact_new_attempt','artifact_late_attempt'].includes(event) && statusReads > 1 ? nextToken : token});
    if (event === 'out_of_order' && statusReads === 1)
      return new Promise(resolve => { resolveOld = resolve; });
    if (event === '404') return Promise.resolve({available:false, error_code:'BUILD_TASK_NOT_FOUND'});
    const active = event === 'log_task_switch' && statusReads > 1 ? nextToken : token;
    return Promise.resolve({available:true, tracking_ref:active, status:
      event === 'unknown' ? 'DISPATCH_UNKNOWN' : 'RUNNING'});
  }
  if (spec.method === 'build_logs') {
    assert.deepEqual(args, []);
    ++logReads;
    if (event === 'log_limited') return Promise.resolve({available:false, error_code:'GATEWAY_LIMITED'});
    if (['log_out_of_order', 'log_task_switch'].includes(event) && logReads === 1)
      return new Promise(resolve => { resolveOldLog = resolve; });
    const active = event === 'log_task_switch' && statusReads > 1 ? nextToken : token;
    return Promise.resolve(logResult(active, '<b>plain text</b>'));
  }
  if (spec.method === 'build_submit') {
    if (event === 'denied') return Promise.reject(new Error('Access denied'));
    return new Promise((_resolve, reject) => { resolveSubmit = () => reject(new Error('RPC lost')); });
  }
  throw new Error('Unexpected RPC method ' + spec.method);
}};
function E(tag, attrs, text) {
  if (Array.isArray(text)) assert.ok(!text.some(Array.isArray), 'LuCI expects a flat child list');
  const node = {tag, attrs, textContent:text, events:{}, addEventListener(k, fn) { this.events[k] = fn; },
                set innerHTML(value) { throw new Error('Unexpected HTML rendering'); }};
  nodes.push(node);
  return node;
}
const panel = new Function('rpc','E','_',
  source.slice(0, source.lastIndexOf('return view.extend(')) + 'return buildPanel(true);'
)(rpc, E, x=>x);
(async function() {
  await new Promise(resolve => setImmediate(resolve));
  const [submit, refresh, retry, logs] = nodes.filter(n=>n.tag === 'button');
  const [status, feedback, logStatus] = nodes.filter(n=>n.attrs.role === 'status');
  const logText = nodes.find(n=>n.tag === 'pre');
  const posts = () => rpcCalls.filter(call=>call[0] === 'build_submit');
  assert.equal(posts().length, 0);
  if (event === 'lost' || event === 'denied') {
    const first = submit.events.click();
    assert.equal(submit.disabled, true);
    assert.equal(submit.events.click(), undefined);
    if (resolveSubmit) resolveSubmit();
    await first;
    assert.deepEqual(posts(), [['build_submit',token,'submit']]);
    assert.match(feedback.textContent, /could not be confirmed/);
    await refresh.events.click();
    assert.equal(posts().length, 1);
  } else if (event === 'out_of_order') {
    await refresh.events.click();
    resolveOld({available:true,tracking_ref:token,status:'QUEUED'});
    await new Promise(resolve => setImmediate(resolve));
    assert.match(status.textContent, /RUNNING/);
  } else if (event === 'scan_changed') {
    scanChanged = true;
    panel.invalidateCandidate();
    await panel.check();
    assert.equal(submit.disabled, true);
    assert.equal(submit.events.click(), undefined);
    await refresh.events.click();
    assert.match(status.textContent, /RUNNING/);
  } else if (captured) {
    const [query, download] = nodes.filter(n=>n.tag === 'button').slice(-2);
    await query.events.click();
    assert.equal(captured.artifacts.length, 0);
    assert.equal(download.disabled, true);
    assert.match(nodes.filter(n=>n.attrs.role === 'status').at(-1).textContent, /unavailable/);
  } else if (event.startsWith('artifact_')) {
    const [query, download] = nodes.filter(n=>n.tag === 'button').slice(-2);
    const info = nodes.filter(n=>n.attrs.role === 'status').at(-1);
    const initial = query.events.click();
    if (event === 'artifact_new_query') await query.events.click();
    else if (event !== 'artifact_late_attempt') await refresh.events.click();
    resolveOldLog();
    await initial;
    assert.equal(download.disabled, event !== 'artifact_new_query');
    assert.ok(!info.textContent.includes('stale.img'));
    if (event === 'artifact_new_query') assert.match(info.textContent, /verified.img/);
    await refresh.events.click();
    assert.equal(download.disabled, true);
  } else if (event.startsWith('log_')) {
    assert.equal(logReads, 0);
    const first = logs.events.click();
    if (event === 'log_out_of_order') {
      await logs.events.click();
      resolveOldLog(logResult(token, 'stale log'));
    } else if (event === 'log_task_switch') {
      await refresh.events.click();
      resolveOldLog(logResult(token, 'stale task'));
      await first;
      assert.equal(logText.textContent, '');
      await logs.events.click();
    }
    await first;
    if (event === 'log_limited') {
      assert.match(logStatus.textContent, /limit was reached/);
      assert.equal(logText.textContent, '');
    } else {
      assert.equal(logText.textContent, '<b>plain text</b>');
      assert.equal(logStatus.textContent, 'Build logs truncated.');
    }
  } else {
    await refresh.events.click();
    assert.match(status.textContent, new RegExp({unknown:'DISPATCH_UNKNOWN',404:'not confirmed',refresh:'RUNNING'}[event]));
    if (event === 'refresh') {
      assert.equal(retry.disabled, false);
      assert.equal(submit.events.click(), undefined);
    }
  }
  const expected = event === 'lost' || event === 'denied' ? 1 : 0;
  assert.equal(posts().length, expected);
  process.stdout.write(JSON.stringify(expected));
})().catch(error => { console.error(error); process.exit(1); });
"""
    assert run_node(program, {"event": event, "captured": captured}) == int(event in {"lost", "denied"})


def test_refresh_reconciles_unknown_mock_dispatch_without_retry(client, build_environment):
    from test_gateway_t14b import WORKFLOW

    directory, _, store, github, admission, calls = build_environment
    store.grant_build_dispatch(admission, WORKFLOW, int(time.time()) + 120)
    github.raise_after_dispatch = True
    candidate = build_rpc(client, directory, "build_candidate")
    assert submit_build(client, directory, candidate)["status"] == "DISPATCH_UNKNOWN"
    assert build_rpc(client, directory, "build_status")["status"] == "QUEUED"
    assert [bool(data) for _, data in calls] == [True, False]
    assert github.dispatch_calls == 1


def test_build_logs_are_bound_read_only_and_redacted(client, build_environment):
    from test_gateway_t14b import WORKFLOW, log_zip

    directory, _, store, github, admission, calls = build_environment
    store.grant_build_dispatch(admission, WORKFLOW, int(time.time()) + 120)
    token = json.loads((directory / "gateway.json").read_text())["bearer"]
    github.logs = log_zip((f"<b>plain text</b>\x1b\nclient {token}\n"
                           "install CANARY-INSTALLATION-TOKEN-1\n").encode())
    candidate = build_rpc(client, directory, "build_candidate")
    submit_build(client, directory, candidate)
    calls.clear()
    output = build_rpc(client, directory, "build_logs")
    assert calls == [("/builds/request-001", None), ("/builds/request-001/logs", None)]
    assert output == {"available": True, **FLAGS, "tracking_ref": candidate["confirmation"],
                      "lines": ["<b>plain text</b>", "client [REDACTED_TOKEN]", "install [REDACTED_TOKEN]"],
                      "truncated": False}
    assert github.dispatch_calls == 1

    for field in ("request_id", "github_run_id", "github_run_attempt", "url"):
        with pytest.raises(client.Unavailable, match="INVALID_REQUEST"):
            build_rpc(client, directory, "build_logs", **{field: "foreign"})
    config_path = directory / "gateway.json"
    foreign = store.issue_credential("router-b", ttl_seconds=120)
    config = json.loads(config_path.read_text())
    write_private(config_path, {**config, "bearer": foreign})
    calls.clear()
    with pytest.raises(client.Unavailable, match="BUILD_TASK_NOT_FOUND"):
        build_rpc(client, directory, "build_logs")
    assert calls == [("/builds/request-001", None)]


def test_embedded_device_credential_is_redacted_before_gateway_and_luci_output(
    client, build_environment, monkeypatch,
):
    from test_gateway_t14b import WORKFLOW, log_zip

    directory, _, store, github, admission, calls = build_environment
    store.grant_build_dispatch(admission, WORKFLOW, int(time.time()) + 120)
    # Shape-only fixture. It is never registered as a credential.
    synthetic = "a" * 32 + "." + "Z" * 43
    github.logs = log_zip(f"{synthetic}\nref-{synthetic}\ncontext=job{synthetic}done ok\n".encode())
    candidate = build_rpc(client, directory, "build_candidate")
    submit_build(client, directory, candidate)
    calls.clear()
    exchange = client.exchange
    gateway_lines = []

    def observe_gateway(endpoint, bearer, path, data):
        if bearer == synthetic:
            pytest.fail("fixture must differ from the configured Bearer", pytrace=False)
        result = exchange(endpoint, bearer, path, data)
        if path.endswith("/logs"):
            gateway_lines.extend(result["lines"])
        return result

    monkeypatch.setattr(client, "exchange", observe_gateway)
    output = build_rpc(client, directory, "build_logs")
    expected = ["[REDACTED_TOKEN]", "ref-[REDACTED_TOKEN]", "context=job[REDACTED_TOKEN]done ok"]
    if any(synthetic in line for line in gateway_lines + output["lines"]):
        pytest.fail("synthetic device credential survived log redaction", pytrace=False)
    assert gateway_lines == output["lines"] == expected
    assert output["truncated"] is output["flash_ready"] is output["dispatch_allowed"] is False
    assert calls == [("/builds/request-001", None), ("/builds/request-001/logs", None)]
    assert github.dispatch_calls == 1


@pytest.mark.parametrize("defect", ["device", "task", "run", "attempt", "missing_attempt", "unbound_status", "lines",
                                   "bytes", "controls", "credential", "changed_task", "display_truncation"])
def test_build_logs_reject_unbound_replies_and_cap_display(client, build_environment, monkeypatch, defect):
    from test_gateway_t14b import WORKFLOW

    directory, _, store, _, admission, calls = build_environment
    store.grant_build_dispatch(admission, WORKFLOW, int(time.time()) + 120)
    candidate = build_rpc(client, directory, "build_candidate")
    submit_build(client, directory, candidate)
    exchange = client.exchange

    def log_exchange(endpoint, bearer, path, data):
        result = exchange(endpoint, bearer, path, data)
        if path.endswith("/logs"):
            if defect == "device":
                result["device_id"] = "router-b"
            elif defect == "task":
                result["internal_task_id"] = "00000000-0000-0000-0000-000000000000"
            elif defect == "run":
                result["github_run_id"] += 1
            elif defect == "attempt":
                result["github_run_attempt"] += 1
            elif defect == "missing_attempt":
                del result["github_run_attempt"]
            elif defect == "lines":
                result["lines"] = [""] * (client.MAX_LOG_LINES + 1)
            elif defect == "bytes":
                result["lines"] = ["界" * 1000] * 22
            elif defect == "controls":
                result["lines"] = ["unsafe\x1fline"]
            elif defect == "credential":
                result["lines"] = [bearer]
            elif defect == "display_truncation":
                result.update(lines=['"' * 1000] * 20, raw_archive="private-archive-canary")
            elif defect == "changed_task":
                state = json.loads((directory / client.BUILD_STATE).read_text())
                state["requests"]["request-002"] = {
                    "confirmation": "e" * 64,
                    "request": {**state["requests"][state["latest"]]["request"], "request_id": "request-002"},
                }
                state["latest"] = "request-002"
                client.write_tracking(directory, state)
        elif defect == "unbound_status":
            result["github_run_attempt"] = None
        return result

    monkeypatch.setattr(client, "exchange", log_exchange)
    calls.clear()
    if defect == "display_truncation":
        output = build_rpc(client, directory, "build_logs")
        assert output["truncated"] is True and 0 < len(output["lines"]) < 20
        assert len(json.dumps(output).encode()) < client.MAX_REPLY
        assert "private-archive-canary" not in json.dumps(output)
    else:
        code = {"unbound_status": "BUILD_LOGS_UNAVAILABLE", "changed_task": "BUILD_REQUEST_CONFLICT"}
        with pytest.raises(client.Unavailable, match=code.get(defect, "GATEWAY_RESPONSE_INVALID")):
            build_rpc(client, directory, "build_logs")
    expected = [("/builds/request-001", None)]
    if defect != "unbound_status":
        expected.append(("/builds/request-001/logs", None))
    assert calls == expected


@pytest.mark.parametrize(("fault", "code"), [
    ("limited", "GATEWAY_LIMITED"), ("oversized", "GATEWAY_RESPONSE_INVALID"),
    ("archive", "GATEWAY_RESPONSE_INVALID"),
])
def test_log_transport_limits_and_rejects_archives(client, https_gateway, fault, code):
    _, calls, reply, port = https_gateway
    if fault == "limited":
        reply["status"] = 429
    elif fault == "oversized":
        reply["body"] = b" " * (client.MAX_LOG_REPLY + 1)
    else:
        reply.update(content_type="application/zip", body=b"PK synthetic archive")
    with pytest.raises(client.Unavailable, match=code):
        client.exchange(("localhost", port), BEARER, "/builds/request-001/logs", None)
    assert [call[:2] for call in calls] == [("GET", "/builds/request-001/logs")]


@pytest.mark.parametrize("defect", ["symlink", "non_private", "write_failure"])
def test_unsafe_tracking_cannot_submit(client, build_environment, monkeypatch, defect):
    directory, _, _, github, _, calls = build_environment
    candidate = build_rpc(client, directory, "build_candidate")
    path = directory / client.BUILD_STATE
    if defect == "symlink":
        path.symlink_to(directory / "gateway.json")
    elif defect == "non_private":
        path.write_text("{}")
        path.chmod(0o644)
    else:
        def bad_write(*args):
            raise OSError("synthetic disk error")

        monkeypatch.setattr(client, "write_tracking", bad_write)
    expected = OSError if defect == "write_failure" else client.Unavailable
    with pytest.raises(expected):
        submit_build(client, directory, candidate)
    assert not calls and github.dispatch_calls == 0


def test_build_retry_requires_durable_tracking_after_directory_sync_failure(
    client, build_environment, monkeypatch,
):
    import os
    import stat

    from test_gateway_t14b import WORKFLOW

    directory, handoff, store, github, admission, calls = build_environment
    store.grant_build_dispatch(admission, WORKFLOW, int(time.time()) + 120)
    candidate = build_rpc(client, directory, "build_candidate")
    path = directory / client.BUILD_STATE
    fsync = os.fsync
    failed_syncs = []

    def fail_directory_sync(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            # The rename has already exposed the complete journal to readers.
            failed_syncs.append(path.read_bytes())
            raise OSError("synthetic directory fsync failure")
        fsync(fd)

    with monkeypatch.context() as scope:
        scope.setattr(client.os, "fsync", fail_directory_sync)
        with pytest.raises(OSError, match="synthetic directory fsync failure"):
            submit_build(client, directory, candidate)
        assert not calls and github.dispatch_calls == 0
        state = json.loads(path.read_bytes())
        request_id = handoff["request"]["request_id"]
        assert state["latest"] == request_id
        assert state["requests"][request_id]["request"] == handoff["request"]

        retry = build_rpc(client, directory, "build_candidate")
        assert retry["action"] == "retry"
        assert retry["confirmation"] == candidate["confirmation"]
        with pytest.raises(OSError, match="synthetic directory fsync failure"):
            submit_build(client, directory, retry)
        assert not calls and github.dispatch_calls == 0
        assert failed_syncs == [path.read_bytes()] * 2

    for _ in range(2):
        response = submit_build(client, directory, retry)
        assert response["status"] == "QUEUED"
        assert response["tracking_ref"] == candidate["confirmation"]
        assert response["flash_ready"] is response["dispatch_allowed"] is False
    assert calls == [("/builds", handoff["request"])] * 2
    assert json.loads(path.read_bytes()) == state
    assert github.dispatch_calls == 1


@pytest.fixture
def verified_delivery(client, build_environment, monkeypatch):
    from test_gateway_t14b import WORKFLOW, artifact_zip

    directory, _, store, github, admission, calls = build_environment
    store.grant_build_dispatch(admission, WORKFLOW, int(time.time()) + 120)
    submit_build(client, directory, build_rpc(client, directory, "build_candidate"))
    github.runs = [github.run(status="completed", conclusion="success")]
    task = store.get_task("router-a", "request-001")
    intent = store.get_dispatch_intent(task.internal_task_id)
    firmware = bytes(range(256)) * 350
    # Stored ZIP fixture stays below the verifier's ratio limit.
    github.artifact = artifact_zip(task, intent, firmware=firmware)
    calls.clear()
    receipt = build_rpc(client, directory, "build_artifact")
    assert github.dispatch_calls == 1 and all(data is None for _, data in calls)
    assert receipt["verified"] and receipt["flash_ready"] is receipt["dispatch_allowed"] is False
    assert receipt["sha256"] == hashlib.sha256(firmware).hexdigest()
    staging = directory.parent / "staging"
    staging.mkdir(mode=0o700)
    sessions = []
    monkeypatch.setattr(client, "require_session", sessions.append)
    return directory, staging, store, github, task, intent, receipt, firmware, sessions, calls


@pytest.mark.parametrize("event", ["ok", "replaced", "provenance", "attempt", "wrong_task",
                                   "revoked", "expired", "busy", "cross_device", "archive_truncated",
                                   "revoked_during_transfer", "switch_after_staging", "interrupted",
                                   "legacy_record"])
def test_verified_artifact_delivery(client, verified_delivery, monkeypatch, event):
    from test_gateway_t14b import artifact_zip

    directory, staging, store, github, task, intent, receipt, firmware, sessions, calls = verified_delivery
    token = client.configuration(directory)[0]["bearer"]
    output = io.BytesIO()
    query_pin = receipt["confirmation"]
    if event == "replaced":
        github.artifact = artifact_zip(task, intent, firmware=b"changed")
    if event == "provenance":
        github.artifact = artifact_zip(task, intent, firmware=firmware, mutate=lambda p: p.update(target={"x": 1}))
    if event == "attempt":
        github.runs = [github.run(status="completed", conclusion="success", run_attempt=2)]
    if event == "archive_truncated":
        github.artifact = github.artifact[:-32]
    if event == "wrong_task":
        query_pin = "0" * 64
    if event == "revoked":
        store.revoke_credential(token.split(".")[0])
    if event == "expired":
        with store._connect() as conn:
            conn.execute("UPDATE build_tasks SET expires_at=1")
    if event == "legacy_record":
        with store._connect() as conn:
            conn.execute("UPDATE verified_artifacts SET metadata_json=json_remove(metadata_json, '$.provenance_digest')")
    if event == "cross_device":
        config = client.configuration(directory)[0]
        write_private(directory / "gateway.json", {**config, "bearer": store.issue_credential("router-b", ttl_seconds=60)})
    if event == "busy":
        def busy(*args):
            raise BlockingIOError
        monkeypatch.setattr(client.fcntl, "flock", busy)
    if event in {"revoked_during_transfer", "switch_after_staging", "interrupted"}:
        receive = client.receive_firmware

        def during(response, record, file):
            if event == "interrupted":
                raise ConnectionResetError
            receive(response, record, file)
            if event == "revoked_during_transfer":
                store.revoke_credential(token.split(".")[0])
            else:
                (directory / client.BUILD_STATE).unlink()

        monkeypatch.setattr(client, "receive_firmware", during)

    if event == "ok":
        client.download_current(directory, staging, query_pin, "session", output)
        headers, data = output.getvalue().split(b"\r\n\r\n")
        assert data == firmware and len(data) == receipt["size_bytes"]
        assert hashlib.sha256(data).hexdigest() == receipt["sha256"]
        assert token.encode() not in headers and str(directory).encode() not in headers
        assert len(sessions) == 2
    else:
        with pytest.raises((ValueError, OSError, client.Unavailable)):
            client.download_current(directory, staging, query_pin, "session", output)
        assert not output.getvalue()
    assert list(staging.iterdir()) == []
    assert github.dispatch_calls == 1 and all(data is None for _, data in calls)


@pytest.mark.parametrize("change", ["sha256", "oversize", "short", "encoding", "status", "pin"])
def test_router_rejects_incomplete_or_unbound_binary(client, change):
    data = b"firmware"
    record = {"size_bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(), "provenance_digest": "f" * 64}
    headers = {"Content-Type": "application/octet-stream", "Content-Length": str(len(data)),
               "X-Provenance-SHA256": record["provenance_digest"]}
    if change == "oversize":
        headers["Content-Length"] = str(client.MAX_FIRMWARE + 1)
    if change == "encoding":
        headers["Content-Encoding"] = "gzip"
    if change == "pin":
        headers["X-Provenance-SHA256"] = "0" * 64
    if change == "short":
        data = data[:-1]
    if change == "sha256":
        data = b"mismatch"
    with pytest.raises(ValueError):
        client.receive_firmware(BinaryReply(201 if change == "status" else 200, headers, data), record, io.BytesIO())


@pytest.mark.parametrize("field,value", [
    ("device_id", "other"), ("internal_task_id", "other"), ("evidence_commit_sha", "f" * 40),
    ("build_input_digest", "f" * 64), ("trusted_code_commit_sha", None),
    ("github_run_id", None), ("github_run_attempt", True), ("github_run_attempt", 2),
    ("size_bytes", 256 * 1024 * 1024 + 1), ("filename", "/private/file"),
    ("filename", BEARER), ("provenance_digest", None),
])
def test_artifact_metadata_fails_closed(client, verified_delivery, monkeypatch, field, value):
    directory = verified_delivery[0]
    exchange = client.exchange

    def altered(endpoint, bearer, path, data):
        result = exchange(endpoint, bearer, path, data)
        if path.endswith("/artifacts"):
            result[field] = value
        return result

    monkeypatch.setattr(client, "exchange", altered)
    with pytest.raises(client.Unavailable):
        build_rpc(client, directory, "build_artifact")


def test_concurrent_download_keeps_one_private_spool(client, verified_delivery, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor

    directory, staging, _, _, _, _, receipt, firmware, _, calls = verified_delivery
    started, resume = threading.Event(), threading.Event()
    receive = client.receive_firmware

    def pause(response, record, stream):
        started.set()
        assert resume.wait(10)
        receive(response, record, stream)

    monkeypatch.setattr(client, "receive_firmware", pause)
    first, second = io.BytesIO(), io.BytesIO()
    with ThreadPoolExecutor(max_workers=1) as pool:
        active = pool.submit(client.download_current, directory, staging, receipt["confirmation"], "session", first)
        try:
            assert started.wait(10)
            with pytest.raises(BlockingIOError):
                client.download_current(directory, staging, receipt["confirmation"], "session", second)
        finally:
            resume.set()
        active.result(10)
    assert not second.getvalue() and first.getvalue().endswith(firmware)
    assert sum(path.endswith("/content") for path, _ in calls) == 1


def test_download_acl_uses_exact_rpc_permission(client, monkeypatch):
    calls = []
    def denied(argv, *, input, **kwargs):
        calls.append((argv, json.loads(input)))
        return subprocess.CompletedProcess(argv, 0, stdout=b'{"access":false}')
    monkeypatch.setattr(client.subprocess, "run", denied)
    session = "1" * 32
    for value in ["0" * 32, "bad", session]:
        with pytest.raises(ValueError):
            client.require_session(value)
    assert len(calls) == 1
    argv, query = calls[0]
    assert session not in repr(argv) and query == {
        "ubus_rpc_session": session, "scope": "ubus", "object": "smart_upgrade", "function": "build_artifact"
    }


@pytest.mark.parametrize("method,query,extra,accepted", [
    ("POST", "", "", True), ("GET", "", "", False), ("POST", "url=ignored", "", False),
    ("POST", "", "&path=untrusted", False), ("POST", "", "&request_id=untrusted", False),
    ("POST", "", "&attempt=2", False),
])
def test_cgi_accepts_only_session_and_selection(client, monkeypatch, method, query, extra, accepted):
    from types import SimpleNamespace
    body = ("sessionid=" + "a" * 32 + "&confirmation=" + "b" * 64 + extra).encode()
    output = io.BytesIO()
    monkeypatch.setenv("REQUEST_METHOD", method)
    monkeypatch.setenv("QUERY_STRING", query)
    monkeypatch.setenv("CONTENT_TYPE", "application/x-www-form-urlencoded")
    monkeypatch.setenv("CONTENT_LENGTH", str(len(body)))
    monkeypatch.setattr(client, "sys", SimpleNamespace(stdin=SimpleNamespace(buffer=io.BytesIO(body)),
                                                       stdout=SimpleNamespace(buffer=output)))
    monkeypatch.setattr(client.signal, "signal", lambda *args: None)
    monkeypatch.setattr(client.signal, "alarm", lambda *args: None)
    calls = []
    monkeypatch.setattr(client, "download_current", lambda *args: calls.append(args))
    client.artifact_cgi()
    if accepted:
        assert calls == [(client.DIRECTORY, client.STAGING, "b" * 64, "a" * 32, output)]
    else:
        assert not calls and output.getvalue().startswith(b"Status: 403")

def test_view_rechecks_artifact_when_terminal_task_status_still_points_to_old_attempt(client, verified_delivery):
    directory, _, _, github, _, _, first, _, _, calls = verified_delivery
    github.runs = [github.run(status="completed", conclusion="success", run_attempt=2)]
    status = build_rpc(client, directory, "build_status")
    assert status["status"] == "SUCCEEDED" and status["attempt_ref"] == first["attempt_ref"]
    with pytest.raises(client.Unavailable) as denied:
        build_rpc(client, directory, "build_artifact")
    exercise_build_panel("upstream_rerun", {"status": status, "artifacts": [first, client.error(str(denied.value))]})
    assert github.dispatch_calls == 1 and all(data is None for _, data in calls)
