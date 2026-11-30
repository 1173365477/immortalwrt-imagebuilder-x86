'use strict';
'require view';
'require rpc';
'require ui';
'require poll';
'require smart-upgrade.model as model';
'require smart-upgrade.remote as remote';

var callStatus = rpc.declare({ object: 'smart_upgrade', method: 'status', expect: {} });
var callScan = rpc.declare({ object: 'smart_upgrade', method: 'scan', expect: {} });
var callSnapshot = rpc.declare({ object: 'smart_upgrade', method: 'snapshot', expect: {} });
var callPlan = rpc.declare({ object: 'smart_upgrade', method: 'plan', expect: {} });
var callReport = rpc.declare({ object: 'smart_upgrade', method: 'report', expect: {} });
var callTargets = rpc.declare({ object: 'smart_upgrade', method: 'targets', expect: {} });
var callSnapshotIdentity = rpc.declare({ object: 'smart_upgrade', method: 'snapshot_identity', expect: {} });
var callAnalyze = rpc.declare({ object: 'smart_upgrade', method: 'analyze', params: [ 'target_ref', 'snapshot_id', 'scan_generation', 'snapshot_sha256' ], expect: {} });

var callBuildCandidate = rpc.declare({ object: 'smart_upgrade', method: 'build_candidate', expect: {} });
var callBuildStatus = rpc.declare({ object: 'smart_upgrade', method: 'build_status', expect: {} });
var callArtifact = rpc.declare({ object: 'smart_upgrade', method: 'build_artifact', expect: {} });
var callBuildLogs = rpc.declare({ object: 'smart_upgrade', method: 'build_logs', expect: {} });
var callBuildSubmit = rpc.declare({ object: 'smart_upgrade', method: 'build_submit', params: [ 'confirmation', 'action' ], expect: {} });

var callAccess = rpc.declare({ object: 'session', method: 'access',
	params: [ 'scope', 'object', 'function' ], expect: { access: false } });

function canCall(method) {
	return callAccess('ubus', 'smart_upgrade', method).then(function(access) {
		return access === true;
	}).catch(function() { return false; });
}

function rpcFallback(error) {
	return {
		available: false,
		error_code: 'RPC_UNAVAILABLE',
		error_message: error && error.message ? error.message : _('Permission denied or RPC unavailable'),
		dispatch_allowed: false,
		flash_ready: false
	};
}

function badge(value) {
	var text = model.display(value);
	var safe = [ 'ok', 'completed', 'matched', 'consistent', 'official', 'running' ].indexOf(String(value)) >= 0;
	var danger = [ 'failed', 'blocked', 'mismatch', 'conflict', 'third_party' ].indexOf(String(value)) >= 0;
	return E('span', { 'class': 'smart-upgrade-badge ' + (safe ? 'is-ok' : danger ? 'is-danger' : 'is-unknown') }, text);
}

function section(title, description, content) {
	return E('section', { 'class': 'cbi-section smart-upgrade-section' }, [
		E('h2', {}, title),
		description ? E('p', { 'class': 'smart-upgrade-description' }, description) : ''
	].concat(content));
}

function keyValueTable(rows) {
	return E('div', { 'class': 'table smart-upgrade-kv' }, rows.map(function(row) {
		return E('div', { 'class': 'tr' }, [
			E('div', { 'class': 'td left', 'data-title': _('Field') }, row[0]),
			E('div', { 'class': 'td left', 'data-title': _('Value') }, row[1])
		]);
	}));
}

function messageList(values, className) {
	if (!Array.isArray(values) || !values.length)
		return E('p', { 'class': 'smart-upgrade-muted' }, _('None reported'));
	return E('ul', { 'class': className || '' }, values.map(function(value) {
		return E('li', {}, String(value));
	}));
}

function gatewayError(response) {
	switch (response && response.error_code) {
	case 'SNAPSHOT_UNVERIFIED':
	case 'SNAPSHOT_CHANGED':
		return _('Unknown — a current verified scan is required.');
	case 'SNAPSHOT_REFERENCE_UNAVAILABLE':
		return _('Unavailable — this scan has no current Gateway reference.');
	case 'TARGET_EVIDENCE_UNAVAILABLE':
		return _('Unavailable — refresh the targets and verify the current scan reference.');
	case 'GATEWAY_LIMITED':
		return _('Unavailable — the Gateway request limit was reached.');
	default:
		return _('Unavailable — check Gateway access and permissions.');
	}
}

function targetLabel(target) {
	return [ target.distribution, target.version, target.target, target.profile, target.filesystem,
		target.image_type, target.architecture, target.package_manager ].join(' · ');
}

function expiryText(expiresAt) {
	return new Date(expiresAt * 1000).toLocaleString();
}

function buildPanel(canSubmit) {
	var candidate = null, pending = false, candidateSequence = 0, statusSequence = 0;
	var tracking = null, logSequence = 0;
	var button = E('button', { 'class': 'cbi-button cbi-button-action', 'type': 'button', 'disabled': true },
		_('Submit build request'));
	var refresh = E('button', { 'class': 'cbi-button', 'type': 'button' }, _('Refresh build status'));
	var retry = E('button', { 'class': 'cbi-button', 'type': 'button', 'disabled': true },
		_('Retry recorded request'));
	var status = E('p', { 'role': 'status', 'aria-live': 'polite' });
	var feedback = E('p', { 'role': 'status', 'aria-live': 'polite' });
	var logButton = E('button', { 'class': 'cbi-button', 'type': 'button', 'disabled': true }, _('Load build logs'));
	var logStatus = E('p', { 'role': 'status', 'aria-live': 'polite' });
	var logText = E('pre', { 'class': 'smart-upgrade-report', 'hidden': true });
	var artifactButton = E('button', { 'class': 'cbi-button', 'type': 'button', 'disabled': true }, _('Check verified firmware'));
	var downloadButton = E('button', { 'class': 'cbi-button', 'type': 'button', 'disabled': true }, _('Download verified firmware'));
	var artifactStatus = E('p', { 'role': 'status', 'aria-live': 'polite' });
	var artifactSequence = 0, attempt = null, selection = null, expires = 0, expiryTimer;

	function clearArtifact() {
		++artifactSequence;
		clearTimeout(expiryTimer);
		selection = null;
		downloadButton.disabled = true;
		artifactStatus.textContent = '';
	}

	function checkArtifact() {
		clearArtifact();
		if (!tracking || !attempt)
			return;
		var sequence = artifactSequence, started = performance.now();
		return callArtifact().catch(function() { return null; }).then(function(reply) {
			if (sequence !== artifactSequence)
				return;
			if (!reply || reply.available !== true || reply.verified !== true ||
			    reply.tracking_ref !== tracking || reply.attempt_ref !== attempt ||
			    reply.dispatch_allowed !== false || reply.flash_ready !== false ||
			    !/^[a-f0-9]{64}$/.test(reply.confirmation) || !/^[a-f0-9]{64}$/.test(reply.sha256) ||
			    typeof reply.filename !== 'string' || !Number.isSafeInteger(reply.size_bytes) || reply.size_bytes <= 0 ||
			    !Number.isSafeInteger(reply.remaining_ms) || started + reply.remaining_ms <= performance.now()) {
				artifactStatus.textContent = _('Verified firmware unavailable.');
				return;
			}
			var recheckStarted = performance.now();
			return callArtifact().catch(function() { return null; }).then(function(current) {
				if (sequence !== artifactSequence)
					return;
				expires = started + reply.remaining_ms;
				if (!current || current.available !== true || current.tracking_ref !== tracking ||
				    current.attempt_ref !== attempt || current.verified !== true ||
				    current.confirmation !== reply.confirmation || current.filename !== reply.filename ||
				    current.size_bytes !== reply.size_bytes || current.sha256 !== reply.sha256 ||
				    current.flash_ready !== false || current.dispatch_allowed !== false ||
				    !Number.isSafeInteger(current.remaining_ms) ||
				    performance.now() >= Math.min(expires, recheckStarted + current.remaining_ms)) {
					artifactStatus.textContent = _('Verified firmware unavailable.');
					return;
				}
				expires = Math.min(expires, recheckStarted + current.remaining_ms);
				selection = reply.confirmation;
				artifactStatus.textContent = _('Verified') + ' · ' + reply.filename + ' · ' + reply.size_bytes +
					' B · SHA256 ' + reply.sha256;
				downloadButton.disabled = false;
				expiryTimer = setTimeout(clearArtifact, Math.min(expires - performance.now(), 2147483647));
			});
		});
	}

	function downloadArtifact() {
		if (!selection || performance.now() >= expires)
			return clearArtifact();
		var form = E('form', { method: 'post', action: '/cgi-bin/smart-upgrade-artifact' }, [
			E('input', { type: 'hidden', name: 'sessionid', value: rpc.getSessionID() }),
			E('input', { type: 'hidden', name: 'confirmation', value: selection })
		]);
		document.body.appendChild(form);
		form.submit();
		form.remove();
	}

	var unavailable = _('Build status unavailable. Refresh to check the recorded request.');

	function showCandidate(reply) {
		candidate = canSubmit && reply && reply.available === true && typeof reply.confirmation === 'string' &&
			/^[a-f0-9]{64}$/.test(reply.confirmation) &&
			(reply.action === 'submit' || reply.action === 'retry') ? reply : null;
		button.disabled = pending || !candidate || candidate.action !== 'submit';
		retry.disabled = pending || !candidate || candidate.action !== 'retry';
	}

	function loadCandidate() {
		var sequence = ++candidateSequence;
		showCandidate(null);
		return callBuildCandidate().catch(function() { return null; }).then(function(reply) {
			if (sequence === candidateSequence)
				showCandidate(reply);
		});
	}

	function loadStatus() {
		var sequence = ++statusSequence;
		clearLogs();
		return callBuildStatus().catch(function() { return null; }).then(function(reply) {
			if (sequence !== statusSequence)
				return;
			if (reply && reply.available === true) {
				status.textContent = _('Gateway build status') + ' · ' + reply.status;
				if (typeof reply.tracking_ref === 'string' && /^[a-f0-9]{64}$/.test(reply.tracking_ref)) {
					tracking = reply.tracking_ref;
					attempt = typeof reply.attempt_ref === 'string' && /^[a-f0-9]{64}$/.test(reply.attempt_ref) ? reply.attempt_ref : null;
					artifactButton.disabled = !attempt || !['VERIFYING_ARTIFACT', 'SUCCEEDED'].includes(reply.status);
					logButton.disabled = false;
				}
			} else if (reply && reply.error_code === 'BUILD_NOT_TRACKED')
				status.textContent = _('No recorded build request.');
			else if (reply && reply.error_code === 'BUILD_TASK_NOT_FOUND')
				status.textContent = _('The Gateway has not confirmed the recorded request.');
			else
				status.textContent = unavailable;
		});
	}

	function clearLogs() {
		clearArtifact();
		attempt = null;
		artifactButton.disabled = true;
		++logSequence;
		tracking = null;
		logButton.disabled = true;
		logText.textContent = '';
		logText.hidden = true;
		logStatus.textContent = '';
	}

	function loadLogs() {
		if (!tracking)
			return;
		var sequence = ++logSequence;
		var requested = tracking;
		logText.textContent = '';
		logText.hidden = true;
		logStatus.textContent = _('Loading build logs…');
		return callBuildLogs().catch(function() { return null; }).then(function(reply) {
			if (sequence !== logSequence || requested !== tracking)
				return;
			if (!reply || reply.available !== true || reply.tracking_ref !== requested ||
			    reply.dispatch_allowed !== false || reply.flash_ready !== false ||
			    typeof reply.truncated !== 'boolean' || !Array.isArray(reply.lines) ||
			    !reply.lines.every(function(line) { return typeof line === 'string'; })) {
				logStatus.textContent = reply && reply.error_code === 'GATEWAY_LIMITED' ?
					_('Build logs unavailable. The Gateway request limit was reached.') : _('Build logs unavailable.');
				return;
			}
			logText.textContent = reply.lines.join('\n');
			logText.hidden = reply.lines.length === 0;
			logStatus.textContent = reply.truncated ? _('Build logs truncated.') :
				(reply.lines.length ? '' : _('No build log lines available.'));
		});
	}

	function submit(action) {
		if (pending || !candidate || candidate.action !== action)
			return;
		var requested = candidate;
		pending = true;
		++candidateSequence;
		++statusSequence;
		clearLogs();
		showCandidate(null);
		status.textContent = _('Submitting build request…');
		feedback.textContent = '';
		return callBuildSubmit(requested.confirmation, requested.action).catch(function() { return null; }).then(function(reply) {
			if (!reply || reply.available !== true || reply.tracking_ref !== requested.confirmation)
				feedback.textContent = _('Submission could not be confirmed. Check permissions and the recorded task status.');
			pending = false;
			return Promise.all([ loadCandidate(), loadStatus() ]);
		});
	}

	button.addEventListener('click', function() { return submit('submit'); });
	retry.addEventListener('click', function() { return submit('retry'); });
	refresh.addEventListener('click', loadStatus);
	logButton.addEventListener('click', loadLogs);
	artifactButton.addEventListener('click', checkArtifact);
	downloadButton.addEventListener('click', downloadArtifact);
	loadCandidate();
	loadStatus();
	return {
		node: section(_('Gateway build request'), _('A current admitted request and independent Gateway authorization are required.'), [
			button, retry, refresh, status, feedback, logButton, logStatus, logText, artifactButton, artifactStatus, downloadButton
		]),
		check: loadCandidate,
		invalidateCandidate: function() {
			++candidateSequence;
			showCandidate(null);
		}
	};
}

function remotePanel(canAnalyze) {
	var state = new remote.AnalysisDisplay();
	var catalog = [], refreshSequence = 0, expiryTimer;
	var normalMessage = _('Unknown — no current analysis.');
	var now = function() { return window.performance.now(); };
	var select = E('select', { 'class': 'cbi-input-select', 'aria-label': _('Gateway target') });
	var refresh = E('button', { 'class': 'cbi-button', 'type': 'button' }, _('Refresh targets'));
	var analyze = E('button', { 'class': 'cbi-button cbi-button-action', 'type': 'button', 'disabled': true }, _('Analyze'));
	var targetDetails = E('p', { 'class': 'smart-upgrade-muted' });
	var resultNode = E('div', { 'role': 'status', 'aria-live': 'polite' });

	function populate() {
		select.replaceChildren(E('option', { 'value': '' }, _('Select target')));
		catalog = catalog.filter(function(target) {
			return remote.fresh(target.deadline, now());
		});
		catalog.forEach(function(target) {
			select.appendChild(E('option', { 'value': target.target_ref }, targetLabel(target)));
		});
		select.value = state.target ? state.target.target_ref : '';
	}

	function show(message) {
		window.clearTimeout(expiryTimer);
		if (state.expire(now())) {
			populate();
			message = _('Unavailable — the target or analysis expired.');
		}
		var target = state.target;
		var result = state.result;
		analyze.disabled = !canAnalyze || !target || state.pending;
		targetDetails.textContent = target ? _('Target expires') + ' ' + expiryText(target.expires_at) : '';
		if (result) {
			var packages = result.package_summary;
			var storage = result.storage_risk;
			resultNode.replaceChildren(
				E('p', {}, result.status === 'blocked' ? _('Blocked') : _('Eligible for migration analysis')),
				E('p', {}, _('Analysis expires') + ' ' + expiryText(result.expires_at)),
				messageList(result.blockers, 'smart-upgrade-errors'),
				keyValueTable([
					[ _('Installed packages'), packages.installed ],
					[ _('Keep / replace / skip'), [ packages.keep, packages.replace, packages.skip ].join(' / ') ],
					[ _('Review / block'), [ packages.review, packages.block ].join(' / ') ],
					[ _('Docker present'), storage.docker_present ? _('Yes') : storage.status === 'ok' ? _('No') : _('Unknown') ],
					[ _('Storage evidence'), model.display(storage.status) ],
					[ _('Disk overwrite risks'), storage.firmware_overwrite_risks.join(', ') || _('Unknown') ]
				])
			);
		} else {
			resultNode.textContent = message || normalMessage;
		}
		var expiry = catalog.reduce(function(earliest, entry) {
			return Math.min(earliest, entry.deadline);
		}, result ? result.deadline : Infinity);
		if (Number.isFinite(expiry)) {
			expiryTimer = window.setTimeout(function() {
				populate();
				show(message);
			}, Math.max(0, Math.min(2147483647, Math.ceil(expiry - now()))));
		}
	}

	function loadTargets() {
		var turn = ++refreshSequence;
		state.select(null);
		catalog = [];
		populate();
		show(_('Loading targets…'));
		var startedAt = now();
		return callTargets().catch(function() { return null; }).then(function(reply) {
			if (turn !== refreshSequence)
				return;
			if (reply && reply.available === true && Array.isArray(reply.targets))
				catalog = reply.targets.map(function(target) { return remote.withDeadline(target, startedAt); })
					.filter(Boolean);
			populate();
			show(catalog.length ? normalMessage : gatewayError(reply));
		});
	}

	function requestAnalysis() {
		if (!canAnalyze)
			return;
		var sequence = state.begin();
		show(_('Analyzing the current scan…'));
		return callSnapshotIdentity().catch(function() { return null; }).then(function(before) {
			var ticket = state.capture(sequence, before, now());
			if (!ticket) {
				if (sequence === state.sequence) {
					state.invalidate();
					show(gatewayError(before || { error_code: 'SNAPSHOT_UNVERIFIED' }));
				}
				return;
			}
			var startedAt = now();
			return callAnalyze(ticket.target_ref, ticket.scan.snapshot_id, ticket.scan.scan_generation,
				ticket.scan.snapshot_sha256).catch(function() { return null; }).then(function(reply) {
				if (sequence !== state.sequence)
					return;
				return callSnapshotIdentity().catch(function() { return null; }).then(function(after) {
					if (sequence !== state.sequence)
						return;
					var result = remote.withDeadline(reply, startedAt);
					var checkedAt = now();
					if (state.accept(ticket, result, after, checkedAt))
						show();
					else if (result && !remote.fresh(result.deadline, checkedAt))
						show(_('Unavailable — the target or analysis expired.'));
					else
						show(gatewayError(result ? { error_code: 'SNAPSHOT_CHANGED' } : reply));
				});
			});
		});
	}

	select.addEventListener('change', function() {
		var target = catalog.find(function(entry) {
			return entry.target_ref === select.value && remote.fresh(entry.deadline, now());
		});
		state.select(target || null);
		show();
	});
	refresh.addEventListener('click', loadTargets);
	analyze.addEventListener('click', requestAnalysis);
	populate();
	show();
	loadTargets();
	return {
		node: section(_('Gateway targets and analysis'),
			_('Eligibility describes migration analysis. Dispatch and flashing are disabled.'),
			E('div', {}, [ E('div', { 'class': 'smart-upgrade-actions' }, [ select, refresh, analyze ]),
				targetDetails, resultNode ])),
		invalidate: function(message) {
			state.invalidate();
			show(message);
		},
		check: function(status) {
			if (!status || status.available === false || status.error_code ||
			    [ 'idle', 'running', 'completed', 'partial' ].indexOf(status.scan_status) < 0) {
				this.invalidate(_('Unavailable — current scan status could not be verified.'));
				return Promise.resolve();
			}
			if (status.scan_status === 'running') {
				this.invalidate();
				return Promise.resolve();
			}
			if (!state.scan || !(state.pending || state.result))
				return Promise.resolve();
			var pending = state.sequence;
			return callSnapshotIdentity().catch(function() { return null; }).then(function(current) {
				if (pending === state.sequence && state.observe(current, now())) {
					populate();
					show();
				}
			});
		}
	};
}

return view.extend({
	load: function() {
		return Promise.all([
			callStatus().catch(rpcFallback),
			callSnapshot().catch(rpcFallback),
			callPlan().catch(rpcFallback),
			callReport().catch(rpcFallback),
			canCall('scan'), canCall('analyze'), canCall('build_submit')
		]);
	},

	handleScan: function(ev) {
		if (this.remotePanel)
			this.remotePanel.invalidate();
		if (this.buildPanel)
			this.buildPanel.invalidateCandidate();
		var button = ev.currentTarget;
		button.disabled = true;
		button.classList.add('spinning');
		return callScan().then(function(result) {
			if (result.error_code)
				throw new Error(result.error_message || result.error_code);
			window.location.reload();
		}).catch(function(error) {
			ui.addNotification(null, E('p', {}, [ _('Read-only scan failed: '), error.message ]));
			button.disabled = false;
			button.classList.remove('spinning');
		});
	},

	handleExport: function(report) {
		var suffix = String(report.snapshot_id || 'unknown').replace(/^urn:sha256:/, '').slice(0, 16);
		var blob = new Blob([ report.content || '' ], { type: 'text/markdown;charset=utf-8' });
		var url = URL.createObjectURL(blob);
		var anchor = document.createElement('a');
		anchor.href = url;
		anchor.download = 'migration-report-' + suffix + '.md';
		document.body.appendChild(anchor);
		anchor.click();
		anchor.remove();
		URL.revokeObjectURL(url);
	},

	renderOverview: function(snapshot, report) {
		var value = model.overview(snapshot, report);
		return section(_('System and target overview'),
			_('Target fields are shown only when a Migration Plan is bound to the current Snapshot.'),
			keyValueTable([
				[ _('Distribution'), value.distribution ],
				[ _('Current version'), value.current_version ],
				[ _('Target version'), value.target_version ],
				[ _('Current target / profile'), value.current_target + ' / ' + value.current_profile ],
				[ _('Current architecture'), value.current_architecture ],
				[ _('Current package manager'), value.current_package_manager ],
				[ _('Target target / profile'), value.target_target + ' / ' + value.target_profile ],
				[ _('Target architecture'), value.target_architecture ],
				[ _('Target package manager'), value.target_package_manager ],
				[ _('Boot mode'), badge(snapshot && snapshot.system && snapshot.system.boot_mode) ],
				[ _('Identity'), badge(snapshot && snapshot.system && snapshot.system.identity_status) ],
				[ _('Snapshot ID'), value.snapshot_id ],
				[ _('Snapshot completeness'), badge(snapshot && snapshot.status) ]
			]));
	},

	renderScanner: function(status, snapshotEnvelope, canScan) {
		var error = status.error_message || snapshotEnvelope.error_message;
		var content = E('div', {}, [
			keyValueTable([
				[ _('State'), badge(status.scan_status) ],
				[ _('Started'), model.display(status.started_at) ],
				[ _('Completed'), model.display(status.completed_at) ],
				[ _('Snapshot status'), badge(status.snapshot_status) ],
				[ _('Error'), model.display(error) ]
			]),
			E('div', { 'class': 'cbi-page-actions' }, [
				E('button', {
					'class': 'btn cbi-button cbi-button-action',
					'disabled': !canScan || status.scan_status === 'running' ? 'disabled' : null,
					'click': ui.createHandlerFn(this, 'handleScan')
				}, status.scan_status === 'running' ? _('Scanning…') : _('Start read-only scan'))
			])
		]);
		return section(_('Read-only scanner'),
			_('The scanner reads fixed system evidence. It does not change packages, services, configuration, containers, or disks.'), content);
	},

	renderPackages: function(snapshot, plan) {
		var rows = model.packages(snapshot, plan);
		var decisions = model.decisions(plan);
		var planAvailable = !!plan;
		var packages = snapshot && snapshot.packages || {};
		var warning = !Array.isArray(packages.top_level) || packages.top_level.length === 0 ?
			E('div', { 'class': 'alert-message warning' },
				_('Top-level package evidence is empty. Every installed package remains visible and unclassified intent stays Unknown.')) : '';
		var table = E('div', { 'class': 'table smart-upgrade-wide-table' }, [
			E('div', { 'class': 'tr table-titles' }, [
				E('div', { 'class': 'th' }, _('Package')),
				E('div', { 'class': 'th' }, _('Version')),
				E('div', { 'class': 'th' }, _('Origin')),
				E('div', { 'class': 'th' }, _('Install reason')),
				E('div', { 'class': 'th' }, _('Confidence')),
				E('div', { 'class': 'th' }, _('Migration decision')),
				E('div', { 'class': 'th' }, _('Evidence / dependencies'))
			])
		].concat(rows.map(function(pkg) {
			return E('div', { 'class': 'tr' }, [
				E('div', { 'class': 'td', 'data-title': _('Package') }, pkg.name),
				E('div', { 'class': 'td', 'data-title': _('Version') }, pkg.version),
				E('div', { 'class': 'td', 'data-title': _('Origin') }, badge(pkg.origin)),
				E('div', { 'class': 'td', 'data-title': _('Install reason') }, pkg.install_reason),
				E('div', { 'class': 'td', 'data-title': _('Confidence') }, pkg.confidence),
				E('div', { 'class': 'td', 'data-title': _('Migration decision') }, [
					badge(pkg.decision),
					E('small', {}, _('Target: ') + pkg.target_package + '; ' + _('Replacements: ') + pkg.replacements)
				]),
				E('div', { 'class': 'td', 'data-title': _('Evidence / dependencies') }, [
					E('div', {}, pkg.evidence), E('small', {}, pkg.dependencies)
				])
			]);
		})));
		var unresolved = decisions.filter(function(item) {
			return item.decision === 'block' || item.decision === 'review';
		});
		var replacements = decisions.filter(function(item) { return item.decision === 'replace'; });
		return section(_('Package evidence'),
			_('Origin and installation intent are copied from scanner evidence; Unknown is never promoted to Official.'),
			E('div', {}, [
				warning,
				planAvailable ? '' : E('div', { 'class': 'alert-message warning' },
					_('Migration Plan is unavailable. Package migration decisions and replacements are Unknown.')),
				rows.length ? table : E('p', {}, _('No installed package evidence is available.')),
				E('h3', {}, _('Missing or unresolved packages')),
				!planAvailable ? E('p', { 'class': 'smart-upgrade-muted' }, _('Unknown — Migration Plan unavailable')) : unresolved.length ? messageList(unresolved.map(function(item) {
					return item.package + ': ' + item.reason;
				}), 'smart-upgrade-blockers') : E('p', { 'class': 'smart-upgrade-muted' }, _('None reported by the Migration Plan')),
				E('h3', {}, _('Replacement packages')),
				!planAvailable ? E('p', { 'class': 'smart-upgrade-muted' }, _('Unknown — Migration Plan unavailable')) : replacements.length ? messageList(replacements.map(function(item) {
					return item.package + ' → ' + item.target_package + ' (' + item.replacements + ')';
				})) : E('p', { 'class': 'smart-upgrade-muted' }, _('None reported by the Migration Plan'))
			]));
	},

	renderServicesAndStorage: function(snapshot) {
		var services = model.services(snapshot);
		var storage = model.storage(snapshot);
		var serviceTable = E('div', { 'class': 'table' }, [
			E('div', { 'class': 'tr table-titles' }, [
				E('div', { 'class': 'th' }, _('Service')),
				E('div', { 'class': 'th' }, _('Package')),
				E('div', { 'class': 'th' }, _('Executable')),
				E('div', { 'class': 'th' }, _('Service definition')),
				E('div', { 'class': 'th' }, _('Runtime'))
			])
		].concat(services.map(function(service) {
			return E('div', { 'class': 'tr' }, [
				E('div', { 'class': 'td' }, service.name),
				E('div', { 'class': 'td' }, service.package_detected),
				E('div', { 'class': 'td' }, service.executable_exists),
				E('div', { 'class': 'td' }, service.service_definition_exists),
				E('div', { 'class': 'td' }, badge(service.running))
			]);
		})));
		var mountTable = E('div', { 'class': 'table smart-upgrade-wide-table' }, storage.mounts.map(function(mount) {
			return E('div', { 'class': 'tr' }, [
				E('div', { 'class': 'td', 'data-title': _('Mount') }, model.display(mount.mountpoint)),
				E('div', { 'class': 'td', 'data-title': _('Device') }, model.display(mount.device)),
				E('div', { 'class': 'td', 'data-title': _('Filesystem') }, model.display(mount.filesystem)),
				E('div', { 'class': 'td', 'data-title': _('Device size') }, model.formatBytes(mount.size_bytes)),
				E('div', { 'class': 'td', 'data-title': _('Available space') }, model.formatBytes(mount.available_bytes)),
				E('div', { 'class': 'td', 'data-title': _('Risk') }, badge(mount.risk))
			]);
		}));
		var targetTable = E('div', { 'class': 'table smart-upgrade-wide-table' }, storage.targets.map(function(target) {
			return E('div', { 'class': 'tr' }, [
				E('div', { 'class': 'td', 'data-title': _('Kind') }, model.display(target.kind)),
				E('div', { 'class': 'td', 'data-title': _('Source') }, model.display(target.source)),
				E('div', { 'class': 'td', 'data-title': _('Persistence') }, model.display(target.persistence)),
				E('div', { 'class': 'td', 'data-title': _('Disk overwrite risk') }, badge(target.firmware_overwrite_risk)),
				E('div', { 'class': 'td', 'data-title': _('Verified') }, target.verified === true ? _('Yes') : _('No / Unknown'))
			]);
		}));
		return section(_('Services and storage risk'),
			_('Missing evidence is Partial or Unknown and is never presented as safe.'),
			E('div', {}, [
				keyValueTable([
					[ _('Storage status'), badge(storage.status) ],
					[ _('Docker daemon evidence'), model.display(storage.docker.daemon_state) ],
					[ _('Docker root'), model.display(storage.docker.root) ],
					[ _('Container coverage'), model.display(storage.completeness.containers) ],
					[ _('Volume coverage'), model.display(storage.completeness.volumes) ],
					[ _('Mount coverage'), model.display(storage.completeness.mounts) ]
				]),
				E('h3', {}, _('Services')), serviceTable,
				E('h3', {}, _('Mounts')), storage.mounts.length ? mountTable : E('p', {}, _('Mount evidence is Unknown.')),
				E('h3', {}, _('Docker and storage targets')), storage.targets.length ? targetTable : E('p', {}, _('No verified Docker or storage target evidence is available.')),
				storage.errors.length ? E('div', { 'class': 'alert-message warning' }, messageList(storage.errors)) : ''
			]));
	},

	renderReport: function(report) {
		if (!report.available)
			return section(_('Migration report'),
				_('Reports are generated by the trusted analysis pipeline, not by this page.'),
				E('div', { 'class': 'alert-message warning' }, report.error_message || _('Migration Report is unavailable.')));
		var integrityWarning = report.integrity_status === 'matched' ? '' :
			E('div', { 'class': 'alert-message warning' },
				_('Report Snapshot identity is not matched to the current scan. Target fields remain untrusted.'));
		return section(_('Migration report'),
			_('Compatibility, blockers, and build status are displayed exactly as supplied by the Migration Plan.'),
			E('div', {}, [
				integrityWarning,
				keyValueTable([
					[ _('Snapshot ID'), model.display(report.snapshot_id) ],
					[ _('Plan ID'), model.display(report.plan_id) ],
					[ _('Plan status'), badge(report.plan_status) ],
					[ _('Target version'), model.display(report.target_version) ],
					[ _('Compatibility'), badge(report.compatibility) ],
					[ _('Build allowed'), report.build_allowed === true ? _('Yes') : _('No') ],
					[ _('Flash ready'), _('No (MVP invariant)') ]
				]),
				E('h3', { 'class': 'smart-upgrade-blocker-title' }, _('Blockers')),
				messageList(report.blockers, 'smart-upgrade-blockers'),
				E('h3', {}, _('Warnings')), messageList(report.warnings),
				E('h3', {}, _('Report content')),
				E('pre', { 'class': 'smart-upgrade-report' }, report.content || _('Empty report')),
				E('div', { 'class': 'cbi-page-actions' }, [
					E('button', {
						'class': 'btn cbi-button cbi-button-neutral',
						'click': ui.createHandlerFn(this, function() { this.handleExport(report); })
					}, _('Export report'))
				])
			]));
	},

	render: function(data) {
		if (!document.querySelector('link[data-smart-upgrade-style]'))
			document.head.appendChild(E('link', {
				'rel': 'stylesheet', 'href': L.resource('smart-upgrade.css'),
				'data-smart-upgrade-style': '1'
			}));
		var status = data[0] || rpcFallback();
		var snapshotEnvelope = data[1] || rpcFallback();
		var planEnvelope = data[2] || rpcFallback();
		var report = data[3] || rpcFallback();
		var evidence = model.bindEvidence(snapshotEnvelope, planEnvelope, report);
		var snapshot = evidence.snapshot;
		var plan = evidence.plan;
		if (evidence.report.available !== true)
			evidence.report.error_message = report.available === true ?
				_('Migration evidence does not match this scan. Refresh to try again.') : report.error_message;
		this.remotePanel = remotePanel(data[5] === true);
		var gatewayPanel = this.remotePanel;
		this.buildPanel = buildPanel(data[6] === true);
		var builds = this.buildPanel;
		var root = E('div', { 'class': 'smart-upgrade-page' }, [
			E('h1', {}, _('Smart Upgrade')),
			E('div', { 'class': 'alert-message warning' },
				_('Gateway build requests require independent authorization. Flashing is unavailable.')),
			this.renderOverview(snapshot, evidence.report),
			this.renderScanner(status, snapshotEnvelope, data[4] === true),
			this.renderPackages(snapshot, plan),
			this.renderServicesAndStorage(snapshot),
			this.renderReport(evidence.report),
			gatewayPanel.node,
			builds.node
		]);
		var stateNode = root.querySelector('.smart-upgrade-section:nth-of-type(2) .smart-upgrade-badge');
		poll.add(function() {
			return callStatus().catch(function() { return null; }).then(function(next) {
				if (stateNode)
					stateNode.textContent = model.display(next && next.scan_status);
				return Promise.all([ gatewayPanel.check(next), builds.check() ]);
			});
		}, 5);
		return root;
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
