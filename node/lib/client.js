'use strict';

// Collects events, sanitizes them and sends them in the background. Nothing here throws.

const crypto = require('crypto');
const os = require('os');
const path = require('path');
const consent = require('./consent');
const { sanitize, RULES } = require('./sanitize');
const { version } = require('../package.json');

const LIMITS = RULES.limits;
const SEND_TIMEOUT_MS = 3000;
const INIT_RETRY_DELAY_MS = 250;
const STACK_LINE = /^\s*at (?:(.*?) \()?(.*?):(\d+):\d+\)?$/;

function osName() {
  if (process.platform === 'linux') return 'linux';
  if (process.platform === 'darwin') return 'darwin';
  if (process.platform === 'win32') return 'windows';
  return 'other';
}

async function httpTransport(endpoint, body, timeoutMs = SEND_TIMEOUT_MS) {
  const response = await fetch(endpoint, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'user-agent': `aiwaf-telemetry/${version} (node)` },
    body,
    signal: AbortSignal.timeout(timeoutMs)
  });
  await response.body?.cancel();
  if (!response.ok) throw new Error(`telemetry endpoint returned ${response.status}`);
}

/** The module a stack frame's file belongs to: aiwaf/<path> for AIWAF's own files, else the file. */
function moduleOf(file, packageRoot) {
  const normal = String(file).replace(/^file:\/\//, '').replace(/\\/g, '/');
  if (packageRoot) {
    const root = String(packageRoot).replace(/\\/g, '/').replace(/\/$/, '');
    if (normal.startsWith(`${root}/`)) return `aiwaf/${normal.slice(root.length + 1)}`;
  }
  const marker = '/node_modules/aiwaf/';
  const at = normal.lastIndexOf(marker);
  return at >= 0 ? `aiwaf/${normal.slice(at + marker.length)}` : normal;
}

function errorFrames(error, packageRoot) {
  const stack = typeof error?.stack === 'string' ? error.stack.split('\n') : [];
  const frames = [];
  for (const line of stack) {
    const match = STACK_LINE.exec(line);
    if (!match) continue;
    frames.push({ module: moduleOf(match[2], packageRoot), function: match[1] || '<anonymous>', line: Number(match[3]) });
  }
  // V8 lists the innermost frame first; the schema, like Python's, lists it last.
  return frames.reverse();
}

function errorName(error, frames) {
  const name = (error && (error.name || error.constructor?.name)) || 'Error';
  if (RULES.exception_names.includes(name)) return name;
  const top = frames[frames.length - 1];
  return top && top.module.startsWith('aiwaf/') ? `aiwaf.${name}` : name;
}

const hour = () => `${new Date().toISOString().slice(0, 13)}:00:00Z`;
const today = () => new Date().toISOString().slice(0, 10);

class TelemetryClient {
  constructor({ env = process.env, transport = httpTransport, stream = process.stderr, flushIntervalMs = 60000, background = true, packageRoot } = {}) {
    this.env = { ...env };
    this.configPath = consent.configPath(this.env);
    const config = consent.readConfig(this.configPath);
    ({ mode: this.mode, reason: this.reason } = consent.resolveMode(this.env, config));
    this.endpoint = consent.resolveEndpoint(this.env.AIWAF_TELEMETRY_ENDPOINT);
    if (this.endpoint === null && this.mode !== 'off') {
      this.mode = 'off';
      this.reason = 'endpoint_invalid';
      stream.write('AIWAF telemetry is off: AIWAF_TELEMETRY_ENDPOINT must be https, or http to localhost\n');
    }
    const suppliedId = this.env.AIWAF_TELEMETRY_INSTALL_ID;
    this.installId = consent.installId(config) || consent.validInstallId(suppliedId) || crypto.randomUUID();
    this.transport = transport;
    this.stream = stream;
    this.flushIntervalMs = flushIntervalMs;
    this.background = background;
    this.packageRoot = packageRoot;
    this.runtime = {
      language: 'node',
      language_version: process.versions.node,
      telemetry_version: version,
      os: osName(),
      arch: os.arch()
    };
    this.queue = [];
    this.rules = new Map();
    this.exemptions = new Map();
    this.crashes = new Set();
    this.timer = null;
    this.pending = Promise.resolve();
    this.heartbeatDay = null;
    this.heartbeatEnabled = false;
  }

  get enabled() {
    return this.mode !== 'off';
  }

  status() {
    return { mode: this.mode, reason: this.reason, endpoint: this.endpoint, configPath: this.configPath };
  }

  configure({ aiwafVersion, framework, frameworkVersion, aiwafMode, storageBackend, packageRoot } = {}) {
    try {
      if (aiwafVersion != null) this.runtime.aiwaf_version = aiwafVersion;
      if (framework != null) this.runtime.framework = framework;
      if (frameworkVersion != null) this.runtime.framework_version = frameworkVersion;
      if (aiwafMode != null) this.runtime.aiwaf_mode = aiwafMode;
      if (storageBackend != null) this.runtime.storage_backend = storageBackend;
      if (packageRoot != null) this.packageRoot = packageRoot;
      if (aiwafMode != null || storageBackend != null) this.heartbeatEnabled = true;
      this.maybeHeartbeat();
    } catch (_) { /* never throw into the host app */ }
  }

  reportException(error) {
    if (!this.enabled) return;
    try {
      const frames = errorFrames(error, this.packageRoot);
      const body = sanitize({ type: 'crash', runtime: { ...this.runtime }, exception: errorName(error, frames), frames });
      if (!body) return;
      const signature = JSON.stringify([body.exception, body.frames]);
      if (this.crashes.has(signature) || this.crashes.size >= LIMITS.crash_events_per_process) return;
      this.crashes.add(signature);
      this.enqueue(body);
    } catch (_) { /* never throw into the host app */ }
  }

  reportCoverage(code, reason = null, count = 1) {
    if (!this.enabled) return;
    try {
      const body = sanitize({ type: 'coverage', runtime: { ...this.runtime }, code, reason, count });
      if (body) this.enqueue(body);
    } catch (_) { /* never throw into the host app */ }
  }

  /** Reports one `aiwaf init` or `aiwaf manifest` run. */
  reportInit({ command, outcome, failure = null, routeCount = 0, incompleteRoutes = 0, incompleteReasons = {} } = {}) {
    if (!this.enabled) return;
    try {
      const body = sanitize({ type: 'init', runtime: { ...this.runtime }, command, outcome, failure, route_count: routeCount, incomplete_routes: incompleteRoutes, incomplete_reasons: incompleteReasons });
      if (body) this.enqueue(body);
    } catch (_) { /* never throw into the host app */ }
  }

  /** True when nothing has decided yet: no setting, not CI, and no answer saved. */
  needsConsent() {
    return this.reason === 'default' && consent.readConfig(this.configPath) === null;
  }

  countRule(rule, count = 1, mode = 'block') {
    if (!this.enabled) return;
    try {
      const key = `${today()}|${mode}`;
      const counts = this.rules.get(key) || {};
      counts[rule] = (Number.isInteger(counts[rule]) ? counts[rule] : 0) + count;
      this.rules.set(key, counts);
      this.start();
    } catch (_) { /* never throw into the host app */ }
  }

  addExemptions(count = 1, mode = 'block') {
    if (!this.enabled) return;
    try {
      const key = `${today()}|${mode}`;
      this.exemptions.set(key, (this.exemptions.get(key) || 0) + count);
      if (!this.rules.has(key)) this.rules.set(key, {});
      this.start();
    } catch (_) { /* never throw into the host app */ }
  }

  /** Sends everything queued now, in batches. Resolves when the sends finish; never rejects. */
  flush() {
    if (!this.enabled) return Promise.resolve();
    this.pending = this.pending.then(() => this.sendAll()).catch(() => {});
    return this.pending;
  }

  envelope(body) {
    return { schema_version: RULES.schema_version, event_id: crypto.randomUUID(), install_id: this.installId, timestamp: hour(), ...body };
  }

  enqueue(body) {
    this.queue.push(this.envelope(body));
    if (this.queue.length > LIMITS.queue_events) this.queue.splice(0, this.queue.length - LIMITS.queue_events);
    this.start();
    if (this.queue.length >= LIMITS.batch_events) this.flush();
  }

  drainRuleCounts() {
    const rules = this.rules;
    const exemptions = this.exemptions;
    this.rules = new Map();
    this.exemptions = new Map();
    for (const key of [...rules.keys()].sort()) {
      const [period, mode] = key.split('|');
      const body = sanitize({ type: 'rule_counts', runtime: { ...this.runtime }, period_start: period, mode, counts: rules.get(key), exemptions_added: exemptions.get(key) || 0 });
      if (body) this.queue.push(this.envelope(body));
    }
  }

  async sendAll() {
    this.maybeHeartbeat();
    this.drainRuleCounts();
    while (this.queue.length) {
      const batch = this.queue.splice(0, LIMITS.batch_events);
      const payload = JSON.stringify({ schema_version: RULES.schema_version, events: batch });
      if (this.mode === 'log') {
        this.stream.write(`aiwaf-telemetry (not sent): ${payload}\n`);
        continue;
      }
      const started = performance.now();
      try {
        await this.transport(this.endpoint, payload);
      } catch (_) {
        const initEvents = batch.filter(event => event.type === 'init');
        const remaining = SEND_TIMEOUT_MS - (performance.now() - started) - INIT_RETRY_DELAY_MS;
        if (initEvents.length && remaining >= 500) {
          await new Promise(resolve => setTimeout(resolve, INIT_RETRY_DELAY_MS));
          try {
            const retry = JSON.stringify({ schema_version: RULES.schema_version, events: initEvents });
            if (this.transport === httpTransport) await httpTransport(this.endpoint, retry, remaining);
            else await this.transport(this.endpoint, retry);
          } catch (_) { /* one retry only */ }
        }
      }
    }
  }

  start() {
    if (!this.background || this.timer) return;
    this.timer = setInterval(() => this.flush(), this.flushIntervalMs);
    this.timer.unref?.();
    process.once('beforeExit', () => this.flush());
  }

  maybeHeartbeat() {
    if (!this.enabled || !this.heartbeatEnabled || this.heartbeatDay === today()) return;
    this.heartbeatDay = today();
    const body = sanitize({ type: 'heartbeat', runtime: { ...this.runtime } });
    if (body) this.enqueue(body);
  }

  close() {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
    return this.flush();
  }
}

module.exports = { TelemetryClient, httpTransport, errorFrames, moduleOf };
