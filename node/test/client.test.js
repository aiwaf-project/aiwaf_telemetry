'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const consent = require('../lib/consent');
const { TelemetryClient, moduleOf } = require('../lib/client');
const { main } = require('../bin/aiwaf-telemetry');

function recorder({ fail = false } = {}) {
  const calls = [];
  const transport = async (endpoint, body) => {
    calls.push({ endpoint, payload: JSON.parse(body) });
    if (fail) throw new Error('network down');
  };
  return { calls, transport, events: () => calls.flatMap(call => call.payload.events) };
}

function sink() {
  let text = '';
  return { write: chunk => { text += chunk; return true; }, get text() { return text; } };
}

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'aiwaf-telemetry-'));

function make(env = {}, rec = recorder(), extra = {}) {
  const dir = tmp();
  const client = new TelemetryClient({ env: { AIWAF_TELEMETRY_CONFIG: path.join(dir, 'telemetry.json'), ...env }, transport: rec.transport, background: false, stream: sink(), ...extra });
  return { client, rec, dir };
}

test('environment install ID is stable and init is retried once', async () => {
  const attempts = [];
  const id = '11111111-1111-4111-8111-111111111111';
  for (const bad of ['11111111111141118111111111111111', `{${id}}`, '00000000-0000-0000-0000-000000000000']) {
    assert.notEqual(make({ AIWAF_TELEMETRY: 'on', AIWAF_TELEMETRY_INSTALL_ID: bad }).client.installId, bad);
  }
  const { client } = make({ AIWAF_TELEMETRY: 'on', AIWAF_TELEMETRY_INSTALL_ID: id.toUpperCase() }, recorder(), {
    transport: async (_endpoint, body) => {
      attempts.push({ at: performance.now(), payload: JSON.parse(body) });
      if (attempts.length === 1) throw new Error('network down');
    }
  });
  assert.equal(client.installId, id);
  client.reportInit({ command: 'init', outcome: 'ok' });
  await client.flush();
  assert.equal(attempts.length, 2);
  assert.ok(attempts[1].at - attempts[0].at >= 150);
  assert.equal(attempts[0].payload.events[0].event_id, attempts[1].payload.events[0].event_id);
});

test('off by default sends nothing', async () => {
  const { client, rec } = make();
  assert.equal(client.status().mode, 'off');
  client.reportException(new Error('secret'));
  client.reportCoverage('init_no_app');
  client.countRule('sql_injection');
  await client.flush();
  assert.equal(rec.calls.length, 0);
});

test('enabled in the config file sends sanitized events', async () => {
  const dir = tmp();
  const file = path.join(dir, 'telemetry.json');
  consent.writeConfig(file, true);
  const rec = recorder();
  const packageRoot = path.join(dir, 'aiwaf');
  const client = new TelemetryClient({ env: { AIWAF_TELEMETRY_CONFIG: file }, transport: rec.transport, background: false, packageRoot });
  client.configure({ aiwafVersion: '1.3.7', framework: 'express' });
  const error = new TypeError('password=hunter2');
  error.stack = [
    'TypeError: password=hunter2',
    `    at loadApp (${packageRoot}/lib/appLoader.js:241:11)`,
    '    at main (/srv/customer/server.js:10:3)',
    '    at node:internal/main/run_main_module:33:47'
  ].join('\n');
  client.reportException(error);
  client.reportCoverage('init_no_app', 'esm_app');
  client.countRule('sql_injection', 2);
  client.countRule('sql_injection');
  client.addExemptions();
  await client.flush();

  assert.equal(rec.calls[0].endpoint, 'https://bouvane.com/api/telemetry/v1/events');
  const byType = Object.fromEntries(rec.events().map(event => [event.type, event]));
  assert.equal(byType.crash.exception, 'TypeError');
  assert.deepEqual(byType.crash.frames, [
    { module: '<external>', function: null, line: null },
    { module: 'aiwaf/lib/appLoader.js', function: 'loadApp', line: 241 }
  ]);
  assert.ok(!JSON.stringify(rec.calls).includes('hunter2'));
  assert.ok(!JSON.stringify(rec.calls).includes('customer'));
  assert.equal(byType.crash.install_id, JSON.parse(fs.readFileSync(file, 'utf8')).install_id);
  assert.match(byType.crash.timestamp, /T\d\d:00:00Z$/);
  assert.equal(byType.coverage.reason, 'esm_app');
  assert.deepEqual(byType.rule_counts.counts, { sql_injection: 3 });
  assert.equal(byType.rule_counts.exemptions_added, 1);
});

test('an AIWAF error class is named as AIWAF\'s', async () => {
  const { client, rec } = make({ AIWAF_TELEMETRY: 'on' });
  class AppLoadError extends Error {}
  const error = new AppLoadError('No app found in /srv/x.js');
  error.name = 'AppLoadError';
  error.stack = 'AppLoadError: No app found\n    at loadApp (/srv/node_modules/aiwaf/lib/appLoader.js:300:9)';
  client.reportException(error);
  await client.flush();
  assert.equal(rec.events()[0].exception, 'aiwaf.AppLoadError');
});

test('the same crash is sent once', async () => {
  const { client, rec } = make({ AIWAF_TELEMETRY: 'on' });
  for (let i = 0; i < 3; i += 1) {
    const error = new RangeError('x');
    error.stack = 'RangeError: x\n    at check (/srv/node_modules/aiwaf/lib/sql.js:5:1)';
    client.reportException(error);
  }
  await client.flush();
  assert.equal(rec.events().length, 1);
});

test('a failing send is swallowed', async () => {
  const rec = recorder({ fail: true });
  const { client } = make({ AIWAF_TELEMETRY: 'on' }, rec);
  client.reportCoverage('native_fallback', 'wasm_missing');
  await client.flush();
  assert.equal(rec.calls.length, 1);
});

test('batches are bounded', async () => {
  const { client, rec } = make({ AIWAF_TELEMETRY: 'on' });
  for (let i = 0; i < 250; i += 1) client.reportCoverage('inputs_incomplete');
  await client.flush();
  assert.deepEqual(rec.calls.map(call => call.payload.events.length), [100, 100, 50]);
});

test('log mode prints instead of sending', async () => {
  const stream = sink();
  const { client, rec } = make({ AIWAF_TELEMETRY: 'log' }, recorder(), { stream });
  client.reportCoverage('init_failed');
  await client.flush();
  assert.equal(rec.calls.length, 0);
  assert.ok(stream.text.startsWith('aiwaf-telemetry (not sent): '));
});

test('an invalid endpoint turns it off', () => {
  const { client } = make({ AIWAF_TELEMETRY: 'on', AIWAF_TELEMETRY_ENDPOINT: 'http://example.com/collect' });
  assert.deepEqual([client.status().mode, client.status().reason], ['off', 'endpoint_invalid']);
});

test('bad arguments never throw', async () => {
  const { client } = make({ AIWAF_TELEMETRY: 'on' });
  client.reportCoverage(null, {}, 'many');
  client.countRule(null, 'x');
  client.reportException(null);
  client.reportException('not an error');
  await client.flush();
});

test('bad rule names are dropped', async () => {
  const { client, rec } = make({ AIWAF_TELEMETRY: 'on' });
  client.countRule('/admin/login?user=bob');
  client.countRule('path_probe');
  await client.flush();
  const text = JSON.stringify(rec.calls);
  assert.ok(!text.includes('bob'));
  assert.ok(!text.includes('path_probe'));
});

test('frames are mapped to AIWAF modules', () => {
  assert.equal(moduleOf('/app/node_modules/aiwaf/lib/a.js'), 'aiwaf/lib/a.js');
  assert.equal(moduleOf('C:\\app\\node_modules\\aiwaf\\lib\\a.js'), 'aiwaf/lib/a.js');
  assert.equal(moduleOf('/app/node_modules/aiwaf-wasm/x.js'), '/app/node_modules/aiwaf-wasm/x.js');
  assert.equal(moduleOf('file:///checkout/js/lib/a.js', '/checkout/js'), 'aiwaf/lib/a.js');
});

test('cli enable, status and disable', async () => {
  const dir = tmp();
  const file = path.join(dir, 'telemetry.json');
  const env = { AIWAF_TELEMETRY_CONFIG: file };
  const out = sink();
  assert.equal(await main(['enable', '--yes'], { env, out, err: sink() }), 0);
  const saved = JSON.parse(fs.readFileSync(file, 'utf8'));
  assert.equal(saved.enabled, true);
  assert.equal(saved.install_id.length, 36);
  assert.ok(out.text.includes('never sends requests'));
  const status = sink();
  await main(['status'], { env, out: status, err: sink() });
  assert.ok(status.text.includes('mode: on (config)'));
  assert.ok(status.text.includes(`install ID: ${saved.install_id}`));
  assert.ok(status.text.includes('privacy: https://bouvane.com/privacy/telemetry/'));
  await main(['disable'], { env, out: sink(), err: sink() });
  assert.deepEqual(JSON.parse(fs.readFileSync(file, 'utf8')), { enabled: false });
});

test('cli enable needs an answer', async () => {
  const dir = tmp();
  const file = path.join(dir, 'telemetry.json');
  assert.equal(await main(['enable'], { env: { AIWAF_TELEMETRY_CONFIG: file }, out: sink(), err: sink(), isTTY: false }), 1);
  assert.equal(fs.existsSync(file), false);
  assert.equal(await main(['enable'], { env: { AIWAF_TELEMETRY_CONFIG: file }, out: sink(), err: sink(), isTTY: true, prompt: async () => 'n' }), 0);
  assert.equal(fs.existsSync(file), false);
});

test('cli example is sanitized', async () => {
  const out = sink();
  assert.equal(await main(['example'], { env: { AIWAF_TELEMETRY_CONFIG: path.join(tmp(), 't.json') }, out, err: sink() }), 0);
  const payload = JSON.parse(out.text);
  assert.deepEqual(payload.events.map(event => event.type), ['crash', 'coverage', 'rule_counts']);
  assert.deepEqual(payload.events[0].frames[0], { module: '<external>', function: null, line: null });
});

test('the real transport posts JSON to a local endpoint', async () => {
  const http = require('node:http');
  const received = [];
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', chunk => { body += chunk; });
    req.on('end', () => {
      received.push({ method: req.method, type: req.headers['content-type'], agent: req.headers['user-agent'], body: JSON.parse(body) });
      res.writeHead(202).end();
    });
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    const dir = tmp();
    const client = new TelemetryClient({
      env: { AIWAF_TELEMETRY: 'on', AIWAF_TELEMETRY_CONFIG: path.join(dir, 't.json'), AIWAF_TELEMETRY_ENDPOINT: `http://127.0.0.1:${server.address().port}/events` },
      background: false
    });
    client.reportCoverage('manifest_failed', 'no_routes');
    await client.flush();
    assert.equal(received.length, 1);
    assert.equal(received[0].method, 'POST');
    assert.equal(received[0].type, 'application/json');
    assert.match(received[0].agent, /^aiwaf-telemetry\/0\.1\.1 \(node\)$/);
    assert.equal(received[0].body.events[0].code, 'manifest_failed');
  } finally {
    // Node 18 otherwise waits out the 5-second keep-alive before closing.
    server.closeAllConnections?.();
    await new Promise(resolve => server.close(resolve));
  }
});

test('reportInit sends counts and reason codes only', async () => {
  const { client, rec } = make({ AIWAF_TELEMETRY: 'on' });
  client.reportInit({ command: 'init', outcome: 'ok', routeCount: 12, incompleteRoutes: 2, incompleteReasons: { unread_view: 2, 'src/app.js:9': 1 } });
  client.reportInit({ command: 'manifest', outcome: 'failed', failure: 'no_app' });
  await client.flush();
  const [first, second] = rec.events();
  assert.equal(first.route_count, 12);
  assert.deepEqual(first.incomplete_reasons, { unread_view: 2 });
  assert.deepEqual([second.outcome, second.failure], ['failed', 'no_app']);
  assert.ok(!JSON.stringify(rec.calls).includes('app.js'));
});

test('askConsent asks once, saves the answer, and never asks without a terminal or in CI', async () => {
  const telemetry = require('../index.js');
  const saved = { ...process.env };
  try {
    for (const name of ['CI', 'GITHUB_ACTIONS', 'AIWAF_TELEMETRY', 'DO_NOT_TRACK']) delete process.env[name];
    const dir = tmp();
    process.env.AIWAF_TELEMETRY_CONFIG = path.join(dir, 'telemetry.json');
    telemetry.reset();
    const asked = [];
    assert.equal(await telemetry.askConsent({ isTTY: false, ask: async q => { asked.push(q); return 'y'; }, out: () => {} }), false);
    assert.equal(asked.length, 0);
    process.env.CI = 'true';
    telemetry.reset();
    assert.equal(await telemetry.askConsent({ isTTY: true, ask: async q => { asked.push(q); return 'y'; }, out: () => {} }), false);
    assert.equal(asked.length, 0);
    delete process.env.CI;
    telemetry.reset();
    const out = [];
    assert.equal(await telemetry.askConsent({ isTTY: true, ask: async q => { asked.push(q); return 'yes'; }, out: line => out.push(line) }), true);
    assert.equal(asked.length, 1);
    assert.ok(out[0].includes('never sends requests'));
    assert.equal(JSON.parse(fs.readFileSync(process.env.AIWAF_TELEMETRY_CONFIG, 'utf8')).enabled, true);
    assert.equal(await telemetry.askConsent({ isTTY: true, ask: async q => { asked.push(q); return 'n'; }, out: () => {} }), true);
    assert.equal(asked.length, 1);
  } finally {
    for (const key of Object.keys(process.env)) if (!(key in saved)) delete process.env[key];
    Object.assign(process.env, saved);
    telemetry.reset();
  }
});
