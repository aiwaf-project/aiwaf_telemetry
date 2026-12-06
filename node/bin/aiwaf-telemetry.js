#!/usr/bin/env node
'use strict';

// aiwaf-telemetry status | enable [--yes] | disable | example

const readline = require('readline');
const consent = require('../lib/consent');
const { TelemetryClient } = require('../lib/client');
const { sanitize, RULES } = require('../lib/sanitize');

const PROMPT = 'Send anonymous AIWAF crash and coverage reports to bouvane.com? [y/N] ';
const USAGE = 'usage: aiwaf-telemetry status | enable [--yes] | disable | example';

function ask(question) {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  return new Promise(resolve => rl.question(question, answer => { rl.close(); resolve(answer); }));
}

async function main(argv, { env = process.env, out = process.stdout, err = process.stderr, isTTY = Boolean(process.stdin.isTTY), prompt = ask } = {}) {
  const [command, ...rest] = argv;
  const client = new TelemetryClient({ env, background: false, stream: err });
  const print = line => out.write(`${line}\n`);
  if (command === 'status') {
    const info = client.status();
    print(`mode: ${info.mode} (${info.reason})`);
    print(`endpoint: ${info.endpoint || 'invalid AIWAF_TELEMETRY_ENDPOINT'}`);
    print(`config: ${info.configPath}`);
    print(`install ID: ${consent.installId(consent.readConfig(client.configPath)) || 'none saved (a new random one for each process)'}`);
    print(`privacy: ${RULES.privacy_url}`);
    return 0;
  }
  if (command === 'enable') {
    print(RULES.disclosure.join('\n'));
    print('');
    if (!rest.includes('--yes')) {
      if (!isTTY) {
        err.write('Not enabled: run in a terminal to answer, or pass --yes.\n');
        return 1;
      }
      const answer = String(await prompt(PROMPT)).trim().toLowerCase();
      if (answer !== 'y' && answer !== 'yes') {
        print('Not enabled.');
        return 0;
      }
    }
    consent.writeConfig(client.configPath, true);
    print(`Enabled. Saved to ${client.configPath}.`);
    const { mode, reason } = consent.resolveMode(env, { enabled: true });
    if (mode === 'off') print(`Note: it stays off here because of ${reason} (see \`aiwaf-telemetry status\`).`);
    return 0;
  }
  if (command === 'disable') {
    consent.writeConfig(client.configPath, false);
    print(`Disabled. Saved to ${client.configPath}.`);
    return 0;
  }
  if (command === 'example') {
    const runtime = { ...client.runtime };
    const examples = [
      { type: 'crash', runtime, exception: 'TypeError', frames: [{ module: '/srv/app/server.js' }, { module: 'aiwaf/lib/appLoader.js', function: 'loadApp', line: 241 }] },
      { type: 'coverage', runtime, code: 'init_no_app', reason: 'esm_app', count: 1 },
      { type: 'rule_counts', runtime, period_start: '2026-12-02', mode: 'block', counts: { sql_injection: 12, path_probe: 40 }, exemptions_added: 1 }
    ];
    const events = examples.map(sanitize).filter(Boolean).map(body => client.envelope(body));
    print(JSON.stringify({ schema_version: RULES.schema_version, events }, null, 2));
    return 0;
  }
  err.write(`${USAGE}\n`);
  return 2;
}

if (require.main === module) {
  main(process.argv.slice(2)).then(code => { process.exitCode = code; });
}

module.exports = { main };
