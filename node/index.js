'use strict';

// Opt-in, anonymous crash and coverage telemetry for AIWAF. Off unless the operator turns it on
// (`aiwaf-telemetry enable` or AIWAF_TELEMETRY=on). It never sends request data, IP addresses,
// paths, hosts, headers or error messages. Every function is safe to call when it is off, and
// none of them throws.

const readline = require('readline');
const consent = require('./lib/consent');
const { TelemetryClient } = require('./lib/client');
const { RULES } = require('./lib/sanitize');
const { sanitize } = require('./lib/sanitize');
const { version } = require('./package.json');

let client = null;

const PROMPT = 'Send anonymous AIWAF crash and coverage reports to bouvane.com? [y/N] ';

function question(text) {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  return new Promise(resolve => rl.question(text, answer => { rl.close(); resolve(answer); }));
}

/**
 * Asks once whether to send telemetry, if nothing has decided yet and someone can answer. Saves
 * the answer either way, so it isn't asked again. Resolves to whether telemetry is on now; never
 * rejects.
 */
async function askConsent({ ask = question, out = line => process.stdout.write(`${line}\n`), isTTY = Boolean(process.stdin.isTTY) } = {}) {
  try {
    const current = getClient();
    if (!isTTY || !current.needsConsent()) return current.enabled;
    out(RULES.disclosure.join('\n'));
    const answer = String(await ask(PROMPT)).trim().toLowerCase();
    consent.writeConfig(current.configPath, answer === 'y' || answer === 'yes');
    client = null;
    return getClient().enabled;
  } catch (_) {
    return false;
  }
}

/** The process-wide client, created on first use from the environment and config file. */
function getClient() {
  if (!client) client = new TelemetryClient();
  return client;
}

module.exports = {
  version,
  TelemetryClient,
  sanitize,
  getClient,
  askConsent,
  /** Reports one `aiwaf init` run: { command, outcome, failure, routeCount, incompleteRoutes, incompleteReasons }. */
  reportInit: details => getClient().reportInit(details),
  /** Forgets the process-wide client, so the next call reads the environment and config again. */
  reset: () => { client = null; },
  /** Sets the AIWAF version, framework and (for stack frames) AIWAF's package directory. */
  configure: options => getClient().configure(options),
  /** Reports an error's type and AIWAF's own stack frames, never its message. */
  reportException: error => getClient().reportException(error),
  /** Reports a coverage gap, such as init_no_app with reason esm_app. */
  reportCoverage: (code, reason, count) => getClient().reportCoverage(code, reason, count),
  /** Adds to today's count for a rule; counts are sent as daily totals. */
  countRule: (rule, count, mode) => getClient().countRule(rule, count, mode),
  /** Adds to today's count of exemptions or allow-list entries added. */
  addExemptions: (count, mode) => getClient().addExemptions(count, mode),
  flush: () => getClient().flush(),
  status: () => getClient().status()
};
