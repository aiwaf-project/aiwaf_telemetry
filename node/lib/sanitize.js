'use strict';

// The allowlist every event passes through before it is queued. Anything not named here is
// dropped: unknown keys, exception messages, paths, hosts, request data. The same rules, from
// shared/rules.json, are applied by the Python and Java clients and checked against the same
// fixtures.

const RULES = require('../data/rules.json');

const PATTERNS = Object.fromEntries(Object.entries(RULES.patterns).map(([name, source]) => [name, new RegExp(source)]));
const LIMITS = RULES.limits;
const EXTERNAL = '<external>';
const ANONYMOUS = '<anonymous>';

const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const has = (object, key) => Object.prototype.hasOwnProperty.call(object, key);
const get = (object, key) => (isObject(object) && has(object, key) ? object[key] : undefined);
const matches = (name, value) => typeof value === 'string' && PATTERNS[name].test(value);

function integer(value, low, high) {
  return typeof value === 'number' && Number.isInteger(value) && value >= low && value <= high ? value : null;
}

function runtime(value) {
  if (!isObject(value) || !RULES.languages.includes(get(value, 'language'))) return null;
  const os = get(value, 'os');
  const pick = (key, pattern) => (matches(pattern, get(value, key)) ? value[key] : null);
  return {
    language: value.language,
    language_version: pick('language_version', 'version'),
    aiwaf_version: pick('aiwaf_version', 'version'),
    telemetry_version: pick('telemetry_version', 'version'),
    framework: pick('framework', 'framework'),
    framework_version: pick('framework_version', 'version'),
    aiwaf_mode: RULES.modes.includes(get(value, 'aiwaf_mode')) ? value.aiwaf_mode : null,
    storage_backend: RULES.storage_backends.includes(get(value, 'storage_backend')) ? value.storage_backend : null,
    os: typeof os === 'string' ? (RULES.os.includes(os) ? os : 'other') : null,
    arch: pick('arch', 'arch')
  };
}

function isAiwafModule(module) {
  if (!matches('module', module)) return false;
  return RULES.aiwaf_modules.includes(module) || RULES.aiwaf_module_prefixes.some(prefix => module.startsWith(prefix));
}

function exception(value) {
  if (!matches('exception', value)) return EXTERNAL;
  if (RULES.exception_names.includes(value) || RULES.exception_prefixes.some(prefix => value.startsWith(prefix))) return value;
  return EXTERNAL;
}

function frames(value) {
  if (!Array.isArray(value)) return [];
  const out = [];
  for (const frame of value) {
    const module = get(frame, 'module');
    if (isAiwafModule(module)) {
      const fn = get(frame, 'function');
      out.push({
        module,
        function: matches('function', fn) ? fn : ANONYMOUS,
        line: integer(get(frame, 'line'), 0, LIMITS.max_line)
      });
    } else if (!out.length || out[out.length - 1].module !== EXTERNAL) {
      out.push({ module: EXTERNAL, function: null, line: null });
    }
  }
  return out.slice(-LIMITS.frames);
}

// Token keys with non-negative integer values, sorted, at most rule_keys of them.
function countMap(raw) {
  const counts = {};
  if (!isObject(raw)) return counts;
  let kept = 0;
  for (const key of Object.keys(raw).filter(k => matches('token', k)).sort()) {
    const value = integer(raw[key], 0, LIMITS.max_int);
    if (value !== null) {
      counts[key] = value;
      kept += 1;
    }
    if (kept >= LIMITS.rule_keys) break;
  }
  return counts;
}

/** The event reduced to its allowed fields, or null when it can't be sent at all. */
function sanitize(event) {
  if (!isObject(event)) return null;
  const rt = runtime(get(event, 'runtime'));
  if (!rt) return null;
  const type = get(event, 'type');
  if (type === 'heartbeat') return { type: 'heartbeat', runtime: rt };
  if (type === 'crash') {
    return { type: 'crash', runtime: rt, exception: exception(get(event, 'exception')), frames: frames(get(event, 'frames')) };
  }
  if (type === 'coverage') {
    const code = get(event, 'code');
    if (!RULES.coverage_codes.includes(code)) return null;
    const reason = get(event, 'reason');
    const count = integer(get(event, 'count'), 1, LIMITS.max_int);
    return { type: 'coverage', runtime: rt, code, reason: matches('token', reason) ? reason : null, count: count === null ? 1 : count };
  }
  if (type === 'rule_counts') {
    const period = get(event, 'period_start');
    const mode = get(event, 'mode');
    if (!matches('date', period) || !RULES.modes.includes(mode)) return null;
    const counts = Object.fromEntries(Object.entries(countMap(get(event, 'counts')))
      .filter(([key]) => RULES.rule_names.includes(key)));
    const exemptions = integer(get(event, 'exemptions_added'), 0, LIMITS.max_int);
    return { type: 'rule_counts', runtime: rt, period_start: period, mode, counts, exemptions_added: exemptions === null ? 0 : exemptions };
  }
  if (type === 'init') {
    const command = get(event, 'command');
    const outcome = get(event, 'outcome');
    if (!RULES.init_commands.includes(command) || !RULES.init_outcomes.includes(outcome)) return null;
    const failure = outcome === 'failed' ? (RULES.init_failures.includes(get(event, 'failure')) ? event.failure : 'error') : null;
    const routes = integer(get(event, 'route_count'), 0, LIMITS.max_int);
    const incomplete = integer(get(event, 'incomplete_routes'), 0, LIMITS.max_int);
    return {
      type: 'init',
      runtime: rt,
      command,
      outcome,
      failure,
      route_count: routes === null ? 0 : routes,
      incomplete_routes: incomplete === null ? 0 : incomplete,
      incomplete_reasons: countMap(get(event, 'incomplete_reasons'))
    };
  }
  return null;
}

module.exports = { sanitize, isAiwafModule, RULES, EXTERNAL };
