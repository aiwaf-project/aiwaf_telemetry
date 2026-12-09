'use strict';

// Whether telemetry may send, where to, and the config file that records the operator's choice.
// Order, first match wins: DO_NOT_TRACK; AIWAF_TELEMETRY (off/on/log, anything else off); CI;
// the config file written by `aiwaf-telemetry enable`; otherwise off.

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { RULES } = require('./sanitize');

const OFF = new Set(['off', '0', 'false', 'no']);
const ON = new Set(['on', '1', 'true', 'yes']);
const FALSY = new Set(['', '0', 'false', 'no', 'off']);
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

const validInstallId = value => (typeof value === 'string' && UUID.test(value) ? value.toLowerCase() : null);

const truthy = value => typeof value === 'string' && !FALSY.has(value.trim().toLowerCase());

function resolveMode(env, config) {
  if (truthy(env.DO_NOT_TRACK)) return { mode: 'off', reason: 'do_not_track' };
  const setting = String(env.AIWAF_TELEMETRY || '').trim().toLowerCase();
  if (setting) {
    if (OFF.has(setting)) return { mode: 'off', reason: 'env_off' };
    if (ON.has(setting)) return { mode: 'on', reason: 'env_on' };
    if (setting === 'log') return { mode: 'log', reason: 'env_log' };
    return { mode: 'off', reason: 'env_invalid' };
  }
  if (RULES.ci_variables.some(name => truthy(env[name]))) return { mode: 'off', reason: 'ci' };
  if (config && typeof config === 'object' && config.enabled === true) return { mode: 'on', reason: 'config' };
  return { mode: 'off', reason: 'default' };
}

function isLoopback(host) {
  if (host === 'localhost' || host === '[::1]' || host === '::1') return true;
  const parts = host.split('.');
  return parts.length === 4 && parts[0] === '127' && parts.every(part => /^\d{1,3}$/.test(part) && Number(part) <= 255);
}

/** The endpoint to send to, or null when the one given isn't allowed (https, or http to localhost). */
function resolveEndpoint(value) {
  if (!value) return RULES.default_endpoint;
  let url;
  try {
    url = new URL(value);
  } catch (_) {
    return null;
  }
  if (url.username || url.password || !url.hostname) return null;
  if (url.protocol === 'https:') return value;
  if (url.protocol === 'http:' && isLoopback(url.hostname)) return value;
  return null;
}

function configPath(env) {
  if (env.AIWAF_TELEMETRY_CONFIG) return env.AIWAF_TELEMETRY_CONFIG;
  if (process.platform === 'win32' && env.APPDATA) return path.join(env.APPDATA, 'aiwaf', 'telemetry.json');
  const base = env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config');
  return path.join(base, 'aiwaf', 'telemetry.json');
}

function readConfig(file) {
  try {
    const data = JSON.parse(fs.readFileSync(file, 'utf8'));
    return data && typeof data === 'object' && !Array.isArray(data) ? data : null;
  } catch (_) {
    return null;
  }
}

function installId(config) {
  const value = config && typeof config === 'object' ? config.install_id : undefined;
  return validInstallId(value);
}

/** Saves the choice. Enabling keeps an existing install ID or makes a random one; disabling drops it. */
function writeConfig(file, enabled) {
  const data = { enabled };
  if (enabled) data.install_id = installId(readConfig(file)) || crypto.randomUUID();
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = path.join(path.dirname(file), `.telemetry-${process.pid}-${Date.now()}.json`);
  fs.writeFileSync(tmp, `${JSON.stringify(data, null, 2)}\n`, { mode: 0o600 });
  fs.renameSync(tmp, file);
  return data;
}

module.exports = { resolveMode, resolveEndpoint, configPath, readConfig, installId, validInstallId, writeConfig };
