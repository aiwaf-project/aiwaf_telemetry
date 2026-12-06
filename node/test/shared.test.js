'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { sanitize } = require('../lib/sanitize');
const consent = require('../lib/consent');

const SHARED = path.join(__dirname, '..', '..', 'shared');
const load = name => JSON.parse(fs.readFileSync(path.join(SHARED, 'fixtures', name), 'utf8'));

test('packaged rules match the shared rules', () => {
  assert.deepEqual(fs.readFileSync(path.join(__dirname, '..', 'data', 'rules.json')), fs.readFileSync(path.join(SHARED, 'rules.json')));
});

for (const c of load('sanitize.json')) {
  test(`sanitize: ${c.name}`, () => assert.deepEqual(sanitize(c.input), c.expected));
}

for (const c of load('consent.json')) {
  test(`consent: ${c.name}`, () => assert.deepEqual(consent.resolveMode(c.env, c.config), c.expected));
}

for (const c of load('endpoint.json')) {
  test(`endpoint: ${c.name}`, () => assert.equal(consent.resolveEndpoint(c.value), c.expected));
}
