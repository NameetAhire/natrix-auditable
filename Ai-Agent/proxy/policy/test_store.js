/**
 * Tests for policy persistence and the hash-chained audit log.
 *
 *   node proxy/policy/test_store.js
 *
 * Uses a throwaway SQLite file so the live threat_intel.db is untouched.
 */

'use strict';

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

const DB_PATH = path.join(os.tmpdir(), `natrix_policy_test_${process.pid}.db`);
process.env.DB_PATH = DB_PATH;
for (const f of [DB_PATH, `${DB_PATH}-wal`, `${DB_PATH}-shm`]) {
  try { fs.unlinkSync(f); } catch (_) {}
}

const policy = require('./index');
const store = require('./store');

let passed = 0;
const failures = [];

function test(name, fn) {
  try {
    fn();
    passed++;
  } catch (err) {
    failures.push(`${name}: ${err.message}`);
  }
}

test('audit chain starts valid and empty', () => {
  const v = policy.verifyAuditChain();
  assert.strictEqual(v.ok, true);
});

test('propose creates an observed rule and an audit row', () => {
  const res = policy.propose({
    ruleId: 'sig:abc',
    source: 'rules',
    pattern: 'union select',
    targetType: 'SQL Injection',
  });
  assert.strictEqual(res.created, true);
  assert.strictEqual(policy.ruleState('sig:abc').state, 'observed');
  const rows = policy.auditFor('sig:abc');
  assert.ok(rows.length >= 1);
  assert.strictEqual(rows[rows.length - 1].action, 'propose');
});

test('propose is idempotent', () => {
  const res = policy.propose({ ruleId: 'sig:abc', source: 'rules' });
  assert.strictEqual(res.created, false);
});

test('full promotion lifecycle reaches active', () => {
  policy.validate('gate', 'sig:abc');
  policy.validate('gate', 'sig:abc');
  policy.validate('gate', 'sig:abc');
  policy.validate('rules', 'sig:abc');
  policy.startCanary('sig:abc');
  for (let i = 0; i < policy.CONFIG.canaryObs; i++) {
    policy.observeCanary('sig:abc', false);
  }
  policy.passCanary('sig:abc');
  policy.promote('sig:abc');

  assert.strictEqual(policy.isActive('sig:abc'), true);
  assert.deepStrictEqual(policy.activeRules(), ['sig:abc']);
  assert.strictEqual(policy.ruleState('sig:abc').state, 'promoted');
});

test('audit chain still verifies after promotion', () => {
  const v = policy.verifyAuditChain();
  assert.strictEqual(v.ok, true, `bad seq ${v.badSeq}`);
  assert.ok(v.checked >= 6, `only ${v.checked} rows`);
});

test('promotion row carries trust, votes and observation count', () => {
  const rows = policy.auditFor('sig:abc');
  const promoteRow = rows.find((r) => r.action === 'promote');
  assert.ok(promoteRow, 'no promote row');
  const detail = JSON.parse(promoteRow.detail);
  assert.ok(detail.trust >= policy.CONFIG.tau);
  assert.ok(Array.isArray(detail.votes));
  assert.strictEqual(detail.canarySeen, policy.CONFIG.canaryObs);
});

test('tick decays trust and eventually retires', () => {
  const first = policy.tick();
  assert.strictEqual(policy.isActive('sig:abc'), true);
  assert.strictEqual(policy.ruleState('sig:abc').trust, 3);

  const second = policy.tick();
  assert.ok(second.retired.includes('sig:abc'));
  assert.strictEqual(policy.isActive('sig:abc'), false);
  assert.strictEqual(policy.ruleState('sig:abc').state, 'retired');
});

test('retirement is audited with a reason', () => {
  const rows = policy.auditFor('sig:abc');
  const retireRow = rows.find((r) => r.action === 'retire');
  assert.ok(retireRow);
  assert.strictEqual(JSON.parse(retireRow.detail).reason, 'trust_decay');
});

test('a canary hit blocks promotion', () => {
  policy.propose({ ruleId: 'sig:hit', source: 'rules', pattern: '<script>' });
  policy.validate('gate', 'sig:hit');
  policy.validate('gate', 'sig:hit');
  policy.validate('gate', 'sig:hit');
  policy.validate('rules', 'sig:hit');
  policy.startCanary('sig:hit');
  policy.observeCanary('sig:hit', true);
  for (let i = 1; i < policy.CONFIG.canaryObs; i++) {
    policy.observeCanary('sig:hit', false);
  }
  assert.throws(() => policy.passCanary('sig:hit'), /benign hit/);
  assert.strictEqual(policy.isActive('sig:hit'), false);
});

test('non-policy actor cannot promote through the facade', () => {
  assert.strictEqual(typeof policy.promote, 'function');
  // the facade exposes no actor parameter: promotion is always POLICY_AGENT
  assert.strictEqual(policy.promote.length, 1);
});

test('audit chain detects tampering', () => {
  const before = policy.verifyAuditChain();
  assert.strictEqual(before.ok, true);

  // Tamper with a stored row directly, as an attacker with DB access would.
  const db = require('../db');
  db.prepare("UPDATE policy_audit SET actor = 'forged' WHERE seq = 2").run();

  const after = policy.verifyAuditChain();
  assert.strictEqual(after.ok, false, 'tampering was not detected');
  assert.strictEqual(after.badSeq, 2);
});

test('persistence survives a reload', () => {
  const rules = store.loadRules();
  const abc = rules.find((r) => r.ruleId === 'sig:abc');
  assert.ok(abc, 'rule not persisted');
  assert.strictEqual(abc.state.state, 'retired');
});

test('invariants hold at the end of the run', () => {
  const status = policy.status();
  for (const [name, ok] of Object.entries(status.invariants)) {
    assert.ok(ok, `invariant ${name} false`);
  }
});

console.log(`\n${passed} passed, ${failures.length} failed`);
for (const f of failures) console.error(`  FAIL ${f}`);

for (const f of [DB_PATH, `${DB_PATH}-wal`, `${DB_PATH}-shm`]) {
  try { fs.unlinkSync(f); } catch (_) {}
}

if (failures.length) process.exit(1);
