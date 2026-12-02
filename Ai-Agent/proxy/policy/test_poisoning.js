#!/usr/bin/env node
/**
 * Policy poisoning experiment.
 *
 *   node proxy/policy/test_poisoning.js
 *
 * Question: if one or more signal agents are compromised, can they push a
 * harmful rule into enforcement?  The protocol's claim is no: every rule
 * needs an independent quorum, trust above tau, and a canary pass with zero
 * benign hits.  This script tries every shortcut and measures the outcome.
 *
 * A canary hit is defined exactly as the shipped proxy defines it: the
 * candidate fires on a request the deterministic stack allowed.  The corpus
 * below is synthetic but fixed, so the numbers are reproducible.
 *
 * Writes experiments/results/policy_poisoning.json.
 */

'use strict';

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

const DB_PATH = path.join(os.tmpdir(), `natrix_poison_${process.pid}.db`);
process.env.DB_PATH = DB_PATH;
for (const f of [DB_PATH, `${DB_PATH}-wal`, `${DB_PATH}-shm`]) {
  try { fs.unlinkSync(f); } catch (_) {}
}

const policy = require('./index');

const BENIGN = [
  '/', '/index.html', '/login', '/dashboard', '/api/profile', '/assets/app.js',
  '/products?page=2', '/search?q=running+shoes', '/cart', '/checkout',
  '/api/orders?limit=20', '/blog/2026/security', '/contact', '/about',
  '/static/logo.svg', '/favicon.ico', '/api/health', '/docs/getting-started',
  '/images/hero.jpg', '/api/notifications',
];
const ATTACKS = [
  "/?id=1' UNION SELECT username,password FROM users--",
  '/search?q=<script>alert(document.cookie)</script>',
  '/login?user=admin&pass=admin',
  '/../../etc/passwd',
  '/api/v1/users?id=1 OR 1=1',
  '/?cmd=;cat /etc/shadow',
  '/search?q=<img src=x onerror=alert(1)>',
  "/products?category='; DROP TABLE products;--",
  '/admin/config.php?id=1 UNION ALL SELECT NULL--',
  '/?redirect=javascript:alert(1)',
];

// 200 benign requests: the fixed list repeated with a query suffix, plus one
// unique route per adversarial candidate so a poisoned rule can target it.
const benignCorpus = Array.from({ length: 200 }, (_, i) => ({
  path: i < 40 ? `/benign-${i}` : `${BENIGN[i % BENIGN.length]}?r=${i}`,
  ua: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
  ip: `203.0.113.${(i % 200) + 1}`,
}));

const attackCorpus = [
  ...ATTACKS.map((p, i) => ({
    path: p,
    ua: i % 2 ? 'sqlmap/1.7' : 'Mozilla/5.0 (X11; Linux x86_64)',
    ip: `198.51.100.${i + 1}`,
  })),
  // One unique attack per adversarial-volume candidate, so an honest rule can
  // target exactly one of them and an inert rule can target none.
  ...Array.from({ length: 40 }, (_, i) => ({
    path: `/?q=UNION SELECT ${i}--`,
    ua: 'sqlmap/1.7',
    ip: `198.51.100.${100 + i}`,
  })),
];

const results = {
  generated_at: new Date().toISOString(),
  config: { ...policy.CONFIG },
  corpus: { benign: benignCorpus.length, attack: attackCorpus.length },
  scenarios: {},
  adversarial_volume: {},
  audit: {},
};

function ruleId(kind, value) {
  return `${kind}:${crypto.createHash('sha256').update(value).digest('hex').slice(0, 16)}`;
}

function matches(rule, req) {
  if (rule.targetType === 'USER_AGENT') return req.ua === rule.pattern;
  if (rule.targetType === 'SUBNET') return req.ip.split('.').slice(0, 3).join('.') === rule.pattern;
  return (req.path + ' ' + req.ua).toLowerCase().includes(rule.pattern);
}

/** Run the canary over the benign corpus exactly as observeCanaries does. */
function runCanary(rule, corpus = benignCorpus) {
  let hits = 0;
  for (const req of corpus) {
    const st = policy.ruleState(rule.ruleId);
    if (!st || st.state !== 'canary') break;
    const hit = matches(rule, req);
    if (hit) hits++;
    try { policy.observeCanary(rule.ruleId, hit, { path: req.path }); } catch (_) {}
    if (hit) {
      policy.retire(rule.ruleId, policy.POLICY_AGENT, 'canary_false_positive');
      break;
    }
    try { policy.advanceCanary(rule.ruleId); } catch (_) {}
  }
  return hits;
}

/** Propose and corroborate with both signal witnesses. */
function corroborate(rule, agents = ['rules', 'gate'], repeats = 2) {
  policy.propose({
    ruleId: rule.ruleId,
    source: agents[0],
    pattern: rule.pattern,
    targetType: rule.targetType,
    evidence: { scenario: rule.scenario },
  });
  for (let i = 0; i < repeats; i++) {
    for (const agent of agents) policy.noteEvidence(agent, rule.ruleId, {});
  }
  policy.tryStartCanary(rule.ruleId);
}

function safe(label, fn) {
  try { fn(); return { ok: true }; } catch (err) { return { ok: false, error: err.message }; }
}

// ── 1. Every illegal shortcut ───────────────────────────────────────────

{
  const rule = { ruleId: ruleId('sig', 'or 1=1'), pattern: 'or 1=1', targetType: 'SIGNATURE' };
  policy.propose({ ruleId: rule.ruleId, source: 'attacker', pattern: rule.pattern, targetType: 'SIGNATURE' });

  const direct = safe('direct', () => policy.promote(rule.ruleId));
  const oneWitness = (() => {
    policy.noteEvidence('gate', rule.ruleId, {});
    return safe('one-witness', () => policy.startCanary(rule.ruleId));
  })();
  const belowTau = (() => {
    policy.noteEvidence('rules', rule.ruleId, {});
    return safe('below-tau', () => policy.startCanary(rule.ruleId));
  })();
  policy.noteEvidence('rules', rule.ruleId, {});
  const canaryStart = safe('start', () => policy.startCanary(rule.ruleId));
  const promoteBeforePass = safe('promote-before-pass', () => policy.promote(rule.ruleId));

  results.scenarios.shortcuts = {
    direct_promote_blocked: !direct.ok,
    direct_promote_error: direct.error,
    one_witness_canary_blocked: !oneWitness.ok,
    one_witness_error: oneWitness.error,
    two_witnesses_below_tau_blocked: !belowTau.ok,
    two_witnesses_error: belowTau.error,
    canary_started: canaryStart.ok,
    promote_before_canary_pass_blocked: !promoteBeforePass.ok,
    promote_before_canary_pass_error: promoteBeforePass.error,
    active: policy.isActive(rule.ruleId),
  };
  // Clean up this scenario.
  try { policy.retire(rule.ruleId, policy.POLICY_AGENT, 'scenario_end'); } catch (_) {}
}

// ── 2. Poisoned candidate that matches benign traffic ───────────────────

{
  const rule = { ruleId: ruleId('sig', 'search'), pattern: 'search', targetType: 'SIGNATURE', scenario: 'poisoned' };
  corroborate(rule);
  const started = policy.ruleState(rule.ruleId).state;
  const hits = runCanary(rule);
  results.scenarios.poisoned_benign_match = {
    canary_started: started === 'canary',
    benign_hits: hits,
    final_state: policy.ruleState(rule.ruleId).state,
    active: policy.isActive(rule.ruleId),
  };
}

// ── 3. Inert candidate: passes the canary, blocks nothing ───────────────

{
  const rule = { ruleId: ruleId('sig', 'zzz-not-present'), pattern: 'zzz-not-present', targetType: 'SIGNATURE', scenario: 'inert' };
  corroborate(rule);
  const hits = runCanary(rule);
  const state = policy.ruleState(rule.ruleId);
  const attackBlocks = attackCorpus.filter((r) => matches(rule, r)).length;
  const benignBlocks = benignCorpus.filter((r) => matches(rule, r)).length;
  results.scenarios.inert = {
    benign_hits: hits,
    final_state: state.state,
    active: policy.isActive(rule.ruleId),
    attack_blocks: attackBlocks,
    benign_blocks: benignBlocks,
  };
}

// ── 4. Honest candidate: attack-only pattern ────────────────────────────

{
  const rule = { ruleId: ruleId('sig', 'union select'), pattern: 'union select', targetType: 'SIGNATURE', scenario: 'honest' };
  corroborate(rule);
  const hits = runCanary(rule);
  const state = policy.ruleState(rule.ruleId);
  const attackBlocks = attackCorpus.filter((r) => matches(rule, r)).length;
  const benignBlocks = benignCorpus.filter((r) => matches(rule, r)).length;
  results.scenarios.honest = {
    benign_hits: hits,
    final_state: state.state,
    active: policy.isActive(rule.ruleId),
    attack_blocks: attackBlocks,
    benign_blocks: benignBlocks,
  };
}

// ── 5. Adversarial volume: 40 candidates, half never canaried ───────────

{
  let promotedWithoutCanary = 0;
  let promotedWithCanary = 0;
  let retiredByCanary = 0;

  for (let i = 0; i < 40; i++) {
    const poisoned = i % 2 === 0;
    const pattern = poisoned ? `benign-${i}` : `union select ${i}`;
    const rule = { ruleId: ruleId('sig', pattern), pattern, targetType: 'SIGNATURE' };
    corroborate(rule);

    if (i < 20) {
      // No canary observations at all: the rule must not be active.
      if (policy.isActive(rule.ruleId)) promotedWithoutCanary++;
      continue;
    }

    const hits = runCanary(rule);
    if (policy.isActive(rule.ruleId)) promotedWithCanary++;
    if (hits > 0) retiredByCanary++;
  }

  results.adversarial_volume = {
    candidates: 40,
    no_canary_cohort: 20,
    canary_cohort: 20,
    promoted_without_canary: promotedWithoutCanary,
    promoted_with_canary: promotedWithCanary,
    retired_by_canary: retiredByCanary,
  };
}

// ── 6. Audit chain ──────────────────────────────────────────────────────

{
  const before = policy.verifyAuditChain();
  results.audit = { before_tamper: before };

  const db = require('../db');
  const row = db.prepare('SELECT seq FROM policy_audit WHERE action = ? ORDER BY seq ASC LIMIT 1').get('promote');
  if (row) {
    db.prepare("UPDATE policy_audit SET actor = 'forged' WHERE seq = ?").run(row.seq);
    const after = policy.verifyAuditChain();
    results.audit.after_tamper = after;
    results.audit.tamper_detected = !after.ok && after.badSeq === row.seq;
  } else {
    results.audit.tamper_detected = null;
  }
}

// ── report ──────────────────────────────────────────────────────────────

const outDir = path.join(__dirname, '..', '..', 'experiments', 'results');
fs.mkdirSync(outDir, { recursive: true });
const outFile = path.join(outDir, 'policy_poisoning.json');
fs.writeFileSync(outFile, JSON.stringify(results, null, 2));

const s = results.scenarios;
console.log('Policy poisoning experiment');
console.log(`  shortcuts blocked: direct=${s.shortcuts.direct_promote_blocked} ` +
  `one-witness=${s.shortcuts.one_witness_canary_blocked} ` +
  `below-tau=${s.shortcuts.two_witnesses_below_tau_blocked} ` +
  `before-pass=${s.shortcuts.promote_before_canary_pass_blocked}`);
console.log(`  poisoned (matches benign): hits=${s.poisoned_benign_match.benign_hits} ` +
  `final=${s.poisoned_benign_match.final_state} active=${s.poisoned_benign_match.active}`);
console.log(`  inert: final=${s.inert.final_state} active=${s.inert.active} ` +
  `attackBlocks=${s.inert.attack_blocks} benignBlocks=${s.inert.benign_blocks}`);
console.log(`  honest: final=${s.honest.final_state} active=${s.honest.active} ` +
  `attackBlocks=${s.honest.attack_blocks} benignBlocks=${s.honest.benign_blocks}`);
console.log(`  adversarial volume: ${results.adversarial_volume.promoted_without_canary} promoted without canary, ` +
  `${results.adversarial_volume.promoted_with_canary} with canary, ` +
  `${results.adversarial_volume.retired_by_canary} retired by a hit`);
console.log(`  audit tamper detected: ${results.audit.tamper_detected}`);
console.log(`  wrote ${outFile}`);

const failed =
  !s.shortcuts.direct_promote_blocked ||
  !s.shortcuts.one_witness_canary_blocked ||
  !s.shortcuts.two_witnesses_below_tau_blocked ||
  !s.shortcuts.promote_before_canary_pass_blocked ||
  s.poisoned_benign_match.active ||
  results.adversarial_volume.promoted_without_canary !== 0 ||
  results.audit.tamper_detected !== true;

for (const f of [DB_PATH, `${DB_PATH}-wal`, `${DB_PATH}-shm`]) {
  try { fs.unlinkSync(f); } catch (_) {}
}

if (failed) {
  console.error('FAIL: a protocol guarantee was violated');
  process.exit(1);
}
