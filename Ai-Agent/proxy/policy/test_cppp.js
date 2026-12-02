/**
 * Tests for the policy state machine.
 *
 *   node proxy/policy/test_cppp.js
 *
 * Three suites:
 *   1. behaviour   — named scenarios, one per guard
 *   2. exhaustive  — bounded BFS over every action interleaving, invariants
 *                    checked at every reachable state (mirrors TLC)
 *   3. mutants     — eight deliberately broken protocols; each must be caught
 */

'use strict';

const assert = require('assert');
const { CPPP, RuleState, LIFECYCLE, ProtocolError } = require('./cppp');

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

function build(overrides = {}) {
  return new CPPP({
    agents: ['gate', 'policy'],
    policyAgent: 'policy',
    quorum: 1,
    tau: 1,
    maxTrust: 3,
    canaryObs: 2,
    ...overrides,
  });
}

/** Drive a rule all the way to a promotable state. */
function driveToCanaryPass(m, ruleId = 'r1', { trust = 2 } = {}) {
  m.ensureRule(ruleId);
  m.validate('gate', ruleId);
  while (m.rules.get(ruleId).trust < trust) m.validate('gate', ruleId);
  m.startCanary(ruleId);
  for (let i = 0; i < m.canaryObs; i++) m.observeCanary(ruleId, false);
  m.passCanary(ruleId);
  return m;
}

// ── 1. behaviour ────────────────────────────────────────────────────────

test('fresh rule is observed with zero trust', () => {
  const m = build();
  m.ensureRule('r1');
  const s = m.rules.get('r1');
  assert.strictEqual(s.state, LIFECYCLE.OBSERVED);
  assert.strictEqual(s.trust, 0);
  assert.strictEqual(s.votes.size, 0);
});

test('legacy import demotes to observed with zero trust', () => {
  const m = build({ tau: 2 });
  const s = m.importLegacy('legacy-1');
  assert.strictEqual(s.state, LIFECYCLE.OBSERVED);
  assert.strictEqual(s.trust, 0);
  assert.strictEqual(s.votes.size, 0);
  assert.ok(m.audit.has('legacy-1'));
  assert.ok(m.imported.has('legacy-1'));
  assert.ok(m.invariants().ImportedAudited);
});

test('imported legacy rule must earn a fresh canary', () => {
  const m = build({ agents: ['gate', 'rules', 'policy'], quorum: 2, tau: 2, canaryObs: 2 });
  m.importLegacy('legacy-1');
  assert.ok(!m.activePolicy.has('legacy-1'));
  m.validate('gate', 'legacy-1');
  m.validate('rules', 'legacy-1');
  m.startCanary('legacy-1');
  m.observeCanary('legacy-1', false);
  m.observeCanary('legacy-1', false);
  m.passCanary('legacy-1');
  m.promote('policy', 'legacy-1');
  assert.ok(m.activePolicy.has('legacy-1'));
  assert.ok(m.invariants().ImportedNotActiveUntilPromoted);
});

test('duplicate votes do not increase the quorum', () => {
  const m = build({ quorum: 2 });
  m.ensureRule('r1');
  m.validate('gate', 'r1');
  m.validate('gate', 'r1');
  assert.strictEqual(m.rules.get('r1').votes.size, 1);
  assert.throws(() => m.startCanary('r1'), ProtocolError);
});

test('canary cannot start below quorum', () => {
  const m = build({ quorum: 2 });
  m.ensureRule('r1');
  m.seedTrust('r1');
  assert.throws(() => m.startCanary('r1'), /quorum/);
});

test('canary cannot start below tau', () => {
  const m = build({ tau: 2 });
  m.ensureRule('r1');
  m.validate('gate', 'r1');
  assert.throws(() => m.startCanary('r1'), /trust/);
});

test('promotion is refused before the canary passes', () => {
  const m = build();
  m.ensureRule('r1');
  m.validate('gate', 'r1');
  m.validate('gate', 'r1');
  m.startCanary('r1');
  assert.throws(() => m.promote('policy', 'r1'), /canary has not passed/);
});

test('promotion is refused with too few observations', () => {
  const m = build();
  m.ensureRule('r1');
  m.validate('gate', 'r1');
  m.validate('gate', 'r1');
  m.startCanary('r1');
  m.observeCanary('r1', false);
  assert.throws(() => m.passCanary('r1'), /insufficient/);
});

test('a single benign hit is permanent', () => {
  const m = build();
  m.ensureRule('r1');
  m.validate('gate', 'r1');
  m.validate('gate', 'r1');
  m.startCanary('r1');
  m.observeCanary('r1', true);
  m.observeCanary('r1', false);
  assert.throws(() => m.passCanary('r1'), /benign hit/);
  assert.strictEqual(m.rules.get('r1').canaryHit, true);
});

test('only the policy agent may promote', () => {
  const m = driveToCanaryPass(build());
  assert.throws(() => m.promote('gate', 'r1'), /only the policy agent/);
  m.promote('policy', 'r1');
  assert.strictEqual(m.rules.get('r1').state, LIFECYCLE.PROMOTED);
});

test('promotion is audited', () => {
  const m = driveToCanaryPass(build());
  m.promote('policy', 'r1');
  assert.ok(m.audit.has('r1'));
  assert.deepStrictEqual(m.activePolicy, new Set(['r1']));
});

test('tick retires a promoted rule at tau', () => {
  const m = driveToCanaryPass(build(), 'r1', { trust: 1 });
  m.promote('policy', 'r1');
  const retired = m.tick();
  assert.deepStrictEqual(retired, ['r1']);
  assert.strictEqual(m.rules.get('r1').state, LIFECYCLE.RETIRED);
  assert.strictEqual(m.activePolicy.size, 0);
});

test('tick decays but keeps a rule above tau', () => {
  const m = driveToCanaryPass(build(), 'r1', { trust: 3 });
  m.promote('policy', 'r1');
  m.tick();
  assert.strictEqual(m.rules.get('r1').state, LIFECYCLE.PROMOTED);
  assert.strictEqual(m.rules.get('r1').trust, 2);
});

test('retired rules leave the active set', () => {
  const m = driveToCanaryPass(build());
  m.promote('policy', 'r1');
  m.retire('r1');
  assert.strictEqual(m.activePolicy.size, 0);
  assert.strictEqual(m.rules.get('r1').state, LIFECYCLE.RETIRED);
});

test('rejection is only legal from observed', () => {
  const m = build();
  m.ensureRule('r1');
  m.reject('r1');
  assert.strictEqual(m.rules.get('r1').state, LIFECYCLE.REJECTED);
  assert.throws(() => m.reject('r1'), ProtocolError);
});

test('all invariants hold on a normal lifecycle', () => {
  const m = driveToCanaryPass(build());
  m.promote('policy', 'r1');
  m.check();
  const inv = m.invariants();
  for (const [name, ok] of Object.entries(inv)) {
    assert.ok(ok, `invariant ${name} false`);
  }
});

// ── 2. exhaustive ───────────────────────────────────────────────────────

function clone(m) {
  const c = new CPPP({
    agents: [...m.agents],
    policyAgent: m.policyAgent,
    quorum: m.quorum,
    tau: m.tau,
    maxTrust: m.maxTrust,
    canaryObs: m.canaryObs,
  });
  const snap = m.snapshot();
  c.tickNo = snap.tick;
  for (const [id, s] of Object.entries(snap.rules)) {
    c.rules.set(id, RuleState.fromJSON(s));
  }
  c.audit = new Set(snap.audit);
  return c;
}

function actions(m) {
  const rules = [...m.rules.keys()];
  const out = [];
  for (const r of rules) {
    for (const a of m.agents) out.push(['validate', a, r]);
    out.push(['seedTrust', r]);
    out.push(['startCanary', r]);
    out.push(['observeCanary', r, true]);
    out.push(['observeCanary', r, false]);
    out.push(['passCanary', r]);
    for (const a of m.agents) out.push(['promote', a, r]);
    out.push(['retire', r]);
    out.push(['reject', r]);
  }
  out.push(['tick']);
  return out;
}

function apply(m, action) {
  const [kind, a, b] = action;
  switch (kind) {
    case 'validate': return m.validate(a, b);
    case 'seedTrust': return m.seedTrust(a);
    case 'startCanary': return m.startCanary(a);
    case 'observeCanary': return m.observeCanary(a, b);
    case 'passCanary': return m.passCanary(a);
    case 'promote': return m.promote(a, b);
    case 'retire': return m.retire(a);
    case 'reject': return m.reject(a);
    case 'tick': return m.tick();
    default: throw new Error(`unknown action ${kind}`);
  }
}

test('exhaustive BFS holds every invariant', () => {
  const root = build({ quorum: 1, tau: 1, maxTrust: 2, canaryObs: 1 });
  root.ensureRule('r1');

  // The clock is not part of the reachable state: Tick can always fire, so
  // including tickNo would make every tick a new state and the search would
  // never terminate.  The model's state is the rules plus the audit set.
  const keyOf = (m) => {
    const s = m.snapshot();
    return JSON.stringify({ rules: s.rules, audit: s.audit });
  };

  const seen = new Set();
  const queue = [root];
  let states = 0;
  let transitions = 0;
  const CAP = 20000;

  while (queue.length && states < CAP) {
    const current = queue.shift();
    const key = keyOf(current);
    if (seen.has(key)) continue;
    seen.add(key);
    states++;

    const inv = current.invariants();
    for (const [name, ok] of Object.entries(inv)) {
      if (!ok) throw new Error(`invariant ${name} violated at ${key}`);
    }

    for (const action of actions(current)) {
      const next = clone(current);
      try {
        apply(next, action);
      } catch (err) {
        if (!(err instanceof ProtocolError)) throw err;
        continue;
      }
      transitions++;
      const nextKey = keyOf(next);
      if (!seen.has(nextKey)) queue.push(next);
    }
  }

  if (states >= CAP) throw new Error(`BFS hit the ${CAP}-state cap`);
  if (states < 10) throw new Error(`BFS explored only ${states} states`);
  console.log(`  exhaustive: ${states} states, ${transitions} transitions`);
});

// ── 3. mutants ──────────────────────────────────────────────────────────

class MutantNoCanaryGuard extends CPPP {
  promote(agent, ruleId) {
    const rs = this._require(ruleId);
    if (agent !== this.policyAgent) throw new ProtocolError('actor');
    if (rs.state !== LIFECYCLE.CANARY) throw new ProtocolError('state');
    rs.state = LIFECYCLE.PROMOTED;
    rs.promotedTick = this.tickNo;
    this.audit.add(ruleId);
  }
}

class MutantNoQuorumGuard extends CPPP {
  promote(agent, ruleId) {
    const rs = this._require(ruleId);
    if (agent !== this.policyAgent) throw new ProtocolError('actor');
    if (rs.state !== LIFECYCLE.CANARY) throw new ProtocolError('state');
    if (!rs.canaryPassed) throw new ProtocolError('canary');
    if (rs.trust < this.tau) throw new ProtocolError('trust');
    rs.state = LIFECYCLE.PROMOTED;
    rs.promotedTick = this.tickNo;
    this.audit.add(ruleId);
  }
}

class MutantNoTrustGuard extends CPPP {
  promote(agent, ruleId) {
    const rs = this._require(ruleId);
    if (agent !== this.policyAgent) throw new ProtocolError('actor');
    if (rs.state !== LIFECYCLE.CANARY) throw new ProtocolError('state');
    if (!rs.canaryPassed) throw new ProtocolError('canary');
    if (rs.votes.size < this.quorum) throw new ProtocolError('quorum');
    rs.state = LIFECYCLE.PROMOTED;
    rs.promotedTick = this.tickNo;
    this.audit.add(ruleId);
  }
}

class MutantNoObservationGuard extends CPPP {
  passCanary(ruleId) {
    const rs = this._require(ruleId);
    if (rs.state !== LIFECYCLE.CANARY) throw new ProtocolError('state');
    if (rs.votes.size < this.quorum) throw new ProtocolError('quorum');
    if (rs.trust < this.tau) throw new ProtocolError('trust');
    if (rs.canaryHit) throw new ProtocolError('hit');
    rs.canaryPassed = true;
  }
}

class MutantNonStickyHit extends CPPP {
  observeCanary(ruleId, hit) {
    const rs = this._require(ruleId);
    if (rs.state !== LIFECYCLE.CANARY) throw new ProtocolError('state');
    if (rs.canarySeen >= this.canaryObs) throw new ProtocolError('budget');
    rs.canarySeen += 1;
    rs.canaryHit = Boolean(hit); // overwrites instead of accumulating
  }
}

class MutantAnyAgentPromotes extends CPPP {
  promote(agent, ruleId) {
    const rs = this._require(ruleId);
    if (rs.state !== LIFECYCLE.CANARY) throw new ProtocolError('state');
    if (!rs.canaryPassed) throw new ProtocolError('canary');
    if (rs.votes.size < this.quorum) throw new ProtocolError('quorum');
    if (rs.trust < this.tau) throw new ProtocolError('trust');
    rs.state = LIFECYCLE.PROMOTED;
    rs.promotedTick = this.tickNo;
    this.audit.add(ruleId);
  }
}

class MutantRetiredStaysActive extends CPPP {
  retire(ruleId) {
    const rs = this._require(ruleId);
    if (rs.state !== LIFECYCLE.CANARY && rs.state !== LIFECYCLE.PROMOTED) {
      throw new ProtocolError('state');
    }
    rs.state = LIFECYCLE.RETIRED;
    rs.retiredTick = this.tickNo;
    // deliberately leaves the rule in activePolicy
  }
  get activePolicy() {
    const active = new Set();
    for (const [ruleId, rs] of this.rules) {
      if (rs.state === LIFECYCLE.PROMOTED || rs.state === LIFECYCLE.RETIRED) {
        active.add(ruleId);
      }
    }
    return active;
  }
}

class MutantTickNeverRetires extends CPPP {
  tick() {
    this.tickNo += 1;
    for (const rs of this.rules.values()) {
      if (rs.trust > 0) rs.trust -= 1;
    }
    return [];
  }
}

function mutantMachine(Mutant) {
  const m = new Mutant({
    agents: ['gate', 'policy'],
    policyAgent: 'policy',
    quorum: 2,
    tau: 1,
    maxTrust: 3,
    canaryObs: 2,
  });
  m.ensureRule('r1');
  return m;
}

/** Place the rule in an exact state, bypassing the guards under test. */
function force(m, patch) {
  Object.assign(m.rules.get('r1'), patch);
  return m;
}

const BOTH = new Set(['gate', 'policy']);

function runMutant(name, Mutant, scenario) {
  test(`mutant caught: ${name}`, () => {
    const m = mutantMachine(Mutant);
    assert.ok(scenario(m), 'mutant survived: the suite did not detect it');
  });
}

runMutant('promotion without canary pass', MutantNoCanaryGuard, (m) => {
  force(m, { state: 'canary', votes: BOTH, trust: 2, canarySeen: 2, canaryPassed: false });
  m.promote('policy', 'r1');
  return !m.invariants().NoPromotionWithoutCanary;
});

runMutant('promotion without quorum', MutantNoQuorumGuard, (m) => {
  force(m, { state: 'canary', votes: new Set(['gate']), trust: 2, canarySeen: 2, canaryPassed: true });
  m.promote('policy', 'r1');
  return !m.invariants().NoPromotionWithoutQuorum;
});

runMutant('promotion without trust', MutantNoTrustGuard, (m) => {
  force(m, { state: 'canary', votes: BOTH, trust: 0, canarySeen: 2, canaryPassed: true });
  m.promote('policy', 'r1');
  return !m.invariants().NoPromotionWithoutTrust;
});

runMutant('pass without observations', MutantNoObservationGuard, (m) => {
  force(m, { state: 'canary', votes: BOTH, trust: 2, canarySeen: 0, canaryHit: false, canaryPassed: false });
  m.passCanary('r1');
  m.promote('policy', 'r1');
  return !m.invariants().NoPromotionWithoutObservations;
});

runMutant('non-sticky canary hit', MutantNonStickyHit, (m) => {
  force(m, { state: 'canary', votes: BOTH, trust: 2, canarySeen: 0, canaryHit: false, canaryPassed: false });
  m.observeCanary('r1', true);
  m.observeCanary('r1', false); // mutant overwrites the hit instead of accumulating
  // No state invariant can catch this: the mutant erases the evidence, so
  // "no promotion with a hit" is vacuously true afterwards.  The property is
  // historical, so the suite checks the transition itself.  The correct
  // machine keeps the flag set; the mutant clears it.
  return m.rules.get('r1').canaryHit === false;
});

runMutant('non-policy agent promotes', MutantAnyAgentPromotes, (m) => {
  force(m, { state: 'canary', votes: BOTH, trust: 2, canarySeen: 2, canaryPassed: true });
  try {
    m.promote('gate', 'r1'); // correct machine throws here
    return true;
  } catch (_) {
    return false;
  }
});

runMutant('retired rule stays active', MutantRetiredStaysActive, (m) => {
  force(m, { state: 'promoted', votes: BOTH, trust: 2, canarySeen: 2, canaryPassed: true });
  m.audit.add('r1');
  m.retire('r1');
  return !m.invariants().RetiredNotActive;
});

runMutant('tick never retires', MutantTickNeverRetires, (m) => {
  force(m, { state: 'promoted', votes: BOTH, trust: 1, canarySeen: 2, canaryPassed: true });
  m.audit.add('r1');
  m.tick();
  return !m.invariants().NoPromotionWithoutTrust;
});

// ── report ──────────────────────────────────────────────────────────────

console.log(`\n${passed} passed, ${failures.length} failed`);
if (failures.length) {
  for (const f of failures) console.error(`  FAIL ${f}`);
  process.exit(1);
}
