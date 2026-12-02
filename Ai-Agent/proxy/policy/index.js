/**
 * Policy authority — the only component permitted to change active policy.
 *
 * Signal agents (gate, rules, risk, intel, llm) may call propose/validate/
 * observe.  None of them can promote, and none of them can write the active
 * set.  The inline path only reads `isActive()` and `snapshot()`, both of
 * which are O(1) against an in-memory set.
 *
 * Trust note: a rule promoted at exactly tau survives zero ticks, because
 * Tick retires any promoted rule whose trust is <= tau.  To survive, a rule
 * must reach trust > tau before promotion.  This mirrors Cppp.tla and is
 * intentional: promotion at the floor is a one-tick lease.
 */

'use strict';

const { CPPP, RuleState, LIFECYCLE, ProtocolError } = require('./cppp');
const store = require('./store');

const POLICY_AGENT = 'policy';
const SIGNAL_AGENTS = ['gate', 'rules', 'risk', 'intel', 'llm', 'canary', 'operator'];

const CONFIG = {
  quorum: Number(process.env.NATRIX_CPPP_QUORUM || 2),
  tau: Number(process.env.NATRIX_CPPP_TAU || 3),
  maxTrust: Number(process.env.NATRIX_CPPP_MAX_TRUST || 5),
  canaryObs: Number(process.env.NATRIX_CPPP_CANARY_OBS || 50),
};

let machine = null;
let activeSet = new Set();
let ready = false;
let initError = null;
const metaMap = new Map();
let canaryCache = null;
let transitionHook = null;

function buildMachine() {
  return new CPPP({
    agents: [...SIGNAL_AGENTS, POLICY_AGENT],
    policyAgent: POLICY_AGENT,
    quorum: CONFIG.quorum,
    tau: CONFIG.tau,
    maxTrust: CONFIG.maxTrust,
    canaryObs: CONFIG.canaryObs,
  });
}

function hydrate() {
  const loaded = store.loadRules();
  for (const { ruleId, state, meta } of loaded) {
    const rs = RuleState.fromJSON(state);
    machine.rules.set(ruleId, rs);
    metaMap.set(ruleId, meta || {});
    if (rs.state === LIFECYCLE.PROMOTED) {
      activeSet.add(ruleId);
      machine.audit.add(ruleId);
    }
  }
  return loaded.length;
}

function init() {
  if (ready) return;
  machine = buildMachine();
  activeSet = new Set();
  try {
    store.ensureSchema();
    hydrate();
  } catch (err) {
    initError = err.message;
    console.warn('[Policy] persistence unavailable, running in memory:', err.message);
  }
  ready = true;
}

function assertReady() {
  if (!ready) init();
}

function persist(ruleId, meta) {
  try {
    store.upsertRule(ruleId, machine.rules.get(ruleId), meta);
  } catch (err) {
    console.warn('[Policy] rule persist failed:', err.message);
  }
}

function audit(ruleId, action, actor, detail) {
  try {
    return store.appendAudit({ ruleId, action, actor, detail });
  } catch (err) {
    console.warn('[Policy] audit append failed:', err.message);
    return null;
  }
}

/** Tell an observer (the signature mirror) that a rule changed. */
function notify(ruleId, action) {
  canaryCache = null;
  if (!transitionHook) return;
  try {
    transitionHook(ruleId, action, machine.rules.get(ruleId).toJSON());
  } catch (err) {
    console.warn('[Policy] transition hook failed:', err.message);
  }
}

// ── signal-side API (no write authority over active policy) ─────────────

/**
 * Register a candidate.  Idempotent: re-proposing an existing rule returns
 * its current state without resetting any counters.
 */
function propose({ ruleId, source, pattern, targetType, evidence }) {
  assertReady();
  if (!ruleId) throw new Error('ruleId is required');
  if (machine.has(ruleId)) {
    return { ruleId, created: false, state: machine.state(ruleId) };
  }
  machine.ensureRule(ruleId);
  metaMap.set(ruleId, { source, pattern, targetType, evidence });
  persist(ruleId, { source, pattern, targetType, evidence });
  audit(ruleId, 'propose', source || 'unknown', {
    pattern: pattern || null, targetType: targetType || null,
  });
  notify(ruleId, 'propose');
  return { ruleId, created: true, state: LIFECYCLE.OBSERVED };
}

/**
 * Record evidence from a signal agent.  Never throws on a state that no
 * longer accepts evidence: a signal firing after promotion is normal.
 */
function noteEvidence(agent, ruleId, detail = {}) {
  assertReady();
  const rs = machine.rules.get(ruleId);
  if (!rs) return { accepted: false, reason: 'unknown_rule' };
  if (rs.state !== LIFECYCLE.OBSERVED && rs.state !== LIFECYCLE.CANARY) {
    return { accepted: false, reason: rs.state };
  }
  try {
    machine.validate(agent, ruleId);
  } catch (err) {
    return { accepted: false, reason: err.message };
  }
  persist(ruleId);
  audit(ruleId, 'validate', agent, detail);
  notify(ruleId, 'validate');
  return { accepted: true, trust: rs.trust, votes: [...rs.votes].sort() };
}

/** Start the canary if quorum and trust already allow it. */
function tryStartCanary(ruleId) {
  assertReady();
  const rs = machine.rules.get(ruleId);
  if (!rs || rs.state !== LIFECYCLE.OBSERVED) return false;
  if (rs.votes.size < CONFIG.quorum || rs.trust < CONFIG.tau) return false;
  startCanary(ruleId);
  return true;
}

/** Rules currently in canary, with the metadata the inline path needs. */
function canaryRules() {
  assertReady();
  if (canaryCache) return canaryCache;
  const out = [];
  for (const [ruleId, rs] of machine.rules) {
    if (rs.state !== LIFECYCLE.CANARY) continue;
    const meta = metaMap.get(ruleId) || {};
    out.push({
      ruleId,
      targetType: meta.targetType || 'SIGNATURE',
      pattern: meta.pattern || '',
    });
  }
  canaryCache = Object.freeze(out);
  return canaryCache;
}

/**
 * Close a canary that has enough clean observations.  Returns the resulting
 * state.  Promotion still goes through the normal guards; a rule whose trust
 * decayed below tau stays in canary rather than being promoted.
 */
function advanceCanary(ruleId) {
  assertReady();
  const rs = machine.rules.get(ruleId);
  if (!rs || rs.state !== LIFECYCLE.CANARY) {
    return { state: rs ? rs.state : null };
  }
  if (rs.canaryHit) {
    retire(ruleId, POLICY_AGENT, 'canary_false_positive');
    return { state: LIFECYCLE.RETIRED };
  }
  if (rs.canarySeen < CONFIG.canaryObs) {
    return { state: LIFECYCLE.CANARY, seen: rs.canarySeen };
  }
  try {
    passCanary(ruleId);
    promote(ruleId);
    return { state: LIFECYCLE.PROMOTED };
  } catch (err) {
    return { state: LIFECYCLE.CANARY, error: err.message };
  }
}

/**
 * Adopt rows that the previous, pre-CPPP system had already marked active.
 *
 * They are imported as OBSERVED, not promoted.  Prior activity is evidence,
 * not a canary pass, and the paper's claim is that no rule is enforced
 * without one.  The import is audited so the demotion is visible.
 */
function importLegacy(rows) {
  assertReady();
  let imported = 0;
  for (const row of rows) {
    if (!row || !row.ruleId || machine.has(row.ruleId)) continue;
    machine.importLegacy(row.ruleId);
    const meta = {
      source: 'legacy',
      pattern: row.pattern || null,
      targetType: row.targetType || null,
      evidence: { previousStatus: row.status || 'active', hitCount: row.hitCount || 0 },
    };
    metaMap.set(row.ruleId, meta);
    persist(row.ruleId, meta);
    audit(row.ruleId, 'import_legacy', POLICY_AGENT, {
      previousStatus: meta.evidence.previousStatus,
      hitCount: meta.evidence.hitCount,
      note: 'demoted to observed: legacy activity is evidence, not a canary pass',
    });
    imported++;
  }
  return imported;
}

function onTransition(fn) {
  transitionHook = typeof fn === 'function' ? fn : null;
}

function validate(agent, ruleId, detail = {}) {
  assertReady();
  machine.validate(agent, ruleId);
  persist(ruleId);
  audit(ruleId, 'validate', agent, detail);
  notify(ruleId, 'validate');
  return machine.rules.get(ruleId).toJSON();
}

function seedTrust(ruleId, actor = POLICY_AGENT, detail = {}) {
  assertReady();
  machine.seedTrust(ruleId);
  persist(ruleId);
  audit(ruleId, 'seed_trust', actor, detail);
  notify(ruleId, 'seed_trust');
  return machine.rules.get(ruleId).toJSON();
}

function startCanary(ruleId) {
  assertReady();
  machine.startCanary(ruleId);
  persist(ruleId);
  audit(ruleId, 'start_canary', POLICY_AGENT, {});
  notify(ruleId, 'start_canary');
  return machine.rules.get(ruleId).toJSON();
}

function observeCanary(ruleId, hit, detail = {}) {
  assertReady();
  machine.observeCanary(ruleId, hit);
  persist(ruleId);
  if (hit) audit(ruleId, 'canary_hit', 'canary', detail);
  notify(ruleId, 'observe_canary');
  return machine.rules.get(ruleId).toJSON();
}

function passCanary(ruleId) {
  assertReady();
  machine.passCanary(ruleId);
  persist(ruleId);
  audit(ruleId, 'pass_canary', POLICY_AGENT, {});
  notify(ruleId, 'pass_canary');
  return machine.rules.get(ruleId).toJSON();
}

function reject(ruleId, actor = POLICY_AGENT, reason = '') {
  assertReady();
  machine.reject(ruleId);
  persist(ruleId);
  audit(ruleId, 'reject', actor, { reason });
  notify(ruleId, 'reject');
  return machine.rules.get(ruleId).toJSON();
}

// ── authority-side API ──────────────────────────────────────────────────

function promote(ruleId) {
  assertReady();
  machine.promote(POLICY_AGENT, ruleId);
  activeSet.add(ruleId);
  persist(ruleId);
  audit(ruleId, 'promote', POLICY_AGENT, {
    trust: machine.rules.get(ruleId).trust,
    votes: [...machine.rules.get(ruleId).votes].sort(),
    canarySeen: machine.rules.get(ruleId).canarySeen,
  });
  notify(ruleId, 'promote');
  return machine.rules.get(ruleId).toJSON();
}

function retire(ruleId, actor = POLICY_AGENT, reason = 'manual') {
  assertReady();
  machine.retire(ruleId);
  activeSet.delete(ruleId);
  persist(ruleId);
  audit(ruleId, 'retire', actor, { reason });
  notify(ruleId, 'retire');
  return machine.rules.get(ruleId).toJSON();
}

/**
 * Admin reset: reject observed candidates and retire every live one, so a
 * reset cannot leave a rule enforced while its mirror rows are gone.
 */
function resetAll(actor = 'operator', reason = 'admin_reset') {
  assertReady();
  let cleared = 0;
  for (const [ruleId, rs] of machine.rules) {
    const state = rs.state;
    if (state === LIFECYCLE.RETIRED || state === LIFECYCLE.REJECTED) continue;
    const action = state === LIFECYCLE.OBSERVED ? 'reject' : 'retire';
    if (action === 'reject') machine.reject(ruleId);
    else machine.retire(ruleId);
    activeSet.delete(ruleId);
    persist(ruleId);
    audit(ruleId, action, actor, { reason });
    notify(ruleId, action);
    cleared += 1;
  }
  canaryCache = null;
  return cleared;
}

/** One decay tick.  Retires every promoted rule at or below tau. */
function tick() {
  assertReady();
  const retired = machine.tick();
  for (const ruleId of retired) {
    activeSet.delete(ruleId);
    persist(ruleId);
    audit(ruleId, 'retire', POLICY_AGENT, { reason: 'trust_decay' });
    notify(ruleId, 'retire');
  }
  canaryCache = null;
  return { tick: machine.tickNo, retired };
}

// ── inline-path API (read-only, O(1)) ───────────────────────────────────

function isActive(ruleId) {
  return activeSet.has(ruleId);
}

function activeRules() {
  return Object.freeze([...activeSet].sort());
}

function snapshot() {
  return Object.freeze({ tick: machine ? machine.tickNo : 0, active: activeRules() });
}

// ── introspection ───────────────────────────────────────────────────────

function status() {
  assertReady();
  return {
    ready,
    initError,
    config: { ...CONFIG },
    tick: machine.tickNo,
    active: activeRules(),
    canary: canaryRules().map((r) => r.ruleId),
    counts: safeCounts(),
    invariants: machine.invariants(),
  };
}

function safeCounts() {
  try { return store.counts(); } catch (_) { return []; }
}

function ruleState(ruleId) {
  assertReady();
  const rs = machine.rules.get(ruleId);
  return rs ? rs.toJSON() : null;
}

/**
 * Current rule for a (targetType, pattern) pair.  Prefers a rule that has not
 * reached a terminal state so a restart resumes the live instance; falls back
 * to the newest terminal one.  Returns null when the pattern was never seen.
 */
function ruleFor(targetType, pattern) {
  assertReady();
  let fallback = null;
  for (const [ruleId, meta] of metaMap) {
    if (meta.targetType !== targetType || meta.pattern !== pattern) continue;
    const rs = machine.rules.get(ruleId);
    if (!rs) continue;
    if (rs.state !== LIFECYCLE.RETIRED && rs.state !== LIFECYCLE.REJECTED) {
      return ruleId;
    }
    if (!fallback) fallback = ruleId;
  }
  return fallback;
}

function verifyAuditChain() {
  try { return store.verifyChain(); } catch (err) {
    return { ok: false, checked: 0, badSeq: null, error: err.message };
  }
}

function auditFor(ruleId, limit) {
  try { return store.auditFor(ruleId, limit); } catch (_) { return []; }
}

function auditTail(limit) {
  try { return store.auditTail(limit); } catch (_) { return []; }
}

/** Drive the decay clock.  Returns a handle with stop(). */
function startScheduler(intervalMs = 60000) {
  const handle = setInterval(() => {
    try { tick(); } catch (err) {
      console.warn('[Policy] tick failed:', err.message);
    }
  }, intervalMs);
  if (handle.unref) handle.unref();
  return handle;
}

init();

module.exports = {
  POLICY_AGENT,
  SIGNAL_AGENTS,
  CONFIG,
  // signal side
  propose,
  noteEvidence,
  tryStartCanary,
  validate,
  seedTrust,
  startCanary,
  observeCanary,
  passCanary,
  reject,
  canaryRules,
  advanceCanary,
  importLegacy,
  onTransition,
  // authority side
  promote,
  retire,
  resetAll,
  tick,
  startScheduler,
  // inline side
  isActive,
  activeRules,
  snapshot,
  // introspection
  status,
  ruleState,
  ruleFor,
  verifyAuditChain,
  auditFor,
  auditTail,
  LIFECYCLE,
  ProtocolError,
};
