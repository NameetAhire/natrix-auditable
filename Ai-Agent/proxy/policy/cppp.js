/**
 * Candidate Policy Promotion Protocol — executable state machine.
 *
 * This is the JavaScript counterpart of artifacts/formal/Cppp.tla in the
 * manuscript repository.  The guards are identical, action for action, so a
 * passing TLC run and a passing test suite here support the same claim.
 *
 * States:  observed -> canary -> promoted -> retired
 *          observed -> rejected
 *
 * Rules:
 *   - any agent may add evidence (a vote); votes are a set, so duplicates do
 *     not increase the quorum;
 *   - trust may be seeded from a prior rule version or a reputation record
 *     without creating a vote, which is why quorum and trust are separate
 *     guards;
 *   - a canary may start only with an independent quorum and trust >= tau;
 *   - passing the canary needs canaryObs observations and zero benign hits;
 *     a hit is permanent, so the rule cannot be rescued by later clean traffic;
 *   - only the policy agent may promote, and only after the canary passed, the
 *     quorum is still present, and trust >= tau;
 *   - a legacy rule imported from the pre-CPPP system is demoted to observed
 *     with zero trust and audited; prior activity is not a canary pass;
 *   - on every tick, trust decays by one level and a promoted rule whose trust
 *     is at or below tau is retired in the same atomic step, so no observable
 *     state exposes a promoted rule below tau.
 *
 * This module does no I/O.  Persistence lives in store.js.
 */

'use strict';

const LIFECYCLE = Object.freeze({
  OBSERVED: 'observed',
  CANARY: 'canary',
  PROMOTED: 'promoted',
  RETIRED: 'retired',
  REJECTED: 'rejected',
});

class ProtocolError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ProtocolError';
  }
}

class RuleState {
  constructor() {
    this.state = LIFECYCLE.OBSERVED;
    this.votes = new Set();
    this.trust = 0;
    this.canaryPassed = false;
    this.canarySeen = 0;
    this.canaryHit = false;
    this.promotedTick = null;
    this.retiredTick = null;
  }

  toJSON() {
    return {
      state: this.state,
      votes: [...this.votes].sort(),
      trust: this.trust,
      canaryPassed: this.canaryPassed,
      canarySeen: this.canarySeen,
      canaryHit: this.canaryHit,
      promotedTick: this.promotedTick,
      retiredTick: this.retiredTick,
    };
  }

  static fromJSON(data) {
    const rs = new RuleState();
    rs.state = data.state || LIFECYCLE.OBSERVED;
    rs.votes = new Set(data.votes || []);
    rs.trust = Number(data.trust || 0);
    rs.canaryPassed = Boolean(data.canaryPassed);
    rs.canarySeen = Number(data.canarySeen || 0);
    rs.canaryHit = Boolean(data.canaryHit);
    rs.promotedTick = data.promotedTick == null ? null : Number(data.promotedTick);
    rs.retiredTick = data.retiredTick == null ? null : Number(data.retiredTick);
    return rs;
  }
}

class CPPP {
  /**
   * @param {object} opts
   * @param {string[]} opts.agents       every agent permitted to contribute evidence
   * @param {string}   opts.policyAgent  the single agent permitted to promote
   * @param {number}   opts.quorum       distinct votes required to start and hold a canary
   * @param {number}   opts.tau          minimum trust for promotion; decay floor
   * @param {number}   opts.maxTrust     trust ceiling
   * @param {number}   opts.canaryObs    clean observations required before promotion
   */
  constructor({ agents, policyAgent, quorum, tau, maxTrust, canaryObs }) {
    this.agents = new Set(agents);
    this.policyAgent = policyAgent;
    this.quorum = Number(quorum);
    this.tau = Number(tau);
    this.maxTrust = Number(maxTrust);
    this.canaryObs = Number(canaryObs);

    if (!this.agents.has(policyAgent)) {
      throw new Error('policy agent must be an agent');
    }
    if (!(this.quorum >= 1 && this.quorum <= this.agents.size)) {
      throw new Error('quorum must be between 1 and the number of agents');
    }
    if (!(this.tau >= 0 && this.tau <= this.maxTrust)) {
      throw new Error('tau must lie in [0, maxTrust]');
    }
    if (!(this.canaryObs >= 1)) {
      throw new Error('canaryObs must be at least one observation');
    }

    this.rules = new Map();
    this.audit = new Set();
    this.imported = new Set();
    this.tickNo = 0;
  }

  // -- lifecycle ------------------------------------------------------

  ensureRule(ruleId) {
    if (!this.rules.has(ruleId)) this.rules.set(ruleId, new RuleState());
    return this.rules.get(ruleId);
  }

  has(ruleId) {
    return this.rules.has(ruleId);
  }

  state(ruleId) {
    return this.rules.has(ruleId) ? this.rules.get(ruleId).state : null;
  }

  _require(ruleId) {
    const rs = this.rules.get(ruleId);
    if (!rs) throw new ProtocolError(`unknown rule ${ruleId}`);
    return rs;
  }

  get activePolicy() {
    const active = new Set();
    for (const [ruleId, rs] of this.rules) {
      if (rs.state === LIFECYCLE.PROMOTED) active.add(ruleId);
    }
    return active;
  }

  // -- actions --------------------------------------------------------

  validate(agent, ruleId) {
    const rs = this._require(ruleId);
    if (!this.agents.has(agent)) throw new ProtocolError(`unknown agent ${agent}`);
    if (rs.state !== LIFECYCLE.OBSERVED && rs.state !== LIFECYCLE.CANARY) {
      throw new ProtocolError(`cannot validate a rule in state ${rs.state}`);
    }
    rs.votes.add(agent);
    rs.trust = Math.min(this.maxTrust, rs.trust + 1);
    return rs;
  }

  /** Seed trust from a prior version or a reputation record. Not a vote. */
  seedTrust(ruleId) {
    const rs = this._require(ruleId);
    if (rs.state !== LIFECYCLE.OBSERVED) {
      throw new ProtocolError('trust may only be seeded on an observed rule');
    }
    if (rs.trust >= this.tau) {
      throw new ProtocolError('trust already at or above tau');
    }
    rs.trust = this.tau;
    return rs;
  }

  startCanary(ruleId) {
    const rs = this._require(ruleId);
    if (rs.state !== LIFECYCLE.OBSERVED) {
      throw new ProtocolError('canary may only start from observed');
    }
    if (rs.votes.size < this.quorum) throw new ProtocolError('quorum not reached');
    if (rs.trust < this.tau) throw new ProtocolError('trust below tau');
    rs.state = LIFECYCLE.CANARY;
    return rs;
  }

  /** One canary observation. `hit` means the candidate fired on benign traffic. */
  observeCanary(ruleId, hit) {
    const rs = this._require(ruleId);
    if (rs.state !== LIFECYCLE.CANARY) throw new ProtocolError('no canary is running');
    if (rs.canarySeen >= this.canaryObs) {
      throw new ProtocolError('canary observation budget exhausted');
    }
    rs.canarySeen += 1;
    rs.canaryHit = rs.canaryHit || Boolean(hit);
    return rs;
  }

  passCanary(ruleId) {
    const rs = this._require(ruleId);
    if (rs.state !== LIFECYCLE.CANARY) throw new ProtocolError('canary has not started');
    if (rs.votes.size < this.quorum) throw new ProtocolError('quorum lost');
    if (rs.trust < this.tau) throw new ProtocolError('trust below tau');
    if (rs.canarySeen < this.canaryObs) {
      throw new ProtocolError('insufficient canary observations');
    }
    if (rs.canaryHit) throw new ProtocolError('canary observed a benign hit');
    rs.canaryPassed = true;
    return rs;
  }

  promote(agent, ruleId) {
    const rs = this._require(ruleId);
    if (agent !== this.policyAgent) {
      throw new ProtocolError('only the policy agent may promote');
    }
    if (rs.state !== LIFECYCLE.CANARY) throw new ProtocolError('promotion requires a canary');
    if (!rs.canaryPassed) throw new ProtocolError('canary has not passed');
    if (rs.votes.size < this.quorum) throw new ProtocolError('quorum lost');
    if (rs.trust < this.tau) throw new ProtocolError('trust below tau');
    rs.state = LIFECYCLE.PROMOTED;
    rs.promotedTick = this.tickNo;
    this.audit.add(ruleId);
    return rs;
  }

  retire(ruleId) {
    const rs = this._require(ruleId);
    if (rs.state !== LIFECYCLE.CANARY && rs.state !== LIFECYCLE.PROMOTED) {
      throw new ProtocolError('only an active candidate can be retired');
    }
    rs.state = LIFECYCLE.RETIRED;
    rs.retiredTick = this.tickNo;
    return rs;
  }

  reject(ruleId) {
    const rs = this._require(ruleId);
    if (rs.state !== LIFECYCLE.OBSERVED) {
      throw new ProtocolError('only an observed candidate can be rejected');
    }
    rs.state = LIFECYCLE.REJECTED;
    return rs;
  }

  /**
   * Migration: demote a pre-CPPP active rule to observed with zero trust.
   * Import is not a promotion; the rule must re-earn its canary.
   */
  importLegacy(ruleId) {
    const rs = this.ensureRule(ruleId);
    if (rs.state !== LIFECYCLE.OBSERVED) {
      throw new ProtocolError('legacy import requires an observed rule');
    }
    rs.votes.clear();
    rs.trust = 0;
    rs.canaryPassed = false;
    rs.canarySeen = 0;
    rs.canaryHit = false;
    rs.promotedTick = null;
    rs.retiredTick = null;
    this.audit.add(ruleId);
    this.imported.add(ruleId);
    return rs;
  }

  /** One scheduler tick: decay, then atomic retirement at or below tau. */
  tick() {
    this.tickNo += 1;
    const retired = [];
    for (const [ruleId, rs] of this.rules) {
      if (rs.state === LIFECYCLE.PROMOTED && rs.trust <= this.tau) {
        rs.trust = 0;
        rs.state = LIFECYCLE.RETIRED;
        rs.retiredTick = this.tickNo;
        retired.push(ruleId);
      } else if (rs.trust > 0) {
        rs.trust -= 1;
      }
    }
    return retired;
  }

  // -- invariants -----------------------------------------------------

  invariants() {
    const active = this.activePolicy;
    const values = [...this.rules.values()];
    return {
      NoPromotionWithoutCanary: values.every(
        (s) => s.state !== LIFECYCLE.PROMOTED || s.canaryPassed),
      NoPromotionWithoutQuorum: values.every(
        (s) => s.state !== LIFECYCLE.PROMOTED || s.votes.size >= this.quorum),
      NoPromotionWithoutTrust: values.every(
        (s) => s.state !== LIFECYCLE.PROMOTED || s.trust >= this.tau),
      NoPromotionWithoutObservations: values.every(
        (s) => s.state !== LIFECYCLE.PROMOTED || s.canarySeen >= this.canaryObs),
      NoPromotionWithCanaryHit: values.every(
        (s) => s.state !== LIFECYCLE.PROMOTED || !s.canaryHit),
      ActiveImpliesAudited: [...active].every((r) => this.audit.has(r)),
      RetiredNotActive: [...this.rules].every(
        ([r, s]) => s.state !== LIFECYCLE.RETIRED || !active.has(r)),
      NoDirectPromotion: [...active].every((r) => this.rules.get(r).canaryPassed),
      ImportedAudited: [...this.imported].every((r) => this.audit.has(r)),
      ImportedNotActiveUntilPromoted: [...this.imported].every(
        (r) => !active.has(r) || this.rules.get(r).canaryPassed),
      TrustBounded: values.every((s) => s.trust >= 0 && s.trust <= this.maxTrust),
      AuditMonotone: [...this.audit].every((r) => this.rules.has(r)),
    };
  }

  check() {
    const failed = Object.entries(this.invariants())
      .filter(([, ok]) => !ok)
      .map(([name]) => name);
    if (failed.length) throw new Error(`invariant violation: ${failed.join(', ')}`);
  }

  // -- introspection --------------------------------------------------

  snapshot() {
    const rules = {};
    for (const [ruleId, rs] of this.rules) rules[ruleId] = rs.toJSON();
    return {
      tick: this.tickNo,
      rules,
      active: [...this.activePolicy].sort(),
      audit: [...this.audit].sort(),
      imported: [...this.imported].sort(),
    };
  }
}

module.exports = { CPPP, RuleState, LIFECYCLE, ProtocolError };
