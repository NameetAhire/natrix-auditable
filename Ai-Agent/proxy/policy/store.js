/**
 * Persistence for the policy authority.
 *
 * Two tables:
 *   policy_rules  current state, one row per candidate
 *   policy_audit  append-only, hash-chained transition log
 *
 * The audit chain is the paper's "every promotion has a recorded origin"
 * claim made checkable: hash_i = sha256(hash_{i-1} | row_i), with the first
 * row chained to 64 zeroes.
 */

'use strict';

const crypto = require('crypto');
const db = require('../db');

const GENESIS = '0'.repeat(64);

const SCHEMA = `
  CREATE TABLE IF NOT EXISTS policy_rules (
    rule_id       TEXT PRIMARY KEY,
    state         TEXT NOT NULL,
    votes         TEXT NOT NULL DEFAULT '[]',
    trust         INTEGER NOT NULL DEFAULT 0,
    canary_passed INTEGER NOT NULL DEFAULT 0,
    canary_seen   INTEGER NOT NULL DEFAULT 0,
    canary_hit    INTEGER NOT NULL DEFAULT 0,
    promoted_tick INTEGER,
    retired_tick  INTEGER,
    source        TEXT,
    pattern       TEXT,
    target_type   TEXT,
    evidence      TEXT,
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS policy_audit (
    seq       INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        TEXT NOT NULL,
    rule_id   TEXT NOT NULL,
    action    TEXT NOT NULL,
    actor     TEXT NOT NULL,
    detail    TEXT NOT NULL DEFAULT '{}',
    prev_hash TEXT NOT NULL,
    hash      TEXT NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_policy_audit_rule ON policy_audit(rule_id);
`;

function ensureSchema() {
  db.exec(SCHEMA);
}

function loadRules() {
  const rows = db.prepare('SELECT * FROM policy_rules').all();
  return rows.map((r) => ({
    ruleId: r.rule_id,
    state: {
      state: r.state,
      votes: JSON.parse(r.votes || '[]'),
      trust: r.trust,
      canaryPassed: Boolean(r.canary_passed),
      canarySeen: r.canary_seen,
      canaryHit: Boolean(r.canary_hit),
      promotedTick: r.promoted_tick,
      retiredTick: r.retired_tick,
    },
    meta: {
      source: r.source,
      pattern: r.pattern,
      targetType: r.target_type,
      evidence: r.evidence ? JSON.parse(r.evidence) : null,
      createdAt: r.created_at,
      updatedAt: r.updated_at,
    },
  }));
}

function upsertRule(ruleId, state, meta = {}) {
  const now = new Date().toISOString();
  const existing = db.prepare('SELECT rule_id FROM policy_rules WHERE rule_id = ?').get(ruleId);
  if (existing) {
    db.prepare(`UPDATE policy_rules SET
        state = ?, votes = ?, trust = ?, canary_passed = ?, canary_seen = ?,
        canary_hit = ?, promoted_tick = ?, retired_tick = ?, updated_at = ?
      WHERE rule_id = ?`).run(
      state.state,
      JSON.stringify([...state.votes].sort()),
      state.trust,
      state.canaryPassed ? 1 : 0,
      state.canarySeen,
      state.canaryHit ? 1 : 0,
      state.promotedTick,
      state.retiredTick,
      now,
      ruleId,
    );
  } else {
    db.prepare(`INSERT INTO policy_rules
        (rule_id, state, votes, trust, canary_passed, canary_seen, canary_hit,
         promoted_tick, retired_tick, source, pattern, target_type, evidence,
         created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(
      ruleId,
      state.state,
      JSON.stringify([...state.votes].sort()),
      state.trust,
      state.canaryPassed ? 1 : 0,
      state.canarySeen,
      state.canaryHit ? 1 : 0,
      state.promotedTick,
      state.retiredTick,
      meta.source || null,
      meta.pattern || null,
      meta.targetType || null,
      meta.evidence ? JSON.stringify(meta.evidence) : null,
      now,
      now,
    );
  }
}

/**
 * Append one audit row.  Computes the next sequence number and the chain hash
 * inside a single transaction so a crash cannot leave a half-written link.
 */
function appendAudit({ ruleId, action, actor, detail = {} }) {
  const write = db.transaction(() => {
    const last = db.prepare(
      'SELECT seq, hash FROM policy_audit ORDER BY seq DESC LIMIT 1').get();
    const prevHash = last ? last.hash : GENESIS;
    const seq = last ? last.seq + 1 : 1;
    const ts = new Date().toISOString();
    const detailJson = JSON.stringify(detail);
    const hash = crypto.createHash('sha256')
      .update([prevHash, seq, ts, ruleId, action, actor, detailJson].join('|'))
      .digest('hex');
    db.prepare(`INSERT INTO policy_audit
        (seq, ts, rule_id, action, actor, detail, prev_hash, hash)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)`).run(
      seq, ts, ruleId, action, actor, detailJson, prevHash, hash);
    return { seq, ts, hash };
  });
  return write();
}

function verifyChain() {
  const rows = db.prepare('SELECT * FROM policy_audit ORDER BY seq ASC').all();
  let prevHash = GENESIS;
  for (const row of rows) {
    const expected = crypto.createHash('sha256')
      .update([prevHash, row.seq, row.ts, row.rule_id, row.action, row.actor, row.detail].join('|'))
      .digest('hex');
    if (row.prev_hash !== prevHash || row.hash !== expected) {
      return { ok: false, checked: rows.length, badSeq: row.seq };
    }
    prevHash = row.hash;
  }
  return { ok: true, checked: rows.length, badSeq: null };
}

function auditFor(ruleId, limit = 100) {
  return db.prepare(
    'SELECT seq, ts, action, actor, detail, hash FROM policy_audit WHERE rule_id = ? ORDER BY seq DESC LIMIT ?')
    .all(ruleId, limit);
}

function auditTail(limit = 50) {
  return db.prepare(
    'SELECT seq, ts, rule_id, action, actor, detail, hash FROM policy_audit ORDER BY seq DESC LIMIT ?')
    .all(limit);
}

function counts() {
  return db.prepare(`SELECT state, COUNT(*) AS n FROM policy_rules GROUP BY state`).all();
}

module.exports = {
  ensureSchema,
  loadRules,
  upsertRule,
  appendAudit,
  verifyChain,
  auditFor,
  auditTail,
  counts,
};
