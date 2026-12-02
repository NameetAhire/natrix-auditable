#!/usr/bin/env node
/**
 * End-to-end enforcement test for the shipped proxy.
 *
 *   node proxy/policy/test_e2e.js
 *
 * Spawns proxy/server.js on a free port with a throwaway database, then drives
 * the whole lifecycle through HTTP:
 *
 *   1. first sighting of /.env        -> evidence only, nothing enforced
 *   2. second sighting, new /24       -> quorum + trust, canary starts
 *   3. 50 clean requests              -> canary passes, candidate is promoted
 *   4. /.env again                    -> Layer 1 (learned memory) blocks it
 *
 * The last step is the one that matters: the block must come from the learned
 * signature, not from an auto-shield rule created by the first request.
 * Reconnaissance is used because it creates no payload WAF rule, so the two
 * sightings are independent.  The script asserts the
 * `[BLOCKED BY LEARNED MEMORY]` log marker to prove the blocking layer.
 *
 * Writes experiments/results/policy_e2e.json.
 */

'use strict';

const { spawn } = require('child_process');
const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');

const ROOT = path.join(__dirname, '..', '..');
const DB_PATH = path.join(os.tmpdir(), `natrix_e2e_${process.pid}.db`);
for (const f of [DB_PATH, `${DB_PATH}-wal`, `${DB_PATH}-shm`]) {
  try { fs.unlinkSync(f); } catch (_) {}
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.on('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const port = s.address().port;
      s.close(() => resolve(port));
    });
  });
}

async function waitForServer(base, timeoutMs = 60000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(`${base}/healthz`);
      if (r.ok) {
        const body = await r.json();
        if (body.status === 'ok') return;
      }
    } catch (_) {}
    await sleep(300);
  }
  throw new Error('server did not become ready');
}

async function request(base, pathname, ip) {
  const r = await fetch(`${base}${pathname}`, {
    headers: {
      'x-forwarded-for': ip,
      'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
    },
    redirect: 'manual',
  });
  return { status: r.status, body: await r.text() };
}

async function policyStatus(base) {
  return (await fetch(`${base}/api/policy/status`)).json();
}

async function policyAudit(base, limit = 50) {
  return (await fetch(`${base}/api/policy/audit?limit=${limit}`)).json();
}

async function policyVerify(base) {
  return (await fetch(`${base}/api/policy/verify`)).json();
}

(async () => {
  const port = await freePort();
  const base = `http://127.0.0.1:${port}`;
  const child = spawn(process.execPath, [path.join(ROOT, 'proxy', 'server.js')], {
    cwd: ROOT,
    env: {
      ...process.env,
      DB_PATH,
      PORT: String(port),
      NODE_ENV: 'development',
      // The archive ships the 22-D gate; pin the contract so the gate loads
      // instead of falling open on the absent 20-D export.
      NATRIX_GATE_CONTRACT: 'v3',
      NATRIX_GATE_MODE: 'shadow',
      // Park trust decay: this test measures the protocol, not the clock.
      NATRIX_CPPP_TICK_MS: '600000',
    },
    windowsHide: true,
  });

  let output = '';
  child.stdout.on('data', (d) => { output += d.toString(); });
  child.stderr.on('data', (d) => { output += d.toString(); });

  const result = {
    generated_at: new Date().toISOString(),
    config: null,
    steps: {},
    audit: {},
    markers: {},
  };

  try {
    await waitForServer(base);
    result.config = (await policyStatus(base)).config;

    // ── 1. First sighting: evidence, not enforcement ─────────────────────
    const attack1 = await request(base, '/.env', '198.51.100.20');
    await sleep(300);
    const s1 = await policyStatus(base);
    result.steps.attack_1 = {
      status: attack1.status,
      active: s1.active,
      canary: s1.canary,
      invariants: s1.invariants,
    };
    if (s1.active.length !== 0) throw new Error('candidate was enforced before its canary');
    if (s1.canary.length !== 0) throw new Error('one sighting must not start a canary');

    // ── 2. Second sighting: quorum + trust, canary starts ────────────────
    const attack2 = await request(base, '/.env', '203.0.113.30');
    await sleep(300);
    const s2 = await policyStatus(base);
    result.steps.attack_2 = { status: attack2.status, active: s2.active, canary: s2.canary };
    if (s2.active.length !== 0) throw new Error('candidate was enforced before its canary');
    if (s2.canary.length === 0) throw new Error('canary did not start after quorum + trust');

    // ── 3. Clean traffic: the canary budget ──────────────────────────────
    const codes = {};
    for (let i = 0; i < 50; i++) {
      const r = await request(base, '/', '192.0.2.50');
      codes[r.status] = (codes[r.status] || 0) + 1;
    }
    await sleep(300);
    const s3 = await policyStatus(base);
    result.steps.clean_50 = { codes, active: s3.active, canary: s3.canary };
    if (s3.active.length !== 1) throw new Error('candidate was not promoted after 50 clean observations');
    if (s3.canary.length !== 0) throw new Error('canary did not close');

    // ── 4. Same attack: the learned signature must block it ──────────────
    const attack3 = await request(base, '/.env', '192.0.2.99');
    await sleep(300);
    const s4 = await policyStatus(base);
    result.steps.attack_3 = { status: attack3.status, active: s4.active, canary: s4.canary };
    if (attack3.status !== 403) throw new Error('promoted rule did not block the attack');
    if (!output.includes('[BLOCKED BY LEARNED MEMORY]')) {
      throw new Error('block did not come from Layer 1 learned memory');
    }

    // ── 5. Operator pattern rule: a proposal, not a deployment ───────────
    const opRes = await fetch(`${base}/api/agent-create-rule`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        targetType: 'WAF_PATTERN',
        targetValue: 'union select from secrets',
        reason: 'e2e operator proposal test',
      }),
    });
    const op = await opRes.json();
    await sleep(300);
    const s5 = await policyStatus(base);
    result.steps.operator_proposal = {
      proposed: op.proposed, state: op.state, ruleId: op.ruleId,
      enforced: s5.active.includes(op.ruleId),
    };
    if (op.proposed !== true) throw new Error('operator pattern rule was not a proposal');
    if (op.state !== 'observed') throw new Error('operator pattern rule skipped the candidate state');
    if (s5.active.includes(op.ruleId)) throw new Error('operator pattern rule bypassed CPPP');

    const verify = await policyVerify(base);
    const audit = await policyAudit(base);
    result.audit = { verify, rows: audit.rows };
    if (!verify.ok) throw new Error('audit chain verification failed');

    const actions = audit.rows.map((r) => r.action);
    for (const action of ['propose', 'validate', 'start_canary', 'pass_canary', 'promote']) {
      if (!actions.includes(action)) throw new Error(`audit is missing ${action}`);
    }

    result.rule_id = s4.active[0];
    result.passed = true;
  } catch (err) {
    result.passed = false;
    result.error = err.message;
  } finally {
    result.markers = {
      learned_memory_block: output.includes('[BLOCKED BY LEARNED MEMORY]'),
      canary_started: result.steps.attack_2?.canary?.length > 0,
    };
    result.stdout_tail = output.split(/\r?\n/).filter(Boolean).slice(-15);
    try { child.kill('SIGKILL'); } catch (_) {}
    await sleep(500);
    for (const f of [DB_PATH, `${DB_PATH}-wal`, `${DB_PATH}-shm`]) {
      try { fs.unlinkSync(f); } catch (_) {}
    }
  }

  const outDir = path.join(ROOT, 'experiments', 'results');
  fs.mkdirSync(outDir, { recursive: true });
  const outFile = path.join(outDir, 'policy_e2e.json');
  fs.writeFileSync(outFile, JSON.stringify(result, null, 2));

  console.log('End-to-end policy enforcement');
  console.log(`  sighting 1: HTTP ${result.steps.attack_1?.status} ` +
    `active=${result.steps.attack_1?.active.length} canary=${result.steps.attack_1?.canary.length}`);
  console.log(`  sighting 2: HTTP ${result.steps.attack_2?.status} ` +
    `active=${result.steps.attack_2?.active.length} canary=${result.steps.attack_2?.canary.length}`);
  console.log(`  clean 50: ${JSON.stringify(result.steps.clean_50?.codes)} ` +
    `active=${result.steps.clean_50?.active.length}`);
  console.log(`  sighting 3: HTTP ${result.steps.attack_3?.status} ` +
    `layer1=${result.markers.learned_memory_block}`);
  console.log(`  operator proposal: state=${result.steps.operator_proposal?.state} ` +
    `enforced=${result.steps.operator_proposal?.enforced}`);
  console.log(`  audit chain ok: ${result.audit.verify?.ok}`);
  console.log(`  wrote ${outFile}`);

  if (!result.passed) {
    console.error(`FAIL: ${result.error}`);
    process.exit(1);
  }
})();
