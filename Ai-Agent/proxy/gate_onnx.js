'use strict';

/**
 * Inline ONNX gate for the measured NATRIX feature contracts.
 *
 * v4 (default) is the 20-D contract after Gate B drops
 * `param_pollution_count` and `html_tag_density`.  v3 is the 22-D contract.
 * The Node extractor always computes the full 22-D dictionary; this module
 * slices the active contract by name so feature order is identical to the
 * training artifact.
 *
 * Fail-open: if the model is missing or ONNX Runtime fails, requests continue
 * through the existing heuristic layers.  The status endpoint reports why.
 */

const fs = require('fs');
const path = require('path');

// The repo layout puts models/ beside proxy/; container builds may keep the
// code at /app/proxy with models at /app, or run from /app directly.
const ROOT_CANDIDATES = [
  path.resolve(__dirname, '..'),
  process.cwd(),
  path.resolve(process.cwd(), '..'),
];
const ROOT = ROOT_CANDIDATES.find((dir) =>
  fs.existsSync(path.join(dir, 'models', 'feature_contract.json'))) || ROOT_CANDIDATES[0];
const MODELS = path.join(ROOT, 'models');

const CONTRACTS = {
  v3: {
    count: 22,
    model: path.join(MODELS, 'csic_binary_22d', 'gate_22d.onnx'),
    schema: path.join(MODELS, 'csic_binary_22d', 'feature_schema.json'),
    metadata: path.join(MODELS, 'csic_binary_22d', 'metadata.json'),
  },
  v4: {
    count: 20,
    model: path.join(MODELS, 'csic_binary_20d', 'gate_20d.onnx'),
    schema: path.join(MODELS, 'csic_binary_20d', 'feature_schema.json'),
    metadata: path.join(MODELS, 'csic_binary_20d', 'metadata.json'),
  },
};

const REQUESTED = (process.env.NATRIX_GATE_CONTRACT || 'v4').toLowerCase();
const ACTIVE = CONTRACTS[REQUESTED] ? REQUESTED : 'v4';
const DISABLED = process.env.NATRIX_GATE === 'off';
const CONTRACT = CONTRACTS[ACTIVE];

let session = null;
let initPromise = null;
let initError = null;
let featureNames = [];
let threshold = 0.5;
let ort = null;

const state = {
  decisions: 0,
  blocks: 0,
  enforcedBlocks: 0,
  errors: 0,
  latencies: [],
  recent: [],
};

function readJson(file) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (error) {
    return null;
  }
}

function recordLatency(ms) {
  state.latencies.push(ms);
  if (state.latencies.length > 2000) state.latencies.shift();
}

function percentile(values, p) {
  if (!values.length) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const index = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Number(sorted[index].toFixed(4));
}

function status() {
  return {
    enabled: !DISABLED,
    available: Boolean(session),
    contract: ACTIVE,
    feature_count: featureNames.length || CONTRACT.count,
    threshold,
    model: path.relative(ROOT, CONTRACT.model).replace(/\\/g, '/'),
    error: initError,
  };
}

async function ready() {
  if (DISABLED) return null;
  if (session) return session;
  if (initPromise) return initPromise;

  initPromise = (async () => {
    try {
      if (!fs.existsSync(CONTRACT.model)) {
        throw new Error(`model not found: ${CONTRACT.model}`);
      }
      const schema = readJson(CONTRACT.schema);
      if (!schema || !Array.isArray(schema.features) || schema.features.length !== CONTRACT.count) {
        throw new Error(`invalid feature schema: ${CONTRACT.schema}`);
      }
      featureNames = schema.features;
      const metadata = readJson(CONTRACT.metadata);
      const configured = Number(process.env.NATRIX_GATE_THRESHOLD);
      threshold = Number.isFinite(configured)
        ? configured
        : Number(metadata?.decision_threshold ?? 0.5);

      ort = require('onnxruntime-node');
      session = await ort.InferenceSession.create(CONTRACT.model, {
        executionProviders: ['cpu'],
        graphOptimizationLevel: 'all',
      });
      console.log(`[NATRIX Gate] Loaded ${ACTIVE} (${featureNames.length}-D) `
        + `${status().model} threshold ${threshold}`);
      return session;
    } catch (error) {
      initError = error.message;
      console.error(`[NATRIX Gate] Disabled: ${error.message}`);
      return null;
    }
  })();

  return initPromise;
}

function vectorFor(features) {
  if (!features || typeof features !== 'object') {
    throw new Error('feature dictionary required');
  }
  return featureNames.map((name) => {
    const value = Number(features[name]);
    if (!Number.isFinite(value)) throw new Error(`feature '${name}' is not finite`);
    return value;
  });
}

async function scoreVector(vector, meta = {}) {
  if (DISABLED) return { ...status(), isAttack: false, probability: null, skipped: 'disabled' };
  const sess = await ready();
  if (!sess) {
    return { ...status(), isAttack: false, probability: null, skipped: 'unavailable' };
  }
  if (!Array.isArray(vector) || vector.length !== featureNames.length) {
    throw new Error(`expected ${featureNames.length} features, got ${vector?.length}`);
  }

  const started = process.hrtime.bigint();
  try {
    const input = new ort.Tensor('float32', Float32Array.from(vector), [1, vector.length]);
    const output = await sess.run({ input });
    const probabilities = output.probabilities.data;
    const probability = Number(probabilities[1]);
    const latencyMs = Number(process.hrtime.bigint() - started) / 1e6;
    const isAttack = probability >= threshold;
    const applicable = Boolean(meta.applicable);
    const mode = meta.mode === 'shadow' ? 'shadow' : 'enforce';
    const enforced = applicable && mode === 'enforce' && isAttack;

    state.decisions += 1;
    if (isAttack) state.blocks += 1;
    if (enforced) state.enforcedBlocks += 1;
    recordLatency(latencyMs);
    state.recent.unshift({
      time: new Date().toISOString(),
      method: meta.method || 'GET',
      path: meta.path || '',
      probability: Number(probability.toFixed(6)),
      isAttack,
      applicable,
      mode,
      enforced,
      latencyMs: Number(latencyMs.toFixed(4)),
      contract: ACTIVE,
    });
    if (state.recent.length > 100) state.recent.pop();

    return {
      ...status(),
      probability: Number(probability.toFixed(6)),
      isAttack,
      applicable,
      mode,
      enforced,
      latencyMs: Number(latencyMs.toFixed(4)),
    };
  } catch (error) {
    state.errors += 1;
    return { ...status(), isAttack: false, probability: null, error: error.message };
  }
}

async function scoreFeatures(features, meta = {}) {
  if (DISABLED) return { ...status(), isAttack: false, probability: null, skipped: 'disabled' };
  const sess = await ready();
  if (!sess) return { ...status(), isAttack: false, probability: null, skipped: 'unavailable' };
  return scoreVector(vectorFor(features), meta);
}

async function scoreBundle(bundle, meta = {}) {
  if (!bundle || !bundle.features) {
    return { ...status(), isAttack: false, probability: null, skipped: 'no features' };
  }
  return scoreFeatures(bundle.features, meta);
}

function stats() {
  return {
    ...status(),
    decisions: state.decisions,
    blocks: state.blocks,
    enforced_blocks: state.enforcedBlocks,
    errors: state.errors,
    block_rate: state.decisions ? Number((state.blocks / state.decisions).toFixed(4)) : 0,
    latency_ms: {
      p50: percentile(state.latencies, 50),
      p95: percentile(state.latencies, 95),
      p99: percentile(state.latencies, 99),
    },
  };
}

function recent(limit = 25) {
  return state.recent.slice(0, Math.max(1, Math.min(100, limit)));
}

function featureNamesList() {
  return [...featureNames];
}

module.exports = {
  enabled: () => !DISABLED,
  ready,
  status,
  scoreVector,
  scoreBundle,
  scoreFeatures,
  stats,
  recent,
  featureNamesList,
  CONTRACTS,
  ARTIFACT_ROOT: ROOT,
};
