/**
 * End-to-end inline latency benchmark.
 *
 * Path measured per request, exactly as `proxy/server.js` runs it:
 *   Node payload build -> 22-D extraction -> inline ONNX gate -> verdict
 *
 * The gate is the shipped `proxy/gate_onnx.js` with onnxruntime-node, in
 * process.  There is no HTTP hop: `USE_ML_ENGINE` is off by default and the
 * Python service is an optional sidecar, so measuring it would measure the
 * benchmark harness, not the system.
 *
 * Usage:
 *   NATRIX_GATE_CONTRACT=v3 node experiments/scripts/latency_bench.js <inputs.json> <output.json>
 */
'use strict';

const fs = require('fs');
const path = require('path');
const AI = path.resolve(__dirname, '..', '..', '..', 'Ai-Agent');
const extractor = require(path.join(AI, 'proxy', 'feature_extractor.js'));
const gate = require(path.join(AI, 'proxy', 'gate_onnx.js'));

const WARMUP = 300;

function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return sorted[idx];
}

function summarise(values) {
  const sorted = [...values].sort((a, b) => a - b);
  return {
    n: sorted.length,
    p50: percentile(sorted, 50),
    p95: percentile(sorted, 95),
    p99: percentile(sorted, 99),
    mean: sorted.reduce((a, b) => a + b, 0) / sorted.length,
    max: sorted[sorted.length - 1],
  };
}

async function main() {
  const inputPath = process.argv[2] || path.join(__dirname, '..', 'results', 'latency', 'latency_inputs.json');
  const outputPath = process.argv[3] || path.join(__dirname, '..', 'results', 'latency', 'latency_report.json');
  const items = JSON.parse(fs.readFileSync(inputPath, 'utf8'));
  console.log(`loaded ${items.length} requests`);

  await gate.ready();
  if (!gate.status().available) throw new Error(`gate unavailable: ${gate.status().error}`);
  console.log(`gate contract=${gate.status().contract} features=${gate.status().feature_count}`);

  const rows = [];
  let failures = 0;

  for (let i = 0; i < items.length; i += 1) {
    const item = items[i];
    const req = {
      originalUrl: item.url,
      method: item.method,
      headers: { 'user-agent': item.userAgent || '' },
      body: item.body || '',
    };

    const t0 = process.hrtime.bigint();
    const bundle = extractor.extractFeatureBundle(req, 'v3');
    const t1 = process.hrtime.bigint();

    let scored = null;
    try {
      scored = await gate.scoreBundle(bundle, {
        method: item.method,
        path: item.url,
        applicable: true,
        mode: 'enforce',
      });
    } catch (err) {
      failures += 1;
      if (failures <= 5) console.error(`request ${i} failed: ${err.message}`);
    }
    const t2 = process.hrtime.bigint();

    if (i >= WARMUP && scored) {
      rows.push({
        corpus: item.corpus,
        label: item.label,
        extractionMs: Number(t1 - t0) / 1e6,
        scoreMs: Number(t2 - t1) / 1e6,
        totalMs: Number(t2 - t0) / 1e6,
        probability: scored.probability,
        isAttack: scored.isAttack,
      });
    }
    if ((i + 1) % 1000 === 0) {
      console.log(`  ${i + 1}/${items.length}`);
    }
  }

  const groups = {};
  for (const row of rows) {
    (groups[row.corpus] = groups[row.corpus] || []).push(row);
  }

  const report = {
    generated_at: new Date().toISOString(),
    contract: gate.status().contract,
    feature_count: gate.status().feature_count,
    threshold: gate.status().threshold,
    runtime: 'onnxruntime-node (in process)',
    warmup: WARMUP,
    failures,
    corpora: {},
    all: null,
  };

  const collect = (subset) => ({
    n: subset.length,
    extraction: summarise(subset.map((r) => r.extractionMs)),
    score: summarise(subset.map((r) => r.scoreMs)),
    total: summarise(subset.map((r) => r.totalMs)),
  });

  for (const [name, subset] of Object.entries(groups)) {
    report.corpora[name] = collect(subset);
  }
  report.all = collect(rows);

  fs.mkdirSync(path.dirname(outputPath), { recursive: true });
  fs.writeFileSync(outputPath, JSON.stringify(report, null, 2));
  fs.writeFileSync(
    path.join(path.dirname(outputPath), 'latency_samples.csv'),
    'corpus,label,extractionMs,scoreMs,totalMs,probability,isAttack,ok\n' +
      rows.map((r) => [r.corpus, r.label, r.extractionMs, r.scoreMs, r.totalMs,
        r.probability, r.isAttack, 1].join(',')).join('\n') + '\n',
  );

  const a = report.all;
  console.log(`n=${a.n} failures=${failures}`);
  console.log(`  extraction p50=${a.extraction.p50.toFixed(3)} p95=${a.extraction.p95.toFixed(3)}`);
  console.log(`  score      p50=${a.score.p50.toFixed(3)} p95=${a.score.p95.toFixed(3)}`);
  console.log(`  total      p50=${a.total.p50.toFixed(3)} p95=${a.total.p95.toFixed(3)} p99=${a.total.p99.toFixed(3)}`);
  console.log(`wrote ${outputPath}`);
}

main().catch((err) => { console.error(err); process.exit(1); });
