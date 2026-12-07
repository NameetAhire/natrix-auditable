# Reproducibility guide

This archive is the artifact for:

> **NATRIX: A Model-Checked Promotion Protocol for Advisory AI in Inline HTTP
> Attack Detection.** Nameet Sudam Ahire and D. D. Ambawade. Submitted to the
> *Journal of Information Security and Applications*, 2026.

Version 1.1.6 corrects the abstract, Discussion, and Conclusion so the
10.13 pp figure is attributed to the full bounded-transformation suite rather
than dilution alone (dilution-only loss is 11.27 pp), marks the overlapping
operator slices and the three no-op operators in Table 8, tightens the
AI-augmented-SOC citation, and scopes the canary-stratification claim; no code,
experiment, or measured result changed. Version 1.1.5 updated the 33-page JISA
manuscript build (`NATRIX_jisa.pdf`, 33 references), added `Table 8` (bounded
syntactic transformation sensitivity) plus `Appendices A--B` (`Table A.1` 22-D
feature contract and `Table B.1` TLA+ transition/invariant definitions),
clarified `Section 7` Panel C separation and `Section 8.1` CNN/GBM baselines,
removed the redundant reporting-checklist appendix, and aligned
author/UK-English conventions. Version 1.1.4 corrected the property-test count
(10), tightened one citation paraphrase, added canary-release positioning and
quorum-identity assumption, and de-scoped the advisory model. Earlier versions
remain archived; nothing in them is cited here.

## 1. Scope and status

The paper makes five kinds of claim. Each has an executable check in this
package:

| Claim | Check | Passes |
|---|---|---|
| CPPP admits no candidate without quorum, trust, canary, and audit | TLA+ model check over 13 invariants, two configurations | yes |
| The protocol implementation matches the specification | exhaustive BFS over 20,678 states, 9/9 mutants killed | yes |
| The shipped proxy enforces through the protocol | end-to-end HTTP test against `proxy/server.js` | yes |
| An adversarial proposer cannot shortcut promotion | 40-candidate experiment, half without canary evidence | yes |
| Inline cost is sub-millisecond | in-process ONNX benchmark, 9,700 scored requests | yes |

Two further claims are measured but not "passed": the detector's ranking is
conditional on the evaluation protocol, and the enforced verdict is stricter
than the scored verdict. Both are reported as results, with the supporting
files listed in §6.

One bound is deliberate and stated in the paper: CPPP cannot judge rule
quality. An inert rule that matches nothing passes its canary and is promoted.
The protocol is a safety layer against premature or unaudited policy, not a
filter for bad detectors.

## 2. Reference environment

| Component | Version | Used for |
|---|---|---|
| Python | 3.11.8 | experiments, formal model, manuscript build |
| Node.js | 22.21.0 | feature extraction, ONNX gate, latency, e2e |
| onnxruntime-node | 1.31.1 | inline gate and latency |
| Java | 17 (JRE) | TLC |
| TLA+ tools | 1.7.1 (`tla2tools.jar`) | TLC |
| Tectonic | 0.17.0 | manuscript PDF |
| Pandoc | 3.10 | manuscript DOCX |

Host for the reported latency: Windows 11, 12 logical cores. Latency numbers
move with host and load; the relative ordering is stable, the absolute values
are not a hardware-independent claim.

Python dependencies are pinned in `requirements.txt`. Node dependencies are
pinned in `Ai-Agent/proxy/package.json`.

## 3. Package layout

```
README.md                     package overview
REPRODUCIBILITY.md            this file
MANIFEST.md                   layout and provenance notes
MANIFEST.csv                  path, category, bytes, sha256 for every file
SHA256SUMS.txt                sha256sum -c compatible
CITATION.cff                  citation metadata
PACKAGE_INFO.json             build metadata and exclusions

NATRIX_Q1_Manuscript/
  paper/                      manuscript source, TeX, PDF, build script
  tables/                     exactly the tables the manuscript includes
  figures/                    exactly the figures the manuscript embeds
  artifacts/formal/           Cppp.tla, cfgs, TLC logs, mutation harness
  artifacts/models/           ONNX parity record
  experiments/scripts/        experiment code
  experiments/tests/          pytest suite for the formal model
  experiments/results/        measured result files
  protocol/                   analysis plan and deviations
  data/                       manifest, checksums, preprocessing summaries
  INTEGRITY_NOTES.md          numbers that must not enter the paper
  REBUILD_PLAN.md             what was removed from the live system and why

Ai-Agent/
  proxy/                      shipped request path: server, extractor, gate
  proxy/policy/                CPPP: state machine, store, four tests
  models/csic_binary_22d/      shipped 22-D ONNX gate and its metadata
  experiments/results/         policy_e2e.json, policy_poisoning.json
  ml_engine/                  training and export code
  AUDIT_2026-11-28.md         pre-rebuild audit and its resolution
```

## 4. Quick start

```bash
pip install -r requirements.txt
cd Ai-Agent/proxy && npm install && cd ../..

# 1. Protocol: the model, the state machine, and the audit chain (25 + 13)
node Ai-Agent/proxy/policy/test_cppp.js
cd Ai-Agent && node proxy/policy/test_store.js && cd ..

# 2. Adversarial proposer: 40 candidates, 0 promoted without canary evidence
cd Ai-Agent && node proxy/policy/test_poisoning.js && cd ..

# 3. End to end: two sightings open a canary, 50 clean requests promote,
#    the third sighting is blocked by the promoted rule
cd Ai-Agent && node proxy/policy/test_e2e.js && cd ..

# 4. Formal model: property tests over the Python model
python -m pytest experiments/tests/test_formal.py -q

# 5. Mutants: nine deliberate protocol bugs must be killed (needs the TLA+
#    tools and Java 17, see below)
python artifacts/formal/mutation_test.py

# 6. Latency: 10,000 requests, 300 warm-up, 9,700 scored
export NATRIX_GATE_CONTRACT=v3          # PowerShell: $env:NATRIX_GATE_CONTRACT='v3'
node experiments/scripts/latency_bench.js \
     experiments/results/latency/latency_inputs.json \
     experiments/results/latency/latency_report.json
```

`NATRIX_GATE_CONTRACT=v3` selects the 22-D contract, which is the contract the
paper evaluates. The code default is the earlier 20-D export; this package
ships only the 22-D model, so the e2e test and the benchmark pin v3. Without
the pin the gate would fail open by design.

The e2e test starts `proxy/server.js` on a free port with a throwaway SQLite
database. Its assertions are that the third sighting is refused by the promoted
learned signature (`[BLOCKED BY LEARNED MEMORY]`), that an operator-submitted
WAF rule stays `observed`, and that the audit chain verifies. Fifty clean
requests return 502 because no origin is configured; they still count as clean
canary observations, which is what the protocol consumes.

### TLC

The model check needs `tla2tools.jar` and a Java 17 runtime, which are not
redistributed. From `NATRIX_Q1_Manuscript/artifacts/formal`:

```bash
java -XX:+UseParallelGC -cp /path/to/tla2tools.jar tlc2.TLC \
     -config Cppp_small.cfg -workers 4 Cppp.tla
java -XX:+UseParallelGC -cp /path/to/tla2tools.jar tlc2.TLC \
     -config Cppp_two.cfg  -workers 4 Cppp.tla
```

Expected: no error, 925 states / 263 distinct / depth 12 for one rule and
430,453 states / 73,114 distinct / depth 22 for two. The logs from the
reference run are `tlc_one_rule.log` and `tlc_two_rules.log`.

### Manuscript

```bash
python paper/build_manuscript.py --source paper/manuscript_jisa.md --stem NATRIX_jisa
cd paper && tectonic NATRIX_jisa.tex     # or pdflatex + bibtex
```

The build expands `{{table:name}}` includes from `tables/` and the
`figures/` links, strips the "Table N." prefix from captions, and lays out
wide tables. `NATRIX_jisa.pdf` in this package is the built output.

## 5. Claim-to-artifact map

| Paper element | Source of the number | Shipped file |
|---|---|---|
| Table 1, formal invariants and counts | TLC, BFS, pytest, mutation suite | `artifacts/formal/{tlc_one_rule,tlc_two_rules}.log`, `mutation_results.json`, `pytest_formal.log` |
| Table 2, end-to-end enforcement | `policy/test_e2e.js` | `Ai-Agent/experiments/results/policy_e2e.json` |
| Table 3, poisoning and audit tamper | `policy/test_poisoning.js` | `Ai-Agent/experiments/results/policy_poisoning.json` |
| Table 4, corpora | deduplication counts | `data/manifest.json`, `data/processed/*/*_summary.json` |
| Table 5, matched operating points | cross-fitted evaluation | `experiments/results/{baselines,corpora,learners,transfer}/` |
| Table 6, view ablation | five-view evaluation | `experiments/results/ablation_csic/`, `baselines/` |
| Table 7, latency | in-process ONNX benchmark | `experiments/results/latency/latency_report.json` |
| Table 8, bounded transformation sensitivity | non-adaptive CSIC P1 mutations & v3-D | `experiments/results/adversarial/{natrix_evasion,crs_evasion,dilution_resistant}.json` |
| Table 9, deployment boundary | offline boundary analysis | `experiments/results/deployment_boundary/deployment_boundary.json` |
| Table A.1, 22-D feature contract | shipped extractor schema | `Ai-Agent/models/feature_contract.json`, `tables/feature_contract.md` |
| Table B.1, TLA+ transitions and invariants | formal specification | `artifacts/formal/Cppp.tla`, `tables/cppp_spec.md` |
| Figure 1, architecture | authored | `figures/architecture.png` |
| Figure 2, CPPP lifecycle | authored from `Cppp.tla` | `figures/cppp_states.png` |
| Figures 3-5 | evaluation results | `experiments/results/`, `figures/revision_*.png`, `figures/latency_ecdf.png` |

Key numbers, as shipped:

- Protocol tests: 25 passed (138 states, 332 transitions), 13 store tests.
- Poisoning: 40 candidates, 0 promoted without canary evidence, 10 of 20
  promoted with evidence, 10 of those retired by one benign hit; audit chain
  310 rows, tamper detected at row 22.
- E2E: canary opens on the second sighting, 50 clean observations promote,
  third sighting blocked by learned memory, audit 13/13.
- Formal: 13 invariants, 925 and 430,453 states, 9/9 mutants, 20,678-state
  BFS with 97,870 transitions.
- Latency: n=9,700, extraction p50 0.131 / p95 0.299 ms, gate p50 0.194 /
  p95 0.336 ms, total p50 0.336 / p95 0.654 / p99 1.215 ms, zero failures.

## 6. Regenerating the detection results

These steps need the raw corpora, which are not redistributed. `data/README.md`
gives the source URL, licence, and SHA-256 for each; `data/manifest.json`
records retrieval metadata.

```bash
python experiments/scripts/build_srbh_requests.py
python experiments/scripts/build_openappsec.py
python experiments/scripts/calibrate_corpora.py
python experiments/scripts/evaluate_corpora.py --corpora csic ecml srbh \
       --protocols P1 P2 --operating-points
python experiments/scripts/natrix_views.py --corpus csic --protocol P1
python experiments/scripts/natrix_views.py --corpus srbh20k --protocol P1
python experiments/scripts/compare_detectors.py --corpus csic
python experiments/scripts/make_short_detector_table.py
python experiments/scripts/make_revision_tables.py
python experiments/scripts/make_revision_figures.py
python experiments/scripts/deployment_boundary.py
python experiments/scripts/make_result_tables.py
```

The CRS row in Table 5 is a frozen replay against the
`owasp/modsecurity-crs:4.25.2-nginx` image (`crs_baseline.py`,
`crs_replay_parquet.py`). Docker is required.

The 22-D gate is shipped as ONNX. The scikit-learn source model is a 60 MB
training artifact and is not redistributed; `convert_gate_onnx.py` documents
the export, and `artifacts/models/onnx_parity.json` records the 500-record
agreement between the two runtimes.

## 7. What is excluded and why

| Excluded | Reason |
|---|---|
| Raw and derived corpora | Third-party licences; sources and hashes are in `data/` |
| Request caches (`*.parquet`), `nj*.npy` | Large intermediates, recomputable |
| `experiments/results/cppp/` | Benchmark of a model-side protocol sidecar that no longer exists; replaced by the in-process module |
| `artifacts/formal/{cppp_sensitivity,trust_decay}.*` | Parameter studies not reported in this paper |
| Duplicate `artifacts/models/gate_22d.onnx` | The model ships once, under `Ai-Agent/models/` |
| 16-D models and `threat_16d.onnx` | Not on the reported path |
| `Ai-Agent/{dashboard,webapp,dataset,node_modules}` | Not needed to reproduce a claim |
| `tools/` (Tectonic, JRE, `tla2tools.jar`) | Third-party binaries; versions in §2 |

Some earlier-study result files remain under `experiments/results/` as
provenance. No number in this paper is taken from them; the claim map in §5
names the file behind every reported value.

## 8. Known limits of this artifact

- The end-to-end test runs with the gate in `shadow` mode, because the claim
  under test is the protocol, not the detector. Gate enforcement is exercised
  separately by the latency benchmark and the detection evaluation.
- The protocol's clock is a timer that decays trust. The e2e test parks it
  (`NATRIX_CPPP_TICK_MS=600000`) so the run is deterministic.
- `test_poisoning.js` promotes an inert rule on purpose. That is the negative
  result, not a bug.
- The deployment audit is an offline analysis of the enforced-verdict
  boundary; no production traffic is included.
