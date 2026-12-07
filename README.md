# NATRIX reproducibility package

Artifact for the manuscript:

> Nameet Sudam Ahire and D. D. Ambawade, "NATRIX: A Model-Checked Promotion
> Protocol for Advisory AI in Inline HTTP Attack Detection," submitted to the
> *Journal of Information Security and Applications*, 2026.

It contains the shipped enforcement path, the policy protocol and its tests,
the TLA+ model, experiment code and measured result files, the generated tables
and figures, the 22-D ONNX gate, and the manuscript build.

**Status (2026-12-07).** Version 1.1.6. It corrects the abstract, Discussion,
and Conclusion so the 10.13 pp figure is attributed to the full
bounded-transformation suite rather than dilution alone (dilution-only loss is
11.27 pp), marks the overlapping operator slices and the three no-op operators
in Table 8, tightens the AI-augmented-SOC citation, and scopes the
canary-stratification claim; no code, experiment, or measured result changed.
Version 1.1.5 brought the JISA submission build to full *Guide for authors*
compliance across 33 pages (33 references, 223-word abstract): standardised
author names and UK English prose, clarified Section 7 Panel C poisoned-vs-attack
separation, documented CNN/GBM/stack comparator specifications in Section 8.1,
incorporated Table 8, moved `Acknowledgements` before `References`, removed the
redundant `Appendix C` checklist, and added `Appendices A--B`. Version 1.1.4
corrected the property-test count (10, matching Table 1 and the artifact), tightened one
citation paraphrase, added the canary-release positioning and the
quorum-identity assumption, and explicitly de-scoped the advisory model. Earlier
versions remain archived; nothing in them is cited here. Concept DOI:
<https://doi.org/10.5281/zenodo.24435601>, which resolves to the latest archived
version. Repository: <https://github.com/NameetAhire/natrix-auditable>.

## What is included

| Path | Contents |
|---|---|
| `Ai-Agent/proxy/policy/` | CPPP state machine, hash-chained SQLite store, and the protocol, store, poisoning, and end-to-end tests |
| `Ai-Agent/proxy/` | The shipped request path: `server.js`, extractor, ONNX gate, config, DB, event bus |
| `Ai-Agent/experiments/results/` | `policy_e2e.json` and `policy_poisoning.json` from the two protocol tests |
| `Ai-Agent/models/csic_binary_22d/` | The shipped 22-D ONNX gate, feature schema and metadata |
| `Ai-Agent/ml_engine/` | Feature registry, corpus evaluation, and serving code |
| `Ai-Agent/AUDIT_2026-11-28.md` | Pre-rebuild audit of the live system and its resolution |
| `NATRIX_Q1_Manuscript/artifacts/formal/` | `Cppp.tla`, two configurations, TLC logs, mutation harness and results |
| `NATRIX_Q1_Manuscript/experiments/` | Experiment scripts, the formal pytest suite, and measured result files |
| `NATRIX_Q1_Manuscript/tables/`, `figures/` | Exactly the tables and figures the manuscript uses |
| `NATRIX_Q1_Manuscript/protocol/` | Analysis plan and deviations |
| `NATRIX_Q1_Manuscript/paper/` | Manuscript source, TeX, PDF, bibliography, build script |
| `NATRIX_Q1_Manuscript/data/` | Data provenance, checksums, preprocessing summaries |

The authoritative file list, sizes and SHA-256 hashes are in `MANIFEST.csv` and
`SHA256SUMS.txt`.

## What is not included

- **Raw HTTP corpora.** CSIC 2010, ECML/PKDD 2007, SR-BH 2020 and OpenAppSec WCP
  are public but are not redistributed. `data/README.md` gives source URLs,
  licences, retrieval dates and checksums.
- **Request caches** (`*.parquet`) and other large intermediates.
- **Third-party binaries.** Tectonic, the JRE and `tla2tools.jar` are not
  bundled; versions are in `REPRODUCIBILITY.md`.
- **Production or shadow-mode traffic.** Results come from offline labelled
  corpora and local replay.

The released `latency_inputs.json` is redacted: credential-like URL, form and
JSON values are replaced with same-length `~` placeholders, preserving request
count, structure and field lengths. Timings were measured on the original
corpus.

## Quick start

The protocol tests need no corpora:

```powershell
cd Ai-Agent\proxy
npm install
cd ..\..

node Ai-Agent\proxy\policy\test_cppp.js       # 25 passed
cd Ai-Agent; node proxy\policy\test_store.js  # 13 passed
node proxy\policy\test_poisoning.js           # 40 candidates, 0 promoted without canary
node proxy\policy\test_e2e.js                 # two sightings -> canary -> promotion -> block
cd ..

python -m pytest experiments\tests\test_formal.py -q
python artifacts\formal\mutation_test.py
```

The end-to-end test starts the proxy on a free port with a throwaway database
and drives a canary to promotion over HTTP. It needs `npm install` because it
loads the real extractor and gate.

The inline latency benchmark runs in process, with no sidecar:

```powershell
$env:NATRIX_GATE_CONTRACT = 'v3'
node experiments\scripts\latency_bench.js `
  experiments\results\latency\latency_inputs.json `
  experiments\results\latency\latency_report.json
```

`v3` is the 22-D contract the paper evaluates; the code default selects the
earlier 20-D export, which is not shipped.

Detection tables and figures need the raw corpora in `data/raw/`:

```powershell
.\experiments\run_all.ps1
```

## Build the manuscript

```powershell
python paper\build_manuscript.py --source paper\manuscript_jisa.md --stem NATRIX_jisa
cd paper
tectonic NATRIX_jisa.tex
```

Tectonic is not bundled; any TeX installation with the `elsarticle` class works.
Pandoc is fetched by `pypandoc` on first use for the DOCX output.

## Citation

Use `CITATION.cff`. Cite the manuscript, the concept DOI
<https://doi.org/10.5281/zenodo.24435601>, and the repository URL.

## Licence

Authored code is MIT; documentation, tables, figures and manuscript source are
CC BY 4.0. See `LICENSE.md`. Third-party datasets and tools remain under their
original licences.

## Contact

Corresponding author: Nameet Sudam Ahire, Department of Computer Engineering,
Sardar Patel Institute of Technology, Mumbai 400058, India.
