# NATRIX rebuild — plan (revised)

Created 2026-11-28. Supersedes v1.0.9 framing and the first draft of this plan.

> **Status 2026-12-02.** The build is done; §10 records what shipped and which
> parts of §1–§5 no longer describe the tree. Read §10 before §1.

---

## 0. Correction

In the previous turn I said the project contains no LLM and no agents. That was
wrong. I had inspected `natrix-auditable-http-detection/`, which is the
**evaluation subset** published to GitHub, not the live system. The live system
is `D:\Mtech\MAJOR_PROJECT\Ai-Agent\` and it does contain an LLM layer.

The corrected inventory is below, and it is more useful than either the old
paper's framing or the "no AI" claim.

## 1. Inventory of the real system

### 1.1 Real, wired into the request path

| Component | Evidence |
|---|---|
| 22-D feature extractor | `proxy/feature_extractor.js`, required at `server.js:40`, called at `1950` and `2015` |
| ONNX gate | `proxy/gate_onnx.js`, required at `server.js:41` |
| Request path, verdict, 403 | `server.js` |
| Event bus (Redis or local fallback) | `proxy/event_bus.js` |
| Dashboard, DB, multi-tenancy | `proxy/db.js`, `dashboard/`, `server.js` |

### 1.2 Real, but advisory only — it never acts

| Component | Behaviour |
|---|---|
| `proxy/ai_engine.js` | Multi-provider LLM dispatcher: Gemini, Groq, OpenAI-compatible, Ollama, custom GraphQL. Temperature 0.1, JSON-mode output, provider auto-detection by key prefix. |
| `proxy/llm_assistant.js` | Subscribes to `soc:alerts`, runs `setImmediate`, maps threats to MITRE ATT&CK, produces an explanation and a recommended playbook, emits `soc:llm_analysis`. |
| Deterministic fallback | When no key is present, `ai_engine.js:253-313` is hardcoded string matching on `union select`, `<script>`, `../`. It is a signature matcher wearing an AI label. |

**The recommendation field is never consumed.** `server.js` does not read
`recommendation` anywhere. The LLM output reaches the dashboard and stops there.

That is architecturally correct: the generative model is off the 5 ms path, has
no write access to policy, and cannot block a request. It is an analyst, not an
actor.

### 1.3 Declared but absent

`soc.config.js` declares five pipeline agents, each with a prompt file:

```
agents: {
  telemetryIngestion, zeroTrustVerifier, threatIntelligence,
  remediationOrchestrator, containment
}
```

Every `promptFile` points into `../custom/agentKit/kits/autonomous-soc-agent/prompts/`.
**That directory does not exist.** `loadPrompt()` therefore returns `null` for
all five, and each provider call falls back to the inline default prompt string.

So the agent pipeline is configuration, not implementation. A reviewer who clones
the repo and looks for the five agents finds a config object and a missing folder.

### 1.4 A demo fixture that must not be presented as evidence

`POST /api/agent-telemetry-test` (`server.js:164-232`):

- classifies by `threatStr.includes('script')` / `includes('SELECT')`
- never calls the gate or the extractor
- writes `action: 'Blocked (403)'` into `agentState.liveThreats`
- writes `actionName: 'Autonomous Block Rule Deployed'` into `agentState.aiActionLog`
- increments `attacks_blocked` in the database
- returns a fabricated 403

This is a dashboard demo endpoint. If its log entries are ever presented as
autonomous actions, or used to populate a results table, that is fabrication and
it would not survive artifact review. It must either be removed or renamed to
something that cannot be mistaken for a real verdict, and the paper must not
touch it.

## 2. The claim that fits the code

Not "AI agents detect AI attacks." Not "the benchmark protocol is wrong."

> **Advisory autonomy: the generative model advises, the deterministic detector
> decides, and a model-checked promotion protocol is the only bridge between
> them.**

Three parts, each already half-built:

1. **Separation.** The LLM is asynchronous and read-only. It cannot block. This is
   a design decision with a measurable consequence: it keeps the 5 ms budget
   while still putting a generative model in the loop.
2. **The bridge.** CPPP is the only path from a recommendation to an active rule.
   Nine invariants, 8/8 mutants killed, 20,678-state BFS, 81,484 decay cases.
3. **The measurement.** What does the LLM actually contribute, what does it cost,
   and can it be talked into recommending something harmful?

The anti-hallucination argument becomes architectural rather than aspirational:
the model cannot fabricate its way into enforcement, because enforcement is gated
by a protocol the model does not control.

## 3. The experiment that carries the paper

**Recommendation poisoning.**

The LLM emits a `recommendation` and a `reasoning` for every alert. Feed those
into CPPP as candidate rules, then attack the loop:

1. Craft payloads designed to make the LLM recommend a broad or harmful rule
   (e.g. "block all requests to `/api/login`").
2. Measure the **false-recommendation rate** on benign traffic: how often does the
   model recommend blocking something legitimate?
3. Measure how many of those recommendations CPPP promotes, and which invariant
   stops the rest.
4. Extend `Cppp.tla` with the LLM as an adversarial proposer and re-run TLC.
5. Report the bound: at what proposal quality does the protocol stop protecting?

This is novel. Poisoning has been studied for IDS and for RL reward hacking, but
not for a generative advisor feeding a machine-checked promotion loop. Either
outcome is publishable, because a measured bound on an autonomy guarantee is the
contribution.

It also directly answers the question a reviewer will ask: *if the LLM is only
advisory, why is it in the paper at all?* Answer: because advisory output that
becomes policy is the actual risk, and this is the measurement of that risk.

## 4. What survives from v1.0.9

Keep, demote to supporting sections:

- 22-D contract, GBM/ONNX gate, all CSIC/ECML/SR-BH/WCP results.
- P1/P2 protocol analysis, the 26.2-point gap with intervals.
- View ablation, threshold-transfer finding.
- Deployment audit — now it motivates the separation claim.
- CRS PL1–PL3, transfer, inline latency harness.
- 9 invariants, 8/8 mutants, BFS, decay cases.
- Reporting checklist — appendix, still citable.

Delete from the paper: any implication that the LLM participates in detection.

## 5. What must be built

### 5.1 Make the agent pipeline real, or delete it

Either write the five prompt files and implement the handoffs, or remove
`soc.config.js`'s agent block and describe only what exists. Do not ship a config
that promises five agents and delivers none.

Recommendation: keep three (telemetry ingestion, threat intelligence,
remediation proposal) and drop two. Five agents that do nothing is worse than
three that work.

### 5.2 Close the loop, safely

Add a candidate queue: LLM recommendation → structured candidate rule → CPPP
validation → promote or reject. The LLM must never write policy directly. Every
candidate carries the model name, the prompt hash, the reasoning, and the
evidence set it was derived from.

### 5.3 Wire CPPP into the request path

Currently the shipped path uses `hitCount >= 2` and an import shortcut. This is
the largest credibility gap in the current paper and it gets worse in the new
one, because the new claim is *about* the bridge.

### 5.4 Extend the formal model

Add to `Cppp.tla`: the LLM as a proposer with a bounded error rate, and response
actions as a state dimension. Re-run TLC and the mutation suite.

### 5.5 Poisoning harness

Synthetic adversary over the recommendation channel, sweep proposal quality from
honest to adversarial, record promotion, rejection, invariant, and audit row.

### 5.6 Re-measure everything

All existing latency and deployment results were produced against the old path.
Re-run after 5.2 and 5.3.

## 6. Sequence

| Phase | Work | Duration |
|---|---|---|
| 0 | Fix the claim in writing, plus the falsification test | 1 day |
| 1 | Remove or rename the demo fixture; audit every dashboard number | 2 days |
| 2 | Make the agent pipeline real or delete it | 1 week |
| 3 | Candidate queue: LLM proposal → CPPP | 2 weeks |
| 4 | Wire CPPP into the request path | 1–2 weeks |
| 5 | Extend TLA+; re-run TLC and mutants | 1–2 weeks |
| 6 | Poisoning experiment and analysis | 2–3 weeks |
| 7 | Re-measure latency, deployment audit, headline tables | 1–2 weeks |
| 8 | Rewrite around the new claim | 2–3 weeks |
| 9 | Journal fit, then submit | 1 week |

About three months. Phase 1 is not optional and comes first, because a paper built
on a demo fixture is not a paper.

## 7. Risks

| Risk | Consequence | Response |
|---|---|---|
| The LLM recommends badly on benign traffic | The false-recommendation rate becomes the headline | That is a result. Report it with intervals and say what the protocol caught |
| Poisoning shows CPPP is weak | Negative bound | Still publishable; state the bound and the fix |
| CPPP cannot be wired in without breaking 5 ms | Separation claim weakens | Promotion is asynchronous by design; measure it as an off-path cost, not an inline one |
| Reviewer says "the LLM is decoration" | Central claim attacked | The poisoning experiment is the answer; without it, they are right |
| Scope creep across nine phases | Nothing ships | Phase 0 fixes the claim; anything not serving it is cut |

## 8. Deliberately excluded

- LLM-generated payload evaluation as a detection claim. Different threat model.
  The poisoning experiment covers the LLM risk that matters here.
- A v5 feature contract.
- A full WCP P1/P2 run; P2 is degenerate.
- Any wording that implies the LLM detects, blocks, or promotes on its own.

## 9. Decisions needed

1. **The claim in one sentence**, plus the result that would falsify it.
2. **The agent pipeline:** implement three, or delete the config block.
3. **The demo fixture:** delete, or rename and quarantine from all evidence.
4. **CPPP in the request path:** this is the expensive one and the paper depends
   on it.

Nothing downstream is worth starting until 1 and 3 are settled.

## 10. Status 2026-12-02 — what shipped

The four decisions in §9 are settled: the claim is the one in §2, the agent
config block is deleted rather than implemented, the demo fixture is deleted, and
CPPP is in the request path.

| Plan item | Outcome |
|---|---|
| §1.3 declared-but-absent agents | `soc.config.js` `agents` block, `constitutionPath`, and `loadPrompt` deleted; `ai_engine.js` uses its inline default prompt and no longer advertises prompt files |
| §1.4 `/api/agent-telemetry-test` | deleted outright |
| §2 "nine invariants, 8/8 mutants, 81,484 decay cases" | 13 invariants in two configurations, 9/9 mutants, 20,678-state BFS (97,870 transitions); the rational decay model was dropped, so its 81,484 cases are not cited |
| §3 recommendation poisoning | replaced. The LLM has no write path by construction, so there is nothing to poison. The paper evaluates CPPP against an adversarial proposer with two witnesses instead (40 candidates, 0 promoted without canary, 10 of 20 retired by one benign hit) |
| §5.1 make the pipeline real or delete it | deleted: `telemetry_parser.js`, `middleware/zero_trust.js`, `threat_graph.js`, `threat_feeds.js`, `agents/threat_intel_agent.js`, `agents/risk_scoring_agent.js`, `federated_learning/federated_server.py`, its routes, and the federated dashboard tab |
| §5.2 candidate queue | `proxy/policy/` — `propose`, `validate`, `noteEvidence`, canary, `promote`, `retire`, hash-chained audit; the LLM is deliberately not connected |
| §5.3 CPPP in the request path | enforcement reads `policy.isActive(ruleId)`; UA and subnet blacklists route through CPPP; auto-shield deploys only static `IP`/`RATE_LIMIT`; manual WAF/UA rules are proposals, manual IP/rate rules stay static config; rollback/whitelist/reset retire or reject through `policy` |
| §5.4 formal model | `Cppp.tla` adds legacy import (`ImportLegacy`, `LegacyQuarantined`, `LegacyNotAlsoActive`, `ImportedAudited`, `ImportedNotActiveUntilPromoted`); TLC clean on one and two rules; mutation suite 9/9 |
| §5.6 re-measure | shipped in-process ONNX path: 10,000 inputs, 300 warm-up, 9,700 scored, 0 failures; total p50 0.336 ms, p95 0.654 ms, p99 1.215 ms. The 3.78 ms p95 and 0.003 ms score numbers are withdrawn in the paper |

Remaining non-evidence surfaces, documented rather than removed: `pcap_trainer.py`
seeds hardcoded signature strings (noted as demo bootstrap in
`ml_engine/FULL_EVALUATION_REPORT.md`), and the inert rule in the poisoning
experiment is promoted by design — CPPP is a safety layer, not a quality oracle.

