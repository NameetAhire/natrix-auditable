# Formal verification evidence

| configuration | legacy | states | distinct | depth | result |
|---|---|---:|---:|---:|---|
| one rule | `r1` | 925 | 263 | 12 | no error |
| two rules | `r1` | 430,453 | 73,114 | 22 | no error |

TLC checks thirteen invariants: `TypeOK`, `NoPromotionWithoutCanary`,
`NoPromotionWithoutQuorum`, `NoPromotionWithoutTrust`,
`NoPromotionWithoutObservations`, `NoPromotionWithCanaryHit`,
`ActiveImpliesAudited`, `RetiredNotActive`, `NoDirectPromotion`,
`LegacyQuarantined`, `LegacyNotAlsoActive`, `ImportedAudited`, and
`ImportedNotActiveUntilPromoted`. Logs:
`artifacts/formal/tlc_one_rule.log`, `artifacts/formal/tlc_two_rules.log`.

| check | result |
|---------------------------|------------------------------------|
| property tests (`experiments/tests/test_formal.py`) | 10 passed |
| exhaustive BFS, depth 9 | 20,678 reachable states, 97,870 transitions |
| BFS invariant violations | none |
| JavaScript unit, BFS, and mutant suite (`test_cppp.js`) | 25 passed (16 unit, 138-state/332-edge BFS, 8/8 mutants) |
| TLA+ mutation test | 9/9 mutants killed, all expected |
| store tests (`proxy/policy/test_store.js`) | 13 passed |
| audit-chain tamper test | detected at the modified row |

## Mutation test

| mutant | expected invariant | killed |
|----------------------|----------------------------------------|--------|
| `no_quorum` | `NoPromotionWithoutQuorum` | yes |
| `no_canary` | `NoPromotionWithoutCanary` | yes |
| `no_trust` | `NoPromotionWithoutTrust` | yes |
| `no_audit` | `ActiveImpliesAudited` | yes |
| `direct_promote` | `NoDirectPromotion` | yes |
| `retired_active` | `RetiredNotActive` | yes |
| `canary_hit` | `NoPromotionWithCanaryHit` | yes |
| `no_observations` | `NoPromotionWithoutObservations` | yes |
| `import_promotes` | `ImportedNotActiveUntilPromoted` | yes |
