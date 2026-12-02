# Policy poisoning and enforcement evidence

## A. Illegal promotion shortcuts

| attempt | outcome |
|-----------------------------------|------------------------------------|
| promote an observed rule directly | rejected: `promotion requires a canary` |
| start a canary with one witness | rejected: `quorum not reached` |
| start a canary with two witnesses below $\tau$ | rejected: trust below $\tau$ |
| promote before the canary passed | rejected: `canary has not passed` |

## B. Candidate outcomes

| candidate | canary evidence | final state | attack blocks | benign blocks |
|------------|------------------------------|------------------|----------|----------|
| poisoned | first benign request is a hit | retired, not active | — | — |
| inert | 50 clean observations | promoted, active | 0 / 50 | 0 / 200 |
| honest | 50 clean observations | promoted, active | 41 / 50 | 0 / 200 |

## C. Adversarial volume

| cohort | candidates | promoted | retired by canary hit |
|--------------------------|---:|---:|---:|
| without canary | 20 | 0 | 0 |
| with canary | 20 | 10 | 10 |

## D. Audit chain

| check | result |
|-----------------------------------|------------------------------------|
| rows before tamper | 310, chain valid |
| modified row | 22 |
| tamper detected | yes, at row 22 |
