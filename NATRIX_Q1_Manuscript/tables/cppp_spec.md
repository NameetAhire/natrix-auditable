# TLA+ transition system and checked safety invariants (Cppp.tla)

## A. Actions, enabling guards, and effects

| action | enabling guard | next-state update |
|---|---|---|
| `Validate(a,r)` | $a\in\text{Ag},\ r\notin\text{leg},\ s[r]\in\{\text{obs},\text{can}\}$ | $\text{votes}'[r]=\text{votes}[r]\cup\{a\}$; $\text{trust}'[r]=\min(\text{MaxT},\text{trust}[r]+1)$ |
| `SeedTrust(r)` | $r\notin\text{leg},\ s[r]=\text{obs},\ \text{trust}[r]<\tau$ | $\text{trust}'[r]=\tau$ (no vote added) |
| `StartCanary(r)` | $r\notin\text{leg},\ s[r]=\text{obs},\ \|\text{votes}[r]\|\ge K,\ \text{trust}[r]\ge\tau$ | $s'[r]=\text{canary}$ |
| `ImportLegacy(r)` | $r\in\text{leg},\ s[r]=\text{obs}$ | move $r$ to $\text{imp}\cup\text{aud}\setminus\text{leg}\setminus\text{act}$; reset state |
| `ObserveCanary(r,h)` | $s[r]=\text{can},\ \text{seen}[r]<\text{CanObs},\ h\in\{\text{T},\text{F}\}$ | $\text{seen}'[r]=\text{seen}[r]+1,\ \text{hit}'[r]=\text{hit}[r]\lor h$ |
| `PassCanary(r)` | $s[r]=\text{can},\ \|\text{votes}[r]\|\ge K,\ \text{trust}[r]\ge\tau,\ \text{seen}[r]\ge\text{CanObs},\ \neg\text{hit}[r]$ | $\text{passed}'[r]=\text{TRUE}$ |
| `Promote(a,r)` | $a=\text{PolAg},\ s[r]=\text{can},\ \text{passed}[r],\ \|\text{votes}[r]\|\ge K,\ \text{trust}[r]\ge\tau$ | $s'[r]=\text{prom},\ \text{act}'=\text{act}\cup\{r\},\ \text{aud}'=\text{aud}\cup\{r\}$ |
| `Retire(r)` | $s[r]\in\{\text{canary},\ \text{promoted}\}$ | $s'[r]=\text{retired},\ \text{active}'=\text{active}\setminus\{r\}$ |
| `Reject(r)` | $r\notin\text{leg},\ s[r]=\text{obs}$ | $s'[r]=\text{rejected}$ |
| `Tick` | $\text{TRUE}$ (scheduler step) | if $s[r]=\text{prom}\land \text{trust}[r]\le\tau$ retire, zero trust, drop from $\text{act}'$; else $\max(0,\text{trust}[r]-1)$ |

## B. Thirteen checked safety invariants (modulo TypeOK)

| invariant | formal predicate |
|---|---|
| `NoPromotionWithoutCanary` | $\forall r\in\text{Rules}:\ \text{state}[r]=\text{promoted}\implies \text{canaryPassed}[r]$ |
| `NoPromotionWithoutQuorum` | $\forall r\in\text{Rules}:\ \text{state}[r]=\text{promoted}\implies \|\text{votes}[r]\|\ge K$ |
| `NoPromotionWithoutTrust` | $\forall r\in\text{Rules}:\ \text{state}[r]=\text{promoted}\implies \text{trust}[r]\ge\tau$ |
| `NoPromotionWithoutObservations` | $\forall r\in\text{Rules}:\ \text{state}[r]=\text{promoted}\implies \text{canarySeen}[r]\ge\text{CanaryObs}$ |
| `NoPromotionWithCanaryHit` | $\forall r\in\text{Rules}:\ \text{state}[r]=\text{promoted}\implies \neg\text{canaryHit}[r]$ |
| `ActiveImpliesAudited` | $\text{activePolicy}\subseteq\text{audit}$ |
| `RetiredNotActive` | $\forall r\in\text{Rules}:\ \text{state}[r]=\text{retired}\implies r\notin\text{activePolicy}$ |
| `NoDirectPromotion` | $\forall r\in\text{Rules}:\ r\in\text{activePolicy}\implies \text{canaryPassed}[r]$ |
| `LegacyQuarantined` | $\forall r\in\text{legacyPolicy}:\ \text{state}[r]=\text{observed}\land\text{trust}[r]=0\land\text{votes}[r]=\emptyset$ |
| `LegacyNotAlsoActive` | $\text{legacyPolicy}\cap\text{activePolicy}=\emptyset$ |
| `ImportedAudited` | $\text{imported}\subseteq\text{audit}$ |
| `ImportedNotActiveUntilPromoted` | $\forall r\in\text{imported}:\ r\in\text{activePolicy}\implies \text{canaryPassed}[r]$ |
