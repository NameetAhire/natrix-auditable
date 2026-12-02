---------------------------- MODULE Cppp ----------------------------
\* Candidate Policy Promotion Protocol.
\*
\* Models the concurrent behaviour of an agent mesh: any agent may validate a
\* candidate rule, only the policy agent may promote, trust decays on every
\* scheduler tick, and a promoted rule whose trust falls below Tau is retired in
\* the same tick (so a promoted rule is never observably under-trusted).
\*
\* A canary pass is an evidence event, not a free action: the rule must have
\* accumulated at least CanaryObs observations in the canary state, and none of
\* those observations may have produced a benign hit.  A single hit is
\* permanent, so the model cannot "observe until clean" after a failure.
\*
\* Migration is part of the protocol.  A rule that the pre-CPPP system had
\* marked active is not grandfathered: it starts in LegacyRules, cannot collect
\* votes or trust, and must be imported (demoted to observed with zero trust and
\* an audit record) before it can begin the normal lifecycle.  Prior activity is
\* evidence, not a canary pass.
\*
\* TLC exhaustively explores every interleaving.  The invariants below are the
\* properties claimed in the paper.

EXTENDS Naturals, FiniteSets, TLC

CONSTANTS Agents, PolicyAgent, Rules, LegacyRules, K, Tau, MaxTrust, CanaryObs

VARIABLES state, votes, trust, canaryPassed, canarySeen, canaryHit, activePolicy, audit,
          legacyPolicy, imported

vars == <<state, votes, trust, canaryPassed, canarySeen, canaryHit, activePolicy, audit,
          legacyPolicy, imported>>

Lifecycle == {"observed", "canary", "promoted", "retired", "rejected"}

TypeOK ==
  /\ state \in [Rules -> Lifecycle]
  /\ votes \in [Rules -> SUBSET Agents]
  /\ trust \in [Rules -> 0..MaxTrust]
  /\ canaryPassed \in [Rules -> BOOLEAN]
  /\ canarySeen \in [Rules -> 0..CanaryObs]
  /\ canaryHit \in [Rules -> BOOLEAN]
  /\ activePolicy \subseteq Rules
  /\ audit \subseteq Rules
  /\ legacyPolicy \subseteq Rules
  /\ imported \subseteq Rules

Init ==
  /\ state = [r \in Rules |-> "observed"]
  /\ votes = [r \in Rules |-> {}]
  /\ trust = [r \in Rules |-> 0]
  /\ canaryPassed = [r \in Rules |-> FALSE]
  /\ canarySeen = [r \in Rules |-> 0]
  /\ canaryHit = [r \in Rules |-> FALSE]
  /\ activePolicy = {}
  /\ audit = {}
  /\ legacyPolicy = LegacyRules
  /\ imported = {}

\* Any agent may contribute evidence.  Duplicate votes from the same agent do
\* not increase the quorum because votes are a set.  A legacy rule must be
\* imported before it can collect evidence.
Validate(a, r) ==
  /\ a \in Agents
  /\ r \in Rules
  /\ r \notin legacyPolicy
  /\ state[r] \in {"observed", "canary"}
  /\ votes' = [votes EXCEPT ![r] = @ \cup {a}]
  /\ trust' = [trust EXCEPT ![r] = IF @ < MaxTrust THEN @ + 1 ELSE @]
  /\ UNCHANGED <<state, canaryPassed, canarySeen, canaryHit, activePolicy, audit,
                 legacyPolicy, imported>>

\* Trust is a property of the rule, not a function of the current vote count.
\* A rule can inherit trust from a prior version or from an operator's
\* reputation record.  Seeding trust does not create a vote, which is why the
\* quorum guard below is a separate condition rather than a corollary of trust.
SeedTrust(r) ==
  /\ r \notin legacyPolicy
  /\ state[r] = "observed"
  /\ trust[r] < Tau
  /\ trust' = [trust EXCEPT ![r] = Tau]
  /\ UNCHANGED <<state, votes, canaryPassed, canarySeen, canaryHit, activePolicy, audit,
                 legacyPolicy, imported>>

\* Canary may start only with an independent quorum and sufficient trust.
StartCanary(r) ==
  /\ r \notin legacyPolicy
  /\ state[r] = "observed"
  /\ Cardinality(votes[r]) >= K
  /\ trust[r] >= Tau
  /\ state' = [state EXCEPT ![r] = "canary"]
  /\ UNCHANGED <<votes, trust, canaryPassed, canarySeen, canaryHit, activePolicy, audit,
                 legacyPolicy, imported>>

\* Migration: demote a pre-CPPP active rule.  Import is not a promotion: the
\* rule is observed with zero trust and no votes, and the demotion is audited.
\* It must earn a fresh canary before it can be enforced again.
ImportLegacy(r) ==
  /\ r \in legacyPolicy
  /\ state[r] = "observed"
  /\ legacyPolicy' = legacyPolicy \ {r}
  /\ imported' = imported \cup {r}
  /\ votes' = [votes EXCEPT ![r] = {}]
  /\ trust' = [trust EXCEPT ![r] = 0]
  /\ canaryPassed' = [canaryPassed EXCEPT ![r] = FALSE]
  /\ canarySeen' = [canarySeen EXCEPT ![r] = 0]
  /\ canaryHit' = [canaryHit EXCEPT ![r] = FALSE]
  /\ activePolicy' = activePolicy \ {r}
  /\ audit' = audit \cup {r}
  /\ UNCHANGED <<state>>

\* One canary observation.  hit is TRUE when the candidate fired on traffic
\* that the operator had labelled benign.  Observations stop at CanaryObs; a
\* hit is sticky, so the rule cannot be rescued by later clean traffic.
ObserveCanary(r, hit) ==
  /\ state[r] = "canary"
  /\ canarySeen[r] < CanaryObs
  /\ hit \in BOOLEAN
  /\ canarySeen' = [canarySeen EXCEPT ![r] = @ + 1]
  /\ canaryHit' = [canaryHit EXCEPT ![r] = @ \/ hit]
  /\ UNCHANGED <<state, votes, trust, canaryPassed, activePolicy, audit,
                 legacyPolicy, imported>>

PassCanary(r) ==
  /\ state[r] = "canary"
  /\ Cardinality(votes[r]) >= K
  /\ trust[r] >= Tau
  /\ canarySeen[r] >= CanaryObs
  /\ ~canaryHit[r]
  /\ canaryPassed' = [canaryPassed EXCEPT ![r] = TRUE]
  /\ UNCHANGED <<state, votes, trust, canarySeen, canaryHit, activePolicy, audit,
                 legacyPolicy, imported>>

\* Only the policy agent holds the write capability.
Promote(a, r) ==
  /\ a = PolicyAgent
  /\ state[r] = "canary"
  /\ canaryPassed[r]
  /\ Cardinality(votes[r]) >= K
  /\ trust[r] >= Tau
  /\ state' = [state EXCEPT ![r] = "promoted"]
  /\ activePolicy' = activePolicy \cup {r}
  /\ audit' = audit \cup {r}
  /\ UNCHANGED <<votes, trust, canaryPassed, canarySeen, canaryHit,
                 legacyPolicy, imported>>

Retire(r) ==
  /\ state[r] \in {"canary", "promoted"}
  /\ state' = [state EXCEPT ![r] = "retired"]
  /\ activePolicy' = activePolicy \ {r}
  /\ UNCHANGED <<votes, trust, canaryPassed, canarySeen, canaryHit, audit,
                 legacyPolicy, imported>>


\* Mutant: an observed rule can be promoted without a canary.
DirectPromote(r) ==
  /\ state[r] = "observed"
  /\ state' = [state EXCEPT ![r] = "promoted"]
  /\ activePolicy' = activePolicy \cup {r}
  /\ audit' = audit \cup {r}
  /\ UNCHANGED <<votes, trust, canaryPassed, canarySeen, canaryHit,
                  legacyPolicy, imported>>

Reject(r) ==
  /\ r \notin legacyPolicy
  /\ state[r] = "observed"
  /\ state' = [state EXCEPT ![r] = "rejected"]
  /\ UNCHANGED <<votes, trust, canaryPassed, canarySeen, canaryHit, activePolicy, audit,
                 legacyPolicy, imported>>

\* One scheduler tick: trust decays by one level, and any promoted rule that
\* falls below Tau is retired atomically, so no reachable state exposes a
\* promoted rule with trust < Tau.
Tick ==
  /\ trust' = [r \in Rules |->
        IF state[r] = "promoted" /\ trust[r] <= Tau
        THEN 0
        ELSE IF trust[r] > 0 THEN trust[r] - 1 ELSE 0]
  /\ state' = [r \in Rules |->
        IF state[r] = "promoted" /\ trust[r] <= Tau
        THEN "retired"
        ELSE state[r]]
  /\ activePolicy' = {r \in activePolicy : ~(state[r] = "promoted" /\ trust[r] <= Tau)}
  /\ UNCHANGED <<votes, canaryPassed, canarySeen, canaryHit, audit,
                 legacyPolicy, imported>>

Next ==
  \/ \E a \in Agents, r \in Rules : Validate(a, r)
  \/ \E a \in Agents, r \in Rules : Promote(a, r)
  \/ \E r \in Rules, hit \in BOOLEAN : ObserveCanary(r, hit)
  \/ \E r \in Rules : SeedTrust(r) \/ StartCanary(r) \/ PassCanary(r) \/ Retire(r) \/ Reject(r) \/ DirectPromote(r)
  \/ \E r \in Rules : ImportLegacy(r)
  \/ Tick

Spec == Init /\ [][Next]_vars

\* ------------------------------------------------------------------
\* Safety properties
\* ------------------------------------------------------------------

NoPromotionWithoutCanary ==
  \A r \in Rules : state[r] = "promoted" => canaryPassed[r]

NoPromotionWithoutQuorum ==
  \A r \in Rules : state[r] = "promoted" => Cardinality(votes[r]) >= K

NoPromotionWithoutTrust ==
  \A r \in Rules : state[r] = "promoted" => trust[r] >= Tau

\* Promotion requires CanaryObs clean observations, not merely a passed flag.
NoPromotionWithoutObservations ==
  \A r \in Rules : state[r] = "promoted" => canarySeen[r] >= CanaryObs

\* A candidate that ever hit benign traffic can never be promoted.
NoPromotionWithCanaryHit ==
  \A r \in Rules : state[r] = "promoted" => ~canaryHit[r]

ActiveImpliesAudited ==
  activePolicy \subseteq audit

RetiredNotActive ==
  \A r \in Rules : state[r] = "retired" => r \notin activePolicy

\* A rule that never entered canary cannot be active.
NoDirectPromotion ==
  \A r \in Rules : r \in activePolicy => canaryPassed[r]

\* A legacy rule cannot collect trust or votes until it has been imported.
LegacyQuarantined ==
  \A r \in legacyPolicy : state[r] = "observed" /\ trust[r] = 0 /\ votes[r] = {}

\* The old enforcement set and the new one are disjoint: a legacy rule cannot
\* be enforced by the protocol without first being imported and promoted.
LegacyNotAlsoActive ==
  legacyPolicy \cap activePolicy = {}

\* Import is audited.
ImportedAudited ==
  imported \subseteq audit

\* Import is not a promotion: an imported rule can be active only after the
\* normal canary path.
ImportedNotActiveUntilPromoted ==
  \A r \in imported : r \in activePolicy => canaryPassed[r]

=============================================================================
