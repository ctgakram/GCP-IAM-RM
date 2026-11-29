# Risk model

**Model version `ctx-1.0`.** Configuration: `backend/config/risk_model.yaml`. Code:
`backend/risk/`.

This is a **research model**. Its weights and component scales are the initial experimental
values from the project brief and the authors' judgement. They have **not been validated**,
and evaluating them is part of the research (Phase 12).

## 1. Two models

| Model | Definition | Purpose |
|---|---|---|
| **Baseline** | `baseline_scores[static severity of the rule]` (LOW 15, MEDIUM 40, HIGH 65, CRITICAL 90) | The "fixed severity per rule" approach the research compares against |
| **Context-aware** | weighted sum of six context components (below) | The contribution under study |

Both are classified with the same configurable bands: Low < 25 ≤ Medium < 50 ≤ High < 75 ≤ Critical.
The bands are set by `RISK_THRESHOLD_MEDIUM/HIGH/CRITICAL`.

## 2. Context-aware score

$$
\text{RiskScore} = \sum_{i=1}^{6} w_i \cdot c_i, \qquad c_i \in [0, 100],\quad \sum_i w_i = 1
$$

| i | Component $c_i$ | Weight $w_i$ | Question it answers |
|---|---|---|---|
| 1 | Privilege severity | 0.30 | How powerful is the access involved? |
| 2 | Exposure severity | 0.20 | How broadly reachable does the resource become? |
| 3 | Asset sensitivity | 0.20 | How valuable or sensitive is the resource, in which environment? |
| 4 | Scope severity | 0.15 | How much does the grant or setting cover? |
| 5 | Identity risk | 0.10 | How risky is the identity type receiving the access? |
| 6 | Contextual factor | 0.05 | Do other reliable signals raise the risk? |

The weights are validated on load: all six present, non-negative, summing to 1. The score is
rounded to one decimal place.

### Component scales (as configured)

**1. Privilege.** Role lookup:
- Owner 100; projectIamAdmin / securityAdmin 95; serviceAccountTokenCreator 90
- Editor 85; serviceAccountKeyAdmin 85; serviceAccountUser / workloadIdentityUser 80
- storage.admin 75; objectAdmin 60; objectCreator 45; objectViewer 35; legacyBucketReader 25; Viewer 20
- other `*admin` roles 75; other privileged roles 80; any other role 40

Rules not about a role use fixed values: SA-001 / SA-002 60, NET-001 70.

**2. Exposure:**
- `allUsers` 100; `allAuthenticatedUsers` 90; external principal 70; internal domain 50; internal 20; bucket convenience members 10
- SA-002 (new key) 60
- SA-001 (old key): 60 + 40 × (age − limit) / limit, capped at 100
- NET-001: all ports 100, a forbidden port 90

**3. Asset sensitivity:** sensitivity × environment factor.
- Sensitivity: critical 100, high 80, medium 50, low 20, unknown 50
- Environment factor: production 1.0, staging 0.8, lab 0.6, development 0.5, unknown 0.9
- Sensitive data classifications are floored at 90

**4. Scope:**
- organization 100, folder 90, project 80
- service account 50, bucket 40
- firewall rule applying to every instance 90, targeted firewall rule 60
- unknown 50

**5. Identity:**
- public 100 (NET-001: the internet)
- external user 85, external service account 80, external group/domain 75
- internal service account 50, internal group 40, internal user 30
- convenience members 10, unknown 60

**6. Contextual:** 20, plus 40 if the change was made by an external identity, plus 40 if the
same principal triggered another rule in the same event (compound exposure). Capped at 100.

Other contextual signals (time of day, first-time actor, anomaly detection) were deliberately
left out. The brief allows them only "where reliable data is available", and the lab has no
baseline of normal behaviour.

## 3. Explanation ("Why this score?")

Every assessment stores, for each component, its value, weight, contribution (value × weight
points) and a plain-language reason. It also stores the three largest contributors.
Example (from the worked example below):

```
Privilege severity 100 × 0.3 = 30 pts: role roles/owner
Asset sensitivity 80 × 0.2 = 16 pts: project 'lab-project': high sensitivity, production
Exposure 70 × 0.2 = 14 pts: principal outside the internal identity list (user:dev.user@example.test)
```

## 4. Worked example (checked by `test_worked_example_owner_to_external_user`)

`user:dev.user@example.test` (not on the internal list) is granted `roles/owner` on the
production project by `lab-admin@example.test` (also external). Rules fired: IAM-001 and IAM-004.

| Component | Value | Reason | × weight | Points |
|---|---|---|---|---|
| Privilege | 100 | roles/owner | 0.30 | 30.0 |
| Exposure | 70 | external principal | 0.20 | 14.0 |
| Asset sensitivity | 80 | project, high, production (80 × 1.0) | 0.20 | 16.0 |
| Scope | 80 | whole project | 0.15 | 12.0 |
| Identity | 85 | external user | 0.10 | 8.5 |
| Context | 100 | external actor (+40), compound with IAM-004 (+40) | 0.05 | 5.0 |
| **Risk score** | | | | **85.5 → CRITICAL** |

Baseline for IAM-001: static severity HIGH → **65 → HIGH**.

## 5. How the model behaves on synthetic inputs (computed, not observed)

Produced by `scripts/compare_scoring.py`. CSVs are in
`experiments/results/2026-10-08-phase5-scoring/`. These describe the **model's behaviour**
on labelled synthetic inputs, not its real-world accuracy.

- **Differentiation:** across the 14 findings from the 11 scenarios, the baseline produces 3
  distinct scores and the context-aware model 10.
- **Experiment 5 (same violation, dev vs prod):** the baseline is identical within every pair
  (65). The context-aware score is 14–20 points higher in production (e.g. public bucket
  51.5 → 71.5; Owner to external user 71.5 → 85.5).
- **Experiment 6 (compound ladder):** 49.5 → 63.5 → 79.0 → 85.5 as production context,
  external identity, and Owner by an external actor are added; the baseline stays at 65.
- **Weight sensitivity (×0.5 / ×1.5, one weight at a time, renormalised):** maximum score
  change 6.1 points (privilege weight). Ranking agreement with the default model was
  Kendall's τ ≥ 0.86 in all 12 variants. Changing the asset-sensitivity weight didn't change
  the ranking (τ = 1.0) in this corpus, because most of its assets are production.

## 6. Known properties and limitations of ctx-1.0

1. **Read-only exposure of sensitive data scores below privileged grants.** A public bucket of
   customer data (STORAGE-002) scores **69.5 (HIGH)** with the context-aware model, but 90
   (CRITICAL) with the baseline. That is lower than "Editor to an external user" (81). The
   reason is the 30% privilege weight combined with `objectViewer` = 35: for data exposure,
   *read* is the harm, which a privilege-centric scale under-rates. Phase 12 evaluated three
   candidate refinements (`scripts/evaluate_refinements.py`, computed; results in
   `experiments/results/2026-11-28-phase12-experiments/refinement_summary.json`). None is
   applied yet:
   - (a) data-exposure override: privilege := asset sensitivity for STORAGE-* findings with
     exposure ≥ 70 on a sensitive asset (≥ 80). STORAGE-002 → 89.0 CRITICAL; changes only the
     STORAGE-001 finding on the same bucket (+19.5). **Recommended basis for `ctx-1.1`.**
   - (b) storage weight profile (privilege 0.15, exposure 0.30, asset 0.30, …). → 81.2
     CRITICAL; changes 2 other findings.
   - (c) floor `max(context, baseline)` for CRITICAL rules. → 90 CRITICAL; changes nothing
     else, but ignores context (the same finding in development would also score 90).

   All three keep the Experiment 5 differences and the Experiment 6 monotonic ladder.
2. **The score describes the grant, not the rule.** Two rules firing on the same binding
   (e.g. IAM-003 and IAM-004 for one grant) get the same context-aware score, while their
   baselines differ. Phase 6 groups findings per binding for display.
3. **Weights and scales are expert judgement.** The sensitivity analysis shows how robust the
   ranking is to weight changes. It does not show that the weights are correct.
4. **Classification drives asset sensitivity.** Wrong labels or name patterns give wrong
   scores. The explanation shows the source used (`context.sources`).
5. **The contextual factor is deliberately small (5%)** and uses only two signals that are
   reliably available.
