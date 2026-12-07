# Presentation study guide

A slide-by-slide guide to the exam board presentation
(`report/output/MCS_Project_Presentation.pptx`, 15 slides). For each slide: what it means in
plain words, what to say, and the questions the board may ask. Each slide's speaker notes hold
a shorter version of the same material.

**Timing:** about 16–17 minutes, plus 2 minutes if the demonstration video is played at slide 9.

**Golden rule:** claim only what was measured. If you don't know an answer, say "We did not
measure that, so I can't give a reliable answer."

## Numbers to know by heart

| Topic | Number |
|---|---|
| Rules | 10, in 4 areas |
| Weights | privilege 30, exposure 20, asset sensitivity 20, scope 15, identity 10, context 5 |
| Severity bands | Low < 25, Medium 25 to < 50, High 50 to < 75, Critical ≥ 75 |
| Real changes / all real events | 74 / 143 (69 reversals) |
| Median detection | 4.8 s (95th percentile 12.2 s, slowest 21.9 s) |
| Hourly scan, expected | about 30 min (calculated from 720 observed scan durations) |
| Our own processing | about 0.2 s |
| Distinct scores, 14 synthetic findings | 10 (context-aware) vs 3 (static) |
| Same grant, production vs development | +10 points |
| Ranking stability, each weight ±50% | Kendall's τ ≥ 0.86 |
| Remediation | 10 of 10 verified, median 11.5 s (slowest 46.2 s) |
| Cost | USD 0.92 before credits for 53 days (about USD 0.53 a month) |
| Load | up to 5,000 events fully processed; at 10,000, 29 (0.29%) needed a replay |

---

## Slide 1: Title

Greet the board, introduce the group and say in one sentence what the project does.

> "We built a system that notices dangerous permission changes in Google Cloud within seconds,
> calculates how serious each one is, alerts the security team, and can repair one selected
> problem after an administrator approves."

**Before the exam:** replace everything in [square brackets] (names, roll numbers, supervisor,
date) and add the university crest if required.

---

## Slide 2: One wrong permission can expose a whole cloud project

**Purpose:** why the project matters.

**IAM** (Identity and Access Management) decides who can do what on which resource. In an
office building: the project is the building, an identity is a person or a program, a role is
the type of key, and a bucket is a storage room.

**The three mistakes on the left:**

- **Owner role granted:** the master key; that account can do almost everything.
- **Bucket made public:** `allUsers` means anyone on the internet can read the files.
- **Service account key created:** a password file for a program; if copied, someone can act as
  that program.

**The three difficulties on the right:**

| Difficulty | Plain meaning | Our answer |
|---|---|---|
| Speed | An hourly guard misses an open door for up to an hour | Detect when the change happens |
| Priority | An empty room and the cash room get the same alarm level | Score with context |
| Safe response | A robot that locks doors may lock the wrong one | Fix only after checks and approval |

**Questions:**

- *Doesn't Google protect against this?* Google provides the tools; the customer decides who
  gets access (the shared responsibility model).
- *Are there no real-time tools?* Some exist, such as Cloud Custodian in event mode. Our
  contribution is the combination of context-aware scoring, measured speed and approved fixing.
- *Is Owner always bad?* No. The risk is giving it to the wrong account or to too many.

**Remember:** "The mistake takes seconds, so detection should also take seconds."

---

## Slide 3: We ask four questions

**Purpose:** what others have done, the gap, and the research questions.

| Group | What it does | What it leaves open |
|---|---|---|
| Posture tools: Security Command Center, Prowler, ScoutSuite | Check settings against good practice | Mainly a fixed severity per check |
| Policy research: Zelkova, Van Ede et al. | Prove what a policy allows; find unusual policies | Better *finding*, not *ranking* |
| Risk scoring: CVSS, EPSS, SSVC | Decide which software weakness to fix first | Made for software, not cloud permissions |

CVSS: how severe is a software weakness (0–10). EPSS: how likely attackers are to use it.
SSVC: a decision tree for urgency.

**Gap:** an explainable, context-aware score for cloud IAM findings.

| Question | Plain words | Answered on |
|---|---|---|
| RQ1 Speed | Can we find the mistake quickly? | Slide 11 |
| RQ2 Priority (main contribution) | Can we tell which mistake is more serious? | Slide 12 |
| RQ3 Response | Can we fix it quickly and safely? | Slide 13 |
| RQ4 Cost | Is it affordable? | Slide 13 |

**Hypotheses:** H1 event-driven detection is substantially faster than periodic checking;
H2 the context-aware score gives more differentiated priorities; H3 controlled remediation
reduces response latency (we measured the system, not a person, so we claim no saving).

**Questions:**

- *Why not CVSS?* CVSS rates software weaknesses; a public bucket is a wrong setting, not a bug.
- *Are you the first?* Don't say "first". Say: "In the literature we reviewed, we did not find a
  comparable, openly specified score for cloud IAM findings."

**Before the exam:** read at least the summaries of the Zelkova and Van Ede papers.

---

## Slide 4: A change flows from audit log to finding

**Purpose:** how the system works. Follow the top row, then down.

| Step | What it does | Control-room comparison |
|---|---|---|
| Audit Logs | Google records who changed what | CCTV recording |
| Eventarc | Forwards the changes we selected | Motion sensor |
| Ingestion (ours) | Checks and standardises the message | Receptionist filling in a form |
| Pub/Sub | Queue; sends again if delivery fails | In-tray |
| Analyzer (ours) | Checks 10 rules, calculates the score | The expert who decides |

Then: **e-mail** (High and Critical at once, Medium in a daily summary), **remediation**
(proposed by the analyzer, done by a separate service after approval), **Firestore** (what is
true now), **BigQuery** (history). The **hourly scan** sends its results *to* the analyzer.

**Why the scan?** Some problems give us no audit event. Google's default firewall rules, created
when the Compute Engine API was enabled, were found only by the scan. Events give speed; the scan
gives coverage.

**Questions:**

- *Why a queue?* Messages wait and are retried; after repeated failures they go to a dead-letter
  queue for replay.
- *Same event twice?* Each event has an ID that is checked in Firestore, so it is processed once.
- *Why two databases?* Firestore for single records; BigQuery for analysing many rows.
- *Why is remediation separate?* The analyzer has no permission to change buckets.
- *Is anything manual?* Only the approval of a fix, by design.

**Remember:** "Record, pick up, standardise, queue, analyse."

---

## Slide 5: Ten rules cover four risk areas

**Purpose:** what the system looks for. Explain the four groups, not every rule.

| Area | Rules |
|---|---|
| Privileged roles | IAM-001 Owner; IAM-002 Editor; IAM-003 service-wide admin on a project; IAM-004 privileged role to an outsider; IAM-005 admin role to a service account |
| Service account keys | SA-001 key older than 90 days; SA-002 unexpected key created |
| Storage exposure | STORAGE-001 public bucket; STORAGE-002 sensitive bucket shared outside |
| Network exposure | NET-001 firewall opens SSH, RDP, a database port or all ports to the internet |

One change can match two rules: an outsider receiving Owner matches IAM-001 and IAM-004.

**Where the rules are:** our own Python code (`backend/rules/`), with settings in
`backend/config/security_rules.yaml` and names, severities and CIS/NIST mappings in
`backend/config/framework_mappings.yaml`. They run inside the analyzer on Cloud Run. They are not
created in the Google Cloud console. The 10 Eventarc triggers only *deliver* events; the 10 rules
*judge* them.

**Questions:**

- *Why only ten?* The research is about speed and priority, not coverage.
- *Were all ten tested?* All ten with synthetic events. Five with repeated real changes
  (IAM-001, IAM-002, SA-002, STORAGE-001, STORAGE-002). IAM-004 and NET-001 also found real
  problems in the lab. IAM-003, IAM-005 and SA-001 were tested only with synthetic events.
- *Does the rule decide the severity?* No. The rule says *what* happened; the score says *how
  serious* it is.

**Remember:** "Roles, keys, storage, network."

---

## Slide 6: The score combines six factors

**Purpose:** the main contribution. Speak slowly.

Like a doctor who looks at several signs, not one symptom.

| Factor | Weight | Question | Low example | High example |
|---|---|---|---|---|
| Privilege | 30% | How powerful is the access? | Read-only: 35 | Owner: 100 |
| Exposure | 20% | How many can reach it? | Internal account: 20 | Whole internet: 100 |
| Asset sensitivity | 20% | How important is the resource? | Development data | Sensitive production data |
| Scope | 15% | How much does the access cover? | One bucket: 40 | Whole project: 80 |
| Identity | 10% | Who received it? | Internal service account: 50 | Public: 100 |
| Context | 5% | Anything else suspicious? | Trusted account changed it | Outside account changed it |

**Risk = sum of (factor × weight).** Example, an outsider gets Owner on a production project:
30 + 14 + 16 + 12 + 8.5 + 5 = **85.5, Critical**.

**Questions:**

- *Where did the weights come from?* Expert judgement, not validated. Each was changed by 50% up
  and down, and the ranking stayed largely the same.
- *Why is privilege highest?* It decides how much damage the account can do.
- *Why not machine learning?* No large labelled data set, and a formula can be checked by hand.
- *How does it know what is sensitive?* From labels, name patterns and defaults. A wrong label
  gives a wrong score.

**Remember:** "The rule says *what* happened. The score says *how serious* it is."

---

## Slide 7: Every finding explains its score

**Purpose:** proves the formula with a real finding (empty test bucket made public,
3 December 2026).

| Factor | Why | Calculation | Points |
|---|---|---|---|
| Exposure | `allUsers`: anyone on the internet | 100 × 0.20 | 20.0 |
| Privilege | Read only | 35 × 0.30 | 10.5 |
| Asset sensitivity | No label, default medium | 50 × 0.20 | 10.0 |
| Identity | The public | 100 × 0.10 | 10.0 |
| Scope | One bucket | 40 × 0.15 | 6.0 |
| Context | Changed by an account not on the internal list | 60 × 0.05 | 3.0 |
| **Total** | | | **59.5, High** |

The static baseline gives 65 to every High rule. Benefit: reasons for every point, and real
differences: the same grant on a sensitive production bucket scored 69.5.

**Tip:** calculate one row aloud: "100 times 0.20 is 20."

**Questions:**

- *Lower than the baseline: dangerous?* No: medium sensitivity and read-only access. It is still
  High, so the alert goes out at once.
- *Why is an empty bucket High?* The system judges the setting; files could be added later.
- *Can the score change?* Yes. The hourly scan can rescore a finding; another test bucket went
  from 59.5 to 57.5, most likely because the scan sees the setting but not who changed it.

**Remember:** "Not just a number, but a number with reasons."

---

## Slide 8: A fix runs only after six checks pass

**Purpose:** answers "Is automatic fixing dangerous?"

| Check | Meaning | Why |
|---|---|---|
| 1 Allowed rule | Only STORAGE-001: remove public access | No invented actions |
| 2 Risk ≥ 50 | High or Critical only | No automatic change for small problems |
| 3 Approved target | Name starts with `secmon-remtest-` and label `secmon-remediation=allowed` | Protects other buckets |
| 4 Dry run | Shows the change without making it | The admin sees the plan |
| 5 Admin approval | A person clicks Approve | A human is responsible |
| 6 Execution on | Main switch, off by default | Safety lock |

Afterwards the system reads the bucket again to verify, and the fix's own audit event closes
the finding. Google also enforces the limit with an IAM condition (defence in depth).

**Your example:** `test-bucket-capston-…` was detected and alerted, but no fix was offered (wrong
name); `secmon-remtest-capstone-grp18` was fixed and verified.

**Questions:**

- *Is it really automated?* Controlled automation: detection, planning, fixing and verification
  are automatic; the decision is human.
- *Already fixed before approval?* The live bucket is checked again; nothing to fix, no change.
- *Undo?* The reverse command is recorded; a person runs it.
- *False fix request?* The request carries only a record ID and cannot choose the action or bucket.
- *One approver enough?* For the lab; a second approver is recommended for a company.

**Remember:** "The system prepares, the human decides, Google enforces."

---

## Slide 9: Live test

**Purpose:** proof on your own test. Best place to play the video.

| Time (UTC) | Event | Since the mistake |
|---|---|---|
| 07:25:52 | Bucket made public in the console | 0 s |
| 07:25:59 | Alert e-mail sent | 7 s |
| 07:26:01 | Dry run complete | 9 s |
| 07:27:01 | Admin approved | 69 s |
| 07:27:07 | Fix verified | 75 s |

About 60 of the 75 seconds were the human. Bangladesh time is UTC + 6.

**Questions:**

- *Slide 13 says 11.5 s, here 75 s?* In the experiment a script approved immediately; here a
  person took about a minute.
- *OPEN at 07:25:52, detected in zero seconds?* That is the time of the change; the e-mail
  followed 7 seconds later.
- *07:27:06 vs 07:27:07?* The finding was marked fixed at 07:27:06; the fix record was VERIFIED
  one second later.
- *One test enough?* It is a demonstration; the evidence is the 74 measured changes.

**Remember:** "Seven seconds to alert, one minute for the human, six seconds to fix."

---

## Slide 10: How we tested

**Purpose:** method and fairness.

| Change | Runs |
|---|---|
| Owner to a test account | 20 |
| Editor to a test account | 20 |
| Bucket made public | 19 |
| Service account key created | 5 |
| Sensitive buckets made public (5 development + 5 production) | 10 |
| **Total** | **74** |

69 reversals, because key deletions are not recorded: 74 + 69 = 143 events.

Baselines: an hourly scan (expected wait about 30 minutes, **calculated** from 720 real scan
durations) and a fixed score per severity.

**Questions:**

- *Why 19?* The laptop lost its network in one run before any change was made.
- *Why synthetic events?* Some cases are unsafe or impractical for real, such as a 90-day-old
  key or 10,000 changes; they are always kept separate.
- *Significance tests?* No: small samples that reuse the same test resources; we report median,
  95th percentile and maximum.
- *You wrote rules and tests?* A limitation; independent testing is still needed.

**Remember:** "74 real mistakes, each one reversed."

---

## Slide 11: RQ1 results, speed

**Median:** the middle result. **95th percentile:** 95 of 100 were this fast or faster.

| Change | Runs | Median | 95th percentile |
|---|---|---|---|
| Owner role | 20 | 4.2 s | 7.3 s |
| Editor role | 20 | 4.9 s | 7.0 s |
| Public bucket | 19 | 4.5 s | 11.2 s |
| Key created | 5 | 5.4 s | 6.4 s |
| Public (dev) | 5 | 4.1 s | 13.4 s |
| Public (prod) | 5 | 7.5 s | 12.2 s |

All 74: median 4.8 s, 95th percentile 12.2 s, slowest 21.9 s. Our processing is about 0.2 s;
the rest is mostly Google delivering the event. All 143 events were classified correctly.

**Questions:**

- *100% accuracy?* For five rules, in tests we designed; it shows the rules work as designed.
- *Why is production slower?* Five runs each, and Google's delivery time varies.
- *Real-time?* Near real-time: seconds, not instant.
- *Heavy load?* Up to 5,000 events processed with retries; at 10,000, 29 events needed a
  replay. Capacity was raised afterwards, but that test was not repeated.

**Remember:** "4.8 seconds against 30 minutes."

---

## Slide 12: RQ2 results, priority (main contribution)

| Real finding | Static | Ours |
|---|---|---|
| Owner role | 65 | 70 |
| Editor role | 65 | 65.5 |
| Key created | 40 | 61.5 |
| Public (dev) | 65 | 59.5 |
| Public (prod) | 65 | 69.5 |

- **10 vs 3** distinct scores for 14 synthetic findings.
- **+10 points** for the same grant in production.
- **Kendall's τ ≥ 0.86** when each weight changes by ±50% (1 = identical order).

**Weakness:** a sensitive public bucket with read-only access scores 69.5 (High); the static
rule says Critical (90), which we believe is right. A tested correction raises it to 89, but it
was not deployed, so the results match the evaluated model.

**Questions:**

- *More different scores is not better scores?* Correct. We show more *differentiated* and
  explainable scores; proving *better* needs independent expert rankings (future work).
- *Both High: benefit?* The order within many High findings.
- *Fewer false alarms?* No. Both models score the same findings; we improve priority, not
  detection.

**Remember:** "Same mistake, different place, different risk."

---

## Slide 13: RQ3 and RQ4 results, response and cost

| Step | Median |
|---|---|
| Detection | 6.3 s |
| Dry run | 0.2 s |
| Approval (scripted) | 2.4 s |
| Fix | 1.4 s |
| Verification | 0.8 s |

10 of 10 verified; median event to verified fix 11.5 s. The step medians add up to 11.1 s,
because medians don't add exactly. Cost: USD 0.92 before credits for 53 days (about USD 0.53 a
month); credits covered almost all of it. Serverless is like a taxi: you pay when you ride.

**Questions:**

- *Faster than a person?* Not measured; no percentage claimed.
- *Scripted approval?* It used the same approval step as the dashboard; nothing can be fixed
  without approval.
- *Slowest run?* 46.2 s, with detection up to 21.5 s.
- *Cost for a big company?* Not measured.
- *Most expensive service?* The billing export shows only the project total.

**Remember:** "Ten out of ten fixed, 11.5 seconds, less than one dollar."

---

## Slide 14: What our results do not show

Say it calmly; don't apologise. "This was outside our scope."

| Limit | Meaning |
|---|---|
| One small lab | One project, about two months, test accounts and empty buckets |
| Weights not validated | Expert judgement; independent experts should rank the cases |
| Ten rules, one fix | Commercial tools check hundreds of things |
| Depends on Google's logs | Late delivery means late detection; the scan covers some gaps |
| No manual baseline | Human response time not measured |
| Research prototype | Not compared with Security Command Center; not a replacement |

**Questions:**

- *Most important limitation?* The weights, because they are the centre of the main contribution.
- *Value of the work?* A complete working system, measured with real changes, showing that fast
  detection, explainable scoring and controlled fixing work together at low cost.
- *AWS or Azure?* The ideas transfer; the rules and event sources must be rewritten.
- *Can the system be attacked?* A threat model with 11 threats and 51 security tests; remaining
  risks are documented.
- *Wrong labels?* Wrong score; the finding shows the information used.

**Remember:** "We claim only what we measured."

---

## Slide 15: Conclusion

| Question | Answer |
|---|---|
| RQ1 | Median 4.8 s, against about 30 min for an hourly scan |
| RQ2 | 10 distinct scores instead of 3, each with reasons ("more detailed", not "proven better") |
| RQ3 | 10 of 10 approved fixes verified, median 11.5 s |
| RQ4 | USD 0.92 before credits for 53 days |

Future work, each answering a limitation: apply the correction for sensitive public buckets;
compare with independent expert rankings; measure human response time; extend to whole
organisations and more services.

After "Thank you. We are happy to take your questions", stop talking and leave this slide on
screen.

**Questions:**

- *Contribution in one sentence?* "A working system for Google Cloud that detects risky
  permission changes in seconds, gives each one an explainable context-aware score, and fixes a
  selected problem only after human approval."
- *Three more months?* Independent expert rankings, because they test the main contribution.
- *What did you learn?* Answer from experience, for example: audit events alone are not enough;
  Google's default firewall rules were found only by the scan.
- *Can a company use it today?* Not as it is; it is a research prototype that shows the approach
  works.
