# Video demonstration script

**Goal of the video:** show how the platform runs and how it protects a GCP project. A risky
change is made live. The platform detects it within seconds, scores it with its context,
alerts and fixes it under control. The video then shows how the platform protects itself.

**Length:** about 15 minutes, in 10 scenes. Each scene lists:

- **Screen:** what to show;
- **Do:** the clicks or commands;
- **Say:** narration to read or adapt;
- **Expect:** what should appear.

All numbers quoted in the narration are measured results from the lab
(`experiments/results/`). Don't change them to rounder numbers.

---

## Before recording

### The day before

1. Sign in, if the sign-in has expired:

   ```powershell
   gcloud auth login
   gcloud auth application-default login
   ```

2. Decide how Scene 7 (remediation) should end:
   - **Variant A, full fix (recommended):** the bucket is actually repaired (status
     `VERIFIED`). Execution must be switched **on** for the recording. In
     `terraform/environments/lab/terraform.tfvars` set
     `feature_flags = { remediation_enabled = true, dry_run = false, ... }`, then plan and
     apply. The plan should change only the `REMEDIATION_ENABLED` / `DRY_RUN` settings of the
     services. Switch it back after recording (see "After recording").
   - **Variant B, safe default:** no change to the lab. Approval is recorded as `BLOCKED`, and
     the bucket is repaired by hand at the end. This shows the safety switch rather than the
     fix.
3. Rehearse Scenes 5–7 once (`docs/demo.md` has the scripted rehearsal). Each rehearsal uses a
   new bucket, so the next run still gets its own alert e-mail.

### 30 minutes before

1. Start the application with live lab data:

   ```powershell
   .\scripts\start_local.ps1 -Data lab                       # Variant B
   .\scripts\start_local.ps1 -Data lab -RemediationExecute   # Variant A (execution on in the lab)
   ```

   Two windows open: API (http://localhost:8000) and dashboard (http://localhost:3000). With
   `-RemediationExecute`, the dashboard offers **Approve and execute**. The lab's remediation
   service still decides on its own whether to execute.
2. Arrange the screen:
   - Browser tab 1: http://localhost:3000/dashboard
   - Browser tab 2: your mailbox (the alert recipient)
   - Browser tab 3: `experiments/figures/` (open the PNGs used in Scenes 2 and 9)
   - A PowerShell window in the repository folder with a large font (≥ 16 pt).
3. Set the bucket name for the live part, in the PowerShell window you will record:

   ```powershell
   $b = "secmon-remtest-mcs-capstone-511004-video-$(Get-Date -Format yyyyMMddHHmm)"
   ```

4. Recording tips:
   - Use 1920×1080 and turn notifications off.
   - Zoom the browser to 110–125 %.
   - Pause the recording while waiting for things; there's no need to record the seconds of
     waiting.

---

## Scene 1: The problem (≈ 1 min)

**Screen:** title slide or the README on GitHub/VS Code.

**Say:**
> "In the cloud, one IAM change can expose a whole project. Granting the Owner role,
> making a storage bucket public, or creating a service-account key can be done in seconds,
> and often by mistake. Typical posture tools check configurations periodically, and they give
> every rule violation the same fixed severity, whatever it affects. This project is a
> lightweight, event-driven monitor for Google Cloud. It detects risky IAM and configuration
> changes within seconds and scores them by context: what the asset is, how sensitive it is,
> and who received access. It alerts, and it can fix selected cases under strict control."

---

## Scene 2: Architecture in one picture (≈ 1.5 min)

**Screen:** `experiments/figures/fig_architecture.png` (or the diagram in
`docs/architecture.md`).

**Say,** pointing along the flow:
> "Every IAM change in the project is written to Cloud Audit Logs. Eventarc delivers it to
> our ingestion service on Cloud Run, which validates and normalises it and publishes it to
> Pub/Sub. The analyzer runs ten security rules, enriches the finding with context, such as
> the bucket's labels, sensitivity and environment and the type of identity, and calculates a
> risk score from 0 to 100. Findings are stored in Firestore, and history goes to BigQuery.
> Alerts go out by e-mail. A separate remediation service, with its own narrowly limited
> identity, can repair one predefined kind of problem, and only after an admin approves.
> An hourly Cloud Asset Inventory scan catches changes that produce no audit log at all.
> Everything is serverless and scales to zero. The whole lab cost 92 US cents in 53 days."

---

## Scene 3: The current security posture (≈ 2 min)

**Screen:** tab 1, **Dashboard**.

**Do:**
1. Untick **Include synthetic data**, so the dashboard shows only real findings from the lab
   project.
2. Point at the **Exposure summary** cards and the severity counts.
3. Scroll to **Risk trend (14 days)**, **Top risky identities**, **Top risky resources** and
   **Recent IAM and configuration changes**.

**Say:**
> "This is the live state of our lab project. These are real findings, not demo data.
> For example:
> - an Owner account that isn't on our list of internal identities, which counts as external,
>   so two rules fire and the score is critical;
> - Google's default firewall rules, which open SSH and RDP to the whole internet;
> - the default compute service account, which has the Editor role.
>
> Google created those defaults when we enabled the Compute Engine API. They produced no
> audit-log event, so only our hourly inventory scan could find them. Event-driven detection
> gives speed, and the scan gives coverage."

**Expect:** the open findings include IAM-001/IAM-004 (Owner, external), NET-001 (×2) and
IAM-002 (compute service account Editor).

---

## Scene 4: Why this score? (≈ 1.5 min)

**Screen:** **Findings**, then open the critical Owner finding (IAM-001 or IAM-004).

**Do:** show, from top to bottom:

- **Risk score** next to **Baseline**;
- **Why this score?** with its **Primary contributors**;
- **Evidence**;
- **Framework mappings** (CIS / NIST);
- **Recommended remediation**;
- **Lifecycle**.

**Say:**
> "Each finding explains its score. The static baseline would just say HIGH, 65, for
> every Owner grant. Our context-aware model looks at six factors: the privilege, the
> exposure, how sensitive the asset is, the environment, the scope of the grant, and the
> type of identity. Here the Owner is held by an identity outside our organisation, at
> project scope, in production. That raises the score to critical. The evidence shows the
> exact binding. The finding is mapped to CIS and NIST controls, and it has a recommended
> action."

Optionally, open **Analytics** and the chart **Static baseline vs context-aware score**.
> "Across all findings, the static model gives only a handful of distinct scores. The
> context model separates them much more clearly, and that is the main research
> contribution."

---

## Scene 5: A risky change, live (≈ 2.5 min)

**Screen:** PowerShell (the large-font window).

**Do:** create a test bucket. Its name starts with `secmon-remtest-` and it carries the label
`secmon-remediation=allowed`, so it may be remediated.

```powershell
gcloud storage buckets create gs://$b --location us-central1 --uniform-bucket-level-access
gcloud storage buckets update gs://$b --update-labels secmon-remediation=allowed,app=gcp-security-monitor,purpose=video
```

**Say:**
> "Now I'll play the administrator who makes a mistake. This is an empty test bucket. I'll
> make it readable by anyone on the internet."

**Do:** make it public:

```powershell
gcloud storage buckets add-iam-policy-binding gs://$b --member allUsers --role roles/storage.objectViewer
```

**Then:** switch to the dashboard and open **Findings**. Refresh every few seconds; pause the
recording if it takes longer.

**Expect:** within about 5–20 seconds (median 4.8 s in our experiments), a new **HIGH**
finding appears. The rule is **STORAGE-001**, the resource is the bucket, and the principal is
`allUsers`.

**Say:**
> "Seconds later, the finding is on the dashboard. In 74 real test changes, the median time
> from the audit-log event to the recorded finding was 4.8 seconds, and 95% took under 12
> seconds. An hourly scan would find the same problem after about 30 minutes on average."

**Do:** open the new finding and show the score, the contributors and the evidence, with the
`allUsers` binding.

---

## Scene 6: The alert (≈ 1 min)

**Screen:** tab 2, the mailbox.

**Expect:** an e-mail with the subject **"[SecMon HIGH] …"**. The median delay from event to
e-mail was 5.6 s in our tests.

**Do:** open it and show the score, the identity, the resource, the reason and the dashboard
link.

**Say:**
> "The security team gets an e-mail with the score, the reasons and a link to the
> finding. Repeated alerts for the same finding are suppressed for six hours: twenty
> repetitions of the same misconfiguration in our tests produced one e-mail, not twenty.
> Alert text taken from the event, such as a resource name, is escaped, so an attacker can't
> use a crafted name to inject a fake link into an alert."

---

## Scene 7: Controlled remediation (≈ 2.5 min)

**Screen:** the dashboard, on the finding (section **Remediation**), or on **Remediations**.

**Do:** show the remediation record, which is `AWAITING_APPROVAL`. Show **Original state**
(with `allUsers`) and **Intended change** (without it).

**Say:**
> "A remediation proposal was created and dry-run automatically. Nothing was changed yet.
> The service read the live bucket policy and recorded exactly what it would remove. Many
> conditions must all be true before anything executes:
> - the rule is on the allowlist;
> - the score is above the threshold;
> - the bucket is a designated test bucket that still carries the label;
> - an administrator approves;
> - execution is switched on.
>
> The service's identity can change bucket IAM only on test buckets, and that limit is
> enforced by an IAM condition in Google Cloud itself, not just by our code."

**Variant A (execution on):** click **Approve and execute**.

**Expect:** the status goes `APPROVED` → `EXECUTING` → **`VERIFIED`**, and the **Resulting
state** shows no `allUsers`. In the experiments, the median from event to verified fix was
11.5 s.

**Do:** prove it in PowerShell:

```powershell
gcloud storage buckets get-iam-policy gs://$b
```

**Say:**
> "The public access is gone. The service re-read the policy to verify the fix, and the
> audit event of the fix closed the finding automatically."

**Show:** the finding's **Lifecycle**: `OPEN` → `REMEDIATION_PENDING` → `REMEDIATED` →
`RESOLVED`.

**Variant B (safe default):** the button reads **"Approve (dry-run mode: will be recorded as
BLOCKED)"**. Click it.

**Expect:** the status is **`BLOCKED`**, and nothing changed.

**Say:**
> "By default the system never changes anything. Even an approved action is blocked until
> both safety switches are deliberately turned on. In our experiment, with execution enabled,
> ten out of ten runs were verified, with a median of 11.5 seconds from the
> misconfiguration to the verified fix."

Then remove the binding by hand and show the finding change to `RESOLVED`:

```powershell
gcloud storage buckets remove-iam-policy-binding gs://$b --member allUsers --role roles/storage.objectViewer
```

---

## Scene 8: How the system protects itself (≈ 2 min)

**Say first:**
> "A security monitor is itself a target. If it can be fooled or misused, it does harm. So
> we threat-modelled the platform and tested it."

**Do 1: no public entry points.** In PowerShell:

```powershell
curl.exe -s -o NUL -w "API: %{http_code}`n" https://secmon-api-e45cnqcjkq-uc.a.run.app/api/findings
curl.exe -s -o NUL -w "Ingestion: %{http_code}`n" https://secmon-ingestion-e45cnqcjkq-uc.a.run.app/
curl.exe -s -o NUL -w "Dashboard: %{http_code} -> %{redirect_url}`n" https://secmon-dashboard-e45cnqcjkq-uc.a.run.app/
```

**Expect:**

| Service | Response | Meaning |
|---|---|---|
| API | **403** | only the dashboard's own identity may call it |
| Ingestion | **404** | internal-only: not reachable from the internet at all |
| Dashboard | **302** to `accounts.google.com` | Identity-Aware Proxy requires a Google sign-in |

**Say:**
> "Nothing is open to the internet. The services that receive events accept only Google's own
> event delivery. The API accepts only the dashboard. The dashboard requires a Google login,
> and inside it, only admins can approve. Viewers can only read."

**Do 2: the security tests.**

```powershell
cd backend; .\.venv\Scripts\python.exe -m pytest tests\security -q; cd ..
```

**Expect:** `51 passed`.

**Say:**
> "These 51 tests attack the platform the way an attacker would:
> - unauthenticated and forged requests;
> - a read-only user trying to approve;
> - fake or tampered events;
> - replayed events;
> - malicious text in resource names;
> - a crafted remediation request that tries to name its own action and target.
>
> A remediation message carries only an ID, so it can never choose what to change. And a
> fake 'bucket is public' event ends with 'not needed', because the service checks the real
> bucket first. Our security review also found and fixed two real weaknesses, a cross-site
> request forgery path and alert-link injection, and it removed every known vulnerable
> dependency."

**Optional:** show `docs/threat-model.md` (table T1–T11) for 10 seconds.

---

## Scene 9: Results (≈ 1.5 min)

**Screen:** the figures in `experiments/figures/`, one each, about 15 s per figure.

| Figure | Say |
|---|---|
| `fig_p12_detection_latency.png` | "74 real misconfigurations: median 4.8 s, p95 12 s." |
| `fig_p12_h1_comparison.png` | "Hourly scanning: about 30 minutes on average. Event-driven: seconds." |
| `fig_detection_quality.png` | "All 143 real lab events were classified correctly, with no false positives or false negatives for the rules tested." |
| `fig_experiment5_context_pairs.png` | "The same public grant scores 10 points higher on a production bucket than on a development bucket; the static model can't tell them apart." |
| `fig_p12_remediation_steps.png` | "Event to verified fix: median 11.5 s, 10 out of 10 verified." |
| `fig_p10_throughput_latency.png` | "Bursts of up to 10,000 events were processed; we then hardened capacity with automatic replay and alerting." |

Close the results with the cost: "USD 0.92 before credits for 53 days of operation."

---

## Scene 10: Wrap-up (≈ 1 min)

**Say:**
> "In summary, the platform detects risky IAM changes in seconds and explains how serious
> each one is in its context. It alerts the team, and it can fix selected cases safely, with
> approval, allowlists, and permissions limited by IAM conditions. It's a research prototype
> for one lab project, with ten rules. It doesn't replace Security Command Center. But it
> shows that context-aware, event-driven IAM monitoring is fast, explainable and almost free
> to run."

---

## After recording (do not skip)

1. Delete the test bucket:

   ```powershell
   gcloud storage rm --recursive gs://$b
   ```

2. Variant A only: switch execution **off** again (`remediation_enabled = false`,
   `dry_run = true`), then plan and apply. Check it:

   ```powershell
   gcloud run services describe secmon-remediation --region us-central1 --format "value(spec.template.spec.containers[0].env)"
   ```

3. Variant A only: close the two local windows and, if you keep using the app, restart it
   without `-RemediationExecute`.
4. Confirm no test resources are left:

   ```powershell
   .\scripts\destroy_lab.ps1 -ProjectId mcs-capstone-511004 -TestResourcesOnly
   ```

   **Expect:** "none".

## If something goes wrong while recording

| Problem | What to do |
|---|---|
| The finding takes longer than 30 s | Pause the recording. Audit-log delivery is Google-managed: the maximum in our tests was 22 s. Resume when it appears. |
| No e-mail | Show the alert record in the finding instead. Check the spam folder. |
| Status `BLOCKED` although you expected `VERIFIED` | Execution is still off. Use the Variant B narration. |
| No network / GCP problem | `.\scripts\start_local.ps1 -Data demo` (offline synthetic data, clearly labelled) for Scenes 3–4 and 7; show the measured figures for the rest. |

---

## Short version: 2-minute video

One live mistake, made in the Google Cloud console, then shown on the dashboard, in the mailbox
and fixed. About 250 words of narration. Execution must be switched on (Variant A).

### Before recording

1. In the console, go to **Cloud Storage → Buckets → Create** and make an empty bucket:
   - **Name:** must start with `secmon-remtest-`, e.g. `secmon-remtest-video-202612021500`. Use
     a new name for every take: repeat alerts for the same finding are held back for 6 hours.
     A bucket with any other name is detected and alerted, but never offered a fix.
   - **Region:** `us-central1`; **Access control:** Uniform.
   - **Public access prevention:** unticked.
   - **Label:** `secmon-remediation` = `allowed`.
2. Open three browser tabs: the bucket's **Permissions** page, http://localhost:3000/findings
   and the alert mailbox.
3. On the Findings page, hide synthetic data.

Creating the bucket produces no finding or e-mail: a private bucket is not a risk. The alert
starts only when the bucket is made public in the script below.

### Script

| Time | Show and do | Say |
|---|---|---|
| 0:00–0:15 | Dashboard home page | "In Google Cloud, one wrong permission can expose private data to the whole internet. Our system detects these mistakes within seconds, scores the risk, and alerts the security team." |
| 0:15–0:45 | **Console → bucket → Permissions → Grant access:** `allUsers`, role **Storage Object Viewer**, **Save**, confirm | "This is the Google Cloud console. I'll play an administrator who makes a mistake. This is an empty test bucket. I grant access to 'allUsers', which means anyone on the internet, and save. Google records this change in its audit log, and our system picks it up automatically." |
| 0:45–1:15 | **Findings:** refresh, open the new STORAGE-001 finding; point at the score and **Why this score?** | "Here is our dashboard, and the new finding has already appeared. In our tests, detection typically took about five seconds. The severity is High, and the system explains the score: who received access, how exposed the resource is, and how sensitive it is." |
| 1:15–1:30 | **Mailbox:** open the **[SecMon HIGH]** e-mail | "At the same time, the security team receives this e-mail, with the risk score, the bucket, the reasons and a link to the finding." |
| 1:30–1:50 | **Finding → Remediation:** **Approve and execute**, wait for **VERIFIED**; refresh the console's Permissions page | "The system has also prepared a fix, but it changes nothing without an administrator's approval. I approve it. The status is now Verified, and in the console, the public access is gone." |
| 1:50–2:00 | Finding with status **RESOLVED** | "One mistake: detected, explained, alerted and fixed. That is how our system helps protect Google Cloud. Thank you." |

**Tips:** pause the recording while waiting (the first change after an idle period can take
about 20 seconds); if the e-mail is missing, check the spam folder or show the alert record on
the finding page; rehearse once with a different bucket name. After recording, follow
"After recording" above.
