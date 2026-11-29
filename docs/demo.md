# End-to-end demonstration (brief section 55)

This runbook is for the viva. It shows the whole chain on a real resource in the lab project:

```
1 risky change → 2 audit log → 3 ingestion → 4 rule → 5 context → 6 score → 7 dashboard
→ 8 e-mail alert → 9 remediation proposal → 10 dry run + approval + execution
→ 11 verification → 12 finding RESOLVED
```

The same flow ran 10 times in Experiment 7, and every run was VERIFIED:

| Interval | Median | Max |
|---|---|---|
| Event → proposal | 6.3 s | 21.5 s |
| Event → verified secure state | 11.5 s | 46.2 s |

Source: `experiments/results/2026-11-28-phase12-experiments/`. The demo takes about
5 minutes, including explanations.

**Safety:**

- Only a bucket named `secmon-remtest-*` with the label `secmon-remediation=allowed` can be
  changed, and only by removing its public member. An IAM condition enforces this.
- Approval by an admin is always required.
- Execution is switched on only for the demo and off again straight afterwards.

## The day before

1. Sign in:

   ```powershell
   gcloud auth login
   gcloud auth application-default login
   ```

2. Switch execution **on** in `terraform/environments/lab/terraform.tfvars`, then plan and
   apply. Check that the plan changes only the `REMEDIATION_ENABLED` / `DRY_RUN` environment
   of the services:

   ```hcl
   feature_flags = { remediation_enabled = true, dry_run = false, ... }
   ```

   ```powershell
   terraform -chdir=terraform/environments/lab plan -out=demo.tfplan
   terraform -chdir=terraform/environments/lab apply demo.tfplan
   ```

3. Rehearse once with the scripted run. It creates its own bucket, approves through the API
   and deletes the bucket afterwards. Expect `VERIFIED`.

   ```powershell
   .\scripts\start_local.ps1                     # API + dashboard against the lab data
   backend\.venv\Scripts\python.exe scripts\experiment_remediation.py --project mcs-capstone-511004 --expect execute
   ```

4. Check that the alert e-mail of the rehearsal arrived.

   The cooldown suppresses a repeat alert for the **same finding** for 6 hours. Each run uses a
   new bucket and therefore a new finding, so the live demo still gets its own e-mail.

## Live demo

Open two windows: the dashboard at http://localhost:3000 (started by `start_local.ps1`) and a
PowerShell terminal. Set a bucket name once:

```powershell
$b = "secmon-remtest-mcs-capstone-511004-demo-$(Get-Date -Format yyyyMMddHHmm)"
```

| Step | Do / say | Where to show it |
|---|---|---|
| 0 | Create a test bucket (empty, labelled as remediable test resource):<br>`gcloud storage buckets create gs://$b --location us-central1 --uniform-bucket-level-access`<br>`gcloud storage buckets update gs://$b --update-labels secmon-remediation=allowed,app=gcp-security-monitor,purpose=demo` | terminal |
| 1 | **Risky change**: make it public<br>`gcloud storage buckets add-iam-policy-binding gs://$b --member allUsers --role roles/storage.objectViewer` | terminal |
| 2 | GCP records the change (Admin Activity audit log `storage.setIamPermissions`) | optional: Logs Explorer |
| 3–6 | Ingestion → Pub/Sub → analyzer. Rule STORAGE-001 matches, context is looked up live (labels, public access prevention, IAM policy), and the score is calculated | dashboard **Findings**: new HIGH finding within ~5–20 s |
| 6 | Open the finding: score, severity, baseline comparison, component breakdown and explanation, evidence, recommended action | **Finding details** |
| 7 | Dashboard updates: summary, risky resources, event timeline | **Dashboard**, **Resources**, **Events** |
| 8 | E-mail alert "[SecMon HIGH] …" | mailbox |
| 9 | Remediation proposal, dry run already done: original and intended policy shown, status `AWAITING_APPROVAL` | finding page → remediation, or **Remediations** |
| 10 | Click **Approve** (admin). Execution: the public member is removed | **Remediations**: `EXECUTING` → `VERIFIED` |
| 11 | Verification: the service re-read the policy; show it yourself too:<br>`gcloud storage buckets get-iam-policy gs://$b` (no `allUsers`) | terminal |
| 12 | Finding `REMEDIATED`, then `RESOLVED` by the audit-log event of the fix | finding status history |

Points worth saying while waiting:

- Event-driven detection takes seconds; an hourly scan takes 30 minutes on average (H1).
- Context drives the score: the same grant on a production bucket scores higher than on a
  development one (Exp. 5).
- The remediation message carries only an ID, and the service re-checks the policy and the
  approver before it acts (threat model T5).

## Afterwards (do not skip)

1. Delete the demo bucket:

   ```powershell
   gcloud storage rm --recursive gs://$b
   ```

2. Switch execution **off** again (`remediation_enabled = false`, `dry_run = true`), then plan
   and apply.
3. Check that all services report it, for example the analyzer:

   ```powershell
   gcloud run services describe secmon-analyzer --region us-central1 --format "value(spec.template.spec.containers[0].env)"
   ```

## Fallbacks

| Problem | Fallback |
|---|---|
| No network / GCP unavailable | `.\scripts\start_local.ps1 -Data demo`: built-in synthetic dataset (3 critical, 5 high, 8 medium findings, remediation records); approval works in memory |
| Finding slow to appear (audit-log delivery is Google-managed) | Keep talking through the architecture; the p95 in Exp. 1–5 was 12 s, the maximum 22 s |
| E-mail late | Show the alert in the dashboard finding history; alert latency median 5.6 s, max 22.9 s |
| Approval shows `BLOCKED` | Execution is still off; explain the switch (this is the safe default) and show the dry-run output |
| Anything else | The recorded figures in `experiments/figures/` (detection latency, remediation steps) |
