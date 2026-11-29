# Threat model of the monitoring platform (brief section 42, Phase 11)

This document models threats against the **security monitor itself**: a monitor that can be
fooled, silenced or misused is worse than none, because people trust it. It follows the
brief's chain (threat actor → fake event → ingestion → analyzer → risk engine →
remediation), uses STRIDE to classify threats, and names for each threat the controls in
the code and infrastructure and the test that checks them. State: 2026-11-29, lab project
`mcs-capstone-511004`.

## 1. System and trust boundaries

```
            (B1)                     (B2)                         (B3)
Cloud Audit Logs ──Eventarc──▶ ingestion ──Pub/Sub──▶ analyzer ──▶ Firestore / BigQuery
 (Google-signed)  OIDC:        (internal   topic:      (internal      findings, events,
                  secmon-      ingress)    security-   ingress)       history
                  eventarc                 events      OIDC: secmon-push │
                                              │                        │ proposal (ID only)
                                         dead letter ◀── 5 attempts    ▼
                                              │                  remediation-requests
                         scheduled replay ◀───┘                        │ OIDC: secmon-push
                         (analyzer, ≤ 3×)                              ▼
                                                               remediation service ──▶ bucket IAM
 browser ──IAP (Google login)──▶ dashboard ──ID token + IAP JWT──▶ API ──▶ Firestore / BigQuery
   (B4)                          (Next.js)       (B5)              │ approval (admin)
                                                                   └──▶ remediation-requests
 alerts ──▶ e-mail (SMTP, Secret Manager) / Slack webhook (B6)
```

| Boundary | Who is on the other side | What the platform relies on |
|---|---|---|
| B1 audit logs → ingestion | Google (Cloud Audit Logs, Eventarc) | Eventarc delivery with the `secmon-eventarc` identity; only it may invoke ingestion |
| B2 ingestion → analyzer | anyone who can publish to `security-events` | topic IAM; analyzer validates every message |
| B3 analyzer → remediation | anyone who can publish to `remediation-requests` | message carries only a record ID; engine re-derives everything |
| B4 browser → dashboard | any Internet user | IAP (Google sign-in + `roles/iap.httpsResourceAccessor`) |
| B5 dashboard → API | dashboard service | Cloud Run IAM (only `secmon-dashboard`), IAP JWT verified by the API, `access.yaml` roles |
| B6 platform → alert channels | e-mail / Slack readers | content built from findings; untrusted fields escaped |

**Assets**: integrity of findings and scores (what operators act on); availability of
detection (alerts must arrive); the remediation capability (the only write permission:
bucket IAM on `secmon-remtest-*`); confidentiality of findings (they describe weaknesses);
alert channel secrets.

**Threat actors**: (A1) an Internet attacker without credentials; (A2) a project member or a
compromised workload with some project IAM (the most realistic attacker of a monitor: they
want their own change to go unnoticed); (A3) a compromised dashboard user (viewer or
admin); (A4) a compromised dependency (supply chain). Google itself is trusted.

## 2. Threats, controls and verification

Status column: **mitigated** = control in place and tested; **partial** = residual risk
stated; tests are in `backend/tests/security/test_security.py` unless named otherwise.

| ID | Threat (STRIDE) | Attack path | Controls | Verification | Status |
|---|---|---|---|---|---|
| T1 | **Event spoofing** (S, T) | A2 publishes a fabricated event to `security-events`, or calls ingestion/analyzer directly | Only `secmon-ingestion` (and, for replay, `secmon-analyzer`) hold `pubsub.publisher` on the topic; ingestion and analyzer have internal ingress and IAM invokers (`secmon-eventarc`, `secmon-push`, `secmon-scheduler`); a fake event can at most create a false finding: remediation reads the **live** resource and ends `NOT_NEEDED` if the claimed exposure is not real; hourly Cloud Asset Inventory scan re-derives findings from real state | `test_spoofed_public_bucket_event_changes_nothing`, `test_spoofed_event_for_a_non_allowlisted_bucket_proposes_nothing`; live topic IAM checked 2026-11-29 (only `secmon-ingestion`) | partial: project-wide roles that include `pubsub.topics.publish` (Owner; Editor on the default compute SA; legacy Cloud Build role) could still publish. No platform component uses them; removing them is a project decision (see §4) |
| T2 | **Unauthorized dashboard/API access** (S, E) | A1 opens the dashboard or API URL; forges or replays a token; sets IAP's unsigned identity headers; cross-site request from another page (CSRF) | IAP on the dashboard; API invoker only `secmon-dashboard`; API verifies the IAP JWT signature, issuer and audience and ignores unsigned headers; unlisted users 403; viewer read-only; `AUTH_MODE=local` refused on Cloud Run; dashboard proxy forwards only allowlisted paths and only same-origin JSON POSTs (Phase 11); CORS without credentials | `test_state_changes_need_an_authenticated_admin`, `test_identity_headers_other_than_the_verified_jwt_are_ignored`, `test_access_list_lookup_is_case_insensitive_but_exact`, `test_local_auth_mode_cannot_run_on_cloud_run`, `test_cors_…`; `frontend/lib/proxy-guard.test.ts` (CSRF, path traversal) | mitigated |
| T3 | **Credential compromise** (S, E) | A2/A3 steals a user session, a service-account credential or an alert secret | No service-account keys exist or are created (all identities are attached to Cloud Run / Scheduler / Eventarc); SMTP password and Slack webhook only in Secret Manager, never logged (`common/logging.py` redaction); per-user API rate limits (240 reads, 30 changes per minute and instance, Phase 11) bound what one stolen session can do; every state change is attributed (`status_history`, remediation audit trail, BigQuery history) | `test_read_rate_limit_per_user`, `test_write_rate_limit_is_separate_and_smaller`; `tests/unit/test_logging.py` (redaction); secret scan of the full git history (§3) | partial: a stolen **admin** session can approve proposals within its rate limit; approval still only acts on allowlisted, labelled test buckets and only when execution is switched on |
| T4 | **Malicious / remapped event content** (T, I) | Attacker-controlled strings in principal, resource or request fields (HTML, Slack markup, CR/LF, path traversal, SQL, JNDI); malformed or oversized messages | Strict schema (`NormalizedSecurityEvent`, enums) before processing; malformed → 400 → dead letter, never replayed automatically; ingestion body limit 2 MB; content is stored as data (Firestore document IDs are hashes, BigQuery queries are parameterised, no dynamic SQL from event data); React escapes all output (no `dangerouslySetInnerHTML`); dashboard CSP (no third-party scripts, `frame-ancestors 'none'`); JSON logs keep CR/LF inside one entry; rules match on parsed fields, not on free text | `test_invalid_event_payloads_are_rejected_not_processed`, `test_hostile_field_content_is_stored_as_data`, `test_hostile_content_cannot_forge_log_lines`; `test_analyzer_api.py`, `test_ingestion_api.py` | mitigated |
| T5 | **Unauthorized remediation** (E, T) | A2 publishes a crafted remediation request; A3 (viewer) approves; an event names an arbitrary resource or action | Chain of brief section 43: event → rule → finding → threshold → policy (`remediation.yaml`) → allowlist (`secmon-remtest-*` + label) → admin approval → action (one predefined action) → verification; the request message carries only a record ID, extra fields are ignored; policy and approver re-checked at execution; execution off by default (`REMEDIATION_ENABLED=false`, `DRY_RUN=true`); IAM condition limits `setIamPolicy` to the test-bucket prefix; synthetic findings never remediated | `test_remediation_request_cannot_choose_the_action`, `test_execution_needs_admin_approval_and_enabled_flags`, `test_spoofed_synthetic_flag_cannot_be_used_to_remediate`, `test_default_settings_never_execute`; `test_remediation.py` (policy, re-checks, concurrent change) | mitigated |
| T6 | **Excessive application privileges** (E) | A compromised service is used to change or read more than it needs | One identity per function (ingestion, analyzer, API, remediation, deployer, Eventarc, push, scheduler, dashboard), every role justified in `docs/iam.md`; analyzer read-only (custom role without object access); only the remediation identity can write, and only bucket IAM of test buckets; no project Owner/Editor for any platform identity; live project policy matches Terraform (checked 2026-11-29) | live `get-iam-policy` review (§3); Terraform is the only source of grants | partial: the analyzer holds `roles/iam.securityReviewer` (read-only, but broader than needed; custom role still open); see T1 for non-platform roles |
| T7 | **Data leakage** (I) | Findings, identities or secrets exposed through the API, logs, alerts or the repository | API behind IAP + roles; `Cache-Control: no-store`, `Referrer-Policy: no-referrer`; logs redact secret-like keys; alerts contain only finding summaries and a dashboard link; `.gitignore` excludes tfvars, tfstate, plans, keys; demo data synthetic; personal e-mail addresses only in tfvars / `access.yaml` | secret scan (§3); `test_api_security_headers` | partial: `access.yaml` lists the admins' e-mail addresses in the repository (needed for roles); alert e-mails leave Google Cloud by design |
| T8 | **Alert manipulation** (T, R) | Event content crafted to forge links or mentions in alerts, inject mail headers, or flood alerts so that real ones are ignored; suppress alerts by marking real events synthetic | Slack mrkdwn escaped (Phase 11: `<`, `>`, `&`); e-mail is plain text and the subject uses only rule titles; per-finding cooldown and hourly limit with digest; `source=SYNTHETIC` is set by the event producer (ingestion never sets it), so an attacker would need T1 to use it; Cloud Monitoring alert on dead letters is independent of the analyzer (Phase 11) | `test_hostile_content_cannot_inject_into_alerts`; `test_alerting.py` (cooldown, rate limit) | partial: a T1 attacker can still mark *their own fake* events synthetic; real audit-log events always come through ingestion as `AUDIT_LOG` |
| T9 | **Replay / duplicate events** (T) | The same message delivered twice (Pub/Sub at-least-once) or replayed with changed content | Event-ID dedup with Firestore claim/lease before any side effect; a changed copy with the same ID is acknowledged as duplicate; replays from the dead-letter queue keep the event ID; remediation claims make redelivery safe | `test_replayed_event_with_changed_content_is_not_reprocessed`; `test_analyzer_dedup.py`; Phase 10: BigQuery exactly one row per event in every batch | mitigated |
| T10 | **Denial of service / loss of detection** (D) | A burst of events (real or fake) overloads the analyzer so events are dead-lettered and not analysed | Phase 10 measured the limit (29 of 10,000 events dead-lettered at 3 instances); Phase 11 (D83): max 10 instances, retry backoff up to 600 s, scheduled replay of valid dead letters (≤ 3 times), Cloud Monitoring alert on any dead letter; max instances also cap cost | `tests/unit/test_replay.py`; Phase 10 benchmark; alert policy in Terraform | partial: not re-measured at 10,000 events after the change (would repeat Phase 10 cost and load) |
| T11 | **Supply chain** (T) | A vulnerable or malicious dependency in a service image | Minimal dependency set, version ranges, images built by Cloud Build as `secmon-deployer` and pinned by digest; `pip-audit` and `npm audit` (§3) | §3 | partial: audits are run manually per phase, not in CI |

## 3. Phase 11 review results (2026-11-29)

| Check | Result |
|---|---|
| Live project IAM vs Terraform | matches; platform identities hold only the roles in `docs/iam.md`. Non-platform broad roles: Owner (project owner), Editor on the default compute SA (finding IAM-002, kept as a real test case), legacy Cloud Build SA role |
| `security-events` topic IAM | only `secmon-ingestion` (Phase 11 adds `secmon-analyzer` for replay) |
| Secret scan of the whole git history (key, token, webhook, private-key patterns) | no credentials found |
| `pip-audit` on `backend/requirements*.txt` | no known vulnerabilities |
| `npm audit` (frontend) | before: 5 (3 critical, 1 high, 1 moderate) in next 15.5.27 and vitest 3; after upgrading to next 15.5.29, vitest 4.1.12 and overriding postcss ≥ 8.5.29: **0** |
| Dashboard proxy | **found and fixed**: forwarded any POST as JSON (CSRF with a `text/plain` form) and allowed `..` as an ID segment |
| Slack alerts | **found and fixed**: event fields were not escaped (forged links / `<!channel>`) |
| HTTP headers | API: CSP `default-src 'none'`, `X-Frame-Options: DENY`, HSTS added; dashboard: CSP and HSTS added |
| Rate limiting | added to the API (per user) |

## 4. Residual risks and recommendations

1. **Broad non-platform roles** (T1, T6): remove Editor from the default compute service
   account and the legacy Cloud Build service-account role if no workload needs them. Kept
   for now: IAM-002 is a real finding used in the experiments, and the removal is a project
   decision.
2. **Admin session compromise** (T3): admins should use accounts with 2-step verification;
   a second approver for execution would remove the single point of failure.
3. **Alert channel secret**: rotate the SMTP app password periodically
   (`scripts/set_alert_secret.ps1`).
4. **Capacity** (T10): repeat the 10,000-event batch after the change if the extra cost is
   acceptable; until then the improvement is designed, not measured.
5. **CI**: run the tests, `pip-audit` and `npm audit` on every change.
6. **CSP**: replace `'unsafe-inline'` for scripts with per-request nonces (Next.js
   middleware) if the dashboard is used outside the lab.
7. **Analyzer read role** (T6): replace `roles/iam.securityReviewer` with a custom role
   holding only the `get` / `list` permissions the analyzer uses.
