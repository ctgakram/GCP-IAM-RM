# Phase 11: security hardening (2026-11-29)

Status: **OBSERVED** (lab deployment and local checks). Threat model: `docs/threat-model.md`.

## Findings of the review and fixes

| Finding | Severity (own judgement) | Fix | Check |
|---|---|---|---|
| Dashboard proxy forwarded any POST as JSON: a cross-site `text/plain` form riding on the IAP cookie could change finding status or approve a remediation (CSRF) | high | `frontend/lib/proxy-guard.ts`: POST only with `Content-Type: application/json`, `Origin` = host, `Sec-Fetch-Site: same-origin` when sent | 24 frontend tests; local production build: cross-site `text/plain` → 415, cross-site JSON → 403, same-origin JSON forwarded (API answered 404 for a non-existent finding) |
| Proxy ID pattern accepted `.` / `..` segments (`findings/../status` → `/api/status`) | low | IDs may not start with a dot | `%2E%2E` → 404 |
| Event fields unescaped in Slack mrkdwn (`<https://evil|Open in dashboard>`, `<!channel>`) | medium | `slack_escape` in `alerting/providers.py` | `test_hostile_content_cannot_inject_into_alerts` fails without the fix (3 of 8 payloads), passes with it |
| No request limits on the API | medium | per-user limits (`api/ratelimit.py`) | `test_read_rate_limit_per_user`, `test_write_rate_limit_is_separate_and_smaller` |
| Missing CSP / HSTS / frame protection | low | API and dashboard headers | `test_api_security_headers`; dashboard response headers checked |
| `npm audit`: 5 advisories (3 critical, 1 high, 1 moderate) in next 15.5.27, vitest 3, postcss 8.4.31 | high (next) | next 15.5.29, vitest 4.1.12, postcss override ≥ 8.5.29 | `npm audit`: 0; build and tests pass |
| `pip-audit` (runtime + dev requirements) | – | – | no known vulnerabilities |
| Secret scan of the full git history | – | – | no credentials found |
| Live project IAM vs Terraform | – | – | platform identities as documented; broad non-platform roles listed in the threat model §4 |

## Capacity hardening (D83), deployed

`terraform apply`: 6 added, 4 changed, 0 destroyed. Verified on the live resources:

- analyzer `maxScale = 10`; `REMEDIATION_ENABLED=false`, `DRY_RUN=true` (unchanged);
- `security-events-analyzer`: backoff 10 s–600 s, 5 delivery attempts;
- `secmon-dead-letter-replay` (every 30 min) → `POST /dead-letters/replay`: HTTP 200 with an
  empty queue;
- alert policy "SecMon: messages dead-lettered" enabled with one e-mail channel.

End-to-end test with one malformed synthetic message (`event_id = syn-p11-dlq-test`):

| Step | Time (UTC) | Observed |
|---|---|---|
| published to `security-events` | 15:44:34 | – |
| dead-lettered | ≤ 15:46:38 | in `security-events-dead-letter-inspect`, `CloudPubSubDeadLetterSourceDeliveryCount = 5` |
| replay job run | 15:46:58 | analyzer: "dead letter is not a valid event; kept", pass `{'kept_invalid': 1}` (not replayed, pass terminated) |
| Cloud Monitoring | point 15:47:00 | `dead_letter_message_count = 1` for `security-events-analyzer` |
| cleanup | 15:52 | test message acknowledged; inspection subscription empty |

Delivery of the alert e-mail is confirmed by the operator's mailbox (not readable from here).
Not measured: throughput at 10,000 events with 10 instances (threat model T10).

## Tests

Backend: 349 passed, 7 skipped (emulator); security suite 51, replay 10. Frontend: 24.
