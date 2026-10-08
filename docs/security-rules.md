# Security rules

Ten rules, implemented in `backend/rules/`. Their parameters are data, not code:

| File | Contents |
|---|---|
| `backend/config/security_rules.yaml` | role sets, ports, approved key holders |
| `backend/config/identities.yaml` | who counts as internal |
| `backend/config/asset_classification.yaml` | environment and sensitivity |
| `backend/config/framework_mappings.yaml` | names, static severity, control mappings, remediation guidance |

Rules only decide whether a misconfiguration exists and record the evidence. Scores come from
the risk engine (Phase 5). The static severity below is the **baseline** model used in the
research comparison.

## Rules

| ID | Detects | Static severity | Inputs |
|---|---|---|---|
| IAM-001 | `roles/owner` granted to anyone | HIGH | IAM policy delta / snapshot |
| IAM-002 | `roles/editor` granted to anyone | HIGH | IAM policy delta / snapshot |
| IAM-003 | Service-wide admin role (`roles.broad_scope`) granted to a user/group/domain on a whole project/folder/org | MEDIUM | delta + resource scope |
| IAM-004 | Privileged role (`roles.privileged` or any `*.admin`/`*Admin`) granted to an **external** principal | HIGH | delta + identity classification |
| IAM-005 | Privileged/admin role (not Owner/Editor) granted to a **service account** on a whole project/folder/org | HIGH | delta + scope |
| SA-001 | User-managed key older than `SERVICE_ACCOUNT_KEY_MAX_AGE_DAYS` (default 90) | MEDIUM | key `valid_after_time` (inventory or synthetic) |
| SA-002 | User-managed key created for a service account not in `expected_key_service_accounts` | MEDIUM | `CreateServiceAccountKey` / `UploadServiceAccountKey` |
| STORAGE-001 | Bucket grants access to `allUsers` / `allAuthenticatedUsers`, **unless public access prevention is enforced** | HIGH | delta, or live bucket state after `storage.buckets.update` |
| STORAGE-002 | Bucket classified `high`/`critical` (or sensitive data) grants access to a public or external principal | CRITICAL | delta + classification + identity |
| NET-001 | Firewall rule allows INGRESS from `0.0.0.0/0` or `::/0` to a forbidden port (22, 3389, common DB ports) or to all ports | HIGH | firewall definition (event or snapshot) |

### Design choices

- **Division of labour.** IAM-001/002 cover the basic roles. IAM-003 covers humans with broad
  admin roles, and IAM-005 covers service accounts. IAM-004 deliberately overlaps with them,
  because *who* receives access (external) and *what* they receive (privileged) are separate
  risks. Their combination is the compound case in Experiment 6.
- **Removals are not violations.** Only `ADD` deltas are evaluated.
- **Effective exposure.** A public principal on a bucket with public access prevention
  enforced is not reported, because it has no effect. If public access prevention is unknown
  (no live lookup, e.g. synthetic events), the evidence says `unknown`.
- **System-managed keys** (`key_type = SYSTEM_MANAGED`) are ignored by SA-001, because Google
  rotates them itself.
- **Full policies.** When a log carries only the full requested policy, or a snapshot is
  evaluated, every binding is checked and the evidence carries
  `inferred_from_full_policy: true`.
- **Bucket convenience members** (`projectOwner:`, `projectEditor:`, `projectViewer:`) are
  internal.
- **Isolation.** A rule that raises an error is logged (`rule evaluation failed`, with the rule
  ID) and skipped. The other rules still run.

## Framework mappings

Rules are **mapped to** these controls. That isn't a claim of compliance. Control IDs come only
from the sources listed in `framework_mappings.yaml`: Google's published Security Command Center
mapping for the equivalent detector, and the NIST CSF 2.0 text (CSWP 29, 26 Feb 2024). Where
Google lists no CIS control, none is claimed.

| ID | CIS GCP Foundation 3.0 | NIST SP 800-53 | NIST CSF 2.0 | Equivalent SCC detector |
|---|---|---|---|---|
| IAM-001 | none | AC-6 (Rev. 4) | PR.AA-05 | PRIMITIVE_ROLES_USED |
| IAM-002 | none | AC-6 (Rev. 4) | PR.AA-05 | PRIMITIVE_ROLES_USED |
| IAM-003 | none | none | PR.AA-05 | – |
| IAM-004 | 1.1 | AC-3 (Rev. 4) | PR.AA-01, PR.AA-05 | NON_ORG_IAM_MEMBER |
| IAM-005 | 1.5 | AC-6 (Rev. 5) | PR.AA-05 | ADMIN_SERVICE_ACCOUNT |
| SA-001 | 1.7 | – | PR.AA-01 | SERVICE_ACCOUNT_KEY_NOT_ROTATED |
| SA-002 | 1.4 | – | PR.AA-01 | USER_MANAGED_SERVICE_ACCOUNT_KEY |
| STORAGE-001 | 5.1 | AC-3 (Rev. 5) | PR.DS-01 | PUBLIC_BUCKET_ACL |
| STORAGE-002 | 5.1 | AC-3 (Rev. 5) | PR.DS-01, PR.AA-05 | PUBLIC_BUCKET_ACL |
| NET-001 | 3.6, 3.7 | SC-7 (Rev. 5) | PR.IR-01 | OPEN_SSH_PORT / OPEN_RDP_PORT |

**How the CIS IDs were verified:** each detector's own section of Google's page was parsed,
bounded by the next detector's heading. A first, unbounded attempt had wrongly picked up a
neighbouring detector's CIS IDs for PRIMITIVE_ROLES_USED, which actually has none.

## Context and identities

- **Internal identities:** `akram.haider@brac.net`, `eshkul.next@gmail.com`, this project's
  own service accounts, and Google service agents acting for the project. Everything else is
  external. This includes the lab owner account `akramul.net@gmail.com`, so its Owner role is
  reported as IAM-001 + IAM-004. Change `identities.yaml` if that's not intended.
- **Environment:** `production` by default (team decision). `development` exists only for
  synthetic experiments (name pattern `*-dev-*`).
- **Precedence:** live resource labels, then the first matching classification rule, then the
  defaults.

## Detection sources

| Source | Covers | Latency |
|---|---|---|
| Cloud Audit Logs → Eventarc (9 triggers) | changes people and tools make through APIs | seconds |
| Cloud Asset Inventory scan (`scripts/scan_current_state.py`) | current state, including provider-created defaults that produce **no** audit-log event, and key age | when the scan runs |

Both feed the same pipeline. Repeated scans of unchanged state are deduplicated.
