"""Experiment 7 - controlled remediation, end to end in the lab (brief sections 33 and 55).

One run:
  1. create a remediation test bucket  secmon-remtest-<project>-<UTC time>
     (label secmon-remediation=allowed; uniform bucket-level access)
  2. make it public: allUsers -> roles/storage.objectViewer          (the misconfiguration)
  3. wait for the policy engine's proposal and dry run              -> AWAITING_APPROVAL
  4. approve through the dashboard API (POST /api/remediations/{id}/approve)
  5. wait for the outcome:
       dry-run mode  (REMEDIATION_ENABLED=false or DRY_RUN=true) -> BLOCKED, bucket unchanged
       execute mode  (REMEDIATION_ENABLED=true and DRY_RUN=false) -> VERIFIED, finding
                     REMEDIATED, then RESOLVED by the audit-log event of the fix
  6. clean up: remove the public binding if still present, delete the bucket
  7. write experiments/results/<date>-phase9-remediation/<mode>-<time>.json

Every timestamp comes from the system's own records (Firestore remediation record and
finding); nothing is estimated.

Prerequisites: gcloud ADC for a project owner; the local API running against the lab
(.\\scripts\\start_local.ps1, AUTH_MODE=local, API_DATA_SOURCE=gcp) at --api.

Usage:
  python scripts/experiment_remediation.py --project mcs-capstone-511004 --expect dry-run
  python scripts/experiment_remediation.py --project mcs-capstone-511004 --expect execute
"""

import argparse
import json
import sys
import time
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

from google.cloud import firestore, storage

LABEL = {"secmon-remediation": "allowed", "app": "gcp-security-monitor", "purpose": "experiment-7"}
ROLE, MEMBER = "roles/storage.objectViewer", "allUsers"
TERMINAL = {"VERIFIED", "BLOCKED", "FAILED", "NOT_NEEDED", "REJECTED"}


def now() -> datetime:
    return datetime.now(UTC)


def log(msg: str) -> None:
    print(f"[{now():%H:%M:%S}] {msg}", flush=True)


def wait(what: str, check, timeout: float, interval: float = 2.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = check()
        if value:
            return value
        time.sleep(interval)
    raise TimeoutError(f"timed out after {timeout:.0f}s waiting for {what}")


def api_post(base: str, path: str, body: dict) -> dict:
    if not base.startswith(("http://127.0.0.1", "http://localhost", "https://")):
        raise ValueError(f"unexpected API URL {base!r}")
    req = urllib.request.Request(  # scheme checked above
        f"{base}{path}", data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=60) as res:
        return json.loads(res.read())


def secs(a, b):
    return round((b - a).total_seconds(), 2) if a and b else None


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--project", required=True)
    p.add_argument("--region", default="us-central1")
    p.add_argument("--api", default="http://127.0.0.1:8000")
    p.add_argument("--expect", choices=["dry-run", "execute"], required=True,
                   help="the mode the lab is configured for (checked against the outcome)")
    p.add_argument("--timeout", type=float, default=300)
    p.add_argument("--keep-bucket", action="store_true")
    p.add_argument("--bucket", help="reuse this secmon-remtest-* bucket (created if missing); "
                                    "repeated runs then reopen one finding instead of new ones")
    p.add_argument("--out-dir", default=f"{now():%Y-%m-%d}-phase9-remediation")
    args = p.parse_args()

    gcs = storage.Client(project=args.project)
    db = firestore.Client(project=args.project)
    name = args.bucket or f"secmon-remtest-{args.project.split('-')[-1]}-{now():%Y%m%d%H%M%S}"
    if not name.startswith("secmon-remtest-"):
        raise SystemExit("--bucket must start with secmon-remtest- (the remediation allowlist)")
    resource = f"projects/_/buckets/{name}"
    result: dict = {"experiment": "7-controlled-remediation", "expect": args.expect,
                    "bucket": name, "project": args.project}

    bucket = gcs.lookup_bucket(name)
    if bucket is None:
        log(f"creating {name}")
        bucket = gcs.bucket(name)
        bucket.labels = LABEL
        bucket.iam_configuration.uniform_bucket_level_access_enabled = True
        bucket = gcs.create_bucket(bucket, location=args.region)
    started = now()
    try:
        policy = bucket.get_iam_policy(requested_policy_version=3)
        policy.bindings.append({"role": ROLE, "members": {MEMBER}})
        bucket.set_iam_policy(policy)
        result["misconfigured_at"] = now().isoformat()
        log(f"made public: {MEMBER} -> {ROLE}")

        def record():
            q = db.collection("remediations").where(
                filter=firestore.FieldFilter("resource", "==", resource))
            docs = [x for d in q.stream() if (x := d.to_dict())["requested_at"] >= started]
            return max(docs, key=lambda d: d["requested_at"]) if docs else None

        r = wait("dry run (AWAITING_APPROVAL)",
                 lambda: (x := record()) and x["status"] in {"AWAITING_APPROVAL"} | TERMINAL and x,
                 args.timeout)
        rid = r["remediation_id"]
        log(f"{rid}: {r['status']}")
        if r["status"] != "AWAITING_APPROVAL":
            raise RuntimeError(f"dry run ended as {r['status']}: {r.get('error')}")

        api_post(args.api, f"/api/remediations/{rid}/approve",
                 {"note": f"Experiment 7 ({args.expect})"})
        log("approved through the API")
        r = wait("outcome", lambda: (x := record()) and x["status"] in TERMINAL and x, args.timeout)
        log(f"{rid}: {r['status']} {r.get('error') or ''}")

        finding_ref = db.collection("findings").document(r["finding_id"])
        finding = finding_ref.get().to_dict()
        if r["status"] == "VERIFIED":
            finding = wait("finding RESOLVED by the audit-log event of the fix",
                           lambda: (f := finding_ref.get().to_dict())["status"] == "RESOLVED" and f,
                           args.timeout, interval=3)
            log("finding RESOLVED")

        live = bucket.get_iam_policy(requested_policy_version=3)
        public_after = any(MEMBER in b.get("members", ()) for b in live.bindings)
        t = {k: r.get(k) for k in ("event_time", "requested_at", "dry_run_at", "approved_at",
                                   "executed_at", "verified_at")}
        resolved_at = finding.get("resolved_at")
        result.update({
            "remediation_id": rid,
            "finding_id": r["finding_id"],
            "status": r["status"],
            "mode": r["mode"],
            "error": r.get("error"),
            "approved_by": r.get("approved_by"),
            "policy_checks": [{k: c[k] for k in ("check", "passed")} for c in r["policy_checks"]],
            "original_state": r.get("original_state"),
            "intended_state": r.get("intended_state"),
            "resulting_state": r.get("resulting_state"),
            "bucket_public_after_outcome": public_after,
            "finding_status": finding["status"],
            "timestamps": {k: (v.isoformat() if v else None) for k, v in {
                "event_time": r.get("event_time"),
                "proposed (detected)": r.get("requested_at"),
                "dry_run_at": r.get("dry_run_at"),
                "approved_at": r.get("approved_at"),
                "executed_at": r.get("executed_at"),
                "verified_at": r.get("verified_at"),
                "finding_resolved_at": finding.get("resolved_at"),
            }.items()},
            "latency_seconds": {
                "detection (event -> proposal)": secs(t["event_time"], t["requested_at"]),
                "dry run (proposal -> dry run)": secs(t["requested_at"], t["dry_run_at"]),
                "remediation (approval -> executed)": secs(t["approved_at"], t["executed_at"]),
                "verification (executed -> verified)": secs(t["executed_at"], t["verified_at"]),
                "event -> verified secure state": secs(t["event_time"], t["verified_at"]),
                "verified -> finding RESOLVED": secs(t["verified_at"], resolved_at),
            },
            "audit_trail": [{"at": h["at"].isoformat(), "step": h["step"], "by": h["by"],
                             "detail": h["detail"]} for h in r["history"]],
        })
        expected = "VERIFIED" if args.expect == "execute" else "BLOCKED"
        result["passed"] = r["status"] == expected and public_after == (args.expect == "dry-run")
    finally:
        policy = bucket.get_iam_policy(requested_policy_version=3)
        if any(MEMBER in b.get("members", ()) for b in policy.bindings):
            for b in policy.bindings:
                b["members"] = {m for m in b.get("members", ()) if m != MEMBER}
            policy.bindings = [b for b in policy.bindings if b["members"]]
            bucket.set_iam_policy(policy)
            log("cleanup: public binding removed")
        if not args.keep_bucket:
            bucket.delete(force=True)
            log(f"cleanup: bucket {name} deleted")

    out_dir = Path(__file__).resolve().parent.parent / "experiments" / "results" / args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f"{args.expect}-{now():%H%M%S}.json"
    out.write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
    log(f"{'PASS' if result.get('passed') else 'FAIL'} -> {out}")
    print(json.dumps(result["latency_seconds"], indent=2))
    return 0 if result.get("passed") else 1


if __name__ == "__main__":
    sys.exit(main())
