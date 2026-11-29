"""Phase 12 - Experiments 1-5 in the lab: repeated real misconfigurations (brief section 33).

Every run makes ONE real misconfiguration on a dedicated test resource, waits until the
platform has recorded it (Firestore finding OPEN/REOPENED), reverts it, and waits until the
finding is RESOLVED. The run record holds the triggering event IDs; server-side latencies are
computed afterwards from BigQuery by scripts/analyze_phase12.py, so the laptop clock is only
used for pacing.

  exp1  Owner on the project  -> test SA  secmon-exp-sa         (IAM-001)
  exp2  Editor on the project -> the same test SA               (IAM-002)
  exp3  allUsers objectViewer on an empty bucket secmon-exp3-*  (STORAGE-001)
  exp4  create a user-managed key on the test SA, delete it     (SA-002); key file deleted
  exp5  two empty buckets labelled environment=development / production (sensitivity=high),
        both made public at once                                (STORAGE-001, context pair)

One resource per experiment is reused across runs, so repeated runs reopen the same finding
and the alert cooldown keeps e-mail to one per finding. A finally-block always reverts.

Prerequisites: gcloud CLI + ADC logged in as a project owner (approved test changes only).

Usage:
  python scripts/experiment_detection.py --project mcs-capstone-511004 exp1 --runs 20
  python scripts/experiment_detection.py --project mcs-capstone-511004 cleanup
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

from google.cloud import firestore, storage

SA_ID = "secmon-exp-sa"
LABELS = {"app": "gcp-security-monitor", "purpose": "phase12-experiment"}
OUT = Path(__file__).resolve().parent.parent / "experiments" / "results"
OPENED = {"OPEN", "REOPENED"}


def now() -> datetime:
    return datetime.now(UTC)


def log(msg: str) -> None:
    print(f"[{now():%H:%M:%S}] {msg}", flush=True)


def gcloud(*args: str, capture: bool = True) -> str:
    exe = shutil.which("gcloud") or os.path.join(
        os.environ.get("LOCALAPPDATA", ""), "Programs", "google-cloud-sdk", "bin", "gcloud.cmd")
    res = subprocess.run([exe, *args, "--quiet"], capture_output=capture, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"gcloud {' '.join(args[:4])} failed: {res.stderr.strip()[-500:]}")
    return res.stdout


def wait(what: str, check, timeout: float, interval: float = 1.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = check()
        if value:
            return value
        time.sleep(interval)
    raise TimeoutError(f"timed out after {timeout:.0f}s waiting for {what}")


class Lab:
    def __init__(self, project: str, region: str, timeout: float):
        self.project, self.region, self.timeout = project, region, timeout
        self.db = firestore.Client(project=project)
        self.gcs = storage.Client(project=project)
        self.sa_email = f"{SA_ID}@{project}.iam.gserviceaccount.com"
        self.member = f"serviceAccount:{self.sa_email}"

    # ---------------------------------------------------------------- findings
    def findings(self, field: str, value: str) -> list[dict]:
        q = self.db.collection("findings").where(filter=firestore.FieldFilter(field, "==", value))
        return [d.to_dict() for d in q.stream()]

    def transition(self, field, value, rule_id, statuses, since, extra=None):
        """Newest status change into `statuses` at/after `since` (event time) for the rule."""
        best = None
        for f in self.findings(field, value):
            if f["rule_id"] != rule_id or f["status"] not in statuses:
                continue
            if extra and not extra(f):
                continue
            h = f["status_history"][-1]
            if h["status"] in statuses and h["at"] >= since:
                best = {"finding_id": f["finding_id"], "status": h["status"], "event_id": h["by"],
                        "event_time": h["at"].isoformat(), "risk_score": f["risk_score"],
                        "baseline_score": f.get("baseline_score"), "severity": f["severity"],
                        "environment": f.get("environment"), "sensitivity": f.get("sensitivity")}
        return best

    def cycle(self, name, field, value, rule_id, apply, revert, extra=None) -> dict:
        """apply -> wait detected -> revert -> wait resolved."""
        rec: dict = {"experiment": name, "rule_id": rule_id}
        since = now() - timedelta(seconds=5)
        rec["client_applied_at"] = now().isoformat()
        apply()
        try:
            det = wait(f"{rule_id} detected", lambda: self.transition(
                field, value, rule_id, OPENED, since, extra), self.timeout)
            rec["client_detected_at"] = now().isoformat()
            rec["detected"] = det
            log(f"  detected: {det['status']} score {det['risk_score']} ({det['severity']})")
        finally:
            since = now() - timedelta(seconds=5)
            rec["client_reverted_at"] = now().isoformat()
            revert()
        res = wait(f"{rule_id} resolved", lambda: self.transition(
            field, value, rule_id, {"RESOLVED"}, since, extra), self.timeout)
        rec["client_resolved_at"] = now().isoformat()
        rec["resolved"] = res
        log("  resolved")
        return rec

    # ---------------------------------------------------------------- resources
    def ensure_sa(self):
        try:
            gcloud("iam", "service-accounts", "describe", self.sa_email, "--project", self.project)
        except RuntimeError:
            gcloud("iam", "service-accounts", "create", SA_ID, "--project", self.project,
                   "--display-name", "SecMon Phase 12 experiment (no keys, no use)")
            log(f"created {self.sa_email}")
            time.sleep(10)  # IAM propagation before the SA can be bound

    def project_binding(self, role: str, add: bool):
        verb = "add-iam-policy-binding" if add else "remove-iam-policy-binding"
        gcloud("projects", verb, self.project, f"--member={self.member}", f"--role={role}",
               "--condition=None")

    def bucket(self, name: str, labels: dict) -> storage.Bucket:
        b = self.gcs.lookup_bucket(name)
        if b is None:
            b = self.gcs.bucket(name)
            b.labels = {**LABELS, **labels}
            b.iam_configuration.uniform_bucket_level_access_enabled = True
            b = self.gcs.create_bucket(b, location=self.region)
            log(f"created bucket {name}")
        return b

    @staticmethod
    def public(b: storage.Bucket, on: bool):
        policy = b.get_iam_policy(requested_policy_version=3)
        for bd in policy.bindings:
            bd["members"] = {m for m in bd.get("members", ()) if m != "allUsers"}
        policy.bindings = [bd for bd in policy.bindings if bd["members"]]
        if on:
            policy.bindings.append({"role": "roles/storage.objectViewer", "members": {"allUsers"}})
        b.set_iam_policy(policy)


# ---------------------------------------------------------------- experiments
def exp_role(lab: Lab, name: str, role: str, rule: str) -> dict:
    lab.ensure_sa()
    return lab.cycle(name, "principal", lab.member, rule,
                     lambda: lab.project_binding(role, True),
                     lambda: lab.project_binding(role, False))


def exp3(lab: Lab) -> dict:
    name = f"secmon-exp3-{lab.project.split('-')[-1]}"
    b = lab.bucket(name, {})
    return lab.cycle("exp3", "resource", f"projects/_/buckets/{name}", "STORAGE-001",
                     lambda: lab.public(b, True), lambda: lab.public(b, False))


def exp4(lab: Lab) -> dict:
    lab.ensure_sa()
    rec: dict = {"experiment": "exp4", "rule_id": "SA-002"}
    since = now() - timedelta(seconds=5)
    tmp = Path(tempfile.mkdtemp()) / "key.json"
    rec["client_applied_at"] = now().isoformat()
    key_id = None
    try:
        gcloud("iam", "service-accounts", "keys", "create", str(tmp),
               f"--iam-account={lab.sa_email}", "--project", lab.project)
        key_id = json.loads(tmp.read_text())["private_key_id"]
    finally:
        if tmp.exists():
            tmp.unlink()  # the private key never stays on disk
        tmp.parent.rmdir()
    try:
        det = wait("SA-002 detected", lambda: next(
            (x for f in lab.findings("rule_id", "SA-002")
             if key_id in json.dumps(f.get("evidence", {}), default=str)
             and (x := lab.transition("finding_id", f["finding_id"], "SA-002", OPENED, since))),
            None), lab.timeout)
        rec["client_detected_at"] = now().isoformat()
        rec["detected"] = det
        log(f"  detected: score {det['risk_score']} ({det['severity']})")
    finally:
        gcloud("iam", "service-accounts", "keys", "delete", key_id,
               f"--iam-account={lab.sa_email}", "--project", lab.project)
        rec["client_reverted_at"] = now().isoformat()
        log(f"  key {key_id[:8]}… deleted")
    rec["key_id_prefix"] = key_id[:8]
    return rec


def exp5(lab: Lab) -> dict:
    suffix = lab.project.split("-")[-1]
    pair = {env: lab.bucket(f"secmon-exp5-{env[:4]}-{suffix}",
                            {"environment": env, "sensitivity": "high"})
            for env in ("development", "production")}
    rec: dict = {"experiment": "exp5", "rule_id": "STORAGE-001"}
    for env, b in pair.items():
        r = lab.cycle("exp5", "resource", f"projects/_/buckets/{b.name}", "STORAGE-001",
                      lambda b=b: lab.public(b, True), lambda b=b: lab.public(b, False))
        rec[env] = r
    return rec


def cleanup(lab: Lab):
    for role in ("roles/owner", "roles/editor"):
        try:
            lab.project_binding(role, False)
            log(f"removed leftover {role}")
        except RuntimeError:
            pass
    for b in lab.gcs.list_buckets(prefix="secmon-exp"):
        lab.public(b, False)
        b.delete(force=True)
        log(f"deleted bucket {b.name}")
    try:
        out = gcloud("iam", "service-accounts", "keys", "list", f"--iam-account={lab.sa_email}",
                     "--managed-by=user", "--format=value(name)", "--project", lab.project)
        for k in out.split():
            gcloud("iam", "service-accounts", "keys", "delete", k.split("/")[-1],
                   f"--iam-account={lab.sa_email}", "--project", lab.project)
        gcloud("iam", "service-accounts", "delete", lab.sa_email, "--project", lab.project)
        log(f"deleted {lab.sa_email}")
    except RuntimeError as e:
        log(f"service account: {e}")


EXPERIMENTS = {
    "exp1": lambda lab: exp_role(lab, "exp1", "roles/owner", "IAM-001"),
    "exp2": lambda lab: exp_role(lab, "exp2", "roles/editor", "IAM-002"),
    "exp3": exp3,
    "exp4": exp4,
    "exp5": exp5,
}


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--project", required=True)
    p.add_argument("--region", default="us-central1")
    p.add_argument("--timeout", type=float, default=240)
    p.add_argument("--pause", type=float, default=10, help="seconds between runs")
    p.add_argument("--out-dir", default=f"{now():%Y-%m-%d}-phase12-experiments")
    p.add_argument("experiment", choices=[*EXPERIMENTS, "cleanup"])
    p.add_argument("--runs", type=int, default=1)
    args = p.parse_args()

    lab = Lab(args.project, args.region, args.timeout)
    if args.experiment == "cleanup":
        cleanup(lab)
        return 0
    out = OUT / args.out_dir / "runs.jsonl"
    out.parent.mkdir(parents=True, exist_ok=True)
    failures = 0
    for i in range(1, args.runs + 1):
        log(f"{args.experiment} run {i}/{args.runs}")
        try:
            rec = EXPERIMENTS[args.experiment](lab)
            rec["ok"] = True
        except Exception as e:  # noqa: BLE001 - record the failure, keep the batch going
            failures += 1
            rec = {"experiment": args.experiment, "ok": False, "error": f"{type(e).__name__}: {e}"}
            log(f"  FAILED: {rec['error']}")
        rec["run"] = i
        with out.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, default=str) + "\n")
        if i < args.runs:
            time.sleep(args.pause)
    log(f"done: {args.runs - failures}/{args.runs} ok -> {out}")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
