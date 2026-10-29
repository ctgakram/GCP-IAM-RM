"""Remediation service (Cloud Run, internal ingress, own least-privilege identity).

Receives Pub/Sub push messages {"remediation_id": ...} from the `remediation-requests`
subscription and runs RemediationEngine.handle. The message never says WHAT to do; the
stored record, the stored finding, remediation.yaml and the live resource decide.

Response contract with Pub/Sub (as for the analyzer):
  done / nothing to do  -> 200 (ack)
  malformed message     -> 400 (retried, then dead-lettered)
  claim held elsewhere  -> 409 (retried later)
  unexpected error      -> 500 (retried; dead-lettered if it keeps failing)
"""

import base64
import binascii
import json
import logging
import os
from functools import lru_cache
from typing import Annotated

from fastapi import Depends, HTTPException, Request
from fastapi.concurrency import run_in_threadpool

from analyzer.push import InvalidPushMessage, parse_envelope
from api.auth import load_access
from common.app import create_service_app
from common.config import get_settings
from remediation.actions import GcsBucketIam, InMemoryBucketIam
from remediation.dispatch import REMEDIATION_ID
from remediation.engine import InProgress, RemediationEngine
from remediation.policy import load_remediation_policy
from remediation.store import FirestoreRemediationStore, InMemoryRemediationStore
from repositories.findings import FirestoreFindingStore, InMemoryFindingStore

logger = logging.getLogger("remediation")

app = create_service_app(
    service="remediation",
    title="Security Monitor - Remediation",
    description="Executes predefined, allowlisted remediation actions under policy control.",
)


@lru_cache
def get_engine() -> RemediationEngine:
    s = get_settings()
    lab = s.app_env == "lab"
    use_firestore = lab or bool(os.environ.get("FIRESTORE_EMULATOR_HOST"))
    project = s.gcp_project_id or "local-dev-project"
    history = None
    if lab:
        from analyzer.sinks import BigQueryHistoryWriter

        history = BigQueryHistoryWriter(
            s.gcp_project_id,
            s.bigquery_dataset,
            table="remediation_history",
            id_fields=("remediation_id", "status", "mode"),
        )
    admins = {e for e, role in load_access(s.config_dir).items() if role == "admin"}
    return RemediationEngine(
        store=FirestoreRemediationStore(project, s.firestore_database)
        if use_firestore
        else InMemoryRemediationStore(),
        findings=FirestoreFindingStore(project, s.firestore_database)
        if use_firestore
        else InMemoryFindingStore(),
        policy=load_remediation_policy(s.config_dir),
        bucket_iam=GcsBucketIam(project) if lab else InMemoryBucketIam(),
        can_execute=s.remediation_can_execute,
        admins=admins,
        history_writer=history,
    )


def _remediation_id(body: object) -> str:
    envelope = parse_envelope(body)
    try:
        data = json.loads(base64.b64decode(envelope.message.data, validate=True))
    except (binascii.Error, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InvalidPushMessage("message data is not base64-encoded JSON") from exc
    rid = data.get("remediation_id") if isinstance(data, dict) else None
    if not isinstance(rid, str) or not REMEDIATION_ID.match(rid):
        raise InvalidPushMessage("message carries no valid remediation_id")
    return rid


@app.post("/", tags=["remediation"])
async def receive_request(
    request: Request, engine: Annotated[RemediationEngine, Depends(get_engine)]
) -> dict:
    try:
        rid = _remediation_id(await request.json())
    except (InvalidPushMessage, ValueError) as exc:
        logger.warning("remediation request rejected", extra={"reason": str(exc)})
        raise HTTPException(status_code=400, detail="invalid remediation request") from None
    try:
        status = await run_in_threadpool(engine.handle, rid)
    except InProgress:
        raise HTTPException(status_code=409, detail="remediation in progress") from None
    except Exception:
        logger.exception("remediation handling failed", extra={"remediation_id": rid})
        raise HTTPException(status_code=500, detail="remediation failed") from None
    logger.info("remediation request handled", extra={"remediation_id": rid, "result": status})
    return {"remediation_id": rid, "status": status}
