"""Context Enricher (brief sections 6 and 14).

Builds the ResourceContext the rules and (from Phase 5) the risk engine use:
environment, sensitivity, data classification, labels and effective-exposure controls.

Sources, highest precedence first:
  1. Live resource metadata (currently Cloud Storage buckets: labels and public access
     prevention), fetched only for real events, never for synthetic ones, so that
     experiments stay deterministic.
  2. asset_classification.yaml rules (resource type + name pattern).
  3. asset_classification.yaml defaults.
"""

import logging
import re
import threading
import time
from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Protocol

from models.context import ResourceContext
from models.enums import EventSource
from models.events import NormalizedSecurityEvent
from rules.config import AssetClassificationConfig

logger = logging.getLogger(__name__)

_BUCKET = re.compile(r"^projects/_/buckets/([^/]+)$")
_FIREWALL = re.compile(r"^projects/[^/]+/global/firewalls/([^/]+)$")
_SERVICE_ACCOUNT = re.compile(r"serviceAccounts/([^/]+)$")
_PROJECT = re.compile(r"^projects/([^/]+)$")


@dataclass(frozen=True)
class BucketMetadata:
    labels: dict[str, str]
    public_access_prevention: str | None  # "enforced", "inherited" (or legacy "unspecified")
    public_members: tuple[str, ...]  # public principals currently in the bucket IAM policy


class BucketLookup(Protocol):
    def get(self, bucket: str) -> BucketMetadata | None: ...


def resource_kind_and_name(event: NormalizedSecurityEvent) -> tuple[str, str]:
    """Normalise the resource into (type, short name) for classification."""
    name = event.resource_name
    if m := _BUCKET.match(name):
        return "gcs_bucket", m.group(1)
    if m := _FIREWALL.match(name):
        return "gce_firewall_rule", m.group(1)
    if event.resource_type == "service_account" or "serviceAccounts/" in name:
        m = _SERVICE_ACCOUNT.search(name)
        return "service_account", m.group(1) if m else name
    if m := _PROJECT.match(name):
        return "project", m.group(1)
    return event.resource_type or "unknown", name.rsplit("/", 1)[-1]


class AssetClassifier:
    def __init__(self, config: AssetClassificationConfig) -> None:
        self._config = config

    def classify(self, kind: str, name: str, labels: dict[str, str] | None = None) -> dict:
        result = {
            "environment": self._config.defaults.get("environment", "unknown"),
            "sensitivity": self._config.defaults.get("sensitivity", "unknown"),
            "data_classification": None,
        }
        sources = ["defaults"]
        for i, rule in enumerate(self._config.rules):
            if rule.resource_types and kind not in rule.resource_types:
                continue
            if rule.name_patterns and not any(fnmatchcase(name, p) for p in rule.name_patterns):
                continue
            for field in ("environment", "sensitivity", "data_classification"):
                if (value := getattr(rule, field)) is not None:
                    result[field] = value
            sources.append(f"classification_rule[{i}]")
            break

        for field, key in self._config.label_keys.items():
            if labels and labels.get(key):
                result[field] = labels[key].lower()
                sources.append(f"label:{key}")
        result["sources"] = sources
        return result


class ContextEnricher:
    def __init__(self, classifier: AssetClassifier, bucket_lookup: BucketLookup | None = None):
        self._classifier = classifier
        self._buckets = bucket_lookup

    def enrich(self, event: NormalizedSecurityEvent) -> ResourceContext:
        kind, name = resource_kind_and_name(event)
        labels: dict[str, str] = {}
        pap: bool | None = None
        public_members: list[str] = []
        live = False

        if kind == "gcs_bucket" and self._buckets and event.source != EventSource.SYNTHETIC:
            meta = self._buckets.get(name)
            if meta is not None:
                live = True
                labels = meta.labels
                pap = meta.public_access_prevention == "enforced"
                public_members = list(meta.public_members)

        classified = self._classifier.classify(kind, name, labels)
        sources = classified.pop("sources") + (["live:storage"] if live else [])
        return ResourceContext(
            resource_name=event.resource_name,
            resource_kind=kind,
            short_name=name,
            environment=_normalise(classified["environment"], ENVIRONMENTS),
            sensitivity=_normalise(classified["sensitivity"], SENSITIVITIES),
            data_classification=classified["data_classification"],
            labels=labels,
            public_access_prevention_enforced=pap,
            current_public_members=public_members,
            sources=sources,
        )


ENVIRONMENTS = {"production", "staging", "development", "lab"}
SENSITIVITIES = {"critical", "high", "medium", "low"}


def _normalise(value: str | None, allowed: set[str]) -> str:
    return value if value in allowed else "unknown"


class StorageBucketLookup:
    """Reads bucket labels, public access prevention and public IAM members.

    Needs storage.buckets.get and storage.buckets.getIamPolicy (custom role granted to
    the analyzer). Results are cached briefly; failures return None (context then comes
    from the classification config only, and PAP is reported as unknown).
    """

    def __init__(self, project_id: str, ttl_seconds: float = 300.0) -> None:
        from google.cloud import storage  # lazy: only needed in the lab

        self._client = storage.Client(project=project_id)
        self._ttl = ttl_seconds
        self._cache: dict[str, tuple[float, BucketMetadata | None]] = {}
        self._lock = threading.Lock()

    def get(self, bucket: str) -> BucketMetadata | None:
        now = time.monotonic()
        with self._lock:
            cached = self._cache.get(bucket)
            if cached and now - cached[0] < self._ttl:
                return cached[1]
        try:
            b = self._client.get_bucket(bucket)
            policy = b.get_iam_policy(requested_policy_version=3)
            public = sorted(
                {m for binding in policy.bindings for m in binding.get("members", ())}
                & {"allUsers", "allAuthenticatedUsers"}
            )
            meta = BucketMetadata(
                labels=dict(b.labels or {}),
                public_access_prevention=b.iam_configuration.public_access_prevention,
                public_members=tuple(public),
            )
        except Exception:  # noqa: BLE001 - enrichment is best effort; the event still flows
            logger.warning("bucket metadata lookup failed", extra={"bucket": bucket}, exc_info=True)
            meta = None
        with self._lock:
            self._cache[bucket] = (now, meta)
        return meta
