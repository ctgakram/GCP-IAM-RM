"""Classify IAM members (``user:x``, ``serviceAccount:y``, ``allUsers``...) as internal/external.

Decision (identities.yaml): internal = the listed people, the listed domains, this
project's own service accounts and Google service agents acting for it. Everything else
is external. Public principals (allUsers, allAuthenticatedUsers) are reported separately.
"""

from dataclasses import dataclass
from enum import StrEnum
from fnmatch import fnmatchcase

from rules.config import IdentityConfig


class MemberKind(StrEnum):
    USER = "user"
    SERVICE_ACCOUNT = "serviceAccount"
    GROUP = "group"
    DOMAIN = "domain"
    ALL_USERS = "allUsers"
    ALL_AUTHENTICATED_USERS = "allAuthenticatedUsers"
    OTHER = "other"


@dataclass(frozen=True)
class Member:
    raw: str
    kind: MemberKind
    identity: str  # email or domain; empty for public principals
    internal: bool

    @property
    def is_public(self) -> bool:
        return self.kind in (MemberKind.ALL_USERS, MemberKind.ALL_AUTHENTICATED_USERS)

    @property
    def is_external(self) -> bool:
        return not self.internal and not self.is_public


class IdentityClassifier:
    def __init__(self, config: IdentityConfig, project_id: str, project_number: str) -> None:
        self._emails = {e.lower() for e in config.internal_emails}
        self._domains = {d.lower() for d in config.internal_domains}
        self._sa_patterns = [
            p.format(project_id=project_id or "-", project_number=project_number or "-").lower()
            for p in config.internal_service_account_patterns
        ]

    def classify(self, member: str) -> Member:
        if member == "allUsers":
            return Member(member, MemberKind.ALL_USERS, "", internal=False)
        if member == "allAuthenticatedUsers":
            return Member(member, MemberKind.ALL_AUTHENTICATED_USERS, "", internal=False)

        prefix, _, identity = member.partition(":")
        identity = identity.split("?", 1)[0].lower()  # strip "?uid=..." on deleted principals
        if prefix in ("projectOwner", "projectEditor", "projectViewer"):
            # Bucket "convenience values": whoever holds that basic role on the project.
            return Member(member, MemberKind.OTHER, identity, internal=True)
        kind = {
            "user": MemberKind.USER,
            "serviceAccount": MemberKind.SERVICE_ACCOUNT,
            "group": MemberKind.GROUP,
            "domain": MemberKind.DOMAIN,
        }.get(prefix, MemberKind.OTHER)

        if kind == MemberKind.SERVICE_ACCOUNT:
            internal = any(fnmatchcase(identity, p) for p in self._sa_patterns)
        elif kind == MemberKind.DOMAIN:
            internal = identity in self._domains
        elif kind in (MemberKind.USER, MemberKind.GROUP):
            internal = identity in self._emails or identity.rpartition("@")[2] in self._domains
        else:
            internal = False  # unknown principal formats are treated as external
        return Member(member, kind, identity, internal)

    def classify_email(self, email: str | None) -> Member | None:
        """Classify the actor of an event (audit logs give a bare email)."""
        if not email:
            return None
        prefix = "serviceAccount" if email.endswith(".gserviceaccount.com") else "user"
        return self.classify(f"{prefix}:{email}")
