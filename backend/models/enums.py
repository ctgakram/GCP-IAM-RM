from enum import StrEnum


class Severity(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class FindingStatus(StrEnum):
    """Finding lifecycle states (brief section 17)."""

    OPEN = "OPEN"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    REMEDIATION_PENDING = "REMEDIATION_PENDING"
    REMEDIATED = "REMEDIATED"
    SUPPRESSED = "SUPPRESSED"
    RESOLVED = "RESOLVED"
    REOPENED = "REOPENED"


class PrincipalType(StrEnum):
    USER = "USER"
    SERVICE_ACCOUNT = "SERVICE_ACCOUNT"
    GROUP = "GROUP"
    DOMAIN = "DOMAIN"
    ALL_USERS = "ALL_USERS"  # allUsers -- anyone on the internet
    ALL_AUTHENTICATED_USERS = "ALL_AUTHENTICATED_USERS"  # any Google account
    UNKNOWN = "UNKNOWN"


class ChangeType(StrEnum):
    CREATE = "CREATE"
    UPDATE = "UPDATE"
    DELETE = "DELETE"
    POLICY_CHANGE = "POLICY_CHANGE"
    OTHER = "OTHER"


class EventSource(StrEnum):
    """Where an event came from. Synthetic events must never be confused with real ones."""

    AUDIT_LOG = "AUDIT_LOG"
    ASSET_INVENTORY = "ASSET_INVENTORY"
    SYNTHETIC = "SYNTHETIC"
