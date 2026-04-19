from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(slots=True)
class IdentityRecord:
    cloud: str
    account_id: str
    principal_type: str
    principal_name: str
    attached_roles_or_policies: list[str] = field(default_factory=list)
    raw_bindings: list[dict[str, Any]] = field(default_factory=list)


@dataclass(slots=True)
class Finding:
    id: str
    cloud: str
    account_id: str
    principal_name: str
    principal_type: str
    severity: Severity
    title: str
    evidence: str
    recommendation: str
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class AuditReport:
    generated_at: datetime
    findings: list[Finding]
    scanned_accounts: list[str]
    total_principals: int

    @property
    def finding_count(self) -> int:
        return len(self.findings)
