from __future__ import annotations

from auditor.config import RuleConfig
from auditor.models import Finding, IdentityRecord, Severity


def _has_wildcard_actions(bindings: list[dict]) -> bool:
    for stmt in bindings:
        action = stmt.get("Action")
        if action == "*":
            return True
        if isinstance(action, list) and "*" in action:
            return True
        if isinstance(action, str) and action.endswith(":*"):
            return True
    return False


def analyze_excessive_permissions(identities: list[IdentityRecord], rules: RuleConfig) -> list[Finding]:
    findings: list[Finding] = []

    for identity in identities:
        # AWS policy name checks
        if identity.cloud == "aws":
            for policy_name in identity.attached_roles_or_policies:
                if policy_name in rules.high_risk_aws_managed_policies:
                    findings.append(
                        Finding(
                            id=f"aws-high-risk-policy-{identity.principal_name}-{policy_name}",
                            cloud="aws",
                            account_id=identity.account_id,
                            principal_name=identity.principal_name,
                            principal_type=identity.principal_type,
                            severity=Severity.CRITICAL,
                            title="High-risk AWS managed policy attached",
                            evidence=f"Principal has policy '{policy_name}'",
                            recommendation="Replace broad managed policy with least-privilege custom policy.",
                            metadata={"policy": policy_name},
                        )
                    )

            if _has_wildcard_actions(identity.raw_bindings):
                findings.append(
                    Finding(
                        id=f"aws-wildcard-action-{identity.principal_name}",
                        cloud="aws",
                        account_id=identity.account_id,
                        principal_name=identity.principal_name,
                        principal_type=identity.principal_type,
                        severity=Severity.HIGH,
                        title="Wildcard action in IAM statement",
                        evidence="At least one IAM statement contains wildcard action.",
                        recommendation="Limit actions to explicit API operations and scope resources.",
                    )
                )

        # GCP role checks
        if identity.cloud == "gcp":
            for role in identity.attached_roles_or_policies:
                if role in rules.high_risk_gcp_roles:
                    severity = Severity.CRITICAL if role == "roles/owner" else Severity.HIGH
                    findings.append(
                        Finding(
                            id=f"gcp-high-risk-role-{identity.principal_name}-{role}",
                            cloud="gcp",
                            account_id=identity.account_id,
                            principal_name=identity.principal_name,
                            principal_type=identity.principal_type,
                            severity=severity,
                            title="High-risk GCP IAM role bound",
                            evidence=f"Principal has role '{role}'",
                            recommendation="Use predefined least-privilege role or custom role scoped to required resources.",
                            metadata={"role": role},
                        )
                    )

            if identity.principal_name in {"allUsers", "allAuthenticatedUsers"}:
                findings.append(
                    Finding(
                        id=f"gcp-public-principal-{identity.principal_name}",
                        cloud="gcp",
                        account_id=identity.account_id,
                        principal_name=identity.principal_name,
                        principal_type=identity.principal_type,
                        severity=Severity.CRITICAL,
                        title="Public principal has project IAM access",
                        evidence=f"Project IAM contains member '{identity.principal_name}'",
                        recommendation="Remove public members from project IAM policy.",
                    )
                )

    return findings
