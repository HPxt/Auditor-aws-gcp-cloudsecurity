from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path


@dataclass(slots=True)
class RuleConfig:
    high_risk_gcp_roles: set[str]
    high_risk_aws_managed_policies: set[str]
    blocked_wildcard_actions: set[str]


DEFAULT_RULE_CONFIG = RuleConfig(
    high_risk_gcp_roles={
        "roles/owner",
        "roles/editor",
        "roles/resourcemanager.projectIamAdmin",
        "roles/iam.securityAdmin",
        "roles/iam.serviceAccountAdmin",
    },
    high_risk_aws_managed_policies={
        "AdministratorAccess",
        "IAMFullAccess",
        "PowerUserAccess",
    },
    blocked_wildcard_actions={"*", "iam:*", "organizations:*", "resourcemanager.*"},
)


def _parse_minimal_yaml(content: str) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    current_key: str | None = None

    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue

        if line.endswith(":") and not line.startswith("-"):
            current_key = line[:-1].strip()
            result[current_key] = []
            continue

        if line.startswith("-") and current_key:
            value = line[1:].strip().strip("\"'")
            result[current_key].append(value)

    return result


def load_rule_config(path: Path | None) -> RuleConfig:
    if path is None:
        return DEFAULT_RULE_CONFIG

    raw = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        content = json.loads(raw)
    else:
        content = _parse_minimal_yaml(raw)

    return RuleConfig(
        high_risk_gcp_roles=set(content.get("high_risk_gcp_roles", DEFAULT_RULE_CONFIG.high_risk_gcp_roles)),
        high_risk_aws_managed_policies=set(
            content.get(
                "high_risk_aws_managed_policies",
                DEFAULT_RULE_CONFIG.high_risk_aws_managed_policies,
            )
        ),
        blocked_wildcard_actions=set(content.get("blocked_wildcard_actions", DEFAULT_RULE_CONFIG.blocked_wildcard_actions)),
    )
