from __future__ import annotations

from typing import Any

from auditor.models import IdentityRecord
from auditor.security import stable_token


def _extract_policy_statements(policy_document: dict[str, Any]) -> list[dict[str, Any]]:
    statements = policy_document.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    return [s for s in statements if isinstance(s, dict)]


def collect_aws_identities(profile: str | None = None) -> list[IdentityRecord]:
    import boto3

    session = boto3.Session(profile_name=profile) if profile else boto3.Session()
    iam = session.client("iam")
    sts = session.client("sts")
    caller = sts.get_caller_identity()
    account_id = caller["Account"]

    identities: list[IdentityRecord] = []

    users_paginator = iam.get_paginator("list_users")
    for page in users_paginator.paginate():
        for user in page.get("Users", []):
            user_name = user["UserName"]
            attached = iam.list_attached_user_policies(UserName=user_name).get("AttachedPolicies", [])
            inline_names = iam.list_user_policies(UserName=user_name).get("PolicyNames", [])
            statements = []
            for policy_name in inline_names:
                policy = iam.get_user_policy(UserName=user_name, PolicyName=policy_name)
                statements.extend(_extract_policy_statements(policy.get("PolicyDocument", {})))

            identities.append(
                IdentityRecord(
                    cloud="aws",
                    account_id=account_id,
                    principal_type="user",
                    principal_name=user_name,
                    attached_roles_or_policies=[p["PolicyName"] for p in attached] + inline_names,
                    raw_bindings=statements,
                )
            )

    roles_paginator = iam.get_paginator("list_roles")
    for page in roles_paginator.paginate():
        for role in page.get("Roles", []):
            role_name = role["RoleName"]
            attached = iam.list_attached_role_policies(RoleName=role_name).get("AttachedPolicies", [])
            inline_names = iam.list_role_policies(RoleName=role_name).get("PolicyNames", [])
            statements: list[dict[str, Any]] = []

            for policy in attached:
                pol = iam.get_policy(PolicyArn=policy["PolicyArn"])
                default_version_id = pol["Policy"]["DefaultVersionId"]
                version = iam.get_policy_version(PolicyArn=policy["PolicyArn"], VersionId=default_version_id)
                statements.extend(_extract_policy_statements(version["PolicyVersion"].get("Document", {})))

            for policy_name in inline_names:
                policy = iam.get_role_policy(RoleName=role_name, PolicyName=policy_name)
                statements.extend(_extract_policy_statements(policy.get("PolicyDocument", {})))

            identities.append(
                IdentityRecord(
                    cloud="aws",
                    account_id=account_id,
                    principal_type="role",
                    principal_name=role_name,
                    attached_roles_or_policies=[p["PolicyName"] for p in attached] + inline_names,
                    raw_bindings=statements,
                )
            )

    # stable token is computed to support anonymous inventory correlation across runs
    for identity in identities:
        identity.raw_bindings.append({"inventory_token": stable_token(f"{identity.cloud}:{identity.account_id}:{identity.principal_name}")})

    return identities
