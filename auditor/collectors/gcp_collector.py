from __future__ import annotations

from typing import Any

from auditor.models import IdentityRecord
from auditor.security import stable_token


def collect_gcp_identities(project_id: str) -> list[IdentityRecord]:
    from googleapiclient.discovery import build

    crm = build("cloudresourcemanager", "v1", cache_discovery=False)
    iam = build("iam", "v1", cache_discovery=False)

    policy = crm.projects().getIamPolicy(resource=project_id, body={}).execute()
    bindings = policy.get("bindings", [])

    # map principal -> roles
    principal_roles: dict[str, list[str]] = {}
    for binding in bindings:
        role = binding.get("role", "")
        members = binding.get("members", [])
        for member in members:
            principal_roles.setdefault(member, []).append(role)

    service_accounts: set[str] = set()
    req = iam.projects().serviceAccounts().list(name=f"projects/{project_id}")
    while req is not None:
        resp = req.execute()
        for sa in resp.get("accounts", []):
            service_accounts.add(sa.get("email", ""))
        req = iam.projects().serviceAccounts().list_next(previous_request=req, previous_response=resp)

    identities: list[IdentityRecord] = []
    for principal, roles in principal_roles.items():
        principal_type = "serviceAccount" if principal.startswith("serviceAccount:") else "member"
        identities.append(
            IdentityRecord(
                cloud="gcp",
                account_id=project_id,
                principal_type=principal_type,
                principal_name=principal,
                attached_roles_or_policies=sorted(set(roles)),
                raw_bindings=[{"role": r} for r in roles],
            )
        )

    # add service accounts even when they have no role at project level
    known_principals = {i.principal_name for i in identities}
    for sa in sorted(service_accounts):
        member_name = f"serviceAccount:{sa}"
        if member_name not in known_principals:
            identities.append(
                IdentityRecord(
                    cloud="gcp",
                    account_id=project_id,
                    principal_type="serviceAccount",
                    principal_name=member_name,
                    attached_roles_or_policies=[],
                    raw_bindings=[],
                )
            )

    for identity in identities:
        identity.raw_bindings.append({"inventory_token": stable_token(f"{identity.cloud}:{identity.account_id}:{identity.principal_name}")})

    return identities
