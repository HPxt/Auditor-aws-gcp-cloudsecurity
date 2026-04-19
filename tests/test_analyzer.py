from auditor.analyzers.excessive_permissions import analyze_excessive_permissions
from auditor.config import DEFAULT_RULE_CONFIG
from auditor.models import IdentityRecord


def test_detects_aws_admin_policy_and_wildcard():
    identities = [
        IdentityRecord(
            cloud="aws",
            account_id="123456789012",
            principal_type="role",
            principal_name="AdminRole",
            attached_roles_or_policies=["AdministratorAccess"],
            raw_bindings=[{"Effect": "Allow", "Action": "*", "Resource": "*"}],
        )
    ]
    findings = analyze_excessive_permissions(identities, DEFAULT_RULE_CONFIG)
    ids = {f.id for f in findings}
    assert any("aws-high-risk-policy" in item for item in ids)
    assert any("aws-wildcard-action" in item for item in ids)


def test_detects_gcp_owner():
    identities = [
        IdentityRecord(
            cloud="gcp",
            account_id="prod-project",
            principal_type="serviceAccount",
            principal_name="serviceAccount:svc@prod.iam.gserviceaccount.com",
            attached_roles_or_policies=["roles/owner"],
            raw_bindings=[{"role": "roles/owner"}],
        )
    ]
    findings = analyze_excessive_permissions(identities, DEFAULT_RULE_CONFIG)
    assert len(findings) == 1
    assert findings[0].severity.value == "critical"
