from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timezone
import csv
import json
from pathlib import Path

from auditor.models import AuditReport, Finding
from auditor.security import redact


def build_report(findings: list[Finding], scanned_accounts: list[str], total_principals: int) -> AuditReport:
    return AuditReport(
        generated_at=datetime.now(timezone.utc),
        findings=findings,
        scanned_accounts=sorted(set(scanned_accounts)),
        total_principals=total_principals,
    )


def write_json_report(report: AuditReport, output_file: Path) -> None:
    payload = {
        "generated_at": report.generated_at.isoformat(),
        "finding_count": report.finding_count,
        "scanned_accounts": report.scanned_accounts,
        "total_principals": report.total_principals,
        "findings": [redact(asdict(f)) for f in report.findings],
    }
    output_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def write_csv_report(report: AuditReport, output_file: Path) -> None:
    with output_file.open("w", newline="", encoding="utf-8") as fp:
        writer = csv.DictWriter(
            fp,
            fieldnames=[
                "id",
                "cloud",
                "account_id",
                "principal_name",
                "principal_type",
                "severity",
                "title",
                "evidence",
                "recommendation",
            ],
        )
        writer.writeheader()
        for finding in report.findings:
            writer.writerow(
                {
                    "id": finding.id,
                    "cloud": finding.cloud,
                    "account_id": finding.account_id,
                    "principal_name": finding.principal_name,
                    "principal_type": finding.principal_type,
                    "severity": finding.severity.value,
                    "title": finding.title,
                    "evidence": finding.evidence,
                    "recommendation": finding.recommendation,
                }
            )


def write_markdown_report(report: AuditReport, output_file: Path) -> None:
    lines = [
        "# Cloud IAM Excessive Permission Report",
        "",
        f"- Generated at: {report.generated_at.isoformat()}",
        f"- Accounts/Projects scanned: {', '.join(report.scanned_accounts)}",
        f"- Total principals analyzed: {report.total_principals}",
        f"- Findings: {report.finding_count}",
        "",
        "## Findings",
        "",
    ]

    if not report.findings:
        lines.append("No excessive permission findings detected.")
    else:
        for finding in report.findings:
            lines.extend(
                [
                    f"### [{finding.severity.value.upper()}] {finding.title}",
                    f"- Cloud: `{finding.cloud}`",
                    f"- Account/Project: `{finding.account_id}`",
                    f"- Principal: `{finding.principal_name}` ({finding.principal_type})",
                    f"- Evidence: {finding.evidence}",
                    f"- Recommendation: {finding.recommendation}",
                    "",
                ]
            )

    output_file.write_text("\n".join(lines), encoding="utf-8")
