from __future__ import annotations

import argparse
from pathlib import Path

from auditor.analyzers.excessive_permissions import analyze_excessive_permissions
from auditor.collectors.aws_collector import collect_aws_identities
from auditor.collectors.gcp_collector import collect_gcp_identities
from auditor.config import load_rule_config
from auditor.models import IdentityRecord
from auditor.reports.renderers import build_report, write_csv_report, write_json_report, write_markdown_report


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Audita permissões IAM em AWS/GCP com foco em exposição e excesso de privilégio."
    )
    parser.add_argument("--aws", action="store_true", help="Habilita coleta na AWS.")
    parser.add_argument("--aws-profile", default=None, help="AWS profile para boto3 (opcional).")
    parser.add_argument("--gcp-project", action="append", default=[], help="Project ID do GCP (pode repetir).")
    parser.add_argument("--rules", type=Path, default=None, help="Arquivo YAML de regras customizadas.")
    parser.add_argument("--out-dir", type=Path, default=Path("./out"), help="Diretório de saída de relatórios.")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    rules = load_rule_config(args.rules)

    identities: list[IdentityRecord] = []
    scanned_accounts: list[str] = []

    if not args.aws and not args.gcp_project:
        raise SystemExit("Informe ao menos um target: --aws e/ou --gcp-project <id>")

    if args.aws:
        aws_identities = collect_aws_identities(profile=args.aws_profile)
        identities.extend(aws_identities)
        scanned_accounts.extend(sorted({f"aws:{i.account_id}" for i in aws_identities}))

    for project_id in args.gcp_project:
        gcp_identities = collect_gcp_identities(project_id=project_id)
        identities.extend(gcp_identities)
        scanned_accounts.append(f"gcp:{project_id}")

    findings = analyze_excessive_permissions(identities, rules)
    report = build_report(findings=findings, scanned_accounts=scanned_accounts, total_principals=len(identities))

    args.out_dir.mkdir(parents=True, exist_ok=True)
    write_json_report(report, args.out_dir / "report.json")
    write_csv_report(report, args.out_dir / "report.csv")
    write_markdown_report(report, args.out_dir / "report.md")

    print(f"[ok] Auditoria finalizada. Principais analisados: {len(identities)} | Findings: {len(findings)}")
    print(f"[ok] Relatórios gerados em: {args.out_dir.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
