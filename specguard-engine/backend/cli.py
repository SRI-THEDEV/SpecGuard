"""SpecGuard CLI for local and CI/CD differential authorization scanning."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

BACKEND_ROOT = Path(__file__).resolve().parent
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

load_dotenv(BACKEND_ROOT / ".env")

from app import db  # noqa: E402
from app.ai_explainer import explain_finding  # noqa: E402
from app.comparator import compare_all  # noqa: E402
from app.fuzzer import fuzz_endpoints  # noqa: E402
from app.parser import load_openapi_spec, parse_openapi_spec  # noqa: E402


def _format_table(findings: list[dict[str, Any]]) -> str:
    header = f"{'SEVERITY':<10} {'TYPE':<14} {'METHOD':<8} {'PATH':<26} {'A/B/C':<12} {'LEAKED KEYS'}"
    sep = "-" * max(len(header), 92)
    lines = [sep, header, sep]
    for f in findings:
        statuses = f"{f.get('context_a_status') or '-'}/{f.get('context_b_status') or '-'}/{f.get('context_c_status') or '-'}"
        leaked = ", ".join(str(k) for k in (f.get("leaked_keys") or [])[:5]) or "-"
        lines.append(
            f"{str(f.get('severity', '')):<10} "
            f"{str(f.get('vuln_type', '')):<14} "
            f"{str(f.get('method', '')):<8} "
            f"{str(f.get('path', '')):<26} "
            f"{statuses:<12} "
            f"{leaked}"
        )
    lines.append(sep)
    return "\n".join(lines)


async def _run_scan(args: argparse.Namespace) -> int:
    spec_source = args.spec or f"{args.url.rstrip('/')}/openapi.json"
    spec = await load_openapi_spec(source=args.spec, base_url=args.url)
    endpoints = parse_openapi_spec(spec)

    sample_ids: list[str] = []
    for raw in args.sample_id or []:
        sample_ids.extend([part.strip() for part in raw.split(",") if part.strip()])

    fuzz_results = await fuzz_endpoints(
        endpoints=endpoints,
        base_url=args.url,
        token_a=args.token_a,
        token_b=args.token_b,
        sample_ids=sample_ids or None,
        read_only=args.read_only,
    )
    findings = [f.to_dict() for f in compare_all(fuzz_results)]

    print(f"\nSpecGuard Authorization Scan Report")
    print(f"Target:  {args.url}")
    print(f"Spec:    {spec_source} (OpenAPI {spec.get('openapi', '3.0')})")
    print(f"Mode:    {'READ-ONLY (GET only)' if args.read_only else 'FULL (GET + destructive)'}")
    print(_format_table(findings))

    critical_count = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high_count = sum(1 for f in findings if f["severity"] == "HIGH")
    passed_count = sum(1 for f in findings if f["severity"] == "PASS")
    skipped_count = sum(1 for f in findings if f["severity"] == "SKIPPED")

    print(
        f"Summary: {len(findings)} endpoints | "
        f"{passed_count} PASS | {high_count} HIGH | {critical_count} CRITICAL | {skipped_count} SKIPPED"
    )

    if args.save_db:
        stored = db.persist_scan_bundle(
            target_base_url=args.url.rstrip("/"),
            spec_source=str(spec_source),
            openapi_version=str(spec.get("openapi", "3.0")),
            read_only=args.read_only,
            endpoints=[ep.to_dict() for ep in endpoints],
            findings=findings,
        )
        print(f"Saved scan {stored['scan']['id']} to {stored['storage_backend']}")

    if args.explain:
        actionable = [f for f in findings if f["severity"] in ("CRITICAL", "HIGH")]
        if actionable:
            print("\n=== AI Remediation Hints (Local Ollama -> Fallback) ===")
        for finding in actionable:
            result = await explain_finding(finding, prefer_local=True)
            print(f"\n[{finding['severity']}] {finding['method']} {finding['path']} (source: {result['source']})")
            print(result["explanation"])

    if args.json_out:
        out_path = Path(args.json_out)
        out_path.write_text(
            json.dumps(
                {
                    "target_base_url": args.url,
                    "spec_source": str(spec_source),
                    "summary": {
                        "total": len(findings),
                        "passed": passed_count,
                        "high": high_count,
                        "critical": critical_count,
                        "skipped": skipped_count,
                    },
                    "findings": findings,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        print(f"Wrote JSON report to {out_path}")

    return 1 if (critical_count > 0 or high_count > 0) else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="specguard",
        description="SpecGuard: Automated API Security & Authorization Testing CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_cmd = sub.add_parser("scan", help="Run differential authorization testing against a target API")
    scan_cmd.add_argument("--spec", default=None, help="Path or URL to OpenAPI 3.0/3.1 JSON spec")
    scan_cmd.add_argument("--url", required=True, help="Target API base URL (e.g. http://127.0.0.1:8001)")
    scan_cmd.add_argument("--token-a", required=True, help="User A (baseline owner) JWT")
    scan_cmd.add_argument("--token-b", required=True, help="User B (cross-user) JWT")
    scan_cmd.add_argument(
        "--sample-id",
        action="append",
        default=[],
        help="User A sample resource ID (repeatable or comma-separated)",
    )
    scan_cmd.add_argument(
        "--read-only",
        action="store_true",
        help="Only test GET endpoints (skip destructive methods like DELETE)",
    )
    scan_cmd.add_argument(
        "--explain",
        action="store_true",
        help="Generate remediation hints using local Ollama (with Gemini/template fallback)",
    )
    scan_cmd.add_argument(
        "--save-db",
        action="store_true",
        help="Persist scan results to Supabase or local SQLite database",
    )
    scan_cmd.add_argument(
        "--json-out",
        default=None,
        help="Optional path to write full JSON report",
    )
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    if args.command == "scan":
        exit_code = asyncio.run(_run_scan(args))
        raise SystemExit(exit_code)


if __name__ == "__main__":
    main()
