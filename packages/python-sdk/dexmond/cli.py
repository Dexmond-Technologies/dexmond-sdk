"""Zero-dependency Python CLI (`dexmond-py`) for the Dexmond Commercial API Platform."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .client import DexmondAPIError, DexmondClient


def _read_text(value: Optional[str], file_path: Optional[str]) -> str:
    if file_path:
        return Path(file_path).read_text(encoding="utf-8", errors="replace")
    if value is not None:
        return value
    if not sys.stdin.isatty():
        return sys.stdin.read()
    raise SystemExit("Provide text argument, --file, or pipe stdin.")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="dexmond-py",
        description="Dexmond Commercial API CLI (EU-hosted security, DLP, Prompt Guard, Malware IOC, SQL/RLS & GDPR/AI Act).",
    )
    parser.add_argument("--demo", action="store_true", help="Use zero-signup public /api/demo.php endpoint (rate-limited)")
    parser.add_argument("--api-key", default=None, help="Dexmond dx_live_... API key (or set DEXMOND_API_KEY)")
    parser.add_argument("--base-url", default=None, help="Override API base URL (default: https://dexmond.com)")

    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="Fetch live Dexmond platform telemetry")

    p_pg = sub.add_parser("prompt-guard", help="Scan text for prompt injection, jailbreaks & smuggling")
    p_pg.add_argument("text", nargs="?", default=None)
    p_pg.add_argument("--file", default=None)
    p_pg.add_argument("--deep", action="store_true", help="Enable optional semantic classifier mode")

    p_dlp = sub.add_parser("dlp", help="Scan & redact secrets, cloud keys, IBANs, credit cards & EU PII")
    p_dlp.add_argument("text", nargs="?", default=None)
    p_dlp.add_argument("--file", default=None)

    p_sql = sub.add_parser("sql-audit", help="Audit SQL/migrations for SQLi, missing PostgreSQL RLS & hardcoded secrets")
    p_sql.add_argument("sql", nargs="?", default=None)
    p_sql.add_argument("--file", default=None)

    p_law = sub.add_parser("gdpr", help="Screen privacy policy/specs for EU GDPR, Irish CRA 2022 & EU AI Act triggers")
    p_law.add_argument("text", nargs="?", default=None)
    p_law.add_argument("--file", default=None)
    p_law.add_argument("--deep", action="store_true", help="Enable optional semantic clause review")

    p_hash = sub.add_parser("hash", help="Check MD5/SHA-1/SHA-256 against Dexmond MIE live malware catalog")
    p_hash.add_argument("digest", help="Hex MD5, SHA-1, or SHA-256 digest")

    args = parser.parse_args(argv)
    client = DexmondClient(api_key=args.api_key, base_url=args.base_url)

    try:
        if args.cmd == "status":
            res = client.status()
        elif args.cmd == "prompt-guard":
            text = _read_text(args.text, args.file)
            res = client.demo("shield.prompt_guard", {"text": text}) if args.demo else client.prompt_guard(text, deep_scan=args.deep)
        elif args.cmd == "dlp":
            text = _read_text(args.text, args.file)
            res = client.demo("shield.dlp_scan", {"text": text, "redact": True}) if args.demo else client.dlp_scan(text, redact=True)
        elif args.cmd == "sql-audit":
            sql = _read_text(args.sql, args.file)
            res = client.demo("sqlalpha.audit", {"sql": sql}) if args.demo else client.sqlalpha_audit(sql)
        elif args.cmd == "gdpr":
            text = _read_text(args.text, args.file)
            res = client.demo("law.gdpr_screen", {"text": text}) if args.demo else client.law_gdpr_screen(text, mode="deep" if args.deep else "deterministic")
        elif args.cmd == "hash":
            if args.demo:
                raise SystemExit("hash lookup requires DEXMOND_API_KEY (250 free credits at https://dexmond.com/register.php).")
            res = client.mie.hash_reputation(args.digest)
        else:
            raise SystemExit(f"Unknown command: {args.cmd}")
    except DexmondAPIError as exc:
        sys.stderr.write(f"Dexmond API error ({exc.status}): {exc}\n")
        return 1

    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
