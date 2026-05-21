"""
API Sentinel — Command Line Interface
=====================================

Run scans directly from the terminal, suitable for CI/CD pipelines, scripted
audits, and red-team engagements.

Usage examples
--------------

    api-sentinel scan --target https://api.example.com --spec spec.yml
    api-sentinel scan --target https://api.example.com --har capture.har --profile deep
    api-sentinel scan --target https://api.example.com --profile quick --output report.json
    api-sentinel discover --target example.com
    api-sentinel profiles

The CLI is intentionally stateless: it does not require the Django web app
to be running. Reports are written to disk as JSON / SARIF / Markdown and
can be uploaded to GitHub Code Scanning, posted to Slack, attached to a
Jira ticket, or fed to ChatOps.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional


# ---------------------------------------------------------------------------
# Logging — set up before any module imports so messages flow correctly
# ---------------------------------------------------------------------------
def _configure_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )


# ---------------------------------------------------------------------------
# Subcommand: scan
# ---------------------------------------------------------------------------
def cmd_scan(args: argparse.Namespace) -> int:
    # Delayed imports — keep `--help` fast and avoid pulling Django for non-scan commands
    from scanner.profiles import resolve_profile
    from scanner.scan_engine import start_scan
    from scanner.har_import import parse_har, merge_with_spec

    log = logging.getLogger("cli.scan")
    log.info("Initialising scan against %s (profile=%s)", args.target, args.profile)

    spec_content = ""
    if args.spec:
        spec_path = Path(args.spec)
        if not spec_path.exists():
            log.error("Spec file not found: %s", spec_path)
            return 2
        spec_content = spec_path.read_text(encoding="utf-8", errors="ignore")
        log.info("Loaded OpenAPI spec from %s (%d bytes)", spec_path, len(spec_content))

    har_data: Optional[dict] = None
    if args.har:
        har_path = Path(args.har)
        if not har_path.exists():
            log.error("HAR file not found: %s", har_path)
            return 2
        har_data = parse_har(har_path.read_text(encoding="utf-8", errors="ignore"))
        if not har_data:
            log.error("Could not parse HAR file")
            return 2
        log.info("Loaded HAR: %d endpoint(s) from %s", len(har_data["endpoints"]), har_path)

    # Auth headers: --token > HAR-derived > nothing
    auth_headers = {}
    if args.token:
        auth_headers = {"Authorization": f"Bearer {args.token}"}
    elif har_data and har_data.get("auth_headers"):
        auth_headers = har_data["auth_headers"]
        log.info("Auth header recovered from HAR capture")

    overrides = {}
    if args.confidence is not None:
        overrides["confidence_threshold"] = args.confidence
    if args.jwt_attacks:
        overrides["jwt_attacks"] = True

    scan_options = resolve_profile(args.profile, overrides)
    log.info("Scan options: %s", json.dumps(scan_options, separators=(",", ":")))

    # Drive the scan through stdout-based logging so the CLI feels lively
    def progress(msg: str):
        print(msg, flush=True)

    # When HAR data supplied, splice its endpoints into the spec list by
    # extending an in-memory "synthetic" spec that the scanner can parse.
    if har_data and not spec_content:
        synthetic = {
            "openapi": "3.0.0",
            "info": {"title": "HAR-derived spec", "version": "1.0.0"},
            "servers": [{"url": har_data["base_url"]}],
            "paths": {},
        }
        for ep in har_data["endpoints"]:
            try:
                method, path_with_q = ep.split(" ", 1)
                path = path_with_q.split("?", 1)[0]
                synthetic["paths"].setdefault(path, {})[method.lower()] = {"summary": "har"}
            except Exception:
                continue
        import yaml as _yaml
        spec_content = _yaml.safe_dump(synthetic)

    base_url = args.target.rstrip("/")
    report = start_scan(
        spec_content=spec_content,
        base_url=base_url,
        auth_headers=auth_headers,
        scan_options=scan_options,
        logger=progress,
    )

    # ----- Emit output -----
    findings = report.get("vulnerabilities", [])
    print()
    log.info("Scan complete: status=%s, findings=%d, endpoints=%d",
             report.get("status"), len(findings), len(report.get("endpoints", [])))

    if args.output:
        Path(args.output).write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
        log.info("Full report saved to %s", args.output)

    if args.format == "json":
        print(json.dumps(report, indent=2, default=str))
    elif args.format == "summary" or not args.format:
        _print_summary(report)

    # Exit code: non-zero if any High/Critical confirmed findings (so CI fails)
    if args.fail_on:
        threshold = args.fail_on.lower()
        sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        cutoff = sev_rank.get(threshold, 0)
        for f in findings:
            if sev_rank.get(str(f.get("severity", "")).lower(), 0) >= cutoff:
                log.warning("Exit code 3: at least one finding meets --fail-on=%s", threshold)
                return 3
    return 0


def _print_summary(report: dict) -> None:
    """Pretty-print a one-screen summary for human eyes."""
    findings = report.get("vulnerabilities", [])
    print("=" * 72)
    print(f"  Target:       {report.get('target')}")
    print(f"  Status:       {report.get('status')}")
    print(f"  Findings:     {report.get('findings_count', len(findings))}")
    print(f"  Endpoints:    {len(report.get('endpoints', []))}")
    mitre = report.get("mitre_attack_summary") or {}
    if mitre.get("by_tactic"):
        print(f"  MITRE Tactics: {', '.join(f'{k}({v})' for k, v in mitre['by_tactic'].items())}")
    print("=" * 72)
    if not findings:
        print("  No confirmed vulnerabilities. (Profile + confidence threshold gate may be filtering low-signal hits.)")
        return
    for f in findings:
        sev = str(f.get("severity", "?")).upper().ljust(8)
        conf = str(f.get("confidence", "?")).rjust(3)
        mitre_id = (f.get("mitre_attack") or {}).get("id", "    ")
        name = f.get("name", "<unknown>")
        path = f.get("path") or (f.get("evidence") or {}).get("path", "")
        print(f"  [{sev}] CONF={conf} {mitre_id:10} {name}")
        if path:
            print(f"           at {path}")


# ---------------------------------------------------------------------------
# Subcommand: discover
# ---------------------------------------------------------------------------
def cmd_discover(args: argparse.Namespace) -> int:
    from scanner.discovery import discover_attack_surface

    log = logging.getLogger("cli.discover")
    log.info("Running discovery for %s", args.target)
    result = discover_attack_surface(args.target, max_subdomains=args.max, probe=not args.no_probe)

    print(json.dumps(result, indent=2))
    log.info("Discovery complete: apex=%s, subs=%d, live=%d",
             result["apex"], len(result["subdomains"]), len(result["live_urls"]))
    return 0


# ---------------------------------------------------------------------------
# Subcommand: profiles
# ---------------------------------------------------------------------------
def cmd_profiles(args: argparse.Namespace) -> int:
    from scanner.profiles import list_profiles
    print("Available scan profiles:\n")
    for name, desc in list_profiles():
        print(f"  {name:9s}  {desc}")
    return 0


# ---------------------------------------------------------------------------
# Subcommand: version
# ---------------------------------------------------------------------------
def cmd_version(args: argparse.Namespace) -> int:
    print("API Sentinel CLI 1.0.0")
    return 0


# ---------------------------------------------------------------------------
# Argument parser
# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="api-sentinel",
        description="API Sentinel — Dynamic + Static API security scanner with zero-FP verification round.",
    )
    p.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")
    sub = p.add_subparsers(dest="command", required=True)

    # scan
    s = sub.add_parser("scan", help="Run a full scan against an API")
    s.add_argument("--target", required=True, help="Base URL of the target API")
    s.add_argument("--spec", help="OpenAPI / Swagger spec file")
    s.add_argument("--har",  help="HAR file (Burp/ZAP/DevTools export)")
    s.add_argument("--token", help="Bearer token for authenticated scans")
    s.add_argument("--profile", default="standard",
                   choices=["passive", "quick", "standard", "deep"],
                   help="Profile preset (default: standard)")
    s.add_argument("--jwt-attacks", action="store_true",
                   help="Enable JWT confusion / weak-secret attacks (implied by --profile deep)")
    s.add_argument("--confidence", type=int,
                   help="Override confidence threshold (0-100); higher = stricter")
    s.add_argument("--fail-on", choices=["low", "medium", "high", "critical"],
                   help="Exit with code 3 if any finding at or above this severity")
    s.add_argument("--output", "-o", help="Write the full JSON report to this path")
    s.add_argument("--format", choices=["summary", "json"], default="summary",
                   help="Stdout format (default: summary)")
    s.set_defaults(func=cmd_scan)

    # discover
    d = sub.add_parser("discover", help="Run subdomain + cert-transparency recon only")
    d.add_argument("--target", required=True, help="Apex domain or URL")
    d.add_argument("--max", type=int, default=50, help="Max subdomains to keep")
    d.add_argument("--no-probe", action="store_true", help="Skip liveness probing")
    d.set_defaults(func=cmd_discover)

    # profiles
    pr = sub.add_parser("profiles", help="List available scan profiles")
    pr.set_defaults(func=cmd_profiles)

    # version
    v = sub.add_parser("version", help="Show CLI version")
    v.set_defaults(func=cmd_version)

    return p


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    _configure_logging(args.verbose)

    # Most subcommands need Django settings for ORM access (the scan engine
    # imports OASTEvent etc.). Set it up minimally if not already configured.
    if args.command == "scan":
        os.environ.setdefault("DJANGO_SETTINGS_MODULE", "api_sentinel.settings")
        try:
            import django
            django.setup()
        except Exception as e:
            logging.warning("Django setup skipped: %s — DB-backed features will be unavailable.", e)

    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
