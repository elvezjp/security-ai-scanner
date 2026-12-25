"""Command-line interface.

Exit codes:
    0  scan completed, no finding at or above the --fail-on threshold
    1  scan completed, findings at or above the threshold (CI gate)
    2  scan failed (bad arguments, engine error, parse error)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .config import FAIL_ON_CHOICES, OUTPUT_FORMATS, ScanConfig
from .connection import enclosing_repository, load_connection_settings
from .exceptions import ScannerError, get_published_summary

EXIT_OK = 0
EXIT_GATE_FAILED = 1
EXIT_ERROR = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="security-ai-scanner",
        description=(
            "AI-powered security scanner: agentic LLM analysis of a source "
            "repository with SARIF / JSON / Markdown output."
        ),
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser(
        "scan", help="Scan a repository directory for security issues"
    )
    scan.add_argument("target", type=Path, help="Path to the repository to scan")
    scan.add_argument(
        "-o",
        "--output-dir",
        type=Path,
        default=Path("security-scan-results"),
        help="Directory for scan outputs (default: ./security-scan-results)",
    )
    scan.add_argument(
        "--engine",
        default=None,
        choices=("claude", "openai"),
        help=(
            "AI engine backend: 'claude' (Claude Agent SDK, hosted API or "
            "Anthropic-compatible --base-url) or 'openai' (built-in "
            "read-only loop for OpenAI-compatible endpoints; requires "
            "--base-url and --model) (default: claude)"
        ),
    )
    scan.add_argument(
        "--model",
        default=None,
        help=(
            "Model passed to the engine (or set SAIS_MODEL). Optional for "
            "--engine claude; required for --engine openai, which has no "
            "default on purpose: some servers ignore the model field, and "
            "a guessed default would record a wrong model name in the "
            "scan outputs"
        ),
    )
    scan.add_argument(
        "--base-url",
        default=None,
        help=(
            "Endpoint to scan with instead of the hosted API. For "
            "--engine claude: an Anthropic-compatible server, e.g. "
            "http://127.0.0.1:8000. For --engine openai: an "
            "OpenAI-compatible server, e.g. http://127.0.0.1:11434/v1"
        ),
    )
    scan.add_argument(
        "--auth-token",
        default=None,
        help=(
            "Auth token for --base-url (local servers often accept any "
            "value). Command-line arguments are visible in process lists "
            "and shell history; for real credentials prefer the "
            "SAIS_AUTH_TOKEN environment variable instead"
        ),
    )
    scan.add_argument(
        "--structured-output",
        dest="structured_output",
        action=argparse.BooleanOptionalAction,
        default=None,
        help=(
            "Request schema-constrained output (default: on for the hosted "
            "API, off with --base-url)"
        ),
    )
    scan.add_argument(
        "--language",
        default="en",
        choices=("en", "ja"),
        help="Language for finding descriptions and the report (default: en)",
    )
    scan.add_argument(
        "--context",
        default=None,
        help="Extra security context for the scan (threat model notes, scope)",
    )
    scan.add_argument(
        "--fail-on",
        default="high",
        choices=FAIL_ON_CHOICES,
        help=(
            "Exit with code 1 if a finding at or above this severity exists "
            "(default: high; use 'none' to disable the gate)"
        ),
    )
    scan.add_argument(
        "--format",
        dest="formats",
        action="append",
        choices=OUTPUT_FORMATS,
        default=None,
        help=(
            "Additional derived output; repeatable (native findings.json and "
            "summary.json are always written; default: all of "
            + ", ".join(OUTPUT_FORMATS)
            + ")"
        ),
    )
    scan.add_argument(
        "--max-turns",
        type=int,
        default=100,
        help="Maximum agent turns for the scan (default: 100)",
    )
    scan.add_argument(
        "--max-tokens",
        dest="max_total_tokens",
        type=int,
        default=None,
        metavar="N",
        help=(
            "Total-token budget for the scan (openai engine): stop early "
            "when reached, keep the findings collected so far, and mark "
            "summary.json with stopped=budget_exceeded (default: no cap)"
        ),
    )
    scan.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help=(
            "Do not scan paths matching this pattern (fnmatch; * also matches /), "
            "such as generated results. Repeatable; recorded in summary.json"
        ),
    )
    scan.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Stream the agent's progress commentary to stderr",
    )
    scan.add_argument(
        "--json",
        dest="json_summary",
        action="store_true",
        help=(
            "Print the machine-readable scan summary as JSON to stdout "
            "instead of the human-readable one, including a published error "
            "summary when exit code is 2 (for agents and scripts)"
        ),
    )

    scan.add_argument(
        "--notify-webhook",
        default=None,
        metavar="URL",
        help=(
            "Webhook URL to POST the run summary to on completion or "
            "failure (or set SAIS_NOTIFY_WEBHOOK; the URL is treated as a "
            "secret and never printed)"
        ),
    )
    scan.add_argument(
        "--notify-format",
        default="generic",
        choices=("generic", "discord", "slack"),
        help=(
            "Webhook payload format: generic JSON, or a Discord/Slack "
            "incoming-webhook message (default: generic)"
        ),
    )

    mcp = subparsers.add_parser(
        "mcp",
        help=(
            "Serve the scanner as an MCP server on stdio (requires the "
            "'mcp' extra: pip install 'security-ai-scanner[mcp]')"
        ),
    )
    for command in (scan, mcp):
        command.add_argument("--profile", help="Machine connection profile (or SAIS_PROFILE)")
        command.add_argument("--auth-token-file", type=Path, help="Private credential file (or SAIS_AUTH_TOKEN_FILE)")
        command.add_argument(
            "--reasoning-effort",
            help=(
                "Reasoning effort sent to an --engine openai server as "
                "reasoning_effort, passed through as given (for example low, "
                "high, none or 1; or set SAIS_REASONING_EFFORT). Not sent "
                "when unset"
            ),
        )
    mcp.add_argument("--engine", choices=("claude", "openai"))
    mcp.add_argument("--base-url")
    mcp.add_argument("--model")
    mcp.add_argument("--auth-token")
    return parser


def _connection_from_args(args, target=None):
    if args.auth_token is not None:
        print("warning: --auth-token values are visible in process lists and shell history; prefer a file or environment variable", file=sys.stderr)
    return load_connection_settings(
        prefix="SAIS", target=target, profile=args.profile, engine=args.engine,
        base_url=args.base_url, model=args.model, auth_token=args.auth_token,
        auth_token_file=args.auth_token_file, reasoning_effort=args.reasoning_effort,
    )


def _config_from_args(args: argparse.Namespace) -> ScanConfig:
    return ScanConfig(
        target=args.target,
        output_dir=args.output_dir,
        **_connection_from_args(args, args.target).as_kwargs(args.target),
        language=args.language,
        context=args.context,
        fail_on=args.fail_on,
        formats=tuple(args.formats) if args.formats else OUTPUT_FORMATS,
        max_turns=args.max_turns,
        max_total_tokens=args.max_total_tokens,
        verbose=args.verbose,
        structured_output=args.structured_output,
        exclude=tuple(args.exclude),
    )


def _print_summary(result, config: ScanConfig) -> None:
    findings = result.output.findings
    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    breakdown = ", ".join(f"{sev}: {n}" for sev, n in counts.items()) or "none"
    status = "incomplete" if result.summary["status"] == "incomplete" else "complete"
    print(f"Scan {status}: {len(findings)} finding(s) ({breakdown})")
    for path in result.written_files:
        print(f"  wrote {path}")
    # A self-hosted endpoint bills nothing, so reporting the engine's
    # token-derived estimate as a dollar cost would be misleading.
    if result.engine_result.total_cost_usd is not None and not config.base_url:
        print(f"  engine cost: ${result.engine_result.total_cost_usd:.4f}")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        from .runner import run_scan

        webhook_url = args.notify_webhook or os.environ.get(
            "SAIS_NOTIFY_WEBHOOK"
        )

        try:
            config = _config_from_args(args)
            result = run_scan(config)
        except (ScannerError, ValueError) as exc:
            published_summary = get_published_summary(exc)
            print(f"error: {exc}", file=sys.stderr)
            if webhook_url:
                from .notify import send_notification

                send_notification(
                    webhook_url,
                    args.notify_format,
                    published_summary,
                    error=str(exc),
                    target=str(args.target),
                )
            if args.json_summary and published_summary is not None:
                print(json.dumps(published_summary, ensure_ascii=False))
            return EXIT_ERROR
        if webhook_url:
            from .notify import send_notification

            send_notification(webhook_url, args.notify_format, result.summary)
        if args.json_summary:
            print(json.dumps(result.summary, ensure_ascii=False))
        else:
            _print_summary(result, config)
        if result.engine_result.stopped_reason:
            print(
                f"warning: scan stopped early ({result.engine_result.stopped_reason}); "
                "findings may be incomplete.",
                file=sys.stderr,
            )
        if result.gate_failed:
            print(
                f"CI gate: findings at or above '{config.fail_on}' severity "
                "were detected.",
                file=sys.stderr,
            )
            return EXIT_GATE_FAILED
        return EXIT_OK

    if args.command == "mcp":
        try:
            from .mcp_server import main as mcp_main
        except ImportError:
            print(
                "error: the MCP server needs the 'mcp' extra — install with "
                "pip install 'security-ai-scanner[mcp]'",
                file=sys.stderr,
            )
            return EXIT_ERROR
        try:
            return mcp_main(connection=_connection_from_args(args, enclosing_repository(Path.cwd())))
        except (ScannerError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_ERROR

    parser.error(f"Unknown command: {args.command}")  # pragma: no cover
    return EXIT_ERROR  # pragma: no cover


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
