# Changelog

[English](./CHANGELOG.md) | [日本語](./CHANGELOG_ja.md)

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- **Evidence verification** (`verify.py`, #55): every model finding is checked
  against the scan root after parsing. A finding on a file that does not exist
  is discarded; a quote found at other lines corrects the location; a quote
  that cannot be found keeps the finding and marks it `evidence_verified:
  false`. Counts by reason are in `summary.json` under `verification`
- The openai engine records which prepass candidate files the model opened
  and asks once for the unread ones before accepting a final answer
  (`candidate_coverage` in `summary.json`)
- Prompt data blocks (`--context`, prepass facts) use tags with a random
  per-run suffix, so a forged closing tag inside the data cannot end the block
- The openai engine's tools no longer read `.git` (credentialed remote URLs)
- Line numbers count only LF as a line break (CRLF is one break; a lone CR is
  an ordinary character), as Git does. Form
  feed, U+0085, U+2028 and U+2029 previously shifted later line numbers
- New prepass candidates: words mixing Latin with look-alike letters
  (homoglyphs), U+0085/U+2028/U+2029, and lockfile entries resolved over HTTP,
  with credentials, or outside the default registries
- Variation selectors outside a legitimate variation sequence are now a `high`
  prepass finding (CWE-1427): each can encode one invisible byte. Hangul
  fillers, direction marks, soft hyphen, invisible math operators and other
  invisible format characters are new candidates
- The openai engine never turns an early stop into a crash or a clean pass:
  the final request keeps the same tools and refuses further tool calls (at
  most 2), a request reaching 85% of the reported context window or a
  truncated generation stops the scan as `stopped: context_limit`, and a
  stopped scan without an answer is `incomplete` with no findings (#67); from
  60% of the window, older tool results are cleared (the latest 6 are kept)
  so the scan can continue
- `read_file` shows lines up to 2,000 characters whole (was 500) and stops
  one result at 60,000 characters with the offset to continue from; the
  prepass `long_line` blind spot now starts above 2,000 characters
- `language` must be `en` or `ja` (the MCP tool passed any string into the
  system prompt); webhook URLs must be http or https and redirects are refused; the Action rejects an output directory with line breaks; the report shows the
  target path in a code span that backticks cannot close

### Added

- `--reasoning-effort`, `SAIS_REASONING_EFFORT` and the profile field
  `reasoning_effort` for the openai engine (#66)
- `--exclude GLOB` (repeatable) skips generated paths in the prepass and the
  engine's tools and records them as `prepass.exclusions`
- `diagnostics` in `summary.json` (openai engine, metadata only): per-request
  outcome, finish reason, duration, tokens and sizes; error summaries also
  carry `engine`, `duration_ms`, `total_tokens` and `provenance`. An empty
  answer is retried once (#68)

- Unknown finding severity or confidence now fails the run (exit 2) instead of
  being rounded to `info` / `medium`. On the text-parsing path used with
  `--base-url` (local LLMs), a model that wrote a severity such as "重大" or
  "severe" previously turned a critical issue into `info` and passed the gate
- Finding file paths that are absolute, start with `~` or a URI scheme or drive
  letter, contain a backslash,
  or contain `..` now fail the run instead of being rewritten; CWE values are
  normalized to the `CWE-<n>` form required by the native schema
- In the text fallback parser, a findings block that fails validation is no
  longer skipped, so a quoted "clean" block from the scanned repository cannot
  become the accepted result
- The `openai` engine's `read_file` and `grep` tools now mark lines they cut
  (`[line truncated: N more characters]`) instead of truncating them silently,
  so code hidden after a run of padding no longer looks like a complete line
- **Deterministic prepass** (`prepass.py`) runs before the engine without a
  model. Bidirectional control characters (Trojan Source, CWE-451) and
  invisible Unicode tag characters (CWE-1427) become `high` findings the engine
  cannot drop, so a prompt-injected "clean" answer no longer hides them.
  Instruction-like text aimed at AI tools, zero-width characters, agent
  configuration files, install hooks, CI configuration and long encoded strings
  are passed to the engine as candidates to judge; files and lines the read
  tools cannot fully show are passed as blind spots. `summary.json` records the
  result under `prepass`
- The scan prompt now covers malicious or planted code (backdoors, obfuscated
  payloads, install hooks, CI tampering) and content aimed at AI tools

### Changed

- Declared the project license with the SPDX expression `MIT` and made the
  Claude Agent SDK an explicit `claude` extra instead of a mandatory dependency
- Added packaged third-party notices, code provenance, and contribution-license
  requirements for collaborative development
- Added release SBOM generation and distribution license checks

## [0.3.0] - 2026-08-25

### Added

- **Native artifact schema version 1**: `summary.json` and `findings.json` now
  share a UUID `run_id`, UTC `generated_at`, tool version, run `status`, and
  resolved Git or filesystem subject identity
- **Artifact integrity metadata**: native output descriptors record each
  artifact's relative path, SHA-256 digest, and byte count; summary counts are
  checked against findings
- **OpenAI-compatible read-only engine**: a built-in agent loop connects to
  OpenAI-compatible local endpoints while exposing only sandboxed `read_file`,
  `glob`, and `grep` tools
- Authoritative JSON Schemas plus deterministic completed, incomplete, and
  error fixtures generated through the real runner for cross-repository
  conformance testing with `quality-keeper`

### Changed

- **Breaking native format boundary**: 0.3.0 schema-version-1 artifacts are not
  compatible with the released 0.2.0 `summary.json` and `findings.json` shape
- Native `findings.json` and `summary.json` are always emitted; `--format`
  selects additional derived artifacts such as SARIF and Markdown
- Artifact publication now holds an output-directory lock, invalidates stale
  summaries, atomically replaces each file, and commits `summary.json` last as
  the completion marker
- Completed, incomplete, and error runs are explicit. Execution failures write
  a schema-valid `status: "error"` summary on a best-effort basis after
  publication begins. Exit-code meanings remain 0 (pass), 1 (local gate
  failure), and 2 (execution error)

## [0.2.0] - 2026-08-09

### Added

- **Agent-friendly summary output**: every scan now writes `summary.json` (severity counts, gate verdict, exit code, duration, output paths) alongside the other outputs, and `scan --json` prints the same object to stdout as a single JSON line for agents and scripts
- `AGENTS.md`: the agent-facing contract (the one command, exit codes, output schema, timing expectations) for coding agents such as Claude Code, Codex, Cursor, and VS Code agents
- README roadmap section (MCP server, webhook notifications, GitHub Action, batch scan, diff scan, triage)
- **MCP server**: `sais mcp` serves the scanner over the Model Context Protocol (stdio) for MCP clients such as Claude Code, VS Code, Cursor, and Codex. Tools: `scan_repository`, `get_summary`, `get_findings`. Requires the optional `mcp` extra (`pip install 'security-ai-scanner[mcp]'`); scan outputs are written to a temp directory, never into the scanned repository
- **Webhook notifications**: `--notify-webhook` (or `SAIS_NOTIFY_WEBHOOK`) POSTs the run summary on completion or failure; `--notify-format` selects `generic` JSON or a `discord` / `slack` incoming-webhook message. Chat formats carry severity counts only — no finding details. Notification failures never change the scan's exit code, and the webhook URL is never printed
- **GitHub Action**: the repository now ships a composite action (`action.yml`) that installs the scanner, runs a scan, and exposes `sarif-file` / `summary-file` / `exit-code` outputs for use with `codeql-action/upload-sarif`
- **Claude Code skill**: `skills/sais-scan/SKILL.md` — a ready-made skill that runs `sais`, reads the JSON summary, and reports findings as review leads
- **Local LLM support**: `--base-url` points the scan at any self-hosted, Anthropic-compatible inference server, so repository contents never leave your infrastructure
- `--auth-token` for the local endpoint, and `--structured-output` / `--no-structured-output` to control schema-constrained output
- Every model slot the agent harness uses (opus / sonnet / haiku / subagent) is pinned to `--model` when `--base-url` is set, since a local server usually serves a single model
- Hosted credentials (`ANTHROPIC_API_KEY`, `CLAUDE_CODE_OAUTH_TOKEN`) are cleared from the agent subprocess environment when a custom `--base-url` is used, so they cannot take precedence over the local endpoint

- **CI**: test matrix across Linux / Windows / macOS on Python 3.11 and 3.14, plus a build job that verifies the scan prompt is packaged into the wheel
- **Release workflows**: tag-triggered PyPI publish and a manually-triggered TestPyPI publish, both authenticating via Trusted Publisher (OIDC) — no API token stored. The PyPI job refuses to publish when the git tag and `pyproject.toml` version disagree
- GitHub Actions are pinned to commit SHAs rather than mutable tags, with dependabot configured to propose updates

### Changed

- **Python 3.11 or higher is now required** (was 3.10)
- Structured output now defaults to off when `--base-url` is set; the scanner asks for a fenced JSON block and parses that instead
- The engine's token-derived cost estimate is no longer printed for a self-hosted endpoint, where no billing occurs

### Security

Fixes for three findings from a self-scan of this repository ([#14](https://github.com/elvezjp/security-ai-scanner/issues/14)):

- **CI gate bypass in unstructured-output mode** (SAIS-0001, CWE-345): findings are now parsed only from the agent's final response, never from intermediate transcript text that may quote the scanned (untrusted) repository. If more than one schema-conforming JSON block appears in that text, the scan fails instead of silently picking one
- **Auth token exposure** (SAIS-0002, CWE-214): the auth token for `--base-url` can now be supplied via the `SAIS_AUTH_TOKEN` environment variable; help text and README warn that command-line arguments leak into process lists and shell history. An explicit `--auth-token` always wins over the environment, including when it is empty
- **Markdown injection in the report** (SAIS-0003, CWE-116): code fences around evidence are sized dynamically so embedded backticks cannot close them early, finding titles are collapsed onto one line, and block openers in description, recommendation, and summary text are escaped — ATX headings, code fences, and Setext underline / thematic-break lines (`===`, `---`, `___`, `***`)

## [0.1.0] - 2026-07-29

### Added

- Initial release
- `security-ai-scanner scan` command (short alias: `sais`) for agentic security scans of a repository directory
- Claude Agent SDK engine with read-only tool policy (Read / Glob / Grep only; Bash, Write, Edit, and network tools disallowed)
- Structured findings via JSON-Schema-constrained output (title, severity, confidence, file/line, CWE, evidence, recommendation)
- SARIF 2.1.0 export compatible with GitHub Code Scanning (`findings.sarif`)
- JSON export (`findings.json`) and Markdown report (`report.md`)
- CI gate: `--fail-on {critical,high,medium,low,info,none}` with exit code 1 when the threshold is met
- English / Japanese report language (`--language`)
- User-supplied scan context (`--context`), handled as untrusted analysis input
- Engine adapter layer for future backends (`--engine`, default `claude`)
- Python library API: `ScanConfig` / `run_scan`
- Test suite (44 tests) covering findings validation, SARIF export, report generation, orchestration, and the CLI

### Notes

- The scan methodology is an independent implementation inspired by the design of [OpenAI Codex Security](https://github.com/openai/codex-security). No code is shared between the projects.

## Links

- [Repository](https://github.com/elvezjp/security-ai-scanner)
- [Issue Tracker](https://github.com/elvezjp/security-ai-scanner/issues)

## Version Comparison

| Version | Key Features |
|---------|---------------|
| 0.3.0   | Schema-version-1 native artifacts, run identity, integrity metadata, atomic publication, explicit incomplete/error states, OpenAI-compatible read-only engine, cross-repository conformance fixtures |
| 0.2.0   | Local LLM support (`--base-url`), agent summary output (`--json`), MCP server, webhook notifications, GitHub Action, Claude Code skill, self-scan security fixes, Python 3.11+ |
| 0.1.0   | Initial release — agentic scan, SARIF/JSON/Markdown output, CI gate |
