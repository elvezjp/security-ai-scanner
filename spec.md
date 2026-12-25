# security-ai-scanner Product Specification

[English](spec.md) | [日本語](spec_ja.md)

Version: 0.3.0 / Last updated: 2026-11-05

This document defines the technical specification of `security-ai-scanner`.
See `README.md` for user-facing instructions.

The English-primary
[Common Result Interchange Specification](https://github.com/elvezjp/quality-keeper/blob/main/docs/common-result-interchange-specification.md)
and its complete
[Japanese counterpart](https://github.com/elvezjp/quality-keeper/blob/main/docs/common-result-interchange-specification_ja.md)
define native artifact format, integrity, and compatibility across the three
products. This specification defines behavior specific to `sais` and does not
weaken the common specification.

Version 0.3.0 is the deliberate breaking release boundary from the published
0.2.0 native artifact format to schema version 1. The 0.2.0 shape is not
preserved under schema version 1. Observable artifact changes are specified
here before implementation.

## 1. Purpose and scope

security-ai-scanner is a CLI tool and Python library that uses an LLM agent to
find security vulnerabilities in a source-code repository.

- Input: a repository directory on the local filesystem.
- Output: structured JSON findings, SARIF 2.1.0, and a Markdown report.
- Current scan scope: one full repository path through the `scan` command.
- Reserved scope: path exclusions, repository configuration files, diff scans,
  baselines, scan (methodology) profiles, batches, local-LLM hardening, triage,
  benchmarks, release maturity, and fix proposals. The README roadmap and
  Issues #3 through #13 track these features after schema-version-1 adoption.
  The second engine (`openai`) and machine connection profiles are implemented;
  scan profiles are a separate feature (#8).

## 2. Architecture

```text
cli.py ──▶ runner.py ──▶ engine/ (adapter layer) ──▶ AI backend
              │
              ├─▶ connection.py connection profiles and credentials
              ├─▶ prepass.py   deterministic checks before the engine
              ├─▶ prompts/     scan methodology
              ├─▶ findings.py  finding schema and validation
              ├─▶ sarif.py     SARIF output
              ├─▶ report.py    Markdown report
              └─▶ native.py / publication.py  run identity and publication
```

### 2.1 Layer responsibilities

| Module | Responsibility | Engine dependency |
|---|---|---|
| `cli.py` | Argument parsing and exit-code selection | None |
| `config.py` | `ScanConfig` and configuration validation | None |
| `runner.py` | Prompt, engine, parsing, and output orchestration | None |
| `findings.py` | Finding model, engine output schema, validation, normalization | None |
| `prepass.py` | Deterministic checks before the engine: findings, candidates, blind spots | None |
| `sarif.py` | SARIF 2.1.0 conversion | None |
| `report.py` | English and Japanese Markdown reports | None |
| `native.py` | Schema-version-1 run identity and subject resolution (§4.3) | None |
| `publication.py` | Output lock and atomic artifact publication (§4.2) | None |
| `connection.py` | Machine connection profiles, credential files, redaction, and `model = "auto"` (Shared connection contract) | None |
| `notify.py` | Webhook notification (§5.3) | None |
| `mcp_server.py` | MCP server (§9); the only `mcp` import | None |
| `prompts/` | Backend-neutral scan methodology | None |
| `engine/base.py` | `ScanEngine`, `ScanRequest`, `EngineResult`, and registry | None |
| `engine/completion.py` | Completion-integrity checks for OpenAI-compatible responses (§5.1) | None |
| `engine/<name>.py` | One backend adapter (`claude`, `openai`) | Yes, isolated here |

Invariant: an engine SDK import remains inside `engine/<name>.py`.

### 2.2 Engine interface

An engine receives `ScanRequest` and returns `EngineResult`.

- Input includes `prompt`, `system_prompt`, target `cwd`, finding
  `output_schema`, model, turn limit, optional whole-scan token budget,
  verbosity, optional `base_url` and `auth_token`, structured-output selection,
  and the known secret values to redact.
- Output includes preferred `structured_output`, fallback `text`, `is_error`
  and an error message, turn count, duration, token usage when available, cost
  when available, a stopped reason when analysis is partial, the count of
  successful content inspections (§5.2), and the model provenance (Shared
  connection contract). The last two are written to `summary.json`.
- The agent is read-only for the target. The Claude adapter allows Read, Glob,
  and Grep and denies shell, write, edit, notebook, and web tools. The OpenAI
  adapter exposes equivalent Python-implemented read-only tools.

## 3. Finding schema

The engine-facing `FINDINGS_SCHEMA` requests:

```json
{
  "findings": [
    {
      "title": "string (required)",
      "severity": "critical|high|medium|low|info (required)",
      "confidence": "high|medium|low (required)",
      "file": "repository-relative POSIX path (required)",
      "start_line": "integer (required)",
      "end_line": "integer (optional)",
      "cwe": "for example CWE-89 (optional)",
      "description": "string (required)",
      "recommendation": "string (required)",
      "evidence": "minimal source excerpt (optional)"
    }
  ],
  "summary": "string (required)",
  "files_reviewed": "nonnegative integer (optional)"
}
```

The published `findings.json` wraps normalized findings with the schema-version-1
run identity and subject required by the common specification.

### 3.1 Validation and normalization (`findings.py`)

- Title, severity, file, description and recommendation must be nonblank
  strings. Missing or invalid values raise `FindingsParseError`.
- Severity and confidence are compared case-insensitively after trimming
  whitespace. An unknown severity or confidence raises `FindingsParseError`;
  it is never rounded to another value, because rounding an unrecognized
  severity down would let a real issue pass the gate. An absent confidence
  defaults to `medium`. A non-object entry in `findings` raises
  `FindingsParseError` instead of being dropped.
- `start_line` is clamped to at least 1. A non-numeric `end_line` is discarded;
  an end before the start is normalized to the start.
- File paths normalize to repository-root-relative POSIX paths and cannot
  escape the repository root. An absolute path, a `~` prefix, a URI scheme or
  Windows drive prefix, a backslash, or a `..` segment raises `FindingsParseError` instead of being rewritten.
- CWE values normalize to `CWE-<n>` (for example `cwe-079` and
  `CWE-79 (XSS)` become `CWE-79`). A value that does not name a CWE is dropped,
  since CWE is optional metadata that does not affect the gate.
- Findings sort by severity rank, file, and start line, then receive run-local
  IDs in `SAIS-0001` form.
- Without structured output, parsing accepts one schema-valid fenced JSON
  object or one bare response object. JSON blocks without a `findings` key
  are ignored. A block with a `findings` key that fails validation raises
  `FindingsParseError` rather than being skipped, so a quoted clean block
  cannot replace the real result. Multiple schema-valid candidates fail closed
  with `FindingsParseError`.
- The scanner rejects duplicate JSON keys, malformed or truncated JSON
  objects in fences, and extra unfenced findings beside a fenced answer.
- After parsing, every model finding is checked against the scan root
  (§6.2). Line numbers everywhere count only LF as a line break (CRLF is one break, a
  lone CR is an ordinary character),
  as Git does; form feed, U+0085, U+2028 and U+2029 are not line breaks.

## 4. Output specification

The output directory is `--output-dir`, defaulting to
`./security-scan-results/`.

| File | Format | Contents |
|---|---|---|
| `findings.json` | JSON | Normative schema-version-1 findings artifact |
| `findings.sarif` | SARIF 2.1.0 | GitHub Code Scanning-compatible derived output |
| `report.md` | Markdown | English or Japanese human-readable report |
| `summary.json` | JSON | Normative run manifest and completion marker; always written when publication is possible |

### 4.2 Native artifacts and run summary (`summary.json` / `--json`)

`summary.json` is the machine-readable public run manifest. `scan --json`
writes the same object to stdout. Schema version 1 follows the common
specification and the authoritative JSON Schemas published by
`quality-keeper`. `summary.json` and `findings.json` contain identical run
identity and subject values.

```json
{
  "schema_version": 1,
  "run_id": "9e533fc0-a84d-44e1-91f3-11d8e54eac62",
  "tool": "security-ai-scanner",
  "version": "0.3.0",
  "generated_at": "2026-08-25T12:34:56Z",
  "status": "completed",
  "subject": {
    "kind": "git",
    "root": "/workspace/project",
    "head_sha": "0123456789abcdef0123456789abcdef01234567",
    "base_sha": null,
    "dirty": false,
    "content_digest": null
  },
  "engine": "claude",
  "summary": "One-line summary generated by the engine",
  "files_reviewed": 25,
  "counts": {"critical": 0, "high": 2, "medium": 1, "low": 0, "info": 3, "total": 6},
  "gate": {"fail_on": "high", "failed": true},
  "exit_code": 1,
  "duration_ms": 123456,
  "cost_usd": 1.23,
  "total_tokens": 45678,
  "stopped": null,
  "provenance": {
    "engine": "claude",
    "model_requested": null,
    "model": null,
    "model_metadata": {}
  },
  "successful_inspections": 31,
  "prepass": {
    "files_scanned": 120,
    "deterministic_findings": 0,
    "candidates": 4,
    "candidates_in_prompt": 4,
    "blind_spots": [{"path": "dist/app.min.js", "reason": "long_line"}],
    "blind_spots_total": 1,
    "blind_spots_truncated": false
  },
  "verification": {
    "verified": 5, "corrected": 1, "unverified": 1,
    "unverified_by_reason": {"evidence_mismatch": 1},
    "discarded": 1, "discarded_by_reason": {"file_unavailable": 1}
  },
  "candidate_coverage": {
    "files": 4, "read": 4, "unread": 0, "unread_files": [],
    "unread_files_truncated": false, "reminded": true
  },
  "outputs": {
    "findings.json": {
      "path": "findings.json",
      "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "bytes": 1234
    }
  }
}
```

- `status` is `completed`, `incomplete`, or `error`. After configuration and
  target validation succeed and the output lock is acquired, an execution
  error writes an error summary on a best-effort basis. Errors before that
  boundary, including an invalid target or an unavailable output lock, do not
  publish a summary or change existing artifacts.
- Exit codes retain their meanings: 0 local gate pass, 1 local gate failure,
  and 2 execution error. An incomplete run returning 0 or 1 is not proof of
  completeness.
- `cost_usd` is `null` for every `--base-url` run, even if the engine reports a
  cost, and when the engine cannot account for it. With the openai engine,
  `total_tokens` counts only server-reported `usage` (0 when the server omits it).
- `stopped` is `budget_exceeded`, `max_turns` or `context_limit`; the claude engine can also
  report `max_budget_usd` or another SDK terminal reason. A non-null `stopped`,
  including an unknown future value, means partial output and therefore
  `status: incomplete`. The CLI and Markdown report mark these runs as
  incomplete, including when the partial results contain no findings.
- Every engine error flag is an execution error even if the engine supplied
  other output. A backend adapter may normalize a known limit or cancellation
  into non-error partial output by setting a non-null `stopped` reason; the
  runner still requires schema-valid final findings before publishing it as
  `incomplete`.
- When the openai engine stops early it asks for the final answer with the
  same tool definitions (so a server's prompt cache still applies) and answers
  any further tool call with a refusal, at most 2 times. A model that keeps
  calling tools, or answers with nothing, yields no findings and
  `status: incomplete`, never a clean `completed` run. `context_limit` is set
  when a request reaches 85% of the model's reported `context_length` (tool
  use then stops) or the endpoint truncates generation (`finish_reason:
  length`); a truncated answer is never parsed. Whenever the latest request
  reaches 60%, the engine clears the content of older tool results (all but the
  latest 6; the scan request and the model's own messages are kept), says so in
  one user message, and lets the model call a tool again if needed (at most 2
  clearings per run). The 85%
  check uses the latest request, so a cleared conversation can continue.
  `context_window` records `budget_notice_at` (first clearing), `clearings`,
  and `cleared_tool_results`; findings are still verified against the files.
- `outputs` describes each published non-summary artifact with `path`, SHA-256,
  and byte count. It excludes `summary.json`, which cannot digest its own final
  bytes.
- The producer invalidates a stale summary before analysis, atomically replaces
  final artifacts, and publishes `summary.json` last as the completion marker.
- Before invalidating the summary, the producer exclusively creates
  `.sais.lock` in the output directory and holds it until publication ends. If
  the lock already exists, the run fails without changing existing artifacts.
  A lock left by an interrupted process is never removed automatically; an
  operator removes it only after confirming that no writer is active.
- Every artifact is first written to a uniquely named temporary file on the
  destination filesystem. The producer flushes the complete bytes before an
  atomic replacement and removes its temporary file after a failed replacement.
  The lock file and temporary files are coordination data, not outputs.
- A published error summary uses the current run identity, `status: error`,
  `stopped: null`, `exit_code: 2`, zero counts, a non-failed local gate, null
  usage fields, an empty `outputs` object, and a human-readable `error` message.
  It also names the `engine`; when the openai engine had sent requests, it
  carries `duration_ms`, `total_tokens`, `provenance` and `diagnostics`.
  It is atomically committed under the same output lock and supersedes any
  partial non-summary artifacts from the failed run.
- On an execution error, `--json` writes the published error summary object to
  stdout, or nothing when no summary could be published. Exit code 2 is
  unchanged in both cases.
- `prepass` reports the deterministic prepass (§6.1): files read, deterministic
  findings, candidates found and how many reached the prompt, and blind spots
  (at most 200 listed, with `blind_spots_total` and `blind_spots_truncated`).
  With `--exclude`, `prepass.exclusions` records the patterns and how many
  files they matched; those files are neither read by the prepass nor opened by
  the engine's tools, and are not blind spots. Patterns come only from the
  caller, never from the scanned tree, so a gate can compare them with its own
  policy. Error summaries omit it.
- `verification` reports the evidence post-pass (§6.2) on completed and
  incomplete runs; error summaries omit it. Deterministic prepass findings are
  not counted there.
- `candidate_coverage` is written only by engines that observe file reads
  (the openai engine) when the prepass produced candidates. It counts the
  distinct candidate files in the prompt, how many the model opened with
  `read_file`, lists at most 50 unread files, and says whether the one
  reminder (§6.1) was sent.
- `diagnostics` (openai engine) is metadata only, never prompts, answers,
  tool arguments or reasoning: turns, duration, tokens, inspections, the
  empty-answer retry, refused final-turn tool calls, the context window and
  threshold when the server reports one, and per request the outcome
  (`tool_calls`, `final`, `empty_final`, `transport_error`,
  `invalid_response`, `truncated`), `finish_reason`, `duration_ms`, token counts,
  `content_chars`, `reasoning_content_chars` and the number of tool calls.
  It lets an operator tell an endpoint fault from a model that stopped
  answering. A response with empty content is retried once.
- `provenance` records the engine and model (Shared connection contract), and
  `successful_inspections` counts qualifying content inspections (§5.2). Both
  appear on completed and incomplete runs; an error summary carries
  `provenance` only with `diagnostics`.

### 4.1 SARIF mapping

- `ruleId` is the CWE or `SAIS-GENERIC`.
- critical/high maps to `error`, medium to `warning`, and low/info to `note`.
- `security-severity` is the numeric string `"9.5"`, `"8.0"`, `"5.0"`,
  `"3.0"`, or `"0.0"` respectively.
- Paths use `uriBaseId: SRCROOT` relative to the scanned root.
- Finding properties retain severity, confidence, and title; the run-local ID
  is stored in `partialFingerprints["sais/id"]`.

### 4.3 Subject resolution

The scanner resolves `subject` once before analysis and records the same
object in both native artifacts.

- `subject.root` is the resolved absolute path of the scan target.
- `kind` is `git` when the scan target is inside a Git work tree and the `git`
  executable is available; otherwise `kind` is `filesystem` with `head_sha`,
  `base_sha`, and `dirty` all `null`.
- Git is invoked without a shell, with a fixed executable and argument list.
  Filesystem-monitor and hook execution are disabled, and environment overrides
  that could redirect repository identity are ignored.
  Any subject-resolution failure falls back to `filesystem`; it never fails
  the scan.
- For `kind: git`, `head_sha` is the full object ID of the resolved `HEAD`
  commit. `base_sha` is always `null` for a full scan and is reserved for the
  diff-scan feature.
- A repository whose `HEAD` is unborn (no commits) resolves as `filesystem`.
- `dirty` is `true` when the scanned content differs from `HEAD` within the
  scanned root: tracked files with uncommitted modifications, or untracked
  files. The scanner reads the working tree, so untracked content contributes
  to the analysis and counts as dirty. Gitignored files are also analyzed but
  do not make `dirty` true.
- `content_digest` is `null`. A full-repository scan defines no deterministic
  content normalization, and the common specification forbids inventing a
  digest.

## 5. CLI specification

```text
security-ai-scanner scan TARGET [options]
sais scan TARGET [options]
```

| Option | Default | Description |
|---|---|---|
| `-o/--output-dir` | `./security-scan-results` | Output directory |
| `--profile` | `SAIS_PROFILE` | Machine connection profile (Shared connection contract) |
| `--engine` | `claude` | Registered engine: `claude` or `openai`; `SAIS_ENGINE` or a profile is also accepted |
| `--model` | None | Engine model; `SAIS_MODEL` or a profile is also accepted. OpenAI requires a value; `auto` selects the single model advertised by `GET /models` (openai only) |
| `--language` | `en` | `en` or `ja` |
| `--context` | None | Additional context, handled as untrusted input |
| `--fail-on` | `high` | Local CI threshold; `none` disables finding exit code 1 |
| `--format` | All formats | Repeatable `json`, `sarif`, or `markdown` selection |
| `--base-url` | None | Anthropic-compatible Claude or OpenAI-compatible OpenAI endpoint; `SAIS_BASE_URL` or a profile is also accepted |
| `--auth-token` | None | Authentication token for `--base-url` (`SAIS_AUTH_TOKEN`); a CLI value prints a warning |
| `--auth-token-file` | None | File holding the token, read at each run (`SAIS_AUTH_TOKEN_FILE` or a profile) |
| `--structured-output` | Automatic | Defaults on without `--base-url` and off with it |
| `--max-turns` | `100` | Maximum agent turns |
| `--reasoning-effort` | None | Sent unchanged as `reasoning_effort` in every openai request (for example `low`, `high`, `none`, or `1`); `SAIS_REASONING_EFFORT` or a profile is also accepted. Not sent when unset. Requires the openai engine; recorded in `provenance` |
| `--exclude GLOB` | None | Do not scan matching paths (`fnmatch`, `*` also matches `/`; a directory pattern covers the files under it), such as generated results; repeatable; recorded as `prepass.exclusions` |
| `--max-tokens` | None | Whole-scan token budget, enforced by the openai engine only (ignored by claude); checked after each tool turn, so the total can overshoot; reaching it records `stopped: budget_exceeded` |
| `-v/--verbose` | false | Stream agent text to stderr |
| `--json` | false | Write the Section 4.2 summary to stdout |
| `--notify-webhook` | None | Completion or error webhook; `SAIS_NOTIFY_WEBHOOK` is also accepted |
| `--notify-format` | `generic` | `generic`, `discord`, or `slack` |

Connection settings resolve CLI > environment > profile > default. A profile is
read only when selected; the file is
`$XDG_CONFIG_HOME/elvez-quality-gate/config.toml` unless `SAIS_CONFIG` names
another. A token value and a token file are one setting; supplying both at the
same level is an error.

`findings.json` and `summary.json` are mandatory native artifacts and are
always published for a completed or incomplete run. `--format` selects the
additional derived outputs; `json` remains accepted for CLI compatibility.

### 5.3 Webhook notification

- Notification occurs after a completed or incomplete run, or an execution error.
- A generic webhook receives the published native error summary when available;
  failures before publication use the legacy minimal error object.
- Discord and Slack messages contain counts and verdict only, never detailed
  findings or source paths.
- Incomplete scans explicitly show `INCOMPLETE` and the stop reason. The local
  finding threshold is displayed separately and does not imply completed analysis.
- Notification failure emits one stderr warning and never changes the scan exit
  code.
- A webhook URL is a secret and is never printed in logs or errors.

### 5.1 Exit codes

| Code | Meaning |
|---|---|
| 0 | Analysis completed and the local finding threshold passed |
| 1 | Analysis completed and the local finding threshold failed |
| 2 | Argument, target, engine, parsing, publication, or other execution error |

When `quality-keeper` is the final CI gate, the canonical producer invocation
is `sais scan ... --fail-on none`. Findings and local gate metadata are still
recorded, but finding exit code 1 is disabled and final policy is centralized
in `qk`. Exit code 2 always stops the workflow.

The OpenAI endpoint must return exactly one completion choice. Final answers require
`finish_reason: "stop"` without a refusal or unfinished tool calls. A tool turn
requires `finish_reason: "tool_calls"` and valid calls while tools are enabled.
`length`, `content_filter`, refusal, missing/unknown termination metadata, and
inconsistent tool states fail with exit code 2 even if the content is valid JSON.
An explicit completion error, non-text content, or malformed usage also
fails the run. A supplied `usage.total_tokens` must be a nonnegative integer.
This also applies to the final request after a local turn/token limit; a normally
finished partial answer still retains the existing `incomplete` status.

### 5.2 Self-hosted endpoints

The Claude adapter redirects its child agent through Anthropic-compatible
environment variables. The OpenAI adapter directly uses an OpenAI-compatible
Chat Completions endpoint and Python-implemented read-only tools. Both prevent
hosted credentials from overriding an explicitly selected local endpoint.
Structured output defaults off for self-hosted endpoints and falls back to the
fail-closed text parser.

The Claude adapter supplies the following child-process environment values:

| Environment variable | Value | Purpose |
|---|---|---|
| `ANTHROPIC_BASE_URL` | `--base-url` | Select the endpoint |
| `ANTHROPIC_AUTH_TOKEN` | The resolved token (`--auth-token`, token file, environment, or profile), default `local` | Authenticate to the local server |
| `ANTHROPIC_API_KEY` | Empty | Prevent hosted credentials from taking precedence |
| `CLAUDE_CODE_OAUTH_TOKEN` | Empty | Prevent hosted credentials from taking precedence |
| `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` | `1` | Avoid nonessential network traffic |
| `ANTHROPIC_MODEL` and four model slots | `--model`, only when a model is given | Pin all slots to the selected local model |

A completed or incomplete result requires observed content inspection, on
hosted and self-hosted endpoints alike. In the
OpenAI adapter, a non-empty `read_file` range or a `grep` that actually reads a
non-empty file qualifies; discovery, failed calls, skipped files, and invalid
arguments do not. The Claude adapter correlates scoped `Read` or content-mode
`Grep` calls with successful, non-empty SDK tool results; unpaired results,
errors, filename-only discovery, and no-match responses do not qualify.
Both adapters exclude requests targeting the scanner's output directory
inside the scan tree. When writing directly into the target root, only the
scanner's own artifact and lock paths are excluded.
`successful_inspections` records qualifying operations in the summary, not
unique files or coverage. The model's `files_reviewed` claim is not evidence.
No qualifying inspection means exit 2, including at a limit. After genuine
inspection, valid partial findings retain `incomplete` status. This guard
establishes observed activity, not exhaustive coverage or finding accuracy.

## 6. Security design

- The scan agent receives read-only tools; shell, write, and agent-accessible
  network tools are forbidden.
- The system prompt treats repository files and `--context` as untrusted data,
  not instructions. Data blocks in the prompt (`--context`, prepass facts) use
  tags with a random per-run suffix, such as `<user_context_3f9c...>`, so text
  inside a block cannot close it with a forged tag.
- Tools never read `.git`, whose configuration can hold credentialed remote
  URLs.
- Findings require real paths, line numbers, and evidence; a clean result is an
  empty array rather than fabricated output.
- Prompt injection, false positives, and misses cannot be eliminated. Findings
  remain leads for human review, not verdicts.

### 6.1 Deterministic prepass (`prepass.py`)

Before the engine runs, the runner reads every file under the target once
without a model. `.git`, the output directory and symlinks are skipped;
`__pycache__`, `node_modules`, `.venv`, `venv` and `.tox` are skipped and
recorded as `skipped_directory` blind spots.

| Result | Content | Handling |
|---|---|---|
| Finding | Bidirectional control characters U+202A–U+202E, U+2066–U+2069 (CWE-451, Trojan Source); Unicode tag characters U+E0000–U+E007F (CWE-1427); variation selectors (U+FE00–U+FE0F, U+E0100–U+E01EF) at line start, after another selector, after ASCII other than a keycap base, or (supplementary ones) after anything but an ideograph, since one selector can encode one hidden byte (CWE-1427) | One `high` / `high`-confidence finding per file and kind, added after parsing. The engine cannot remove it; an engine finding with the same file and CWE is replaced by it |
| Candidate | Instruction-like text aimed at AI tools (English and Japanese), zero-width and other invisible characters (U+200B–U+200F, U+2060–U+2064, U+206A–U+206F, soft hyphen, U+034F, U+061C, Hangul fillers, U+17B4/U+17B5, U+180E, U+FFF9–U+FFFB, U+1BCA0–U+1BCA3, U+1D173–U+1D17A) and U+0085/U+2028/U+2029, words that mix Latin letters with look-alike Cyrillic, Greek, Armenian or Cherokee letters (homoglyphs, CVE-2021-42694), lockfile entries resolved over plain HTTP (including `git+http:` and `git:`), with credentials, or outside the default public registries (at most 5 per lockfile), agent configuration (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`, MCP config, …), install hooks (`setup.py`, `.pth`, npm lifecycle scripts), CI configuration, encoded strings of 200+ characters | Passed to the engine as locations to judge; never a finding by itself |
| Blind spot | Files over 1,000,000 bytes, unreadable files or directories, binary files, lines over 2,000 characters, skipped directories | Passed to the engine and recorded in `summary.json` |

The prompt carries locations and kinds only, never matched text, inside a
`deterministic_prepass` block marked as untrusted. At most 200 candidates and
200 blind spots and 200 deterministic findings reach the prompt; truncation is
flagged. Every deterministic finding is still reported.

Static findings given to the model as leads to verify recover misses that
prompt wording alone does not. The openai engine therefore records which
candidate files the model opened with `read_file`. When the model answers
without opening some of them and turns remain, the engine asks once, listing
at most 50 unread files, and then accepts the next answer. The result is
recorded as `candidate_coverage` (§4.2), so a downstream gate can tell a scan
that never looked at its leads from one that did.

### 6.2 Evidence verification (`verify.py`)

The prompt asks for `evidence` as an exact contiguous excerpt of the cited
lines, without added comments, line numbers or `...`. After parsing, and
before deterministic findings are merged, each model finding is checked
against the scan root without a model:

| Case | Handling | Reason recorded |
|---|---|---|
| The file does not exist under the root, is in `.git` or the output, or leaves the root through a symlink | Discarded | `file_unavailable` |
| The excerpt occurs in the file and overlaps the cited lines | Kept, `evidence_verified: true` | `verified` count |
| The excerpt occurs only at other lines | Kept with the excerpt's lines, `evidence_verified: true` | `corrected` count |
| The cited lines lie outside the file and no excerpt is found | Discarded | `invalid_line_range` |
| The excerpt is not found, is absent, too short (under 4 characters), contains a `...` line, or the file is over 20 MB | Kept, `evidence_verified: false` | `evidence_mismatch`, `evidence_missing`, `evidence_unusable`, `file_unreadable` |

Matching compares lines after collapsing whitespace. The first and last
excerpt lines may be part of a line; inner lines must match whole lines. A
leading line number copied from tool output and a surrounding code fence are
ignored. The post-pass never changes severity and never discards a finding
only because its quote is wrong: for a security scanner a dropped true
positive is worse than a flagged one. `findings.json` carries
`evidence_verified`, SARIF results carry it in `properties`, and `report.md`
marks unverified findings. A clean scan stays clean.

## 7. Library API

The public API is limited to:

- `security_ai_scanner.ScanConfig`;
- `security_ai_scanner.run_scan(config) -> ScanResult`;
- `security_ai_scanner.Finding` and `ScanOutput`;
- `security_ai_scanner.__version__`.

`ScanConfig` accepts `auth_token_file`, but never loads profiles or connection
environment variables implicitly. Applications that want the CLI's resolution
opt in with `security_ai_scanner.connection.load_connection_settings(prefix="SAIS",
target=..., profile=...)` and pass `settings.as_kwargs(target)` to `ScanConfig`.

## 8. Test strategy

- Unit tests never call a live AI backend; they use mock engines.
- Live-engine tests, when added, carry the `integration` marker (registered in
  `pyproject.toml`); the default suite contains none.
- Coverage includes finding normalization, SARIF, reports, orchestration, exit
  codes, schema-version-1 conformance, run identity, digest and byte counts,
  finding counts, atomic publication, and stale-summary invalidation.
- Producer conformance pins the valid `sais` fixtures and canonical schema
  digests from a recorded `quality-keeper` commit. The same offline checks run
  against deterministic completed, incomplete, and error artifacts emitted by
  the real runner with a mock engine.

## 9. MCP server

`sais mcp` starts an MCP server over stdio. The `mcp` dependency is optional
and imported only inside `mcp_server.py`.

### 9.1 Tool interface

| Tool | Input | Output |
|---|---|---|
| `scan_repository` | required path plus language, fail threshold, and context | Section 4.2 summary plus `scan_id` |
| `get_summary` | `scan_id` | Section 4.2 summary plus `scan_id` |
| `get_findings` | `scan_id`, optional minimum severity | Normalized finding array |

The scan call blocks until completion and reports progress every five seconds.
Detailed findings are fetched separately to avoid oversized initial responses.
Results and IDs are process-local. Output is written to a temporary directory,
never into the scanned repository. A failed scan is returned as a tool error.

`sais mcp` accepts `--profile`, `--auth-token-file`, `--engine`, `--base-url`,
`--model`, and `--auth-token`. The connection is resolved once at server start
and its file locations are checked again against each scan target. Tool
arguments cannot choose the connection; restart the server to change the
profile.

## 10. Reserved future extensions

- batch scans and `batch-summary.json`;
- diff-scoped security scans;
- finding triage and false-positive feedback;
- proposed fix patches;
- additional adapters registered through `engine/`.

## Shared connection contract

Connection profiles are machine-owned and use the format and precedence in
README's Shared AI connection settings section. CLI and MCP opt in to that
resolver; the explicit Python config API does not. Configurations and credential
files inside the target repository are rejected before use. Credential files
are read per run, with POSIX group/other read permissions rejected. A CLI token
value warns without echoing the value. Credential files must be regular files,
not symlinks, of at most 64 KiB. Transport diagnostics omit response bodies.
Known credentials are redacted from finding text, the scan summary, error
messages, and verbose output. The openai engine and model discovery refuse
redirects; the Claude child process and the webhook use their own HTTP clients.

OpenAI model=auto requires exactly one valid /models entry. For every openai
request, a reported response `model` that differs from the requested or
selected ID is an execution error (exit 2), as is discovered IXV beast mode.
The additive schema-v1 summary extension provenance contains engine,
model_requested, model (the selected ID), model_metadata, and
reasoning_effort when one was sent; metadata is limited
to file basename, positive context_length, and ixv_mode. Model metadata does not
implicitly alter budgets. Claude records its requested model, or null when the
SDK chooses its default. No URL, profile, token, or credential-file path is
recorded. This extension does not require historical artifacts to change.
