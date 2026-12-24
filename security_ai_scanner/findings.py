"""Finding model, output schema, and parsing/validation."""

from __future__ import annotations

import json
import posixpath
import re
from dataclasses import dataclass, field, asdict
from typing import Any

from .config import SEVERITY_ORDER
from .exceptions import FindingsParseError

CONFIDENCE_LEVELS = ("high", "medium", "low")

#: JSON Schema the engine is asked to produce (via structured output).
#: Kept intentionally flat and additionalProperties-free so that any
#: backend that supports JSON-schema-constrained output can honor it.
FINDINGS_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "findings": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "severity": {"type": "string", "enum": list(SEVERITY_ORDER)},
                    "confidence": {
                        "type": "string",
                        "enum": list(CONFIDENCE_LEVELS),
                    },
                    "file": {"type": "string"},
                    "start_line": {"type": "integer"},
                    "end_line": {"type": "integer"},
                    "cwe": {"type": "string"},
                    "description": {"type": "string"},
                    "recommendation": {"type": "string"},
                    "evidence": {"type": "string"},
                },
                "required": [
                    "title",
                    "severity",
                    "confidence",
                    "file",
                    "start_line",
                    "description",
                    "recommendation",
                ],
                "additionalProperties": False,
            },
        },
        "summary": {"type": "string"},
        "files_reviewed": {"type": "integer"},
    },
    "required": ["findings", "summary"],
    "additionalProperties": False,
}


@dataclass
class Finding:
    """One security finding."""

    title: str
    severity: str
    confidence: str
    file: str
    start_line: int
    description: str
    recommendation: str
    end_line: int | None = None
    cwe: str | None = None
    evidence: str | None = None
    #: Set by the deterministic post-pass (verify.py): True when the excerpt
    #: was found in the cited file, False when it could not be confirmed.
    evidence_verified: bool | None = None
    id: str = field(default="")

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if v is not None}


@dataclass
class ScanOutput:
    """Validated engine output: findings plus scan-level metadata."""

    findings: list[Finding]
    summary: str = ""
    files_reviewed: int | None = None


def severity_rank(severity: str) -> int:
    """Rank a severity: 0 is most severe. Unknown values rank least severe."""
    try:
        return SEVERITY_ORDER.index(severity)
    except ValueError:
        return len(SEVERITY_ORDER)


def meets_threshold(severity: str, fail_on: str) -> bool:
    """True if ``severity`` is at least as severe as ``fail_on``."""
    if fail_on == "none":
        return False
    return severity_rank(severity) <= severity_rank(fail_on)


#: A URI scheme ("file:") or a Windows drive ("C:") prefix.
_SCHEME_OR_DRIVE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_CWE_RE = re.compile(r"^\s*CWE[-_ ]?0*([1-9][0-9]*)\b", re.IGNORECASE)


def _enum_value(raw: Any, allowed: tuple[str, ...], name: str, index: int) -> str:
    """Return a known enum value or fail closed.

    An unknown severity must never be rounded down: a model that writes
    "重大" or "severe" on the text-parsing path would otherwise turn a
    critical issue into ``info`` and pass the CI gate.
    """
    value = str(raw).strip().lower()
    if value not in allowed:
        raise FindingsParseError(
            f"Finding #{index} has invalid {name}: {str(raw)!r} "
            f"(expected one of {', '.join(allowed)})"
        )
    return value


def _normalize_file(raw: Any, index: int) -> str:
    """Normalize a repository-root-relative POSIX path or fail closed."""
    path = str(raw).strip()
    normalized = posixpath.normpath(path)
    if (
        "\\" in path
        or any(char in path for char in "\0\r\n")
        or normalized.startswith(("/", "~"))
        or _SCHEME_OR_DRIVE_RE.match(normalized)
    ):
        raise FindingsParseError(
            f"Finding #{index} file must be a repository-relative POSIX path: "
            f"{path!r}"
        )
    if ".." in path.split("/"):
        raise FindingsParseError(
            f"Finding #{index} file escapes the repository root: {path!r}"
        )
    if normalized in ("", "."):
        raise FindingsParseError(f"Finding #{index} file is empty: {path!r}")
    return normalized


def _normalize_cwe(raw: Any) -> str | None:
    """Return ``CWE-<n>`` or None when the value is not a CWE identifier.

    Models often write "CWE-079" or "CWE-79 (XSS)"; the native schema only
    accepts ``CWE-<n>``. CWE is optional metadata that never lowers the
    gate, so an unrecognizable value is dropped instead of failing the run.
    """
    if not raw:
        return None
    match = _CWE_RE.match(str(raw))
    return f"CWE-{match.group(1)}" if match else None


def _coerce_finding(raw: dict[str, Any], index: int) -> Finding:
    missing = [
        key
        for key in ("title", "severity", "file", "description", "recommendation")
        if not isinstance(raw.get(key), str) or not raw[key].strip()
    ]
    if missing:
        raise FindingsParseError(
            f"Finding #{index} is missing required fields: {missing}"
        )

    severity = _enum_value(raw["severity"], SEVERITY_ORDER, "severity", index)
    confidence = _enum_value(
        raw.get("confidence", "medium"), CONFIDENCE_LEVELS, "confidence", index
    )

    try:
        start_line = max(1, int(raw.get("start_line", 1)))
    except (TypeError, ValueError, OverflowError):
        start_line = 1
    end_line_raw = raw.get("end_line")
    end_line: int | None
    try:
        end_line = int(end_line_raw) if end_line_raw is not None else None
    except (TypeError, ValueError, OverflowError):
        end_line = None
    if end_line is not None and end_line < start_line:
        end_line = start_line

    return Finding(
        id=f"SAIS-{index + 1:04d}",
        title=str(raw["title"]),
        severity=severity,
        confidence=confidence,
        file=_normalize_file(raw["file"], index),
        start_line=start_line,
        end_line=end_line,
        cwe=_normalize_cwe(raw.get("cwe")),
        description=str(raw["description"]),
        recommendation=raw["recommendation"],
        evidence=str(raw["evidence"]) if raw.get("evidence") else None,
    )


def parse_scan_output(obj: Any) -> ScanOutput:
    """Validate a structured-output object into a :class:`ScanOutput`."""
    if not isinstance(obj, dict):
        raise FindingsParseError(
            f"Engine output must be a JSON object, got {type(obj).__name__}"
        )
    if obj.get("error") is not None or not isinstance(obj.get("summary", ""), str):
        raise FindingsParseError("Invalid findings response")
    raw_findings = obj.get("findings")
    if not isinstance(raw_findings, list):
        raise FindingsParseError("Engine output is missing the 'findings' array")

    for i, raw in enumerate(raw_findings):
        if not isinstance(raw, dict):
            # Dropping it would silently remove a finding from the gate.
            raise FindingsParseError(f"Finding #{i} is not a JSON object")
    findings = [_coerce_finding(raw, i) for i, raw in enumerate(raw_findings)]
    findings.sort(key=lambda f: (severity_rank(f.severity), f.file, f.start_line))
    # Re-number after sorting so IDs follow severity order.
    for i, finding in enumerate(findings):
        finding.id = f"SAIS-{i + 1:04d}"

    files_reviewed = obj.get("files_reviewed")
    if files_reviewed is not None and (type(files_reviewed) is not int or files_reviewed < 0):
        raise FindingsParseError("Invalid files_reviewed count")
    return ScanOutput(
        findings=findings,
        summary=obj.get("summary", ""),
        files_reviewed=files_reviewed,
    )


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise FindingsParseError("Duplicate JSON key in engine output")
    return obj


def _invalid_constant(_value: str) -> None:
    raise FindingsParseError("Invalid numeric constant in engine output")


_DECODER = json.JSONDecoder(object_pairs_hook=_unique_object, parse_constant=_invalid_constant)
_JSON_START = re.compile(r"```(?:json)?\s*(?=\{)", re.IGNORECASE)
_JSON_END = re.compile(r"\s*```")
_FINDINGS_KEY = re.compile(r'"findings"\s*:')


def decode_findings_json(text: str) -> Any:
    """Decode a single JSON answer without silently overwriting duplicate keys."""
    try:
        return _DECODER.decode(text)
    except (ValueError, RecursionError) as exc:
        raise FindingsParseError("Malformed JSON in engine output") from exc


def parse_text_output(text: str) -> ScanOutput:
    """Fallback parser: extract the findings JSON object from free-form text.

    Exactly one schema-conforming JSON block is accepted. The text may
    quote repository content, and a hostile scan target could embed a
    fake "no findings" block there to bypass the CI gate — so ambiguity
    is treated as an error rather than silently picking one candidate.
    """
    if not isinstance(text, str):
        raise FindingsParseError("Engine output must be text")
    if text.lstrip().startswith("{"):
        return parse_scan_output(decode_findings_json(text))
    outputs: list[ScanOutput] = []
    cursor = 0
    while start := _JSON_START.search(text, cursor):
        if _FINDINGS_KEY.search(text, cursor, start.start()):
            raise FindingsParseError("Unexpected unfenced findings beside fenced output")
        # Decode first so backticks inside an evidence string cannot close a fence.
        try:
            obj, end = _DECODER.raw_decode(text, start.end())
        except (ValueError, RecursionError) as exc:
            raise FindingsParseError("Malformed JSON block in engine output") from exc
        close = _JSON_END.match(text, end)
        if not close:
            raise FindingsParseError("Missing closing fence after JSON block")
        cursor = close.end()
        if not (isinstance(obj, dict) and "findings" in obj):
            continue  # an unrelated JSON example, not a findings candidate
        # A findings-shaped block that fails validation is never skipped:
        # skipping it could leave a quoted "clean" block as the only
        # candidate and let it pass the gate in place of the real result.
        outputs.append(parse_scan_output(obj))
    if outputs and _FINDINGS_KEY.search(text, cursor):
        raise FindingsParseError("Unexpected unfenced findings beside fenced output")
    if not outputs:
        raise FindingsParseError(
            "No parseable findings JSON found in engine output"
        )
    if len(outputs) > 1:
        raise FindingsParseError(
            f"Found {len(outputs)} findings JSON blocks in engine output; "
            "refusing to choose between them (possible injection from the "
            "scanned repository)"
        )
    return outputs[0]
