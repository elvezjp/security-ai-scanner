"""Deterministic post-pass: check that each finding points at real code.

The model is asked to cite a real file, line range and an exact excerpt, but
that is an instruction, not a check. This module checks it against the scan
root after parsing and before the gate:

- a finding whose file does not exist under the scan root is discarded
  (``file_unavailable``), since it describes no code in the subject;
- a finding whose excerpt is found in the file at other lines gets the line
  numbers of the excerpt (``corrected``);
- a finding whose line range lies outside the file and whose excerpt cannot be
  found is discarded (``invalid_line_range``);
- any other finding whose excerpt cannot be found is kept and marked
  ``evidence_verified: false``. A dropped true positive is worse than a
  flagged one in a security gate, so the post-pass never discards a finding
  only because the model misquoted the code, and it never changes severity.

Counts by reason are recorded in ``summary.json`` so a downstream policy can
act on them. The post-pass never turns a clean scan into an error.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from pathlib import Path
import re

from .findings import Finding, ScanOutput
from .lines import source_lines

#: Files larger than this are not read for verification.
MAX_VERIFY_BYTES = 20_000_000
#: Excerpts shorter than this (after normalization) prove nothing.
MIN_EVIDENCE_CHARS = 4

_SPACE = re.compile(r"\s+")
_FENCE = re.compile(r"^```[^\n]*\n(.*?)\n?```$", re.DOTALL)
#: "12\tcode" or "12: code" or "12 | code", as copied from tool output.
_LINE_NUMBER = re.compile(r"^\s*\d+(?:\t|:\s|\s\|\s?)")
_ELLIPSIS = ("...", "…")


@dataclass
class VerificationResult:
    output: ScanOutput
    verified: int = 0
    corrected: int = 0
    unverified_by_reason: dict[str, int] = field(default_factory=dict)
    discarded_by_reason: dict[str, int] = field(default_factory=dict)

    def summary(self) -> dict:
        return {
            "verified": self.verified,
            "corrected": self.corrected,
            "unverified": sum(self.unverified_by_reason.values()),
            "unverified_by_reason": dict(sorted(self.unverified_by_reason.items())),
            "discarded": sum(self.discarded_by_reason.values()),
            "discarded_by_reason": dict(sorted(self.discarded_by_reason.items())),
        }


def _normalize(line: str) -> str:
    return _SPACE.sub(" ", line).strip()


def _evidence_lines(evidence: str) -> list[str] | None:
    """Normalized non-empty excerpt lines, or None when nothing is checkable."""
    text = evidence.replace("\r\n", "\n").strip()  # a lone CR is not a break
    fenced = _FENCE.match(text)
    if fenced:
        text = fenced.group(1)
    lines = [_normalize(_LINE_NUMBER.sub("", line, count=1)) for line in text.split("\n")]
    lines = [line for line in lines if line]
    if not lines or sum(len(line) for line in lines) < MIN_EVIDENCE_CHARS:
        return None
    if any(line in _ELLIPSIS for line in lines):
        return None  # an elided quote is the model's summary, not the code
    return lines


def _matches(source: list[str], excerpt: list[str]) -> list[tuple[int, int]]:
    """1-based (first, last) source lines where the excerpt occurs.

    The first and last excerpt lines may be partial (a quote may start or end
    mid-line); inner lines must match whole lines. Blank source lines inside
    the matched block are skipped, as the excerpt has none.
    """
    found: list[int] = []
    count = len(excerpt)
    for start in range(len(source)):
        if excerpt[0] not in source[start]:
            continue
        index, position = 1, start + 1
        while index < count and position < len(source):
            line = source[position]
            if not line:
                position += 1
                continue
            last = index == count - 1
            if (last and excerpt[index] in line) or line == excerpt[index]:
                index += 1
                position += 1
                continue
            break
        if index == count:
            found.append((start + 1, position))
    return found


def _read_lines(path: Path) -> list[str] | None:
    try:
        if path.stat().st_size > MAX_VERIFY_BYTES:
            return None
        text = path.read_bytes().decode("utf-8", errors="replace")
    except OSError:
        return None
    return [_normalize(line) for line in source_lines(text)]


def _resolve(root: Path, rel: str, excluded: tuple[Path, ...]) -> Path | None:
    try:
        candidate = (root / rel).resolve()
    except (OSError, RuntimeError, ValueError):
        return None  # unresolvable (symlink loop, NUL in path): no such file
    if not candidate.is_relative_to(root):
        return None
    if any(part.lower() == ".git" for part in candidate.relative_to(root).parts):
        return None
    if any(candidate.is_relative_to(path) for path in excluded):
        return None
    try:
        return candidate if candidate.is_file() else None
    except OSError:
        return None


def verify_findings(
    output: ScanOutput, root: Path, *, excluded: tuple[Path, ...] = ()
) -> VerificationResult:
    """Check every model finding's location and excerpt against the scan root."""
    root = root.resolve()
    excluded = tuple(path.resolve() for path in excluded)
    result = VerificationResult(output=output)
    kept: list[Finding] = []

    def unverified(finding: Finding, reason: str) -> None:
        result.unverified_by_reason[reason] = result.unverified_by_reason.get(reason, 0) + 1
        kept.append(replace(finding, evidence_verified=False))

    def discard(reason: str) -> None:
        result.discarded_by_reason[reason] = result.discarded_by_reason.get(reason, 0) + 1

    cache: dict[Path, list[str] | None] = {}
    for finding in output.findings:
        path = _resolve(root, finding.file, excluded)
        if path is None:
            discard("file_unavailable")
            continue
        if path not in cache:
            cache[path] = _read_lines(path)  # several findings often cite one file
        source = cache[path]
        if source is None:
            unverified(finding, "file_unreadable")
            continue
        end = finding.end_line or finding.start_line
        in_range = finding.start_line <= len(source) and end <= len(source)
        excerpt = _evidence_lines(finding.evidence or "")
        if excerpt is None:
            if not in_range:
                discard("invalid_line_range")
            else:
                unverified(finding, "evidence_missing" if not finding.evidence else "evidence_unusable")
            continue
        spans = _matches(source, excerpt)
        # Overlap uses the matched block's real extent, blank lines included.
        inside = [s for s in spans if s[0] <= end and s[1] >= finding.start_line]
        if inside:
            result.verified += 1
            kept.append(replace(finding, evidence_verified=True))
        elif spans:
            first, last = min(spans, key=lambda s: abs(s[0] - finding.start_line))
            result.corrected += 1
            kept.append(replace(
                finding,
                start_line=first,
                end_line=last if last > first or finding.end_line is not None else None,
                evidence_verified=True,
            ))
        elif not in_range:
            discard("invalid_line_range")
        else:
            unverified(finding, "evidence_mismatch")

    result.output = replace(output, findings=kept)
    return result


__all__ = ["VerificationResult", "verify_findings"]
