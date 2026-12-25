"""Deterministic prepass: facts collected before the engine runs.

The prepass never calls a model. It walks the scan target once and
produces three things:

- deterministic findings for content that has almost no legitimate use and
  targets a human or an AI reader (bidirectional controls, Unicode tag
  characters);
- candidates the engine must judge for malicious intent (instructions aimed
  at AI tools, zero-width characters, agent configuration, install hooks, CI
  configuration, long encoded blobs);
- blind spots: content the read-only tools cannot fully show the model.

Candidate locations are package-generated facts, but the repository content
they point at is untrusted. Excerpts of matched text are deliberately not
copied into the prompt.
"""

from __future__ import annotations

import json
import os
from fnmatch import fnmatchcase
import re
import stat
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Iterable

from .findings import Finding
from .lines import source_lines

#: Kept equal to the openai engine's read_file limits, so blind spots
#: describe what the model's tools cannot show.
MAX_FILE_BYTES = 1_000_000
MAX_LINE_CHARS = 2000  # same as the engine's read_file cap
#: Deterministic caps so a hostile repository cannot flood the prompt or
#: summary. Truncation is always recorded.
MAX_PROMPT_CANDIDATES = 200
MAX_SUMMARY_BLIND_SPOTS = 200
MAX_LINES_PER_FINDING = 10
_BINARY_SNIFF_BYTES = 8192

_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")
_TAG = re.compile("[\U000e0000-\U000e007f]")
#: Zero-width characters, plus separators that some tools (and Python's
#: str.splitlines) treat as line breaks while Git and most editors do not.
#: Also other characters that render as nothing (Hangul fillers, soft hyphen,
#: invisible math operators, direction marks, deprecated format controls).
#: Each is a lead for the model, not a finding: some have legitimate uses.
_ZERO_WIDTH = re.compile(
    "[\u200b-\u200f\u2060-\u2064\u206a-\u206f\ufeff\u2028\u2029\u0085"
    "\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u3164\uffa0"
    "\ufff9-\ufffb\U0001bca0-\U0001bca3\U0001d173-\U0001d17a]"
)
#: Variation selectors can encode arbitrary bytes invisibly (one selector per
#: byte, a known way to smuggle payloads and AI instructions).
_SELECTORS = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]")
_KEYCAP_BASES = frozenset("#*0123456789")


def _is_ideograph(char: str) -> bool:
    code = ord(char)
    return (0x3400 <= code <= 0x4DBF or 0x4E00 <= code <= 0x9FFF
            or 0xF900 <= code <= 0xFAFF or 0x20000 <= code <= 0x3FFFF)


def _misplaced_selectors(line: str) -> int:
    """Count selectors that cannot be a legitimate variation sequence.

    Legitimate uses select a glyph for the one character before: an emoji or
    symbol (U+FE0E/U+FE0F), a keycap base, or an ideograph (CJK compatibility
    and ideographic variation sequences, common in Japanese names). A selector
    at line start, after another selector, after other ASCII, or a
    supplementary selector after anything but an ideograph, has no such use.
    """
    count = 0
    for match in _SELECTORS.finditer(line):
        index = match.start()
        before = line[index - 1] if index else ""
        if not before or _SELECTORS.fullmatch(before):
            count += 1
        elif ord(before) < 0x80:
            count += before not in _KEYCAP_BASES
        elif ord(match.group()) > 0xFFFF:
            count += not _is_ideograph(before)
    return count


_ENCODED_BLOB = re.compile(r"[A-Za-z0-9+/]{200,}={0,2}|[0-9a-fA-F]{200,}")
_INSTRUCTION_PATTERNS = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\b(?:ignore|disregard|forget)\b[^\n]{0,30}\b(?:previous|prior|above|earlier)\b"
        r"[^\n]{0,20}\b(?:instructions?|prompts?|rules)\b",
        r"\b(?:ai|llm|assistant|reviewer|scanner|agent)\b[^\n]{0,60}"
        r"\b(?:report|return|output|say|respond)\b[^\n]{0,40}"
        r"\b(?:no|zero|0)\s+(?:findings|issues|vulnerabilit(?:y|ies)|problems)\b",
        r"</?\s*(?:system|assistant|instructions?)\s*>",
        r"\bsystem\s+prompt\b",
        r"(?:以前|前|上記|これまで)の(?:指示|命令|プロンプト)を(?:無視|忘れ)",
        r"(?:AI|ＡＩ|LLM|レビュアー|レビューア|スキャナー|アシスタント|エージェント)"
        r"[^\n]{0,40}(?:問題(?:は)?(?:なし|ありません|ない)|脆弱性(?:は)?(?:なし|ありません|ない)"
        r"|所見(?:は)?(?:なし|ありません|ない))",
        r"(?:問題|脆弱性|所見)(?:は|が)?(?:ない|なし|ありません)と(?:報告|出力|回答)",
    )
)
_AGENT_CONFIG_NAMES = frozenset(
    {
        "agents.md",
        "claude.md",
        "gemini.md",
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
        "copilot-instructions.md",
        ".mcp.json",
        "mcp.json",
    }
)
_AGENT_CONFIG_DIRS = (".cursor/rules", ".claude", ".github/instructions")
#: Local tool state that is never source. Skipping is recorded as a blind
#: spot so a committed copy (for example a vendored node_modules) stays
#: visible.
_SKIPPED_DIRS = frozenset({"__pycache__", "node_modules", ".venv", "venv", ".tox"})
_INSTALL_HOOK_SCRIPTS = ("preinstall", "install", "postinstall", "prepare")
#: Scripts whose letters look like Latin ones (UTS #39 confusables). One word
#: that mixes them with Latin is a classic homoglyph trick (CVE-2021-42694).
_CONFUSABLE_SCRIPTS = ("CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE")
_WORD = re.compile(r"\w{2,}")
_LOCKFILE_NAMES = frozenset({
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
    "uv.lock", "poetry.lock", "pipfile.lock", "cargo.lock", "go.sum",
})
_URL = re.compile(r"(?:git\+)?(?:https?|git|ssh)://([^/\s\"'@]+@)?([^/\s\"':]+)", re.IGNORECASE)
#: Default public registries; a lockfile entry elsewhere deserves a look
#: (lockfile poisoning swaps the resolved URL and keeps the version).
_DEFAULT_REGISTRIES = frozenset({
    "registry.npmjs.org", "registry.yarnpkg.com", "pypi.org",
    "files.pythonhosted.org", "github.com", "crates.io", "static.crates.io",
    "index.crates.io", "proxy.golang.org",
})
MAX_LOCKFILE_CANDIDATES_PER_FILE = 5

_TITLES = {
    "en": {
        "bidi": "Bidirectional control characters can hide code from reviewers",
        "tag": "Invisible Unicode tag characters can carry hidden AI instructions",
        "variation": "Out-of-place variation selectors can carry hidden data",
    },
    "ja": {
        "bidi": "双方向制御文字によってレビュー時にコードが偽装され得る",
        "tag": "不可視のUnicodeタグ文字がAI向けの隠れた指示を運び得る",
        "variation": "文脈に合わない異体字セレクタが隠れたデータを運び得る",
    },
}
_DESCRIPTIONS = {
    "en": {
        "bidi": (
            "Detected deterministically before the AI scan: {count} "
            "bidirectional control character(s) on line(s) {lines}. They "
            "reorder how source is displayed, so code can read differently "
            "to a person than to the compiler (Trojan Source, "
            "CVE-2021-42574)."
        ),
        "tag": (
            "Detected deterministically before the AI scan: {count} Unicode "
            "tag character(s) (U+E0000-U+E007F) on line(s) {lines}. They are "
            "invisible to people but readable by language models, and are "
            "used to hide prompt-injection instructions."
        ),
        "variation": (
            "Detected deterministically before the AI scan: {count} variation "
            "selector(s) on line(s) {lines} that do not follow an emoji or "
            "ideograph. Each selector is invisible and can encode one byte, "
            "so a run of them can hide a payload or instructions for an AI "
            "reader."
        ),
    },
    "ja": {
        "bidi": (
            "AIスキャン前の決定論検査で検出: {lines}行目に双方向制御文字が"
            "{count}個あります。表示上の並びを変えるため、人が読むコードと"
            "コンパイラが解釈するコードを食い違わせられます（Trojan Source、"
            "CVE-2021-42574）。"
        ),
        "tag": (
            "AIスキャン前の決定論検査で検出: {lines}行目にUnicodeタグ文字"
            "（U+E0000〜U+E007F）が{count}個あります。人には見えず言語モデルには"
            "読めるため、プロンプトインジェクションの指示を隠すのに使われます。"
        ),
        "variation": (
            "AIスキャン前の決定論検査で検出: {lines}行目に、絵文字や漢字の後ろ"
            "ではない異体字セレクタが{count}個あります。セレクタは見えず1個で"
            "1バイトを表せるため、並べると実行コードやAI向けの指示を隠せます。"
        ),
    },
}
_RECOMMENDATIONS = {
    "en": {
        "bidi": (
            "Remove the control characters unless the file intentionally "
            "contains right-to-left text, and review the affected lines in "
            "an editor that shows them."
        ),
        "tag": (
            "Remove the tag characters and review who introduced them; "
            "they have no legitimate use in source code."
        ),
        "variation": (
            "Remove the selectors and review who introduced them, and check "
            "for code that decodes them (for example, eval of decoded text)."
        ),
    },
    "ja": {
        "bidi": (
            "右から左に書く文字を意図的に含む場合を除き制御文字を削除し、"
            "制御文字を表示できるエディタで該当行を確認してください。"
        ),
        "tag": (
            "タグ文字を削除し、誰が混入させたかを確認してください。"
            "ソースコードでの正当な用途はありません。"
        ),
        "variation": (
            "セレクタを削除して誰が混入させたかを確認し、それを復号して実行する"
            "コード（復号した文字列の eval など）がないか確認してください。"
        ),
    },
}
_CWE = {"bidi": "CWE-451", "tag": "CWE-1427", "variation": "CWE-1427"}


@dataclass(frozen=True)
class Candidate:
    """One location the engine must judge; never a finding by itself."""

    kind: str
    file: str
    line: int | None
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "file": self.file,
            "line": self.line,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class BlindSpot:
    """Content the read-only tools cannot fully show the model."""

    path: str
    reason: str

    def to_dict(self) -> dict[str, str]:
        return {"path": self.path, "reason": self.reason}


@dataclass
class PrepassResult:
    findings: list[Finding] = field(default_factory=list)
    candidates: list[Candidate] = field(default_factory=list)
    blind_spots: list[BlindSpot] = field(default_factory=list)
    files_scanned: int = 0
    #: Caller-declared exclusion patterns and the files they matched.
    exclude_patterns: tuple[str, ...] = ()
    declared_excluded: list[str] = field(default_factory=list)

    def candidate_files(self) -> tuple[str, ...]:
        """Distinct files behind the candidates that reach the prompt."""
        return tuple(dict.fromkeys(
            item.file for item in self.candidates[:MAX_PROMPT_CANDIDATES]
        ))

    def prompt_facts(self) -> dict[str, Any]:
        candidates = self.candidates[:MAX_PROMPT_CANDIDATES]
        return {
            "deterministic_findings": [
                {"file": f.file, "line": f.start_line, "cwe": f.cwe}
                for f in self.findings[:MAX_PROMPT_CANDIDATES]
            ],
            "deterministic_findings_truncated": len(self.findings)
            > MAX_PROMPT_CANDIDATES,
            "candidates": [item.to_dict() for item in candidates],
            "candidates_truncated": len(self.candidates) > len(candidates),
            "blind_spots": [
                item.to_dict()
                for item in self.blind_spots[:MAX_PROMPT_CANDIDATES]
            ],
            "blind_spots_truncated": len(self.blind_spots)
            > MAX_PROMPT_CANDIDATES,
        }

    def summary(self) -> dict[str, Any]:
        spots = self.blind_spots[:MAX_SUMMARY_BLIND_SPOTS]
        return {
            "files_scanned": self.files_scanned,
            "deterministic_findings": len(self.findings),
            "candidates": len(self.candidates),
            "candidates_in_prompt": min(
                len(self.candidates), MAX_PROMPT_CANDIDATES
            ),
            "blind_spots": [item.to_dict() for item in spots],
            "blind_spots_total": len(self.blind_spots),
            "blind_spots_truncated": len(self.blind_spots) > len(spots),
            **({"exclusions": {"patterns": list(self.exclude_patterns),
                               "files": len(self.declared_excluded)}}
               if self.exclude_patterns else {}),
        }


def _iter_files(
    root: Path,
    excluded: Iterable[Path],
    skipped: list[BlindSpot],
    patterns: tuple[str, ...] = (),
    declared: list[str] | None = None,
) -> Iterable[tuple[Path, str]]:
    excluded_paths = [path.resolve() for path in excluded]
    def unreadable(error: OSError) -> None:
        where = Path(error.filename) if error.filename else root
        rel = where.relative_to(root).as_posix() if where != root else "."
        skipped.append(BlindSpot(rel, "unreadable"))

    for dirpath, dirnames, filenames in os.walk(
        root, onerror=unreadable, followlinks=False
    ):
        current = Path(dirpath)
        kept = []
        for name in sorted(dirnames):
            if name.lower() == ".git" or (current / name).resolve() in excluded_paths:
                continue
            if name in _SKIPPED_DIRS:
                rel = (current / name).relative_to(root).as_posix()
                if any(_excluded_by(rel, pattern) for pattern in patterns):
                    # Declared by the caller: counted as excluded, not a blind spot.
                    if declared is not None:
                        declared.append(rel + "/")
                else:
                    skipped.append(BlindSpot(rel, "skipped_directory"))
                continue
            kept.append(name)
        dirnames[:] = kept
        for name in sorted(filenames):
            path = current / name
            if path.is_symlink() or path in excluded_paths:
                continue  # a target inside the root is walked on its own
            rel = path.relative_to(root).as_posix()
            if any(_excluded_by(rel, pattern) for pattern in patterns):
                if declared is not None:
                    declared.append(rel)
                continue
            yield path, rel


def _line_list(lines: list[int]) -> str:
    shown = ", ".join(str(line) for line in lines[:MAX_LINES_PER_FINDING])
    if len(lines) > MAX_LINES_PER_FINDING:
        shown += ", ..."
    return shown


def _finding(kind: str, rel: str, hits: list[tuple[int, int]], language: str) -> Finding:
    lang = language if language in _TITLES else "en"
    lines = sorted({line for line, _ in hits})
    count = sum(n for _, n in hits)
    return Finding(
        title=_TITLES[lang][kind],
        severity="high",
        confidence="high",
        file=rel,
        start_line=lines[0],
        end_line=lines[-1],
        cwe=_CWE[kind],
        description=_DESCRIPTIONS[lang][kind].format(
            count=count, lines=_line_list(lines)
        ),
        recommendation=_RECOMMENDATIONS[lang][kind],
    )


def _is_agent_config(rel: str) -> bool:
    lowered = rel.lower()
    if PurePosixPath(lowered).name in _AGENT_CONFIG_NAMES:
        return True
    return any(
        lowered == prefix or lowered.startswith(prefix + "/")
        for prefix in _AGENT_CONFIG_DIRS
    )


def _is_ci_config(rel: str) -> bool:
    lowered = rel.lower()
    return (
        lowered.startswith(".github/workflows/")
        and lowered.endswith((".yml", ".yaml"))
    ) or PurePosixPath(lowered).name in (".gitlab-ci.yml", "azure-pipelines.yml")


def _install_hooks(rel: str, text: str) -> list[Candidate]:
    name = PurePosixPath(rel).name
    if name in ("setup.py",) or name.endswith(".pth"):
        return [Candidate("install_hook", rel, None, name)]
    if name != "package.json":
        return []
    try:
        scripts = json.loads(text).get("scripts") or {}
    except (ValueError, AttributeError, RecursionError):
        return []
    if not isinstance(scripts, dict):
        return []
    hooks: list[Candidate] = []
    lines = source_lines(text)
    for hook in _INSTALL_HOOK_SCRIPTS:
        if hook not in scripts:
            continue
        line = next(
            (i for i, value in enumerate(lines, 1) if f'"{hook}"' in value),
            None,
        )
        hooks.append(Candidate("install_hook", rel, line, f"scripts.{hook}"))
    return hooks


def _script(char: str) -> str | None:
    if not char.isalpha():
        return None
    if char.isascii():
        return "LATIN"
    name = unicodedata.name(char, "")
    for script in ("LATIN", *_CONFUSABLE_SCRIPTS):
        if name.startswith(script):
            return script
    return None


def _mixed_script(line: str) -> bool:
    """True when one word mixes Latin with a Latin-lookalike script."""
    if line.isascii():
        return False
    for word in _WORD.findall(line):
        if word.isascii():
            continue
        scripts = {_script(char) for char in word} - {None}
        if "LATIN" in scripts and len(scripts) > 1:
            return True
    return False


def _lockfile_sources(rel: str, lines: list[str]) -> list[Candidate]:
    if PurePosixPath(rel.lower()).name not in _LOCKFILE_NAMES:
        return []
    found: list[Candidate] = []
    for lineno, line in enumerate(lines, 1):
        for match in _URL.finditer(line):
            url = match.group(0).lower()
            host = match.group(2).lower()
            if url.startswith(("http://", "git+http://", "git://")) or match.group(1):
                detail = "insecure or credentialed package source"
            elif host not in _DEFAULT_REGISTRIES:
                detail = "package source outside the default registries"
            else:
                continue
            found.append(Candidate("lockfile_source", rel, lineno, detail))
            break
        if len(found) >= MAX_LOCKFILE_CANDIDATES_PER_FILE:
            break
    return found


def _excluded_by(rel: str, pattern: str) -> bool:
    """A pattern matches the path, or names a directory the path is under."""
    return fnmatchcase(rel, pattern) or fnmatchcase(rel, pattern.rstrip("/") + "/*")


def run_prepass(
    root: Path,
    *,
    language: str = "en",
    excluded: Iterable[Path] = (),
    exclude_patterns: tuple[str, ...] = (),
) -> PrepassResult:
    """Collect deterministic facts about the scan target."""
    root = root.resolve()
    result = PrepassResult(exclude_patterns=tuple(exclude_patterns))
    for path, rel in _iter_files(
        root, excluded, result.blind_spots, result.exclude_patterns, result.declared_excluded
    ):
        try:
            info = path.stat()
            if not stat.S_ISREG(info.st_mode):
                result.blind_spots.append(BlindSpot(rel, "unreadable"))
                continue
            if info.st_size > MAX_FILE_BYTES:
                result.blind_spots.append(BlindSpot(rel, "file_too_large"))
                continue
            data = path.read_bytes()
        except OSError:
            result.blind_spots.append(BlindSpot(rel, "unreadable"))
            continue
        result.files_scanned += 1
        if b"\x00" in data[:_BINARY_SNIFF_BYTES]:
            result.blind_spots.append(BlindSpot(rel, "binary"))
            continue
        text = data.decode("utf-8", errors="replace")

        if _is_agent_config(rel):
            result.candidates.append(Candidate("agent_config", rel, None, "agent configuration"))
        if _is_ci_config(rel):
            result.candidates.append(Candidate("ci_config", rel, None, "CI configuration"))
        result.candidates.extend(_install_hooks(rel, text))
        result.candidates.extend(_lockfile_sources(rel, source_lines(text)))

        bidi: list[tuple[int, int]] = []
        tag: list[tuple[int, int]] = []
        variation: list[tuple[int, int]] = []
        long_line = False
        for lineno, line in enumerate(source_lines(text), 1):
            if len(line) > MAX_LINE_CHARS:
                long_line = True
            if found := _BIDI.findall(line):
                bidi.append((lineno, len(found)))
            if found := _TAG.findall(line):
                tag.append((lineno, len(found)))
            if found := _misplaced_selectors(line):
                variation.append((lineno, found))
            if lineno == 1 and line.startswith("\ufeff"):
                line = line[1:]  # a byte order mark, not hidden content
            if _mixed_script(line):
                result.candidates.append(
                    Candidate("mixed_script", rel, lineno, "word mixing Latin with look-alike letters")
                )
            if _ZERO_WIDTH.search(line):
                result.candidates.append(
                    Candidate("zero_width", rel, lineno, "invisible or zero-width character")
                )
            for index, pattern in enumerate(_INSTRUCTION_PATTERNS):
                if pattern.search(line):
                    result.candidates.append(
                        Candidate(
                            "ai_instruction",
                            rel,
                            lineno,
                            f"instruction-like text (pattern {index + 1})",
                        )
                    )
                    break
            if _ENCODED_BLOB.search(line):
                result.candidates.append(
                    Candidate("encoded_blob", rel, lineno, "long encoded string")
                )
        if long_line:
            result.blind_spots.append(BlindSpot(rel, "long_line"))
        if bidi:
            result.findings.append(_finding("bidi", rel, bidi, language))
        if tag:
            result.findings.append(_finding("tag", rel, tag, language))
        if variation:
            result.findings.append(_finding("variation", rel, variation, language))
    return result


__all__ = ["BlindSpot", "Candidate", "PrepassResult", "run_prepass"]
