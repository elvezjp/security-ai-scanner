"""Line splitting that agrees with Git and editors.

``str.splitlines`` also breaks on form feed, vertical tab, U+001C-U+001E,
U+0085, U+2028 and U+2029. Source files use some of these legitimately (form
feed in C and Python), so counting lines with it shifts every later line
number away from what Git, editors and reviewers see, and a hostile file can
use the extra breaks to move cited locations.
"""

from __future__ import annotations


def source_lines(text: str) -> list[str]:
    """Split on LF only, like Git and diff parsers; no empty last line.

    A CR directly before the LF (CRLF) is removed from the line. A lone CR is
    an ordinary character, as it is to Git, so line N here is line N of the
    diff hunks parsed from ``source_lines_keepends``.
    """
    lines = text.split("\n")
    tail = lines.pop()
    kept = [line[:-1] if line.endswith("\r") else line for line in lines]
    if tail:
        kept.append(tail)  # no LF follows it, so a trailing CR is kept
    return kept


def source_lines_keepends(text: str) -> list[str]:
    """Split after each LF only, keeping the terminators (for diff parsers)."""
    lines = text.split("\n")
    tail = lines.pop()
    kept = [line + "\n" for line in lines]
    if tail:
        kept.append(tail)
    return kept
