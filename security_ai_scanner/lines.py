"""Line splitting that agrees with Git and editors.

``str.splitlines`` also breaks on form feed, vertical tab, U+001C-U+001E,
U+0085, U+2028 and U+2029. Source files use some of these legitimately (form
feed in C and Python), so counting lines with it shifts every later line
number away from what Git, editors and reviewers see, and a hostile file can
use the extra breaks to move cited locations.
"""

from __future__ import annotations


def source_lines(text: str) -> list[str]:
    """Split on LF, CRLF or a lone CR, like Git; no empty last line."""
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return lines


def source_lines_keepends(text: str) -> list[str]:
    """Split after each LF only, keeping the terminators (for diff parsers)."""
    lines = text.split("\n")
    tail = lines.pop()
    kept = [line + "\n" for line in lines]
    if tail:
        kept.append(tail)
    return kept
