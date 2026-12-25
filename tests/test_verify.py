"""Deterministic verification of cited files, lines, and evidence."""

from pathlib import Path

import pytest

from security_ai_scanner.findings import Finding, ScanOutput
from security_ai_scanner.verify import verify_findings

SOURCE = """import os


def handler(request):
    name = request.args["name"]
    query = "SELECT * FROM users WHERE name = '" + name + "'"
    cursor.execute(query)
    return render(query)
"""


@pytest.fixture
def root(tmp_path: Path) -> Path:
    (tmp_path / "app.py").write_text(SOURCE)
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("[remote]\n")
    return tmp_path


def finding(**overrides) -> Finding:
    values = dict(
        title="SQL injection", severity="high", confidence="high", file="app.py",
        start_line=6, end_line=7, description="d", recommendation="r",
        evidence="query = \"SELECT * FROM users WHERE name = '\" + name + \"'\"\ncursor.execute(query)",
    )
    values.update(overrides)
    return Finding(**values)


def run(root: Path, *findings: Finding):
    return verify_findings(ScanOutput(findings=list(findings)), root)


def test_exact_excerpt_is_verified(root):
    result = run(root, finding())
    assert result.verified == 1
    assert result.output.findings[0].evidence_verified is True
    assert result.summary()["unverified"] == 0


def test_partial_single_line_and_fenced_excerpts_are_verified(root):
    result = run(
        root,
        finding(start_line=7, end_line=None, evidence="cursor.execute("),
        finding(start_line=6, evidence="```python\n    cursor.execute(query)\n```"),
        finding(start_line=7, end_line=None, evidence="7\tcursor.execute(query)"),
    )
    assert result.verified == 3


def test_excerpt_at_other_lines_corrects_the_location(root):
    result = run(root, finding(start_line=1, end_line=2))
    assert result.corrected == 1
    corrected = result.output.findings[0]
    assert (corrected.start_line, corrected.end_line) == (6, 7)
    assert corrected.evidence_verified is True


def test_out_of_range_lines_with_real_excerpt_are_corrected(root):
    result = run(root, finding(start_line=90, end_line=91))
    assert result.corrected == 1
    assert result.output.findings[0].start_line == 6


def test_invented_line_is_kept_but_unverified(root):
    invented = finding(evidence="presigned = get_upload_presigned_url(obj_url)")
    result = run(root, invented)
    kept = result.output.findings[0]
    assert kept.evidence_verified is False and kept.severity == "high"
    assert result.unverified_by_reason == {"evidence_mismatch": 1}


def test_annotated_and_elided_excerpts_are_not_verified(root):
    annotated = finding(evidence="cursor.execute(query)  # attacker controls query")
    elided = finding(evidence="name = request.args[\"name\"]\n...\ncursor.execute(query)")
    result = run(root, annotated, elided)
    assert [f.evidence_verified for f in result.output.findings] == [False, False]
    assert result.unverified_by_reason == {"evidence_mismatch": 1, "evidence_unusable": 1}


def test_missing_evidence_is_unverified(root):
    result = run(root, finding(evidence=None))
    assert result.unverified_by_reason == {"evidence_missing": 1}


def test_missing_file_and_bad_range_are_discarded(root):
    result = run(
        root,
        finding(file="nope.py"),
        finding(start_line=50, end_line=None, evidence="not in the file"),
        finding(start_line=50, end_line=None, evidence=None),
        finding(file=".git/config", evidence="[remote]"),
    )
    assert result.output.findings == []
    assert result.discarded_by_reason == {"file_unavailable": 2, "invalid_line_range": 2}


def test_symlink_out_of_root_is_unavailable(root, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside") / "secret.py"
    outside.write_text("secret = 1\n")
    (root / "link.py").symlink_to(outside)
    result = run(root, finding(file="link.py", start_line=1, end_line=None, evidence="secret = 1"))
    assert result.discarded_by_reason == {"file_unavailable": 1}


def test_clean_scan_stays_clean(root):
    result = run(root)
    assert result.output.findings == []
    assert result.summary() == {
        "verified": 0, "corrected": 0, "unverified": 0, "unverified_by_reason": {},
        "discarded": 0, "discarded_by_reason": {},
    }


def test_line_numbers_follow_git_not_splitlines(tmp_path):
    (tmp_path / "f.py").write_text("a = 1\n\x0c\nb = 2\u2028c\nsink(user_input)\n", encoding="utf-8")
    result = verify_findings(
        ScanOutput(findings=[finding(file="f.py", start_line=4, end_line=None,
                                     evidence="sink(user_input)")]),
        tmp_path,
    )
    assert result.verified == 1


def test_symlink_loop_is_an_unavailable_file(tmp_path):
    (tmp_path / "loop").symlink_to(tmp_path / "loop")
    from security_ai_scanner.verify import _resolve
    assert _resolve(tmp_path.resolve(), "loop", ()) is None


def test_blank_lines_inside_a_quote_count_toward_its_extent(tmp_path):
    (tmp_path / "f.py").write_text("def f():\n\n    sink(user_input)\nok = 1\n", "utf-8")
    finding = Finding(title="t", severity="high", confidence="high", file="f.py",
                      start_line=3, end_line=3, description="d", recommendation="r",
                      evidence="def f():\n    sink(user_input)")
    result = verify_findings(ScanOutput(findings=[finding]), tmp_path)
    assert result.verified == 1 and result.corrected == 0


def test_source_lines_keep_a_trailing_cr_without_lf():
    from security_ai_scanner.lines import source_lines
    assert source_lines("a\r\nb\rc\r") == ["a", "b\rc\r"]
    assert source_lines("a\r\n") == ["a"]
    assert source_lines("") == []


def test_oversized_file_is_kept_unverified(tmp_path, monkeypatch):
    import security_ai_scanner.verify as verify
    (tmp_path / "big.py").write_text("sink(user_input)\n" * 4, "utf-8")
    monkeypatch.setattr(verify, "MAX_VERIFY_BYTES", 10)
    finding = Finding(title="t", severity="high", confidence="high", file="big.py",
                      start_line=1, end_line=1, description="d", recommendation="r",
                      evidence="sink(user_input)")
    result = verify_findings(ScanOutput(findings=[finding]), tmp_path)
    assert result.unverified_by_reason == {"file_unreadable": 1}
    assert result.output.findings[0].evidence_verified is False


def test_git_directory_in_any_case_is_unavailable(tmp_path):
    (tmp_path / ".GIT").mkdir()
    (tmp_path / ".GIT" / "config").write_text("url = https://t@x/secret-config\n", "utf-8")
    finding = Finding(title="t", severity="high", confidence="high", file=".GIT/config",
                      start_line=1, end_line=1, description="d", recommendation="r",
                      evidence="url = https://t@x/secret-config")
    result = verify_findings(ScanOutput(findings=[finding]), tmp_path)
    assert result.discarded_by_reason == {"file_unavailable": 1}
