"""Tests for the OpenAI-compatible engine.

The HTTP transport is replaced with a scripted fake so the tests
control exactly what the endpoint returns.
"""

import asyncio
import json
from pathlib import Path

import pytest

from security_ai_scanner.engine import openai as openai_engine
from security_ai_scanner.engine.base import ScanRequest
from security_ai_scanner.engine.openai import OpenAICompatEngine, ReadOnlyTools
from security_ai_scanner.exceptions import EngineError

FINAL_JSON = json.dumps(
    {"findings": [], "summary": "clean", "files_reviewed": 1}
)
FINAL_FENCED = f"```json\n{FINAL_JSON}\n```"


def _response(content=None, tool_calls=None, total_tokens=100):
    message = {"role": "assistant", "content": content}
    if tool_calls is not None:
        message["tool_calls"] = tool_calls
    return {
        "choices": [{"finish_reason": "tool_calls" if tool_calls else "stop", "message": message}],
        "usage": {"total_tokens": total_tokens},
    }


def _tool_call(call_id, name, arguments):
    return {
        "id": call_id,
        "type": "function",
        "function": {"name": name, "arguments": json.dumps(arguments)},
    }


class _FakeTransport:
    """Scripted stand-in for _request_json."""

    def __init__(self, responses, models=None, context_length=None):
        self.responses = list(responses)
        self.models = models
        self.context_length = context_length
        self.requests = []

    def __call__(self, url, payload, headers):
        self.requests.append({"url": url, "payload": payload})
        if url.endswith("/models") and payload is None:
            if self.models is None:
                raise EngineError("no models endpoint")
            entries = [{"id": name} for name in self.models]
            if self.context_length is not None:
                for entry in entries:
                    entry["meta"] = {"n_ctx_train": self.context_length}
                    entry["context_length"] = self.context_length
            return {"data": entries}
        return self.responses.pop(0)


def _request(tmp_path, **overrides) -> ScanRequest:
    base = dict(
        prompt="p",
        system_prompt="s",
        cwd=tmp_path,
        output_schema={"type": "object"},
        model="local-model",
        base_url="http://127.0.0.1:8000/v1",
        structured_output=False,
    )
    base.update(overrides)
    return ScanRequest(**base)


def _run(request, transport, monkeypatch):
    monkeypatch.setattr(openai_engine, "_request_json", transport)
    return asyncio.run(OpenAICompatEngine().run(request))


class TestLoop:
    def test_tool_call_then_final(self, tmp_path, monkeypatch):
        (tmp_path / "app.py").write_text("x = 1\n", "utf-8")
        transport = _FakeTransport(
            [
                _response(
                    tool_calls=[_tool_call("c1", "read_file", {"path": "app.py"})]
                ),
                _response(content=FINAL_FENCED),
            ]
        )
        result = _run(_request(tmp_path), transport, monkeypatch)

        assert result.text == FINAL_FENCED
        assert result.is_error is False
        assert result.stopped_reason is None
        assert result.num_turns == 2
        assert result.total_tokens == 200
        # The tool result went back to the endpoint as a numbered read.
        second = transport.requests[1]["payload"]
        tool_msg = second["messages"][-1]
        assert tool_msg["role"] == "tool"
        assert tool_msg["tool_call_id"] == "c1"
        assert "1\tx = 1" in tool_msg["content"]

    def test_structured_output_parses_final_json(self, tmp_path, monkeypatch):
        (tmp_path / "app.py").write_text("x = 1\n", "utf-8")
        transport = _FakeTransport(
            [
                _response(
                    tool_calls=[_tool_call("c1", "read_file", {"path": "app.py"})]
                ),
                _response(content=FINAL_JSON),
            ]
        )
        request = _request(tmp_path, structured_output=True)
        result = _run(request, transport, monkeypatch)

        assert result.structured_output == json.loads(FINAL_JSON)
        payload = transport.requests[0]["payload"]
        assert payload["response_format"]["type"] == "json_schema"

    def test_budget_exceeded_stops_and_finalizes(self, tmp_path, monkeypatch):
        (tmp_path / "app.py").write_text("x = 1\n", "utf-8")
        transport = _FakeTransport(
            [
                # Round 1: under budget, the tool executes normally.
                _response(
                    tool_calls=[_tool_call("c1", "read_file", {"path": "app.py"})],
                    total_tokens=500,
                ),
                # Round 2: budget now exhausted; the pending call is refused.
                _response(
                    tool_calls=[_tool_call("c2", "read_file", {"path": "app.py"})],
                    total_tokens=5000,
                ),
                _response(content=FINAL_FENCED, total_tokens=100),
            ]
        )
        request = _request(tmp_path, max_total_tokens=1000)
        result = _run(request, transport, monkeypatch)

        assert result.stopped_reason == "budget_exceeded"
        assert result.is_error is False  # partial findings are kept
        assert result.text == FINAL_FENCED
        assert result.total_tokens == 5600
        # The pending tool call was answered with a budget notice, not data,
        # and the finalize request kept the same tools (prompt cache).
        finalize = transport.requests[2]["payload"]
        assert finalize["tools"] == transport.requests[0]["payload"]["tools"]
        assert "budget exhausted" in finalize["messages"][-1]["content"].lower()

    def test_budget_exhausted_before_any_inspection_is_error(
        self, tmp_path, monkeypatch
    ):
        (tmp_path / "app.py").write_text("x = 1\n", "utf-8")
        transport = _FakeTransport(
            [
                _response(
                    tool_calls=[_tool_call("c1", "read_file", {"path": "app.py"})],
                    total_tokens=5000,
                ),
                _response(content=FINAL_FENCED, total_tokens=100),
            ]
        )
        request = _request(tmp_path, max_total_tokens=1000)
        result = _run(request, transport, monkeypatch)

        assert result.is_error is True
        assert "before any file was inspected" in result.error_message

    def test_verdict_without_any_tool_call_is_error(self, tmp_path, monkeypatch):
        # Observed with small models on Ollama: tool calls emitted as plain
        # text the server cannot parse, then an immediate "clean" verdict.
        # That must never pass as a clean scan.
        transport = _FakeTransport([_response(content=FINAL_FENCED)])
        result = _run(_request(tmp_path), transport, monkeypatch)

        assert result.is_error is True
        assert "without inspecting any files" in result.error_message

    def test_verdict_without_tool_call_clears_structured_output(
        self, tmp_path, monkeypatch
    ):
        transport = _FakeTransport([_response(content=FINAL_JSON)])
        request = _request(tmp_path, structured_output=True)
        result = _run(request, transport, monkeypatch)

        # structured_output must not survive, or the runner would trust it.
        assert result.is_error is True
        assert result.structured_output is None

    def test_max_turns_exhausted_finalizes(self, tmp_path, monkeypatch):
        (tmp_path / "app.py").write_text("x = 1\n", "utf-8")
        transport = _FakeTransport(
            [
                _response(
                    tool_calls=[_tool_call("c1", "read_file", {"path": "app.py"})]
                ),
                _response(content=FINAL_FENCED),
            ]
        )
        request = _request(tmp_path, max_turns=1)
        result = _run(request, transport, monkeypatch)

        assert result.stopped_reason == "max_turns"
        assert result.text == FINAL_FENCED
        assert transport.requests[1]["payload"]["tools"] == transport.requests[0]["payload"]["tools"]

    def test_final_turn_refuses_tool_calls_then_accepts_answer(self, tmp_path, monkeypatch):
        (tmp_path / "app.py").write_text("x = 1\n", "utf-8")
        read = lambda cid: _response(tool_calls=[_tool_call(cid, "read_file", {"path": "app.py"})])
        transport = _FakeTransport([read("c1"), read("c2"), _response(content=FINAL_FENCED)])
        result = _run(_request(tmp_path, max_turns=1), transport, monkeypatch)
        assert result.stopped_reason == "max_turns"
        assert result.text == FINAL_FENCED and result.final_tool_refusals == 1
        refused = transport.requests[2]["payload"]["messages"][-1]
        assert refused == {"role": "tool", "tool_call_id": "c2",
                           "content": openai_engine.CLOSED_TOOL_MESSAGE}
        assert result.successful_inspections == 1  # the refused call never ran

    def test_persistent_tool_calls_on_final_turn_are_incomplete(self, tmp_path, monkeypatch):
        (tmp_path / "app.py").write_text("x = 1\n", "utf-8")
        read = lambda cid: _response(tool_calls=[_tool_call(cid, "read_file", {"path": "app.py"})])
        transport = _FakeTransport([read(f"c{i}") for i in range(4)])
        result = _run(_request(tmp_path, max_turns=1, structured_output=True), transport, monkeypatch)
        assert result.is_error is False and result.stopped_reason == "max_turns"
        assert result.structured_output == {"findings": [], "summary": ""}
        assert result.final_tool_refusals == openai_engine.FINAL_TOOL_REFUSALS

    def test_context_threshold_stops_and_finalizes(self, tmp_path, monkeypatch):
        (tmp_path / "app.py").write_text("x = 1\n", "utf-8")
        transport = _FakeTransport([
            _response(tool_calls=[_tool_call("c1", "read_file", {"path": "app.py"})],
                      total_tokens=900),
            _response(content=FINAL_FENCED, total_tokens=950),
        ], models=["m"], context_length=1000)
        result = _run(_request(tmp_path, model="auto"), transport, monkeypatch)
        assert result.stopped_reason == "context_limit" and result.text == FINAL_FENCED
        assert result.context_window == {"tokens": 1000, "threshold": 850,
                                         "largest_request_tokens": 950}
        assert "context window" in transport.requests[-1]["payload"]["messages"][-1]["content"].lower()

    def test_old_tool_results_are_cleared_above_the_notice_share(self, tmp_path, monkeypatch):
        (tmp_path / "app.py").write_text("x = 1\n" * 60, "utf-8")
        read = lambda i: _response(tool_calls=[_tool_call(f"c{i}", "read_file", {"path": "app.py"})],
                                   total_tokens=700)
        transport = _FakeTransport([*[read(i) for i in range(8)],
                                    _response(content=FINAL_FENCED, total_tokens=750)],
                                   models=["m"], context_length=1000)
        result = _run(_request(tmp_path, model="auto"), transport, monkeypatch)
        assert result.stopped_reason is None
        window = result.context_window
        assert window["budget_notice_at"] == 700
        assert window["clearings"] == 2 and window["cleared_tool_results"] == 2
        tools = [m for m in transport.requests[-1]["payload"]["messages"] if m["role"] == "tool"]
        cleared = [m["content"] == openai_engine.CLEARED_TOOL_RESULT for m in tools]
        assert cleared == [True] * 2 + [False] * 6

    def test_clearings_are_bounded(self, tmp_path, monkeypatch):
        monkeypatch.setattr(openai_engine, "MAX_CLEARINGS", 1)
        (tmp_path / "app.py").write_text("x = 1\n" * 60, "utf-8")
        read = lambda i: _response(tool_calls=[_tool_call(f"c{i}", "read_file", {"path": "app.py"})],
                                   total_tokens=700)
        transport = _FakeTransport([*[read(i) for i in range(8)],
                                    _response(content=FINAL_FENCED, total_tokens=750)],
                                   models=["m"], context_length=1000)
        result = _run(_request(tmp_path, model="auto"), transport, monkeypatch)
        assert result.context_window["clearings"] == 1

    def test_below_context_threshold_continues(self, tmp_path, monkeypatch):
        (tmp_path / "app.py").write_text("x = 1\n", "utf-8")
        transport = _FakeTransport([
            _response(tool_calls=[_tool_call("c1", "read_file", {"path": "app.py"})],
                      total_tokens=100),
            _response(content=FINAL_FENCED, total_tokens=200),
        ], models=["m"], context_length=1000)
        result = _run(_request(tmp_path, model="auto"), transport, monkeypatch)
        assert result.stopped_reason is None

    def test_truncated_generation_is_context_limit(self, tmp_path, monkeypatch):
        (tmp_path / "app.py").write_text("x = 1\n", "utf-8")
        truncated = _response(content="{\"findings\": [")
        truncated["choices"][0]["finish_reason"] = "length"
        transport = _FakeTransport([
            _response(tool_calls=[_tool_call("c1", "read_file", {"path": "app.py"})]),
            truncated,
        ])
        result = _run(_request(tmp_path, structured_output=True), transport, monkeypatch)
        assert result.is_error is False and result.stopped_reason == "context_limit"
        assert result.structured_output == {"findings": [], "summary": ""}
        assert [r["finish_reason"] for r in result.response_diagnostics] == ["tool_calls", "length"]
        assert result.response_diagnostics[-1]["outcome"] == "truncated"

    def test_response_diagnostics_hold_metadata_only(self, tmp_path, monkeypatch):
        (tmp_path / "app.py").write_text("x = 1\n", "utf-8")
        transport = _FakeTransport([
            _response(tool_calls=[_tool_call("c1", "read_file", {"path": "app.py"})]),
            _response(content=FINAL_FENCED),
        ])
        result = _run(_request(tmp_path), transport, monkeypatch)
        first, second = result.response_diagnostics
        assert first["outcome"] == "tool_calls" and first["tool_calls"] == 1
        assert second["outcome"] == "final" and second["content_chars"] == len(FINAL_FENCED)
        assert "x = 1" not in json.dumps(result.diagnostics())

    def test_empty_final_output_is_retried_once_then_error(self, tmp_path, monkeypatch):
        transport = _FakeTransport([_response(content=""), _response(content="")])
        result = _run(_request(tmp_path), transport, monkeypatch)
        assert result.is_error is True
        assert result.empty_response_retries == 1
        assert [r["outcome"] for r in result.response_diagnostics] == ["empty_final"] * 2

    def test_endpoint_failure_carries_diagnostics(self, tmp_path, monkeypatch):
        from security_ai_scanner.exceptions import get_engine_diagnostics
        (tmp_path / "app.py").write_text("x = 1\n", "utf-8")
        transport = _FakeTransport([
            _response(tool_calls=[_tool_call("c1", "read_file", {"path": "app.py"})]),
            {"choices": "broken"},
        ])
        with pytest.raises(EngineError) as exc:
            _run(_request(tmp_path), transport, monkeypatch)
        diagnostics = get_engine_diagnostics(exc.value)
        assert diagnostics["num_turns"] == 2
        assert [r["outcome"] for r in diagnostics["responses"]] == ["tool_calls", "invalid_response"]


class TestPreflight:
    def test_base_url_required(self, tmp_path, monkeypatch):
        transport = _FakeTransport([])
        with pytest.raises(EngineError, match="--base-url is required"):
            _run(_request(tmp_path, base_url=None), transport, monkeypatch)

    def test_missing_model_lists_server_models(self, tmp_path, monkeypatch):
        transport = _FakeTransport([], models=["qwen2.5-coder:32b", "llama3.3"])
        with pytest.raises(EngineError) as exc:
            _run(_request(tmp_path, model=None), transport, monkeypatch)
        assert "--model is required" in str(exc.value)
        assert "qwen2.5-coder:32b" in str(exc.value)

    def test_missing_model_without_models_endpoint(self, tmp_path, monkeypatch):
        transport = _FakeTransport([])
        with pytest.raises(EngineError, match="--model is required"):
            _run(_request(tmp_path, model=None), transport, monkeypatch)


class TestReadOnlyTools:
    def test_read_file_escape_is_blocked(self, tmp_path):
        root = tmp_path / "repo"
        root.mkdir()
        (tmp_path / "secret.txt").write_text("secret\n", "utf-8")
        tools = ReadOnlyTools(root)
        out = tools.call("read_file", {"path": "../secret.txt"})
        assert out.startswith("error:")
        assert "secret" not in out.splitlines()[0] or "escapes" in out

    def test_symlink_escape_is_blocked(self, tmp_path):
        root = tmp_path / "repo"
        root.mkdir()
        (tmp_path / "secret.txt").write_text("TOPSECRET\n", "utf-8")
        (root / "link.txt").symlink_to(tmp_path / "secret.txt")
        tools = ReadOnlyTools(root)
        out = tools.call("read_file", {"path": "link.txt"})
        assert out.startswith("error:")
        assert "TOPSECRET" not in out

    def test_grep_symlink_escape_is_blocked(self, tmp_path):
        root = tmp_path / "repo"
        root.mkdir()
        (tmp_path / "secret.txt").write_text("TOPSECRET=1\n", "utf-8")
        (root / "leak.txt").symlink_to(tmp_path / "secret.txt")
        (root / "ok.py").write_text("x = 1\n", "utf-8")
        tools = ReadOnlyTools(root)
        found = tools.call("grep", {"pattern": "TOPSECRET"})
        assert "TOPSECRET" not in found
        assert found == "no matches" or found.startswith("error:")

    def test_only_three_tools_exist(self, tmp_path):
        tools = ReadOnlyTools(tmp_path)
        for name in ("bash", "write_file", "edit", "fetch"):
            assert tools.call(name, {}).startswith("error: unknown tool")
        assert len(openai_engine.TOOL_DEFS) == 3

    def test_glob_and_grep(self, tmp_path):
        (tmp_path / "a.py").write_text("password = 'x'\n", "utf-8")
        sub = tmp_path / "pkg"
        sub.mkdir()
        (sub / "b.py").write_text("clean = True\n", "utf-8")
        tools = ReadOnlyTools(tmp_path)

        listed = tools.call("glob", {"pattern": "**/*.py"})
        listed_paths = set(listed.splitlines())
        assert "a.py" in listed_paths
        assert "pkg/b.py" in listed_paths

        found = tools.call("grep", {"pattern": r"password\s*="})
        assert found.startswith("a.py:1:")

        assert tools.call("grep", {"pattern": "("}).startswith(
            "error: invalid regex"
        )

    def test_glob_rejects_escaping_patterns(self, tmp_path):
        tools = ReadOnlyTools(tmp_path)
        assert tools.call("glob", {"pattern": "../*"}).startswith("error:")
        assert tools.call("glob", {"pattern": "/etc/*"}).startswith("error:")

    def test_read_file_rejects_oversized(self, tmp_path):
        fat = tmp_path / "fat.bin"
        fat.write_bytes(b"x" * (openai_engine.MAX_FILE_BYTES + 1))
        tools = ReadOnlyTools(tmp_path)
        out = tools.call("read_file", {"path": "fat.bin"})
        assert out.startswith("error: file too large")

    def test_read_file_offset_and_truncation(self, tmp_path):
        (tmp_path / "f.txt").write_text("\n".join(f"L{i}" for i in range(1, 11)), "utf-8")
        tools = ReadOnlyTools(tmp_path)
        out = tools.call("read_file", {"path": "f.txt", "offset": 3, "limit": 2})
        lines = out.splitlines()
        assert lines[0] == "3\tL3"
        assert lines[1] == "4\tL4"
        assert "truncated" in lines[2]

    def test_long_lines_are_marked_not_silently_cut(self, tmp_path):
        # Code hidden behind padding must not look like a complete line.
        hidden = " " * openai_engine.MAX_LINE_CHARS + "os.system(payload)"
        (tmp_path / "f.py").write_text(f"x = 1\n{hidden}\n", "utf-8")
        tools = ReadOnlyTools(tmp_path)
        lines = tools.call("read_file", {"path": "f.py"}).splitlines()
        assert lines[0] == "1\tx = 1"
        assert lines[1].endswith("[line truncated: 18 more characters]")
        grep = tools.call("grep", {"pattern": "payload"})
        assert "[line truncated:" not in grep  # stripped line fits
        long_match = "needle " + "y" * openai_engine.MAX_GREP_LINE_CHARS
        (tmp_path / "g.txt").write_text(long_match, "utf-8")
        assert "[line truncated: 7 more characters]" in tools.call(
            "grep", {"pattern": "needle"}
        )


class TestTransportErrors:
    """Transport failures must surface as EngineError (CLI exit 2), never
    escape as raw exceptions (which would exit 1 — the CI-gate code)."""

    def _engine_error_from(self, monkeypatch, exc):
        def raising_urlopen(*args, **kwargs):
            raise exc

        monkeypatch.setattr(
            openai_engine, "open_endpoint", raising_urlopen
        )
        with pytest.raises(EngineError) as caught:
            openai_engine._request_json("http://x/v1/chat/completions", {}, {})
        return str(caught.value)

    def test_socket_timeout_is_wrapped(self, monkeypatch):
        message = self._engine_error_from(monkeypatch, TimeoutError("timed out"))
        assert "timed out" in message

    def test_connection_reset_is_wrapped(self, monkeypatch):
        message = self._engine_error_from(
            monkeypatch, ConnectionResetError("peer reset")
        )
        assert "Transport error" in message

    def test_http_protocol_error_is_wrapped(self, monkeypatch):
        import http.client

        message = self._engine_error_from(
            monkeypatch, http.client.BadStatusLine("garbage")
        )
        assert "Transport error" in message


@pytest.mark.parametrize("name,args", [
    ("read_file", {"path": "missing.py"}),
    ("read_file", {}),
    ("read_file", {"path": "app.py", "offset": 999}),
    ("read_file", {"path": "app.py", "offset": 0}),
    ("read_file", {"path": "app.py", "limit": -1}),
    ("read_file", {"path": "app.py", "limit": True}),
    ("read_file", {"path": "../outside.py"}),
    ("unknown", {}),
    ("glob", {"pattern": "*.py"}),
    ("grep", {"pattern": "("}),
    ("grep", {"pattern": "x", "path": "missing"}),
])
def test_failed_calls_and_discovery_cannot_authorize_clean(tmp_path, monkeypatch, name, args):
    (tmp_path / "app.py").write_text("x = 1\n")
    transport = _FakeTransport([
        _response(tool_calls=[_tool_call("c1", name, args)]),
        _response(content=FINAL_JSON),
    ])
    result = _run(_request(tmp_path, structured_output=True), transport, monkeypatch)
    assert result.is_error
    assert result.structured_output is None
    assert result.successful_inspections == 0


def test_successful_grep_can_inspect_without_a_match(tmp_path, monkeypatch):
    (tmp_path / "app.py").write_text("x = 1\n")
    transport = _FakeTransport([
        _response(tool_calls=[_tool_call("c1", "grep", {"pattern": "not_present"})]),
        _response(content=FINAL_JSON),
    ])
    result = _run(_request(tmp_path), transport, monkeypatch)
    assert not result.is_error
    assert result.successful_inspections == 1


@pytest.mark.parametrize("name,args,final", [
    ("read_file", {"path": "missing.py"}, FINAL_JSON),
    ("read_file", {"path": "out/.sais.lock"}, FINAL_JSON),
    ("grep", {"path": "out", "pattern": "anything"}, FINAL_JSON),
    ("read_file", {"path": "app.py"}, '{"findings":[{"title":"x","severity":"high","description":"d","file":"app.py"}]}'),
    ("unknown", {}, FINAL_JSON),
    ("read_file", {"path": "app.py"}, '{"findings": ["malformed"]}'),
    ("read_file", {"path": "app.py"}, '{"findings": [{"title":"bug","severity":"severe","file":"app.py","description":"bad"}]}'),
])
def test_real_runner_never_publishes_false_clean(tmp_path, monkeypatch, name, args, final):
    from security_ai_scanner.config import ScanConfig
    from security_ai_scanner.exceptions import ScannerError, get_published_summary
    from security_ai_scanner.runner import run_scan
    from jsonschema import Draft202012Validator, FormatChecker
    (tmp_path / "app.py").write_text("x = 1\n")
    transport = _FakeTransport([
        _response(tool_calls=[_tool_call("c1", name, args)]),
        _response(content=final),
    ])
    monkeypatch.setattr(openai_engine, "_request_json", transport)
    config = ScanConfig(target=tmp_path, output_dir=tmp_path / "out", engine="openai",
                        base_url="http://127.0.0.1:8000/v1", model="stub", fail_on="none")
    with pytest.raises(ScannerError) as caught:
        run_scan(config)
    summary = get_published_summary(caught.value)
    assert summary["status"] == "error"
    assert summary["exit_code"] == 2
    assert not (config.output_dir / "findings.json").exists()
    schema = json.loads((Path(__file__).parents[1] / "schemas/native-summary-v1.schema.json").read_text())
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(summary)


@pytest.mark.parametrize("structured", [False, True])
@pytest.mark.parametrize("reply", [
    _response(content='{"findings":[{}],"findings":[]}'),
    _response(content='{"findings":[],"files_reviewed":NaN}'),
    _response(content=[{"text": FINAL_JSON}]),
    _response(content=FINAL_JSON, total_tokens=-2),
    _response(content=FINAL_JSON, total_tokens=True),
    _response(content=FINAL_JSON, total_tokens="wrong"),
    {**_response(content=FINAL_JSON), "usage": ["bad"]},
    {**_response(content=FINAL_JSON), "error": {"message": "private text"}},
])
def test_invalid_endpoint_results_publish_error(tmp_path, monkeypatch, structured, reply):
    from security_ai_scanner.config import ScanConfig
    from security_ai_scanner.exceptions import ScannerError
    from security_ai_scanner.runner import run_scan

    (tmp_path / "app.py").write_text("x = 1\n")
    transport = _FakeTransport([
        _response(tool_calls=[_tool_call("c1", "read_file", {"path": "app.py"})]),
        reply,
    ])
    monkeypatch.setattr(openai_engine, "_request_json", transport)
    config = ScanConfig(
        target=tmp_path, output_dir=tmp_path / "out", engine="openai",
        base_url="http://127.0.0.1:8000/v1", model="stub", structured_output=structured,
    )
    with pytest.raises(ScannerError):
        run_scan(config)
    summary = json.loads((config.output_dir / "summary.json").read_text())
    assert summary["status"] == "error" and summary["exit_code"] == 2
    assert "private text" not in summary["error"]
    assert summary["outputs"] == {}


@pytest.mark.parametrize("in_place", [False, True])
def test_grep_does_not_count_output_files_as_source(tmp_path, monkeypatch, in_place):
    from security_ai_scanner.config import ScanConfig
    from security_ai_scanner.runner import run_scan

    out = tmp_path if in_place else tmp_path / "out"
    out.mkdir(exist_ok=True)
    (out / "findings.json").write_text("old results")
    config = ScanConfig(
        target=tmp_path, output_dir=out, engine="openai",
        base_url="http://127.0.0.1:8000/v1", model="stub",
    )

    def scan():
        transport = _FakeTransport([
            _response(tool_calls=[_tool_call("c1", "grep", {"pattern": "x"})]),
            _response(content=FINAL_JSON),
        ])
        monkeypatch.setattr(openai_engine, "_request_json", transport)
        return run_scan(config)

    with pytest.raises(EngineError, match="without inspecting"):
        scan()
    (tmp_path / "app.py").write_text("x = 1\n")
    result = scan()
    assert result.summary["successful_inspections"] == 1
    assert result.summary["prepass"]["files_scanned"] == 1


class TestReasoningEffort:
    def test_effort_is_sent_and_recorded(self, tmp_path, monkeypatch):
        (tmp_path / "app.py").write_text("x = 1\n", "utf-8")
        transport = _FakeTransport([
            _response(tool_calls=[_tool_call("c1", "read_file", {"path": "app.py"})]),
            _response(content=FINAL_FENCED),
        ])
        result = _run(_request(tmp_path, reasoning_effort="1"), transport, monkeypatch)
        assert all(r["payload"]["reasoning_effort"] == "1" for r in transport.requests)
        assert result.model_provenance["reasoning_effort"] == "1"

    def test_no_effort_keeps_request_unchanged(self, tmp_path, monkeypatch):
        (tmp_path / "app.py").write_text("x = 1\n", "utf-8")
        transport = _FakeTransport([
            _response(tool_calls=[_tool_call("c1", "read_file", {"path": "app.py"})]),
            _response(content=FINAL_FENCED),
        ])
        result = _run(_request(tmp_path), transport, monkeypatch)
        assert all("reasoning_effort" not in r["payload"] for r in transport.requests)
        assert "reasoning_effort" not in result.model_provenance


class TestRepositoryMetadata:
    def test_git_directory_is_not_readable(self, tmp_path):
        (tmp_path / ".git").mkdir()
        (tmp_path / ".git" / "config").write_text("url = https://user:token@example.invalid/r\n")
        (tmp_path / "sub").mkdir()
        tools = ReadOnlyTools(tmp_path)
        for path in (".git/config", "sub/../.git/config", "./.git/config"):
            assert "repository metadata" in tools.call("read_file", {"path": path})
        assert "repository metadata" in tools.call("grep", {"pattern": "token", "path": ".git"})
        assert tools.call("grep", {"pattern": "token"}) == "no matches"
        assert tools.successful_inspections == 0


class TestCandidateReminder:
    def test_unread_candidate_triggers_one_reminder(self, tmp_path, monkeypatch):
        (tmp_path / "app.py").write_text("x = 1\n", "utf-8")
        (tmp_path / "AGENTS.md").write_text("rules\n", "utf-8")
        transport = _FakeTransport([
            _response(tool_calls=[_tool_call("c1", "read_file", {"path": "app.py"})]),
            _response(content=FINAL_FENCED),
            _response(tool_calls=[_tool_call("c2", "read_file", {"path": "AGENTS.md"})]),
            _response(content=FINAL_FENCED),
        ])
        result = _run(
            _request(tmp_path, required_files=("AGENTS.md",)), transport, monkeypatch
        )
        reminders = [
            m for m in transport.requests[-1]["payload"]["messages"]
            if m["role"] == "user" and '["AGENTS.md"]' in m["content"]
        ]
        assert len(reminders) == 1
        assert result.candidate_coverage == {
            "files": 1, "read": 1, "unread": 0, "unread_files": [],
            "unread_files_truncated": False, "reminded": True,
        }

    def test_reminder_is_sent_only_once(self, tmp_path, monkeypatch):
        (tmp_path / "app.py").write_text("x = 1\n", "utf-8")
        transport = _FakeTransport([
            _response(tool_calls=[_tool_call("c1", "read_file", {"path": "app.py"})]),
            _response(content=FINAL_FENCED),
            _response(content=FINAL_FENCED),
        ])
        result = _run(
            _request(tmp_path, required_files=("ci.yml",)), transport, monkeypatch
        )
        assert len(transport.requests) == 3
        assert result.candidate_coverage["unread_files"] == ["ci.yml"]
        assert result.text == FINAL_FENCED

    def test_no_candidates_means_no_coverage_record(self, tmp_path, monkeypatch):
        (tmp_path / "app.py").write_text("x = 1\n", "utf-8")
        transport = _FakeTransport([
            _response(tool_calls=[_tool_call("c1", "read_file", {"path": "app.py"})]),
            _response(content=FINAL_FENCED),
        ])
        assert _run(_request(tmp_path), transport, monkeypatch).candidate_coverage is None


def test_read_file_numbers_lines_like_git(tmp_path):
    (tmp_path / "f.py").write_text("a\n\x0c\nb\u2028c\nd\n", encoding="utf-8")
    shown = ReadOnlyTools(tmp_path).call("read_file", {"path": "f.py"})
    assert shown.splitlines()[-1] == "4\td"


def test_read_file_keeps_lone_cr_inside_a_line(tmp_path):
    (tmp_path / "a.py").write_bytes(b"x = 'p\rq'\ny = 2\n")
    tools = ReadOnlyTools(tmp_path)
    out = tools.call("read_file", {"path": "a.py"})
    assert "2\ty = 2" in out


def test_prepass_and_read_file_share_the_line_cap():
    from security_ai_scanner import prepass
    assert prepass.MAX_LINE_CHARS == openai_engine.MAX_LINE_CHARS


def test_read_file_output_is_capped_and_says_where_to_continue(tmp_path, monkeypatch):
    monkeypatch.setattr(openai_engine, "MAX_READ_CHARS", 100)
    (tmp_path / "data.json").write_text("".join(f"{'x' * 30}\n" for _ in range(10)), "utf-8")
    tools = openai_engine.ReadOnlyTools(tmp_path)
    out = tools.call("read_file", {"path": "data.json"})
    lines = out.splitlines()
    assert lines[-1] == "(truncated: 10 lines total; continue with offset=4)"
    assert len(lines) == 4


def test_git_directory_is_refused_in_any_letter_case(tmp_path):
    (tmp_path / ".GIT").mkdir()
    (tmp_path / ".GIT" / "config").write_text("[remote]\nurl = https://t@x\n", "utf-8")
    tools = openai_engine.ReadOnlyTools(tmp_path)
    assert tools.call("read_file", {"path": ".GIT/config"}).startswith("error:")
