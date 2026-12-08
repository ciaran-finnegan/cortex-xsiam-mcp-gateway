"""The batch command (#98): same middleware, policy and audit as MCP calls, with no new credential path."""

import json
import sys
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _package_version
from types import SimpleNamespace

import pytest

try:
    _package_version("CortexMCP")
except PackageNotFoundError:
    # CI installs with --no-root, so the package metadata that src/version.py reads is absent.
    sys.modules.setdefault("version", SimpleNamespace(__version__="0.0.0-test"))

import cli  # noqa: E402
from batch import (
    MAX_BATCH_CALLS,
    MAX_BATCH_INPUT_BYTES,
    BatchCall,
    BatchInputError,
    parse_batch_input,
    run_batch,
)
from config.config import get_config
from main import initialize_mcp_server
from service.cortex_mcp import audit_middleware


@pytest.fixture
def events(monkeypatch):
    captured = []

    async def capture(event):
        captured.append(json.loads(json.dumps(event, default=str)))

    monkeypatch.setattr(audit_middleware, "emit_audit_event", capture)
    return captured


@pytest.fixture
def server_factory(monkeypatch):
    async def build(groups="Tier1", policy=None):
        config = get_config()
        monkeypatch.setattr(config, "identity_auth_mode", "none")
        monkeypatch.setattr(config, "log_search_default_groups", groups)
        monkeypatch.setattr(config, "audit_log_emit_start_events", False)
        monkeypatch.setattr(
            config,
            "tool_access_policy",
            json.dumps(policy or {"Tier1": ["set_engagement", "get_engagement", "get_dataset_query_guidance"]}),
        )
        return await initialize_mcp_server("test-key", "test-key-id", "https://api.example.test")

    return build


def _calls(*names):
    return [BatchCall(tool=name, args={}) for name in names]


@pytest.mark.asyncio
async def test_calls_run_through_policy_with_one_engagement(server_factory, events):
    server = await server_factory()

    report = await run_batch(server, _calls("get_engagement", "get_dataset_query_guidance"), mode="incident_response", case_id="CASE-1")

    assert report["all_ok"] and report["calls_run"] == 3
    assert [item["tool"] for item in report["results"]] == ["set_engagement", "get_engagement", "get_dataset_query_guidance"]
    # One engagement covers the batch: the later calls see the mode the first one set.
    assert report["results"][1]["result"]["engagement"]["mode"] == "incident_response"
    assert report["results"][1]["result"]["engagement"]["case_id"] == "CASE-1"
    assert report["results"][2]["result"]["engagement"]["mode"] == "incident_response"


@pytest.mark.asyncio
async def test_a_tool_the_policy_denies_is_denied_and_audited_as_denied(server_factory, events):
    server = await server_factory()

    report = await run_batch(server, _calls("get_engagement", "get_engagement_log"))

    denied = report["results"][1]
    assert report["all_ok"] is False and denied["ok"] is False and denied["is_error"] is True
    ends = [event for event in events if event["phase"] == "end"]
    assert [(event["tool"], event["outcome"]) for event in ends] == [("get_engagement", "success"), ("get_engagement_log", "denied")]


@pytest.mark.asyncio
async def test_unknown_tool_fails_without_running_anything_else_when_asked(server_factory, events):
    server = await server_factory()

    report = await run_batch(server, _calls("no_such_tool", "get_engagement"), stop_on_error=True)

    assert report["calls_run"] == 1 and report["calls_planned"] == 2 and report["all_ok"] is False


@pytest.mark.asyncio
async def test_every_call_is_audited_with_the_batch_id_and_index(server_factory, events):
    server = await server_factory()

    report = await run_batch(server, _calls("get_engagement", "get_engagement_log", "get_dataset_query_guidance"), mode="operations", batch_id="batch-test-1")

    ends = [event for event in events if event["phase"] == "end"]
    assert len(ends) == report["calls_run"] == 4
    assert [event["batch"] for event in ends] == [{"id": "batch-test-1", "call_index": i} for i in range(4)]
    assert all(event["principal"]["id"] == get_config().log_search_default_principal_id for event in ends)


@pytest.mark.asyncio
async def test_events_outside_a_batch_carry_no_batch_tag(server_factory, events):
    server = await server_factory()
    await run_batch(server, _calls("get_engagement"))
    events.clear()

    from fastmcp import Client

    async with Client(server) as client:
        await client.call_tool("get_engagement", {})

    assert events and all("batch" not in event for event in events)


@pytest.mark.asyncio
async def test_unverified_identity_is_refused_like_any_mcp_call(server_factory, events, monkeypatch):
    server = await server_factory()
    monkeypatch.setattr(get_config(), "identity_auth_mode", "api_key")

    report = await run_batch(server, _calls("get_engagement"))

    assert report["all_ok"] is False and report["results"][0]["is_error"] is True


def test_input_is_validated():
    assert parse_batch_input('[{"tool": "get_engagement"}, {"tool": "x", "args": {"a": 1}}]') == [
        BatchCall("get_engagement", {}),
        BatchCall("x", {"a": 1}),
    ]
    for bad in (
        "nope",
        "{}",
        "[]",
        '[{"args": {}}]',
        '[{"tool": "x", "args": []}]',
        '[{"tool": "x", "headers": {}}]',
        '["x"]',
        json.dumps([{"tool": "x"}] * (MAX_BATCH_CALLS + 1)),
    ):
        with pytest.raises(BatchInputError):
            parse_batch_input(bad)


def test_batch_command_takes_no_credentials_on_the_command_line():
    import argparse

    parser = argparse.ArgumentParser()
    cli.setup_commands(parser.add_subparsers(dest="command"))
    batch = next(a for a in parser._subparsers._group_actions[0].choices.items() if a[0] == "batch")[1]
    flags = {flag for action in batch._actions for flag in action.option_strings}

    assert not {flag for flag in flags if any(word in flag for word in ("key", "secret", "token", "server", "url"))}


@pytest.mark.asyncio
async def test_command_refuses_to_run_without_environment_credentials(monkeypatch, tmp_path):
    for name in ("CORTEX_MCP_PAPI_URL", "CORTEX_MCP_PAPI_AUTH_ID", "CORTEX_MCP_PAPI_AUTH_HEADER"):
        monkeypatch.delenv(name, raising=False)
    path = tmp_path / "calls.json"
    path.write_text('[{"tool": "get_engagement"}]')
    args = cli.argparse.Namespace(input=str(path), mode=None, case_id=None, stop_on_error=False, human_chose_mode=False)

    with pytest.raises(SystemExit) as exit_info:
        await cli.run_batch_command(args)

    assert exit_info.value.code == 2


def test_json_string_failures_count_as_failed_calls():
    from types import SimpleNamespace

    from batch import _summarise

    def reply(text):
        return SimpleNamespace(structured_content=None, content=[SimpleNamespace(text=text)], is_error=False)

    denied = _summarise("search_logs", reply('{"error": "Dataset not allowed", "success": "false"}'))
    fine = _summarise("search_logs", reply('{"rows": [], "success": "true"}'))
    plain = _summarise("search_logs", reply("not json"))

    assert denied["ok"] is False and denied["result"]["error"] == "Dataset not allowed"
    assert fine["ok"] is True and fine["result"]["rows"] == []
    assert plain["ok"] is True and plain["result"] == "not json"


@pytest.mark.asyncio
async def test_mode_engagement_is_agent_inferred_unless_a_person_chose_it(server_factory, events):
    server = await server_factory()
    report = await run_batch(server, _calls("get_engagement"), mode="operations")
    assert report["results"][1]["result"]["engagement"]["source"] == "agent_inferred"

    server = await server_factory()
    report = await run_batch(server, _calls("get_engagement"), mode="operations", engagement_source="human")
    assert report["results"][1]["result"]["engagement"]["source"] == "human"


def test_human_chose_mode_flag_is_explicit_and_off_by_default():
    import argparse

    parser = argparse.ArgumentParser()
    cli.setup_commands(parser.add_subparsers(dest="command"))
    assert parser.parse_args(["batch", "--mode", "operations"]).human_chose_mode is False
    assert parser.parse_args(["batch", "--mode", "operations", "--human-chose-mode"]).human_chose_mode is True


def test_deeply_nested_json_is_a_batch_input_error():
    with pytest.raises(BatchInputError, match="nested too deeply"):
        parse_batch_input("[" * 200_000)


def _env_credentials(monkeypatch):
    monkeypatch.setenv("CORTEX_MCP_PAPI_URL", "https://api.example.test")
    monkeypatch.setenv("CORTEX_MCP_PAPI_AUTH_ID", "1")
    monkeypatch.setenv("CORTEX_MCP_PAPI_AUTH_HEADER", "test-key")


@pytest.mark.asyncio
@pytest.mark.parametrize("content", ["[" * 200_000, "x" * (MAX_BATCH_INPUT_BYTES + 1)])
async def test_command_exits_2_on_nested_or_oversize_input(monkeypatch, tmp_path, content):
    _env_credentials(monkeypatch)
    path = tmp_path / "calls.json"
    path.write_text(content)
    args = cli.argparse.Namespace(input=str(path), mode=None, case_id=None, stop_on_error=False, human_chose_mode=False)

    with pytest.raises(SystemExit) as exit_info:
        await cli.run_batch_command(args)

    assert exit_info.value.code == 2


@pytest.mark.asyncio
async def test_oversize_stdin_is_read_only_up_to_the_cap(monkeypatch):
    import io

    _env_credentials(monkeypatch)

    class Endless(io.RawIOBase):
        total = 0

        def readable(self):
            return True

        def readinto(self, buffer):
            buffer[:] = b"x" * len(buffer)
            Endless.total += len(buffer)
            return len(buffer)

    stdin = type("Stdin", (), {"buffer": io.BufferedReader(Endless(), buffer_size=65536)})()
    monkeypatch.setattr(cli.sys, "stdin", stdin)
    args = cli.argparse.Namespace(input="-", mode=None, case_id=None, stop_on_error=False, human_chose_mode=False)

    with pytest.raises(SystemExit) as exit_info:
        await cli.run_batch_command(args)

    assert exit_info.value.code == 2
    assert Endless.total < MAX_BATCH_INPUT_BYTES + 200_000


def test_cost_guard_and_script_events_carry_the_batch_id():
    from entities.MCPContext import MCPContext
    from usecase import audit

    principal = MCPContext(auth_headers={}, principal_id="p", groups=("Tier1",), mode="operations")
    common = {"decision": "deny", "outcome": "refused", "principal": principal, "details": {}}
    with audit.batch_audit_scope("batch-x") as tag:
        tag["call_index"] = 3
        cost = audit.create_cost_guard_audit_event(tool="query_dataset", **common)
        script = audit.create_script_run_audit_event(tool="run_script", **common)
    outside = audit.create_cost_guard_audit_event(tool="query_dataset", **common)

    assert cost["batch"] == script["batch"] == {"id": "batch-x", "call_index": 3}
    assert "batch" not in outside


@pytest.mark.parametrize(
    "tool",
    ["isolate_endpoint", "unisolate_endpoint", "block_hash", "allow_hash", "update_case", "update_alert",
     "quarantine_file", "restore_file", "scan_endpoint", "run_endpoint_script", "retrieve_endpoint_files"],
)
def test_approval_gated_write_tools_are_refused_in_a_batch(tool):
    # A call and its own typed approval in one batch must not be able to approve themselves.
    text = json.dumps([
        {"tool": tool, "args": {"reason": "x"}},
        {"tool": tool, "args": {"reason": "x", "approval": "approved"}},
    ])

    with pytest.raises(BatchInputError, match="cannot run in a batch"):
        parse_batch_input(text)


def test_action_status_reads_are_allowed_in_a_batch():
    calls = parse_batch_input(json.dumps([{"tool": "get_endpoint_action_status", "args": {"action_id": 1}}]))

    assert calls[0].tool == "get_endpoint_action_status"
