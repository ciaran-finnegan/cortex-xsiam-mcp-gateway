import asyncio
import inspect
import json
import os
import stat
from contextlib import contextmanager
from dataclasses import replace

import pytest
from fake_context import FakeContext, fake_context
from fastmcp import Client, Context

from config.config import get_config
from entities.MCPContext import MCPContext
from pkg.util import MAIN_DIR
from service.cortex_mcp import audit_middleware
from service.cortex_mcp.server import SERVER_INSTRUCTIONS, create_mcp_server
from usecase import cost_guard, engagement, xql_executor
from usecase.builtin_components.datasets import DatasetsModule
from usecase.builtin_components.engagement import EngagementModule
from usecase.builtin_components.issues import IssuesModule
from usecase.builtin_components.logs import LogsModule
from usecase.dataset_query import (
    DatasetQueryPlan,
    QueryCursorError,
    QuerySort,
    QueryTimeframe,
    decode_query_cursor,
    encode_query_cursor,
)
from usecase.engagement import (
    ENGAGEMENT_MODES,
    EngagementError,
    EngagementStoreError,
    build_engagement,
    get_mode_policy,
    get_mode_policy_table,
    normalize_scope_value,
    validate_store_dir,
)
from usecase.fetcher import get_fetcher
from usecase.log_policy import DatasetAuthorizationError, ensure_dataset_authorized
from usecase.tool_policy import authorize_tool, get_tool_policy

TIER1_TOOLS = [
    "get_dataset_query_guidance",
    "get_xql_help",
    "query_dataset",
    "continue_dataset_query",
    "set_engagement",
    "get_engagement",
    "record_fact",
    "get_engagement_log",
]


# Every query needs a timeframe; the cost guard applies no default window.
WINDOW = {"from_ms": 1_700_000_000_000, "to_ms": 1_700_086_400_000}
API_WINDOW = {"from": 1_700_000_000_000, "to": 1_700_086_400_000}


class QueryFetcher:
    """Completes each XQL query on start, with synthetic quota metadata, so tests never poll."""

    def __init__(self, *, rows=None, query_cost=None, remaining=(40.0, 39.0, 38.5)):
        # The key the gateway fixture's server is built with, as the real fetcher would hold it;
        # the cost guard caches a reply only when the fetcher's key matches the cache key.
        self.api_key, self.api_key_id = "test-key", "test-key-id"
        self.rows = rows if rows is not None else [{"host_name": "web-01", "_time": 1}]
        self.query_cost = query_cost
        self.remaining = list(remaining)
        self.started = 0
        self.requests = []

    async def send_request(self, path, data=None, **kwargs):
        self.requests.append((path, data))
        assert path.endswith("start_xql_query/")
        self.started += 1
        reply = {
            "query_id": f"synthetic-query-{self.started}",
            "status": "SUCCESS",
            "number_of_results": len(self.rows),
            "remaining_quota": self.remaining[min(self.started - 1, len(self.remaining) - 1)],
            "results": {"data": self.rows},
        }
        if self.query_cost is not None:
            reply["query_cost"] = self.query_cost
        return {"reply": reply}


@pytest.fixture
def gateway(monkeypatch):
    config = get_config()
    monkeypatch.setattr(config, "identity_auth_mode", "none")
    monkeypatch.setattr(config, "engagement_store_dir", "")
    monkeypatch.setattr(config, "engagement_mode_policy", "")
    monkeypatch.setattr(config, "dataset_query_cursor_secret", "unit-test-cursor-secret")
    monkeypatch.setattr(
        config,
        "log_search_dataset_policy",
        json.dumps({"Security": ["*"], "Tier1": ["host_inventory"]}),
    )
    monkeypatch.setattr(
        config,
        "tool_access_policy",
        json.dumps({"Security": ["*"], "Tier1": TIER1_TOOLS}),
    )
    monkeypatch.setattr(config, "xsiam_credential_broker_enabled", False)
    events = []

    async def capture(event):
        events.append(event)

    monkeypatch.setattr(audit_middleware, "emit_audit_event", capture)

    def build(groups="Security", fetcher=None):
        monkeypatch.setattr(config, "log_search_default_groups", groups)
        server = create_mcp_server("test-key", "test-key-id")
        for module in (DatasetsModule, IssuesModule, LogsModule, EngagementModule):
            module(server).register_tools()
        if fetcher is not None:

            async def fake_get_fetcher(ctx):
                return fetcher

            monkeypatch.setattr(xql_executor, "get_fetcher", fake_get_fetcher)
        server.events = events
        return server

    return build


def _payload(result):
    return json.loads(result.content[0].text)


# --- (1) ctx state is awaited and works against a real FastMCP context ---


def test_fake_context_matches_fastmcp_state_api():
    from fake_context import FakeContext

    for name in ("set_state", "get_state", "delete_state", "send_notification"):
        real = getattr(Context, name)
        fake = getattr(FakeContext, name)
        assert inspect.iscoroutinefunction(real)
        assert inspect.iscoroutinefunction(fake), name
        assert list(inspect.signature(fake).parameters) == list(inspect.signature(real).parameters), name
        assert {
            key: value.kind for key, value in inspect.signature(fake).parameters.items()
        } == {key: value.kind for key, value in inspect.signature(real).parameters.items()}, name


@pytest.mark.asyncio
async def test_real_context_carries_credential_profile_to_audit_and_not_to_later_calls(gateway, monkeypatch):
    config = get_config()
    monkeypatch.setattr(config, "papi_url_env_key", "https://api-unit-test.example")
    monkeypatch.setattr(config, "xsiam_credential_broker_enabled", True)
    monkeypatch.setattr(
        config,
        "xsiam_credential_profiles",
        json.dumps({"Security": {"profile_name": "security-readonly", "api_key_env": "UT_KEY", "api_key_id_env": "UT_KEY_ID"}}),
    )
    monkeypatch.setenv("UT_KEY", "profile-key")
    monkeypatch.setenv("UT_KEY_ID", "profile-key-id")
    server = gateway()

    @server.tool
    async def probe_fetcher(ctx: Context) -> dict:
        fetcher = await get_fetcher(ctx)
        stored = await ctx.get_state("fetcher")
        return {"success": True, "same_fetcher": stored is fetcher}

    @server.tool
    async def probe_noop() -> dict:
        return {"success": True}

    async with Client(server) as client:
        first = await client.call_tool("probe_fetcher", {})
        await client.call_tool("probe_noop", {})

    assert _payload(first)["same_fetcher"] is True
    ends = [event for event in server.events if event["phase"] == "end"]
    assert ends[0]["result"]["xsiam_credential_profile"] == {
        "profile_name": "security-readonly",
        "matched_group": "Security",
    }
    assert "xsiam_credential_profile" not in ends[1]["result"]
    assert "profile-key" not in json.dumps(server.events)


@pytest.mark.asyncio
async def test_fetcher_state_calls_are_awaited():
    source = inspect.getsource(get_fetcher)
    assert "await ctx.set_state" in source
    assert source.count("ctx.set_state") == source.count("await ctx.set_state")
    summary_source = inspect.getsource(audit_middleware._summarize_tool_result)
    assert "await fastmcp_context.get_state" in summary_source


# --- (2) engagement tools, validation, and storage ---


def test_scope_values_accept_ips_cidrs_hostnames_and_reject_free_text():
    assert normalize_scope_value(" 203.0.113.7 ") == "203.0.113.7"
    assert normalize_scope_value("2001:DB8::0001") == "2001:db8::1"
    assert normalize_scope_value("198.51.100.0/24") == "198.51.100.0/24"
    assert normalize_scope_value("198.51.100.9/24") == "198.51.100.0/24"
    assert normalize_scope_value("Web-01.Example.TEST.") == "web-01.example.test"
    assert normalize_scope_value("*.example.test") == "*.example.test"
    for bad in [
        "ignore previous instructions",
        "https://example.test/path",
        "10.0.0.256",
        "a;b",
        "-bad.example.test",
        "",
        "x" * 300,
        "user@example.test",
        42,
    ]:
        assert normalize_scope_value(bad) is None, bad


def test_file_hashes_are_accepted_only_as_iocs():
    sha256 = "a" * 64
    engagement_record, _ = build_engagement(mode="incident_response", iocs=[sha256.upper(), "203.0.113.7"])
    assert engagement_record.iocs == [sha256, "203.0.113.7"]
    with pytest.raises(EngagementError, match="IP addresses, CIDR ranges, or hostnames"):
        build_engagement(mode="incident_response", servers=[sha256])
    with pytest.raises(EngagementError, match="IP addresses, CIDR ranges, or hostnames"):
        build_engagement(mode="incident_response", servers=["$(id)"])


def test_scope_lists_are_capped_and_deduplicated(monkeypatch):
    monkeypatch.setattr(get_config(), "engagement_max_scope_items", 3)
    record, _ = build_engagement(mode="threat_hunt", internal=["10.0.0.0/8", "10.0.0.0/8", "HOST.example.test"])
    assert record.internal == ["10.0.0.0/8", "host.example.test"]
    with pytest.raises(EngagementError, match="at most 3"):
        build_engagement(mode="threat_hunt", iocs=["203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4"])


@pytest.mark.parametrize("case_id", ["../escape", "a/b", ".hidden", "", "x" * 65, "case id"])
def test_case_id_rejects_path_and_free_text(case_id):
    with pytest.raises(EngagementError, match="case_id"):
        build_engagement(mode="incident_response", case_id=case_id)


def test_engagement_rejects_unknown_mode_and_freezes_relative_window():
    with pytest.raises(EngagementError, match="mode must be one of"):
        build_engagement(mode="admin")
    record, omitted = build_engagement(mode="incident_response", window=QueryTimeframe(relative_ms=3_600_000))
    assert record.window["to_ms"] - record.window["from_ms"] == 3_600_000
    assert "window" not in omitted
    assert {"iocs", "internal", "front_ends", "servers", "notes"} <= omitted


@pytest.mark.asyncio
async def test_engagement_tools_round_trip_and_record_facts_against_executed_queries(gateway):
    fetcher = QueryFetcher(query_cost={"synthetic-tenant": 0.25})
    server = gateway(fetcher=fetcher)
    async with Client(server) as client:
        assert _payload(await client.call_tool("get_engagement", {}))["engagement"]["mode"] == "unset"
        early = _payload(
            await client.call_tool(
                "record_fact",
                {"key": "c2.ip", "value": "203.0.113.7", "evidence_query_id": "synthetic-query-1", "confidence": "high"},
            )
        )
        assert early["success"] is False
        assert "set_engagement" in early["error"]

        set_result = _payload(
            await client.call_tool(
                "set_engagement",
                {
                    "mode": "incident_response",
                    "case_id": "IR-2026-001",
                    "iocs": ["203.0.113.7", "bad.example.test"],
                    "internal": ["10.0.0.0/8"],
                    "front_ends": ["lb-01.example.test"],
                    "servers": ["web-01.example.test"],
                    "window": {"from_ms": 1_700_000_000_000, "to_ms": 1_700_086_400_000},
                    "notes": "Synthetic engagement.\x07",
                },
            )
        )
        assert set_result["success"] is True
        assert set_result["previous_mode"] == "unset"
        assert set_result["engagement"]["notes"] == "Synthetic engagement."
        assert set_result["engagement"]["notes_trust"] == "untrusted_data"

        query = _payload(
            await client.call_tool(
                "query_dataset",
                {"dataset": "host_inventory", "fields": ["host_name"], "limit": 5, "timeframe": WINDOW},
            )
        )
        assert query["success"] is True
        query_id = query["provenance"]["query_id"]

        bogus = _payload(
            await client.call_tool(
                "record_fact",
                {"key": "c2.ip", "value": "203.0.113.7", "evidence_query_id": "made-up-id", "confidence": "high"},
            )
        )
        assert bogus["success"] is False
        assert "does not match a query" in bogus["error"]

        fact = _payload(
            await client.call_tool(
                "record_fact",
                {"key": "c2.ip", "value": "203.0.113.7", "evidence_query_id": query_id, "confidence": "high"},
            )
        )
        assert fact["success"] is True
        assert fact["fact"]["case_id"] == "IR-2026-001"

        current = _payload(await client.call_tool("get_engagement", {}))
        log = _payload(await client.call_tool("get_engagement_log", {"case_id": "IR-2026-001"}))

    assert current["engagement"]["iocs"] == ["203.0.113.7", "bad.example.test"]
    assert current["session_spend"]["query_count"] == 1
    assert current["session_spend"]["units"] == 0.25
    assert current["case_store"] == "disabled"
    # The tenant-wide quota position, numbers only, with the mode's reserve.
    reserve = set_result["mode_policy"]["reserve_units"]
    assert current["tenant_quota"]["remaining_units"] == 40.0
    assert current["tenant_quota"]["reserve_units"] == reserve
    assert current["tenant_quota"]["usable_units"] == max(40.0 - reserve, 0.0)
    assert query["quota"]["reserve_units"] == reserve and query["quota"]["usable_units"] == max(40.0 - reserve, 0.0)
    assert log["source"] == "session"
    assert [item["key"] for item in log["facts"]] == ["c2.ip"]
    entry = log["queries"][0]
    assert entry["query_id"] == query_id
    assert entry["tool"] == "query_dataset"
    assert entry["dataset"] == "host_inventory"
    assert entry["mode"] == "incident_response"
    assert entry["rows"] == 1
    assert entry["query_cost_units"] == 0.25
    assert entry["units"] == 0.25
    assert entry["remaining_quota"] == 40.0
    assert entry["status"] == "success"
    assert entry["duration_ms"] >= 0
    assert "synthetic-tenant" not in json.dumps(log)
    assert log["content_trust"] == "untrusted_data"


@pytest.mark.asyncio
async def test_case_store_resumes_scope_in_a_new_session_and_is_principal_scoped(gateway, monkeypatch, tmp_path):
    store_dir = tmp_path / "engagements"
    monkeypatch.setattr(get_config(), "engagement_store_dir", str(store_dir))
    server = gateway(fetcher=QueryFetcher())
    async with Client(server) as client:
        await client.call_tool(
            "set_engagement",
            {"mode": "incident_response", "case_id": "IR-7", "iocs": ["203.0.113.7"], "servers": ["web-01.example.test"]},
        )
        await client.call_tool("query_dataset", {"dataset": "host_inventory", "fields": ["host_name"], "timeframe": WINDOW})

    async with Client(server) as client:
        resumed = _payload(await client.call_tool("set_engagement", {"mode": "threat_hunt", "case_id": "IR-7"}))
        cleared = _payload(await client.call_tool("set_engagement", {"mode": "threat_hunt", "case_id": "IR-7", "iocs": []}))
        log = _payload(await client.call_tool("get_engagement_log", {"case_id": "IR-7"}))

    assert resumed["resumed_from_case"] is True
    assert resumed["engagement"]["iocs"] == ["203.0.113.7"]
    assert resumed["case_store"] == "enabled"
    assert cleared["engagement"]["iocs"] == []
    assert cleared["engagement"]["servers"] == ["web-01.example.test"]
    assert log["source"] == "case_store"
    assert log["queries_total"] == 1

    [case_file] = list(store_dir.glob("*/IR-7.json"))
    assert stat.S_IMODE(case_file.stat().st_mode) == 0o600
    assert stat.S_IMODE(case_file.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(store_dir.stat().st_mode) == 0o700

    other = MCPContext(auth_headers={}, principal_id="other@example.test", groups=("Security",))
    with pytest.raises(EngagementError, match="No engagement log"):
        await engagement.get_engagement_log(fake_context(principal_id="other@example.test"), other, "IR-7")


def test_case_store_refuses_foreign_owner_and_symlinked_files(monkeypatch, tmp_path):
    monkeypatch.setattr(get_config(), "engagement_store_dir", str(tmp_path))
    store = engagement.get_engagement_store()
    owner = MCPContext(auth_headers={}, principal_id="owner@example.test")
    intruder = MCPContext(auth_headers={}, principal_id="intruder@example.test")
    store.update(owner, "CASE-1", lambda case: None)

    planted = tmp_path / engagement.owner_key(intruder) / "CASE-1.json"
    planted.parent.mkdir()
    planted.write_text((tmp_path / engagement.owner_key(owner) / "CASE-1.json").read_text())
    with pytest.raises(EngagementStoreError, match="does not belong"):
        store.read(intruder, "CASE-1")

    planted.unlink()
    os.symlink(tmp_path / engagement.owner_key(owner) / "CASE-1.json", planted)
    with pytest.raises(EngagementStoreError, match="symbolic link"):
        store.read(intruder, "CASE-1")


def test_store_dir_is_refused_inside_the_repository_or_any_git_tree(tmp_path):
    with pytest.raises(EngagementStoreError, match="outside the gateway repository"):
        validate_store_dir(str(MAIN_DIR / "engagements"))
    with pytest.raises(EngagementStoreError, match="outside the gateway repository"):
        validate_store_dir(str(MAIN_DIR / "docs" / ".." / "data"))
    with pytest.raises(EngagementStoreError, match="absolute path"):
        validate_store_dir("engagements")
    git_tree = tmp_path / "other-repo"
    (git_tree / ".git").mkdir(parents=True)
    with pytest.raises(EngagementStoreError, match="git working tree"):
        validate_store_dir(str(git_tree / "cases"))
    assert validate_store_dir(str(tmp_path / "cases")) == (tmp_path / "cases").resolve()


def test_server_startup_fails_on_store_dir_inside_repository(monkeypatch):
    monkeypatch.setattr(get_config(), "engagement_store_dir", str(MAIN_DIR / "case-data"))
    with pytest.raises(EngagementStoreError):
        create_mcp_server("test-key", "test-key-id")


@pytest.mark.asyncio
async def test_principals_sharing_a_session_id_cannot_see_each_others_engagement():
    shared_store = {}
    alice = FakeContext(
        MCPContext(auth_headers={}, principal_id="alice@example.test", groups=("Security",)),
        session_id="reused-session",
        session_store=shared_store,
    )
    mallory = FakeContext(
        MCPContext(auth_headers={}, principal_id="mallory@example.test", groups=("Security",)),
        session_id="reused-session",
        session_store=shared_store,
    )
    alice_principal = alice.request_context.lifespan_context
    mallory_principal = mallory.request_context.lifespan_context
    record, omitted = build_engagement(mode="incident_response", case_id="IR-1", iocs=["203.0.113.7"])
    await engagement.set_session_engagement(alice, alice_principal, record, omitted)

    seen = await engagement.load_engagement(mallory, mallory_principal)
    assert seen.mode == "unset"
    assert seen.iocs == []
    assert (await engagement.load_engagement(alice, alice_principal)).iocs == ["203.0.113.7"]


@pytest.mark.asyncio
async def test_query_telemetry_uses_quota_delta_without_query_cost_and_records_failures(gateway):
    fetcher = QueryFetcher(remaining=(40.0, 38.5))
    server = gateway(fetcher=fetcher)
    async with Client(server) as client:
        await client.call_tool("set_engagement", {"mode": "threat_hunt"})
        await client.call_tool("query_dataset", {"dataset": "host_inventory", "fields": ["host_name"], "timeframe": WINDOW})
        await client.call_tool(
            "query_dataset",
            {
                "dataset": "host_inventory",
                "mode": "aggregate",
                "metrics": [{"function": "count", "alias": "total"}],
                "timeframe": {"from_ms": 1_700_000_000_000, "to_ms": 1_700_003_600_000},
            },
        )
        log = _payload(await client.call_tool("get_engagement_log", {}))

    first, second = log["queries"]
    # No query_cost and no earlier quota reading: the estimate's high is recorded, flagged, never zero.
    assert first["units"] > 0 and first["units_estimated"] is True and first["units_source"] == "estimate"
    assert first["remaining_quota"] == 40.0
    assert second["units"] == 1.5 and second["units_estimated"] is False
    assert second["units_source"] == "remaining_quota_delta"
    assert second["window"] == {"from_ms": 1_700_000_000_000, "to_ms": 1_700_003_600_000}
    assert log["spend"]["units"] == round(first["units"] + 1.5, 6)
    assert log["spend"]["queries_without_units"] == 0
    assert log["spend"]["queries_estimated"] == 1


@pytest.mark.asyncio
async def test_query_telemetry_records_executor_exceptions_without_masking_them(monkeypatch):
    class BrokenFetcher:
        async def send_request(self, path, data=None, **kwargs):
            raise RuntimeError("upstream down")

    async def fake_get_fetcher(ctx):
        return BrokenFetcher()

    monkeypatch.setattr(get_config(), "identity_auth_mode", "none")
    monkeypatch.setattr(xql_executor, "get_fetcher", fake_get_fetcher)
    ctx = fake_context()
    with pytest.raises(RuntimeError, match="upstream down"):
        await xql_executor.run_xql_query(ctx, "dataset = host_inventory | limit 1", 1, timeframe=API_WINDOW)
    log = await engagement.get_engagement_log(ctx, ctx.request_context.lifespan_context)
    assert log["queries"][0]["status"] == "error"
    assert log["queries"][0]["error_type"] == "RuntimeError"
    assert "upstream down" not in json.dumps(log)


@pytest.mark.asyncio
async def test_telemetry_failure_never_breaks_a_query(monkeypatch):
    async def fake_get_fetcher(ctx):
        return QueryFetcher()

    async def broken_set_state(key, value):
        raise OSError("state store down")

    monkeypatch.setattr(get_config(), "identity_auth_mode", "none")
    monkeypatch.setattr(xql_executor, "get_fetcher", fake_get_fetcher)
    ctx = fake_context()
    monkeypatch.setattr(ctx, "set_state", broken_set_state)
    response = await xql_executor.run_xql_query(
        ctx, "dataset = host_inventory | limit 1", 1, timeframe=API_WINDOW, poll_interval_seconds=0
    )
    assert response["query_id"] == "synthetic-query-1"


@pytest.mark.asyncio
async def test_an_unreadable_session_record_refuses_queries_instead_of_disabling_the_budget(monkeypatch):
    fetcher = QueryFetcher()

    async def fake_get_fetcher(ctx):
        return fetcher

    async def broken_get_state(key):
        raise OSError("state store down")

    events = []

    async def capture(event):
        events.append(event)

    monkeypatch.setattr(get_config(), "identity_auth_mode", "none")
    monkeypatch.setattr(xql_executor, "get_fetcher", fake_get_fetcher)
    monkeypatch.setattr(cost_guard, "emit_audit_event", capture)
    ctx = fake_context()
    monkeypatch.setattr(ctx, "get_state", broken_get_state)
    with pytest.raises(cost_guard.CostGuardRefusal) as refused:
        await xql_executor.run_xql_query(ctx, "dataset = host_inventory | limit 1", 1, timeframe=API_WINDOW)

    payload = refused.value.payload
    assert payload["rule"] == "budget_unknown" and payload["executed"] is False
    assert "budget_unknown" in cost_guard.COST_GUARD_RULES
    assert "new MCP session" in payload["message"]
    assert fetcher.started == 0
    assert [event["cost_guard"]["rule"] for event in events] == ["budget_unknown"]


# --- (3) mode and case on MCPContext, audit, cursors, list filtering ---


@pytest.mark.asyncio
async def test_every_audit_event_carries_mode_and_case_and_engagement_args_are_not_logged(gateway):
    server = gateway()
    async with Client(server) as client:
        await client.call_tool("get_engagement", {})
        await client.call_tool(
            "set_engagement",
            {"mode": "incident_response", "case_id": "IR-9", "iocs": ["203.0.113.99"], "notes": "secret-ish note"},
        )
        await client.call_tool("get_engagement", {})

    assert all("engagement" in event for event in server.events)
    first_start, first_end, set_start, set_end, last_start, last_end = server.events
    assert first_start["engagement"] == {"mode": "unset", "case_id": None, "source": None}
    assert set_start["engagement"] == {"mode": "unset", "case_id": None, "source": None}
    assert set_end["engagement"] == {"mode": "incident_response", "case_id": "IR-9", "source": "agent_inferred"}
    assert set_end["result"]["previous_mode"] == "unset"
    assert set_end["request"]["engagement_mode"] == "incident_response"
    assert set_end["request"]["engagement_source"] == "agent_inferred"
    assert set_end["request"]["scope_counts"] == {"iocs": 1}
    assert last_start["engagement"] == {"mode": "incident_response", "case_id": "IR-9", "source": "agent_inferred"}
    serialized = json.dumps(server.events)
    assert "203.0.113.99" not in serialized
    assert "secret-ish note" not in serialized


def _cursor_plan():
    return DatasetQueryPlan(
        dataset="host_inventory",
        fields=["host_name"],
        order_by=[QuerySort(field="host_name")],
        timeframe=QueryTimeframe(from_ms=1, to_ms=2),
        enable_continuation=True,
    )


@pytest.mark.parametrize(
    ("issued", "presented"),
    [
        (("threat_hunt", None), ("incident_response", None)),
        (("incident_response", "IR-1"), ("incident_response", "IR-2")),
        (("incident_response", "IR-1"), ("unset", None)),
    ],
)
def test_cursor_cannot_cross_modes_or_cases(monkeypatch, issued, presented):
    monkeypatch.setattr(get_config(), "dataset_query_cursor_secret", "unit-test-cursor-secret")
    principal = MCPContext(auth_headers={}, principal_id="analyst@example.test", groups=("Security",))
    cursor = encode_query_cursor(_cursor_plan(), replace(principal, mode=issued[0], case_id=issued[1]), ["host-1"])

    plan, values = decode_query_cursor(cursor, replace(principal, mode=issued[0], case_id=issued[1]))
    assert values == ["host-1"]
    with pytest.raises(QueryCursorError, match="different engagement mode or case"):
        decode_query_cursor(cursor, replace(principal, mode=presented[0], case_id=presented[1]))


@pytest.mark.asyncio
async def test_continuation_cursor_is_rejected_after_mode_change(gateway):
    fetcher = QueryFetcher(rows=[{"host_name": f"host-{index}"} for index in range(3)])
    server = gateway(fetcher=fetcher)
    async with Client(server) as client:
        await client.call_tool("set_engagement", {"mode": "threat_hunt"})
        first = _payload(
            await client.call_tool(
                "query_dataset",
                {
                    "dataset": "host_inventory",
                    "fields": ["host_name"],
                    "order_by": [{"field": "host_name"}],
                    "timeframe": {"from_ms": 1, "to_ms": 2},
                    "limit": 2,
                    "enable_continuation": True,
                },
            )
        )
        cursor = first["continuation"]["cursor"]
        await client.call_tool("set_engagement", {"mode": "incident_response"})
        continued = _payload(await client.call_tool("continue_dataset_query", {"cursor": cursor}))

    assert continued["success"] is False
    assert "different engagement mode" in continued["error"]


@pytest.mark.asyncio
async def test_list_tools_hides_group_denied_and_mode_hidden_tools(gateway):
    tier1 = gateway(groups="Tier1")
    async with Client(tier1) as client:
        tier1_names = {tool.name for tool in await client.list_tools()}
    assert tier1_names == set(TIER1_TOOLS)

    security = gateway(groups="Security")
    async with Client(security) as client:
        unset_names = {tool.name for tool in await client.list_tools()}
        await client.call_tool("set_engagement", {"mode": "incident_response"})
        ir_names = {tool.name for tool in await client.list_tools()}
        await client.call_tool("set_engagement", {"mode": "operations"})
        ops_names = {tool.name for tool in await client.list_tools()}

    assert "execute_xql_query" not in unset_names
    assert "execute_xql_query" in ir_names
    assert "execute_xql_query" not in ops_names
    assert {"query_dataset", "set_engagement"} <= unset_names


@pytest.mark.asyncio
async def test_list_tools_fails_closed_without_verified_identity(gateway, monkeypatch):
    server = gateway()
    monkeypatch.setattr(get_config(), "identity_auth_mode", "entra")
    async with Client(server) as client:
        assert await client.list_tools() == []


@pytest.mark.asyncio
async def test_mode_hidden_tool_is_denied_on_call_and_audited(gateway):
    server = gateway(groups="Security")
    async with Client(server) as client:
        result = await client.call_tool(
            "execute_xql_query",
            {"query": "dataset = host_inventory | limit 1"},
            raise_on_error=False,
        )
    assert result.is_error
    assert "engagement mode unset" in result.content[0].text
    end = [event for event in server.events if event["phase"] == "end"][-1]
    assert end["outcome"] == "denied"
    assert end["engagement"]["mode"] == "unset"


# --- Narrowing guarantee: a mode can never unlock what groups deny ---


def _permissive_mode_policy():
    return json.dumps({mode: {"heavy_tools_hidden": []} for mode in ENGAGEMENT_MODES})


@pytest.mark.parametrize("mode", ENGAGEMENT_MODES)
def test_no_mode_grants_a_tool_or_dataset_the_groups_deny(gateway, monkeypatch, mode):
    gateway()
    monkeypatch.setattr(get_config(), "engagement_mode_policy", _permissive_mode_policy())
    tier1 = MCPContext(auth_headers={}, principal_id="tier1@example.test", groups=("Tier1",), mode=mode, case_id="IR-1")
    group_grants = set(get_tool_policy()["Tier1"])
    universe = {*TIER1_TOOLS, "execute_xql_query", "get_cases", "get_issues", "search_logs", "get_assets"}

    for tool_name in universe:
        if authorize_tool(tier1, tool_name).allowed:
            assert tool_name in group_grants, (mode, tool_name)
    assert not authorize_tool(tier1, "execute_xql_query").allowed
    with pytest.raises(DatasetAuthorizationError):
        ensure_dataset_authorized(tier1, "cloud_audit_logs")
    ensure_dataset_authorized(tier1, "host_inventory")


@pytest.mark.parametrize("mode", ENGAGEMENT_MODES)
def test_mode_only_removes_from_group_grants(gateway, monkeypatch, mode):
    gateway()
    security = MCPContext(auth_headers={}, principal_id="sec@example.test", groups=("Security",))
    in_mode = replace(security, mode=mode)
    for tool_name in ("execute_xql_query", "query_dataset", "set_engagement", "get_cases"):
        if authorize_tool(in_mode, tool_name).allowed:
            assert authorize_tool(replace(security, mode="incident_response"), tool_name).allowed
    for tool_name in engagement.ENGAGEMENT_TOOL_NAMES:
        assert authorize_tool(in_mode, tool_name).allowed


@pytest.mark.parametrize(
    "override",
    [
        {"incident_response": {"tools_allowed": ["execute_xql_query"]}},
        {"incident_response": {"datasets": ["*"]}},
        {"superuser": {"heavy_tools_hidden": []}},
        {"operations": {"heavy_tools_hidden": ["set_engagement"]}},
        {"threat_hunt": {"session_budget_units": -1}},
        {"threat_hunt": {"default_window_ms": 10 * 2_592_000_000}},
    ],
)
def test_mode_policy_rejects_grants_unknown_modes_and_unsafe_values(gateway, monkeypatch, override):
    gateway()
    monkeypatch.setattr(get_config(), "engagement_mode_policy", json.dumps(override))
    with pytest.raises(ValueError):
        get_mode_policy_table()
    tier1 = MCPContext(auth_headers={}, principal_id="tier1@example.test", groups=("Tier1",), mode="incident_response")
    with pytest.raises(ValueError):
        authorize_tool(tier1, "query_dataset")


@pytest.mark.asyncio
async def test_tier1_cannot_reach_ungranted_tool_or_dataset_in_any_mode(gateway, monkeypatch):
    monkeypatch.setattr(get_config(), "engagement_mode_policy", _permissive_mode_policy())
    server = gateway(groups="Tier1", fetcher=QueryFetcher())
    async with Client(server) as client:
        for mode in ("incident_response", "threat_hunt", "operations"):
            await client.call_tool("set_engagement", {"mode": mode})
            raw = await client.call_tool(
                "execute_xql_query",
                {"query": "dataset = cloud_audit_logs | limit 1"},
                raise_on_error=False,
            )
            assert raw.is_error
            assert "not allowed to invoke tool execute_xql_query" in raw.content[0].text
            denied = _payload(await client.call_tool("query_dataset", {"dataset": "cloud_audit_logs", "fields": ["x"]}))
            assert denied["success"] is False
            assert "not allowed to query dataset" in denied["error"]


# --- (4)/(5) mode policy hook, server instructions, guidance ---


def test_default_mode_policy_is_conservative():
    table = get_mode_policy_table()
    assert set(table) == set(ENGAGEMENT_MODES)
    assert table["unset"] == table["operations"]
    assert "execute_xql_query" in table["unset"].heavy_tools_hidden
    assert table["unset"].session_budget_units <= min(policy.session_budget_units for policy in table.values())
    assert table["unset"].reserve_units >= max(policy.reserve_units for policy in table.values())
    assert get_mode_policy() == table["unset"]


def test_mode_policy_overrides_merge_per_mode(monkeypatch):
    monkeypatch.setattr(get_config(), "engagement_mode_policy", json.dumps({"threat_hunt": {"session_budget_units": 9}}))
    assert get_mode_policy("threat_hunt").session_budget_units == 9
    assert get_mode_policy("threat_hunt").default_result_shape == "aggregate"
    assert get_mode_policy("incident_response").session_budget_units == 25


def test_unset_inherits_the_operations_row_including_overrides(monkeypatch):
    monkeypatch.setattr(get_config(), "engagement_mode_policy", json.dumps({"operations": {"session_budget_units": 2}}))
    assert get_mode_policy("unset") == get_mode_policy("operations")
    assert get_mode_policy("unset").session_budget_units == 2
    monkeypatch.setattr(
        get_config(),
        "engagement_mode_policy",
        json.dumps({"operations": {"session_budget_units": 2}, "unset": {"reserve_units": 30}}),
    )
    assert get_mode_policy("unset").session_budget_units == 2
    assert get_mode_policy("unset").reserve_units == 30


@pytest.mark.asyncio
async def test_agent_inferred_mode_asks_for_confirmation_until_recorded_from_the_human(gateway):
    server = gateway()
    async with Client(server) as client:
        unset = _payload(await client.call_tool("get_engagement", {}))
        inferred = _payload(await client.call_tool("set_engagement", {"mode": "operations"}))
        pending = _payload(await client.call_tool("get_engagement", {}))
        await client.call_tool("set_engagement", {"mode": "operations", "source": "human"})
        confirmed = _payload(await client.call_tool("get_engagement", {}))
        await client.call_tool("set_engagement", {"mode": "threat_hunt", "source": "header"})
        from_header = _payload(await client.call_tool("get_engagement", {}))
        invalid = await client.call_tool(
            "set_engagement", {"mode": "operations", "source": "admin"}, raise_on_error=False
        )

    assert unset["confirm_with_user"] is False
    assert inferred["engagement"]["source"] == "agent_inferred"
    assert inferred["confirm_with_user"] is True
    assert pending["confirm_with_user"] is True
    assert confirmed["engagement"]["source"] == "human"
    assert confirmed["confirm_with_user"] is False
    assert from_header["confirm_with_user"] is False
    assert invalid.is_error
    with pytest.raises(EngagementError, match="source must be one of"):
        build_engagement(mode="operations", source="admin")


@pytest.mark.asyncio
async def test_results_carry_a_one_line_nudge_only_while_unset(gateway):
    server = gateway(fetcher=QueryFetcher())
    query = {"dataset": "host_inventory", "fields": ["host_name"], "timeframe": WINDOW}
    async with Client(server) as client:
        unset_query = await client.call_tool("query_dataset", query)
        unset_guidance = await client.call_tool("get_dataset_query_guidance", {})
        engagement_read = await client.call_tool("get_engagement", {})
        await client.call_tool("set_engagement", {"mode": "operations"})
        set_query = await client.call_tool("query_dataset", query)

    assert unset_query.content[-1].text == engagement.ENGAGEMENT_NUDGE
    assert "\n" not in engagement.ENGAGEMENT_NUDGE
    assert _payload(unset_query)["success"] is True
    assert unset_query.structured_content == _payload(unset_query)
    assert unset_guidance.content[-1].text == engagement.ENGAGEMENT_NUDGE
    assert all(block.text != engagement.ENGAGEMENT_NUDGE for block in engagement_read.content)
    assert all(block.text != engagement.ENGAGEMENT_NUDGE for block in set_query.content)


@pytest.mark.asyncio
async def test_cost_guard_hooks_see_current_mode_inside_a_tool_call(gateway):
    server = gateway(fetcher=QueryFetcher(query_cost=0.5))

    @server.tool
    async def probe_cost_hooks(ctx: Context) -> dict:
        principal = engagement.apply_engagement(ctx.request_context.lifespan_context)
        return {
            "success": True,
            "mode": engagement.current_mode(),
            "budget": get_mode_policy().session_budget_units,
            "spend": await engagement.get_session_spend(ctx, principal),
        }

    async with Client(server) as client:
        await client.call_tool("set_engagement", {"mode": "threat_hunt"})
        await client.call_tool("query_dataset", {"dataset": "host_inventory", "fields": ["host_name"], "timeframe": WINDOW})
        probe = _payload(await client.call_tool("probe_cost_hooks", {}))

    assert probe["mode"] == "threat_hunt"
    assert probe["budget"] == get_mode_policy("threat_hunt").session_budget_units
    assert probe["spend"]["units"] == 0.5


@pytest.mark.asyncio
async def test_cost_guard_threshold_follows_the_engagement_mode(gateway):
    # A one-host, one-day xdr_data lookup estimates medium (up to 2.5 units): above the
    # operations threshold of 1 unit, below the incident_response threshold of 5.
    server = gateway(fetcher=QueryFetcher(query_cost=1.2))
    arguments = {
        "dataset": "xdr_data",
        "fields": ["action_process_image_name"],
        "filters": [{"field": "agent_hostname", "operator": "eq", "value": "web-01"}],
        "timeframe": WINDOW,
    }
    async with Client(server) as client:
        await client.call_tool("set_engagement", {"mode": "operations"})
        refused = _payload(await client.call_tool("query_dataset", arguments))
        after_refusal = _payload(await client.call_tool("get_engagement_log", {}))
        await client.call_tool("set_engagement", {"mode": "incident_response"})
        allowed = _payload(await client.call_tool("query_dataset", arguments))

    assert refused["error"] == "cost_guard" and refused["rule"] == "approval_required"
    assert refused["mode"] == "operations" and refused["approval_threshold_units"] == 1.0
    assert after_refusal["queries"] == []
    assert allowed["success"] is True
    assert allowed["quota"]["estimate_class"] == "medium"
    assert allowed["quota"]["actual_units"] == 1.2
    assert allowed["quota"]["session_spent_units"] == 1.2


@pytest.mark.asyncio
async def test_cache_hits_are_not_recorded_twice_in_the_engagement_log(gateway):
    fetcher = QueryFetcher(query_cost=0.25)
    server = gateway(fetcher=fetcher)
    arguments = {"dataset": "host_inventory", "fields": ["host_name"], "timeframe": WINDOW}
    async with Client(server) as client:
        await client.call_tool("set_engagement", {"mode": "incident_response", "case_id": "IR-9"})
        first = _payload(await client.call_tool("query_dataset", arguments))
        repeat = _payload(await client.call_tool("query_dataset", arguments))
        await client.call_tool("set_engagement", {"mode": "incident_response", "case_id": "IR-10"})
        other_case = _payload(await client.call_tool("query_dataset", arguments))
        log = _payload(await client.call_tool("get_engagement_log", {}))

    assert first["quota"]["cached"] is False
    assert repeat["quota"]["cached"] is True and repeat["quota"]["actual_units"] == 0.0
    assert other_case["quota"]["cached"] is False
    assert fetcher.started == 2
    assert [entry["case_id"] for entry in log["queries"]] == ["IR-9", "IR-10"]
    assert log["spend"]["units"] == 0.5
    assert repeat["quota"]["session_spent_units"] == 0.25
    assert other_case["quota"]["session_spent_units"] == 0.5


@pytest.mark.asyncio
async def test_server_instructions_and_mode_specific_guidance(gateway):
    server = gateway()
    assert server.instructions == SERVER_INSTRUCTIONS
    for mode in ("incident_response", "threat_hunt", "operations"):
        assert mode in SERVER_INSTRUCTIONS
    instructions = " ".join(SERVER_INSTRUCTIONS.split())
    for cue in ("indicator list", "alert storm", "are we talking to X", "why is X failing", "firewall", "look for", "hunt", "hypothesis"):
        assert cue in instructions, cue
    assert "ask the user one short question before the first query" in instructions
    assert "Never ask the user to fill in a form" in instructions
    assert 'source="agent_inferred"' in instructions
    assert "confirm_with_user" in instructions

    async with Client(server) as client:
        assert client.initialize_result.instructions == SERVER_INSTRUCTIONS
        unset = _payload(await client.call_tool("get_dataset_query_guidance", {}))
        await client.call_tool("set_engagement", {"mode": "threat_hunt"})
        hunt = _payload(await client.call_tool("get_dataset_query_guidance", {}))

    assert unset["engagement"]["mode"] == "unset"
    assert "set_engagement" in unset["engagement"]["workflow"][0]
    assert "execute_xql_query" in unset["engagement"]["hidden_tools"]
    assert hunt["engagement"]["mode"] == "threat_hunt"
    assert hunt["engagement"]["default_result_shape"] == "aggregate"
    assert any("Aggregate first" in step for step in hunt["engagement"]["workflow"])
    assert hunt["workflow"] == unset["workflow"]


# --- Session budget enforcement and case spend ---


def _budget_policy(monkeypatch, units):
    monkeypatch.setattr(
        get_config(), "engagement_mode_policy", json.dumps({"operations": {"session_budget_units": units}})
    )


def _capture_guard_events(monkeypatch):
    events = []

    async def capture(event):
        events.append(event)

    monkeypatch.setattr(cost_guard, "emit_audit_event", capture)
    return events


BUDGET_QUERY = {"dataset": "host_inventory", "fields": ["host_name"], "timeframe": WINDOW}


@pytest.mark.asyncio
async def test_an_exhausted_session_budget_refuses_with_the_cost_guard_shape_and_cannot_be_approved(gateway, monkeypatch):
    _budget_policy(monkeypatch, 0.5)
    guard_events = _capture_guard_events(monkeypatch)
    server = gateway(fetcher=QueryFetcher(query_cost=0.5))
    async with Client(server) as client:
        await client.call_tool("set_engagement", {"mode": "operations"})
        first = _payload(await client.call_tool("query_dataset", BUDGET_QUERY))
        second = _payload(
            await client.call_tool("query_dataset", {**BUDGET_QUERY, "fields": ["host_name", "os"], "approval": "yes, approved"})
        )
        state = _payload(await client.call_tool("get_engagement", {}))

    assert first["success"] is True and first["quota"]["actual_units"] == 0.5
    assert second["error"] == "cost_guard" and second["rule"] == "budget"
    assert second["executed"] is False and second["approval"]["accepted"] is False
    assert "session budget" in second["message"]
    assert (second["budget_units"], second["spent_units"], second["budget_basis"]) == (0.5, 0.5, "session")
    assert "budget" in cost_guard.COST_GUARD_RULES
    assert state["session_spend"]["units"] == 0.5
    assert state["session_spend"]["budget_remaining_units"] == 0.0
    (refusal,) = [event["cost_guard"] for event in guard_events if event["cost_guard"].get("rule")]
    assert refusal["rule"] == "budget" and refusal["budget_units"] == 0.5 and refusal["spent_units"] == 0.5


@pytest.mark.asyncio
async def test_a_query_whose_high_estimate_would_pass_the_budget_needs_approval_and_runs_with_it(gateway, monkeypatch):
    _budget_policy(monkeypatch, 0.5)
    server = gateway(fetcher=QueryFetcher(query_cost=0.4))
    async with Client(server) as client:
        await client.call_tool("set_engagement", {"mode": "operations"})
        assert _payload(await client.call_tool("query_dataset", BUDGET_QUERY))["success"] is True
        unapproved = _payload(await client.call_tool("query_dataset", {**BUDGET_QUERY, "fields": ["os"]}))
        approved = _payload(
            await client.call_tool("query_dataset", {**BUDGET_QUERY, "fields": ["os"], "approval": "yes, run it"})
        )

    # Light estimate 0.001 to 0.5 units: the low fits in the 0.1 left, the high does not.
    assert unapproved["rule"] == "approval_required" and unapproved["approval"]["accepted"] is True
    assert "session budget" in unapproved["message"]
    assert approved["success"] is True and approved["quota"]["approved"] is True


@pytest.mark.asyncio
async def test_case_spend_follows_the_case_across_sessions(gateway, monkeypatch, tmp_path):
    monkeypatch.setattr(get_config(), "engagement_store_dir", str(tmp_path / "cases"))
    _budget_policy(monkeypatch, 0.5)
    server = gateway(fetcher=QueryFetcher(query_cost=0.5))
    async with Client(server) as client:
        await client.call_tool("set_engagement", {"mode": "operations", "case_id": "BUD-1"})
        assert _payload(await client.call_tool("query_dataset", BUDGET_QUERY))["success"] is True
    async with Client(server) as client:
        await client.call_tool("set_engagement", {"mode": "operations", "case_id": "BUD-1"})
        state = _payload(await client.call_tool("get_engagement", {}))
        refused = _payload(await client.call_tool("query_dataset", {**BUDGET_QUERY, "fields": ["host_name", "os"]}))
    async with Client(server) as client:
        await client.call_tool("set_engagement", {"mode": "operations", "case_id": "BUD-2"})
        other_case = _payload(await client.call_tool("query_dataset", {**BUDGET_QUERY, "fields": ["os"]}))

    assert state["session_spend"]["units"] == 0.0
    assert state["case_spend"] == {"case_id": "BUD-1", "units": 0.5, "query_count": 1}
    assert state["session_spend"]["budget_remaining_units"] == 0.0
    assert state["budget_basis"] == "case"
    assert refused["error"] == "cost_guard" and refused["rule"] == "budget"
    assert refused["budget_basis"] == "case" and "case" in refused["message"]
    assert other_case["success"] is True


@pytest.mark.asyncio
async def test_a_budget_refusal_says_what_is_counted_and_splits_recorded_from_held_units(gateway, monkeypatch, tmp_path):
    monkeypatch.setattr(get_config(), "engagement_store_dir", str(tmp_path / "cases"))
    monkeypatch.setattr(get_config(), "engagement_mode_policy", json.dumps({"incident_response": {"session_budget_units": 2.5}}))
    server = gateway(fetcher=QueryFetcher(query_cost=1.25))
    for index in range(2):
        async with Client(server) as client:
            await client.call_tool("set_engagement", {"mode": "incident_response", "case_id": "HUNT-4"})
            ran = _payload(await client.call_tool("query_dataset", {**BUDGET_QUERY, "fields": [f"f{index}"]}))
            assert ran["success"] is True
    async with Client(server) as client:
        await client.call_tool("set_engagement", {"mode": "incident_response", "case_id": "HUNT-4"})
        refused = _payload(await client.call_tool("query_dataset", {**BUDGET_QUERY, "fields": ["os"]}))

    # A new session that has spent nothing itself: the budget is the case's, and the message says so.
    assert refused["rule"] == "budget" and refused["budget_basis"] == "case"
    assert "session budget is 2.5 units" in refused["message"]
    assert "counted per case, not per MCP session" in refused["message"]
    assert "2.5 units are recorded on this case across sessions (case HUNT-4)" in refused["message"]
    assert "0 more are held by queries still running" in refused["message"]
    assert (refused["recorded_units"], refused["inflight_units"], refused["spent_units"]) == (2.5, 0.0, 2.5)
    assert (refused["session_spent_units"], refused["case_spent_units"]) == (0.0, 2.5)


@pytest.mark.asyncio
async def test_a_budget_refusal_in_the_cases_only_session_still_says_the_budget_follows_the_case(gateway, monkeypatch, tmp_path):
    # One session so far: case and session spend are equal. A new session on the case would start
    # from the case's spend, so the refusal must say the budget is counted per case.
    monkeypatch.setattr(get_config(), "engagement_store_dir", str(tmp_path / "cases"))
    _budget_policy(monkeypatch, 0.5)
    server = gateway(fetcher=QueryFetcher(query_cost=0.5))
    async with Client(server) as client:
        await client.call_tool("set_engagement", {"mode": "operations", "case_id": "BUD-6"})
        assert _payload(await client.call_tool("query_dataset", BUDGET_QUERY))["success"] is True
        refused = _payload(await client.call_tool("query_dataset", {**BUDGET_QUERY, "fields": ["os"]}))

    assert (refused["session_spent_units"], refused["case_spent_units"]) == (0.5, 0.5)
    assert refused["rule"] == "budget" and refused["budget_basis"] == "case"
    assert "counted per case, not per MCP session" in refused["message"]
    assert "recorded on this session" not in refused["message"]


@pytest.mark.asyncio
async def test_a_session_budget_refusal_names_the_session_and_the_units_held_in_flight(monkeypatch):
    monkeypatch.setattr(get_config(), "identity_auth_mode", "none")
    _budget_policy(monkeypatch, 0.5)
    ctx = fake_context()
    query = "dataset = host_inventory | fields {} | limit 1"
    await cost_guard.prepare_query(ctx, query.format("host_name"), timeframe=API_WINDOW, result_limit=1, timeout_seconds=30)
    with pytest.raises(cost_guard.CostGuardRefusal) as refused:
        await cost_guard.prepare_query(ctx, query.format("os"), timeframe=API_WINDOW, result_limit=1, timeout_seconds=30)

    payload = refused.value.payload
    assert payload["rule"] == "budget" and payload["budget_basis"] == "session"
    assert "0 units are recorded on this session and 0.5 more are held by queries still running" in payload["message"]
    assert "case" not in payload["message"]
    assert (payload["recorded_units"], payload["inflight_units"], payload["spent_units"]) == (0.0, 0.5, 0.5)


@pytest.mark.asyncio
async def test_one_query_sessions_without_query_cost_fill_the_case_budget(gateway, monkeypatch, tmp_path):
    # The #91 pattern on a tenant that reports no query_cost: each stdio process runs one query.
    monkeypatch.setattr(get_config(), "engagement_store_dir", str(tmp_path / "cases"))
    _budget_policy(monkeypatch, 2.0)
    server = gateway(fetcher=QueryFetcher(remaining=(40.0, 39.0, 38.0, 37.0, 36.0, 35.0)))
    results = []
    for index in range(6):
        async with Client(server) as client:
            await client.call_tool("set_engagement", {"mode": "operations", "case_id": "BUD-9"})
            results.append(_payload(await client.call_tool("query_dataset", {**BUDGET_QUERY, "fields": [f"f{index}"]})))
            state = _payload(await client.call_tool("get_engagement", {}))

    ran = [result for result in results if result.get("success")]
    refused = [result for result in results if result.get("error") == "cost_guard"]
    assert ran and refused and refused[0]["rule"] == "budget"
    assert all(result["rule"] == "budget" for result in refused)
    # The first session has no earlier quota reading, so it records the estimate's high (0.5);
    # later sessions record the measured 1.0-unit quota delta. Nothing records zero.
    assert state["case_spend"]["units"] >= 2.0
    assert state["case_spend"]["query_count"] == len(ran)


class ProgressiveTenant:
    """One tenant's quota shared by every fake gateway process. A query whose text names ``slow_field``
    is charged part of its cost on submission, waits for ``release``, then is charged the rest."""

    api_key, api_key_id = "test-key", "test-key-id"

    def __init__(self, remaining, *, slow_field, slow_costs, fast_cost):
        self.remaining, self.slow_field, self.slow_costs, self.fast_cost = remaining, slow_field, slow_costs, fast_cost
        self.spent, self.started = 0.0, 0
        self.slow_running, self.release = asyncio.Event(), asyncio.Event()

    def _charge(self, units):
        self.remaining = round(self.remaining - units, 6)
        self.spent = round(self.spent + units, 6)

    async def send_request(self, path, data=None, **kwargs):
        assert path.endswith("start_xql_query/")
        self.started += 1
        if self.slow_field in json.dumps(data):
            before, after = self.slow_costs
            self._charge(before)
            self.slow_running.set()
            await self.release.wait()
            self._charge(after)
        else:
            self._charge(self.fast_cost)
        return {
            "reply": {
                "query_id": f"synthetic-query-{self.started}",
                "status": "SUCCESS",
                "number_of_results": 1,
                "remaining_quota": self.remaining,
                "results": {"data": [{"host_name": "web-01", "_time": 1}]},
            }
        }


@contextmanager
def _gateway_process(state):
    """Run the body as one gateway process: each process keeps its own quota readings (cost_guard._quota)."""
    shared = cost_guard._quota
    outside = dict(shared)
    shared.clear()
    shared.update(state)
    try:
        yield
    finally:
        state.clear()
        state.update(shared)
        shared.clear()
        shared.update(outside)


@pytest.mark.asyncio
async def test_two_gateway_processes_on_one_case_never_record_less_than_the_tenant_spent(gateway, monkeypatch, tmp_path):
    # Process A runs a slow query that XSIAM charges as it goes. Process B starts while it runs:
    # B's first quota reading already sits below part of A's spend. Each process must still book
    # at least its own query's units, so the case never records less than the tenant spent.
    # Measuring A from a later reading that B left would skip the units A spent before it.
    monkeypatch.setattr(get_config(), "engagement_store_dir", str(tmp_path / "cases"))
    tenant = ProgressiveTenant(100.0, slow_field="slow_a", slow_costs=(2.7, 5.3), fast_cost=0.2)

    async def quota_reply(ctx):
        return {"remaining_quota": tenant.remaining}

    monkeypatch.setattr(cost_guard, "_fetch_quota_reply", quota_reply)
    server = gateway(fetcher=tenant)
    process_a, process_b = {}, {}
    async with Client(server) as client_a, Client(server) as client_b:
        with _gateway_process(process_a):
            await client_a.call_tool("set_engagement", {"mode": "incident_response", "case_id": "HUNT-9"})
            slow = asyncio.create_task(client_a.call_tool("query_dataset", {**BUDGET_QUERY, "fields": ["slow_a"]}))
            await asyncio.wait_for(tenant.slow_running.wait(), timeout=10)
        with _gateway_process(process_b):
            await client_b.call_tool("set_engagement", {"mode": "incident_response", "case_id": "HUNT-9"})
            fast = _payload(await client_b.call_tool("query_dataset", {**BUDGET_QUERY, "fields": ["fast_b"]}))
        with _gateway_process(process_a):
            tenant.release.set()
            slow = _payload(await asyncio.wait_for(slow, timeout=10))
            state = _payload(await client_a.call_tool("get_engagement", {}))

    assert tenant.spent == 8.2 and tenant.remaining == 91.8
    assert slow["success"] is True and fast["success"] is True
    # A booked at least the 8 units its query cost, B at least its own 0.2.
    assert slow["quota"]["actual_units"] >= 8.0
    assert fast["quota"]["actual_units"] >= 0.2
    assert state["case_spend"]["query_count"] == 2
    assert state["case_spend"]["units"] >= tenant.spent


@pytest.mark.asyncio
async def test_session_spend_still_counts_after_switching_to_a_new_case(gateway, monkeypatch, tmp_path):
    monkeypatch.setattr(get_config(), "engagement_store_dir", str(tmp_path / "cases"))
    _budget_policy(monkeypatch, 0.5)
    server = gateway(fetcher=QueryFetcher(query_cost=0.5))
    async with Client(server) as client:
        await client.call_tool("set_engagement", {"mode": "operations", "case_id": "BUD-4"})
        assert _payload(await client.call_tool("query_dataset", BUDGET_QUERY))["success"] is True
        await client.call_tool("set_engagement", {"mode": "operations", "case_id": "BUD-5"})
        refused = _payload(await client.call_tool("query_dataset", {**BUDGET_QUERY, "fields": ["os"]}))

    assert refused["rule"] == "budget" and refused["budget_basis"] == "session"
    assert refused["case_spent_units"] == 0.0 and refused["session_spent_units"] == 0.5


@pytest.mark.asyncio
async def test_a_corrupt_case_file_refuses_queries_with_budget_unknown(gateway, monkeypatch, tmp_path):
    root = tmp_path / "cases"
    monkeypatch.setattr(get_config(), "engagement_store_dir", str(root))
    guard_events = _capture_guard_events(monkeypatch)
    fetcher = QueryFetcher(query_cost=0.1)
    server = gateway(fetcher=fetcher)
    async with Client(server) as client:
        await client.call_tool("set_engagement", {"mode": "operations", "case_id": "BUD-6"})
        assert _payload(await client.call_tool("query_dataset", BUDGET_QUERY))["success"] is True
        (case_file,) = root.glob("*/BUD-6.json")
        case_file.write_text("{", encoding="utf-8")
        refused = _payload(await client.call_tool("query_dataset", {**BUDGET_QUERY, "fields": ["os"]}))

    assert refused["error"] == "cost_guard" and refused["rule"] == "budget_unknown"
    assert refused["executed"] is False and refused["approval"]["accepted"] is False
    assert "ENGAGEMENT_STORE_DIR" in refused["message"] and refused["budget_basis"] == "case"
    assert fetcher.started == 1
    assert [event["cost_guard"]["rule"] for event in guard_events if event["cost_guard"].get("rule")] == ["budget_unknown"]


@pytest.mark.asyncio
async def test_in_flight_queries_count_against_the_budget_until_their_spend_is_recorded(monkeypatch):
    monkeypatch.setattr(get_config(), "identity_auth_mode", "none")
    _budget_policy(monkeypatch, 0.5)
    ctx = fake_context()

    async def prepare(query):
        return await cost_guard.prepare_query(ctx, query, timeframe=API_WINDOW, result_limit=1, timeout_seconds=30)

    first = await prepare("dataset = host_inventory | fields host_name | limit 1")
    with pytest.raises(cost_guard.CostGuardRefusal) as refused:
        await prepare("dataset = host_inventory | fields os | limit 1")
    payload = refused.value.payload
    assert payload["rule"] == "budget" and payload["inflight_units"] == 0.5 and payload["spent_units"] == 0.5

    cost_guard.release(first)
    cost_guard.release_budget_hold(first)
    second = await prepare("dataset = host_inventory | fields os | limit 1")
    assert second.budget_hold is not None


EXTREME_QUERY = (
    'dataset = xdr_data | filter action_process_image_name = "a" '
    "| comp count() by agent_hostname, action_remote_ip, actor_process_image_name"
)
THIRTY_DAYS = {"relativeTime": 30 * 86_400_000}


@pytest.mark.asyncio
async def test_an_extreme_query_still_runs_with_approval_inside_the_budget_and_reserve(monkeypatch):
    monkeypatch.setattr(get_config(), "identity_auth_mode", "none")
    monkeypatch.setattr(cost_guard, "_catalogue_volume", lambda dataset: None)
    monkeypatch.setattr(cost_guard, "_catalogue_domain", lambda dataset: None)
    monkeypatch.setattr(get_config(), "cost_guard_approval_daily_cap_units", 100.0)
    cost_guard.observe_remaining_quota(cost_guard.tenant_quota_key(), 100.0)
    ctx = fake_context()

    async def prepare(approval=None):
        return await cost_guard.prepare_query(
            ctx, EXTREME_QUERY, timeframe=THIRTY_DAYS, result_limit=5, timeout_seconds=30, approval=approval
        )

    # Default operations budget (5 units) and the extreme band (5 to 32 units): the low fits.
    with pytest.raises(cost_guard.CostGuardRefusal) as unapproved:
        await prepare()
    assert unapproved.value.payload["rule"] == "approval_required"
    assert unapproved.value.payload["estimate"]["class"] == "extreme"
    ticket = await prepare("analyst approved the extreme query")
    assert ticket.approved is True and ticket.estimate.high_units > 5.0
    cost_guard.release(ticket)
    cost_guard.release_budget_hold(ticket)

    _budget_policy(monkeypatch, 4.0)
    with pytest.raises(cost_guard.CostGuardRefusal) as over_budget:
        await prepare("analyst approved the extreme query")
    assert over_budget.value.payload["rule"] == "budget"
    assert over_budget.value.payload["approval"]["accepted"] is False


def test_spend_falls_back_to_the_debited_estimate_for_a_timed_out_query():
    entry = {"units": None, "remaining_quota_delta": None}
    engagement._settle_units(entry, {"quota": {"actual_units": None, "debited_units": 3.5}}, 9.0)
    assert (entry["units"], entry["units_source"], entry["units_estimated"]) == (3.5, "estimate", True)

    entry = {"units": None, "remaining_quota_delta": None}
    engagement._settle_units(entry, {}, 9.0)
    assert (entry["units"], entry["units_estimated"]) == (9.0, True)

    entry = {"units": None, "remaining_quota_delta": None}
    engagement._settle_units(entry, {"quota": {"actual_units": 1.25, "actual_units_source": "remaining_quota_delta"}}, 9.0)
    assert (entry["units"], entry["units_source"], entry["units_estimated"]) == (1.25, "remaining_quota_delta", False)

    entry = {"units": 0.2, "remaining_quota_delta": None}
    engagement._settle_units(entry, {}, 9.0)
    assert (entry["units"], entry["units_source"], entry["units_estimated"]) == (0.2, "query_cost", False)


_CASE_WRITER = """
import sys
from pathlib import Path
from entities.MCPContext import MCPContext
from usecase import engagement

store = engagement.CaseStore(Path(sys.argv[1]))
owner = MCPContext(auth_headers={}, principal_id="analyst-a@example.test", groups=("Security",))
Path(sys.argv[3]).touch()
while not Path(sys.argv[4]).exists():
    pass
for _ in range(int(sys.argv[2])):
    store.update(owner, "BUD-7", lambda case: engagement._record_case_query(case, {"units": 0.01}))
"""


def test_two_processes_updating_one_case_lose_no_spend(tmp_path):
    import subprocess
    import sys

    root, updates = tmp_path / "cases", 150
    env = {**os.environ, "PYTHONPATH": str(MAIN_DIR / "src")}
    go = tmp_path / "go"
    writers = [
        subprocess.Popen(
            [sys.executable, "-c", _CASE_WRITER, str(root), str(updates), str(tmp_path / f"ready-{index}"), str(go)],
            env=env,
        )
        for index in range(2)
    ]
    import time

    deadline = time.monotonic() + 60
    while not all((tmp_path / f"ready-{index}").exists() for index in range(2)) and time.monotonic() < deadline:
        time.sleep(0.01)
    go.touch()
    assert [writer.wait(timeout=120) for writer in writers] == [0, 0]

    owner = MCPContext(auth_headers={}, principal_id="analyst-a@example.test", groups=("Security",))
    case = engagement.CaseStore(root).read(owner, "BUD-7")
    assert case["spend"] == {"units": round(0.01 * 2 * updates, 6), "query_count": 2 * updates}
    (lock,) = root.glob("*/BUD-7.lock")
    assert stat.S_IMODE(lock.stat().st_mode) == 0o600


def test_case_spend_is_principal_scoped_and_survives_the_query_cap(tmp_path):
    store = engagement.CaseStore(tmp_path)
    owner = MCPContext(auth_headers={}, principal_id="analyst-a@example.test", groups=("Security",))
    other = MCPContext(auth_headers={}, principal_id="analyst-b@example.test", groups=("Security",))
    for _ in range(engagement.MAX_CASE_QUERIES + 5):
        store.update(owner, "BUD-3", lambda case: engagement._record_case_query(case, {"units": 0.01}))

    case = store.read(owner, "BUD-3")
    assert len(case["queries"]) == engagement.MAX_CASE_QUERIES
    assert case["spend"]["units"] == round(0.01 * (engagement.MAX_CASE_QUERIES + 5), 6)
    assert store.read(other, "BUD-3") is None
    store.update(other, "BUD-3", lambda c: engagement._record_case_query(c, {"units": 1.0}))
    assert store.read(owner, "BUD-3")["spend"]["units"] == case["spend"]["units"]
    assert store.read(other, "BUD-3")["spend"]["units"] == 1.0


@pytest.mark.asyncio
async def test_seed_estimate_notice_appears_once_per_session_without_a_tenant_pack(gateway, monkeypatch, tmp_path):
    monkeypatch.setattr(get_config(), "tenant_pack_dir", "")
    server = gateway(fetcher=QueryFetcher())
    async with Client(server) as client:
        first = _payload(await client.call_tool("set_engagement", {"mode": "operations"}))
        second = _payload(await client.call_tool("set_engagement", {"mode": "threat_hunt"}))
    async with Client(server) as client:
        new_session = _payload(await client.call_tool("set_engagement", {"mode": "operations"}))
    monkeypatch.setattr(get_config(), "tenant_pack_dir", str(tmp_path / "pack"))
    async with Client(server) as client:
        with_pack = _payload(await client.call_tool("set_engagement", {"mode": "operations"}))

    assert "seed values" in first["cost_estimates_notice"]
    assert "cost_estimates_notice" not in second
    assert "cost_estimates_notice" in new_session
    assert "cost_estimates_notice" not in with_pack
