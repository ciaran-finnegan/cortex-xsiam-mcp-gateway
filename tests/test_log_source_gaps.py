"""Expected log sources (#97): sources with no dataset are reported, denied ones do not leak."""

import json
import re
from types import SimpleNamespace

import pytest
from fastmcp import Client

from config.config import get_config
from entities.MCPContext import MCPContext
from service.cortex_mcp import audit_middleware
from service.cortex_mcp.server import create_mcp_server
from usecase import dataset_catalogue as dc
from usecase import helper_runtime
from usecase.builtin_components import dataset_health as health
from usecase.builtin_components.dataset_health import DatasetHealthModule
from usecase.builtin_components.engagement import EngagementModule

AUDIT = "management_auditing"
TRAFFIC = "panw_ngfw_traffic_raw"
GONE = "acme_missing_raw"
DENIED = "acme_restricted_raw"


def _ctx(mode="incident_response"):
    return SimpleNamespace(
        request_context=SimpleNamespace(
            lifespan_context=MCPContext(auth_headers={}, principal_id="tier1@example.com", groups=("Tier1",), mode=mode)
        )
    )


class FakeXsiam:
    def __init__(self, live=(AUDIT,)):
        self.live = set(live)
        self.datasets_queried: list[str] = []

    async def run(self, ctx, query, limit, timeframe=None, **kwargs):
        dataset = re.match(r"dataset = (\S+)", query).group(1)
        self.datasets_queried.append(dataset)
        if dataset not in self.live:
            rows = []
        elif re.fullmatch(rf"dataset = {dataset} \| limit \d+", query):
            rows = [{"_time": 1, "user_name": "a"}]
        else:
            rows = [{"_time": 1000, "events": 4}]
        return {"query_id": "q", "reply": {"results": rows}}


@pytest.fixture(autouse=True)
def _isolate(monkeypatch):
    dc.reset_catalogue_cache()
    helper_runtime.reset_field_cache()
    monkeypatch.setattr(get_config(), "dataset_catalogue_overlay_path", "")
    monkeypatch.setattr(get_config(), "dataset_query_max_timeframe_ms", 2_592_000_000)
    yield
    dc.reset_catalogue_cache()


def _install(monkeypatch, fake, tenant, allowed, expected):
    class FakeFetcher:
        async def send_request(self, path, data):
            return {"reply": [{"Dataset Name": name} for name in tenant]}

    async def fake_get_fetcher(ctx):
        return FakeFetcher()

    config = get_config()
    monkeypatch.setattr(config, "log_search_dataset_policy", json.dumps({"Tier1": allowed}))
    monkeypatch.setattr(config, "dataset_health_expected_sources", json.dumps(expected))
    monkeypatch.setattr(helper_runtime, "get_fetcher", fake_get_fetcher)
    monkeypatch.setattr(helper_runtime, "run_xql_query", fake.run)


def _by_source(response):
    return {row["expected"]: row for row in response["expected_sources"]["sources"]}


@pytest.mark.asyncio
async def test_source_with_no_dataset_is_reported_missing(monkeypatch):
    fake = FakeXsiam(live=(AUDIT,))
    _install(monkeypatch, fake, [AUDIT, TRAFFIC], [AUDIT, TRAFFIC, GONE], {"incident_response": [AUDIT, TRAFFIC, GONE]})

    response = await health.dataset_health(_ctx(), check_expected=True)

    rows = _by_source(response)
    assert rows[AUDIT]["status"] == "receiving"
    assert rows[TRAFFIC]["status"] == "no_data"
    assert rows[GONE]["status"] == "missing"
    assert GONE not in fake.datasets_queried
    assert response["expected_sources"]["summary"] == {"receiving": 1, "no_data": 1, "missing": 1}


@pytest.mark.asyncio
async def test_policy_denied_source_is_not_available_and_never_queried(monkeypatch):
    """A denied source reads the same whether or not the dataset exists, and is never queried."""
    fake = FakeXsiam(live=(AUDIT, DENIED))
    _install(monkeypatch, fake, [AUDIT, DENIED], [AUDIT], {"incident_response": [AUDIT, DENIED, "acme_other_denied_raw"]})

    response = await health.dataset_health(_ctx(), check_expected=True)

    rows = _by_source(response)
    assert rows[DENIED]["status"] == "not_available"
    assert rows[DENIED] == {**rows["acme_other_denied_raw"], "expected": DENIED}
    assert DENIED not in fake.datasets_queried and "acme_other_denied_raw" not in fake.datasets_queried
    assert "missing" not in json.dumps(rows[DENIED])


@pytest.mark.asyncio
async def test_domain_entry_checks_allowed_datasets_in_that_domain(monkeypatch):
    fake = FakeXsiam(live=(TRAFFIC,))
    _install(monkeypatch, fake, [TRAFFIC], [TRAFFIC], {"incident_response": ["domain:network_traffic", "domain:email"]})

    rows = _by_source(await health.dataset_health(_ctx(), check_expected=True))

    assert rows["domain:network_traffic"]["dataset"] == TRAFFIC and rows["domain:network_traffic"]["status"] == "receiving"
    assert rows["domain:email"]["status"] == "not_available"


@pytest.mark.asyncio
async def test_only_the_current_mode_list_is_checked_and_the_cap_applies(monkeypatch):
    names = [f"acme_source_{i}_raw" for i in range(health.MAX_EXPECTED_SOURCES + 3)]
    fake = FakeXsiam(live=())
    _install(monkeypatch, fake, names, names, {"incident_response": names, "operations": [AUDIT]})

    response = await health.dataset_health(_ctx("incident_response"), check_expected=True)
    other = await health.dataset_health(_ctx("threat_hunt"), check_expected=True)

    assert len(response["expected_sources"]["sources"]) == health.MAX_EXPECTED_SOURCES
    assert response["expected_sources"]["truncated"] is True
    assert other["expected_sources"]["sources"] == [] and other["expected_sources"]["configured"] == 0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "expected, other_modes",
    [({}, []), ({"operations": [AUDIT], "threat_hunt": []}, ["operations"])],
)
async def test_a_mode_with_no_expected_sources_says_so_instead_of_reading_as_healthy(monkeypatch, expected, other_modes):
    fake = FakeXsiam(live=(AUDIT,))
    _install(monkeypatch, fake, [AUDIT], [AUDIT], expected)

    response = await health.dataset_health(_ctx("incident_response"), check_expected=True)

    report = response["expected_sources"]
    assert response["success"] is True
    assert report["status"] == "not_configured"
    assert (report["configured"], report["sources"], report["summary"]) == (0, [], {})
    assert "incident_response" in report["detail"] and "nothing was checked" in report["detail"]
    assert "DATASET_HEALTH_EXPECTED_SOURCES" in report["how_to_configure"]
    assert report["modes_with_expected_sources"] == other_modes
    # The fixed advice about missing sources would read as a clean bill of health here.
    assert "not a health result" in response["guidance"] and "missing source" not in response["guidance"]
    # Nothing is listed, so the tenant is not asked anything and no other mode's entries leak.
    assert fake.datasets_queried == [] and AUDIT not in json.dumps(response)


@pytest.mark.asyncio
async def test_a_mode_with_expected_sources_reports_that_they_were_checked(monkeypatch):
    fake = FakeXsiam(live=(AUDIT,))
    _install(monkeypatch, fake, [AUDIT], [AUDIT], {"incident_response": [AUDIT]})

    response = await health.dataset_health(_ctx("incident_response"), check_expected=True)

    assert response["expected_sources"]["status"] == "checked"
    assert "how_to_configure" not in response["expected_sources"]
    assert "missing source" in response["guidance"]


@pytest.mark.asyncio
async def test_unlisted_tenant_is_unknown_not_missing(monkeypatch):
    fake = FakeXsiam()
    _install(monkeypatch, fake, [AUDIT], [GONE], {"incident_response": [GONE]})

    async def broken(ctx):
        raise ValueError("no listing")

    monkeypatch.setattr(helper_runtime, "get_fetcher", broken)

    rows = _by_source(await health.dataset_health(_ctx(), check_expected=True))

    assert rows[GONE]["status"] == "unknown"


@pytest.mark.asyncio
async def test_unlisted_tenant_domain_entry_is_unknown_not_not_available(monkeypatch):
    fake = FakeXsiam()
    _install(monkeypatch, fake, [AUDIT], [AUDIT], {"incident_response": ["domain:email"]})

    async def broken(ctx):
        raise ValueError("no listing")

    monkeypatch.setattr(helper_runtime, "get_fetcher", broken)

    rows = _by_source(await health.dataset_health(_ctx(), check_expected=True))

    assert rows["domain:email"]["status"] == "unknown"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "raw",
    ["not json", "[]", '{"nope": ["x"]}', '{"incident_response": "x"}', '{"incident_response": ["domain:nope"]}', '{"incident_response": ["bad name"]}'],
)
async def test_malformed_configuration_fails_closed(monkeypatch, raw):
    fake = FakeXsiam()
    _install(monkeypatch, fake, [AUDIT], [AUDIT], {})
    monkeypatch.setattr(get_config(), "dataset_health_expected_sources", raw)

    response = await health.dataset_health(_ctx(), check_expected=True)

    assert response["success"] is False and "DATASET_HEALTH_EXPECTED_SOURCES" in response["error"]
    assert fake.datasets_queried == []


@pytest.mark.asyncio
async def test_check_expected_rejects_a_dataset_argument_and_exposes_no_list_parameter(monkeypatch):
    fake = FakeXsiam()
    _install(monkeypatch, fake, [AUDIT], [AUDIT], {"incident_response": [AUDIT]})

    response = await health.dataset_health(_ctx(), dataset=AUDIT, check_expected=True)

    assert response["success"] is False and fake.datasets_queried == []
    import inspect

    assert not [name for name in inspect.signature(health.dataset_health).parameters if "source" in name]


@pytest.fixture
def gateway(monkeypatch):
    config = get_config()

    async def capture(event):
        pass

    monkeypatch.setattr(audit_middleware, "emit_audit_event", capture)

    def build(tools):
        monkeypatch.setattr(config, "log_search_default_groups", "Tier1")
        monkeypatch.setattr(config, "tool_access_policy", json.dumps({"Tier1": tools}))
        server = create_mcp_server("test-key", "test-key-id")
        EngagementModule(server).register_tools()
        DatasetHealthModule(server).register_tools()
        return server

    return build


@pytest.mark.asyncio
async def test_incident_response_reply_names_the_helpers_the_caller_may_run(gateway):
    server = gateway(["set_engagement", "dataset_health"])
    async with Client(server) as client:
        incident = (await client.call_tool("set_engagement", {"mode": "incident_response"})).structured_content
        hunt = (await client.call_tool("set_engagement", {"mode": "threat_hunt"})).structured_content

    assert [step["tool"] for step in incident["first_steps"]] == ["dataset_health"]
    assert "check_expected" in incident["first_steps"][0]["use"]
    assert "first_steps" not in hunt


@pytest.mark.asyncio
async def test_first_steps_name_only_registered_tools_even_when_policy_grants_all(gateway):
    server = gateway(["*"])
    async with Client(server) as client:
        reply = (await client.call_tool("set_engagement", {"mode": "incident_response"})).structured_content

    names = [step["tool"] for step in reply["first_steps"]]
    assert names[0] == "dataset_health"
    # Only registered tools are named: this server has no resolve_entity or firewall tools.
    assert names == ["dataset_health"]
