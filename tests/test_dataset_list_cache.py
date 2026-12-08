"""The shared tenant dataset list cache: hits, expiry, failures, credential isolation and policy."""

import json
import logging
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from config.config import Settings, get_config
from entities.exceptions import PAPIAuthenticationError, PAPIConnectionError
from entities.MCPContext import MCPContext
from usecase import dataset_list_cache, helper_runtime, xql_validation
from usecase.builtin_components import catalogue as catalogue_tools
from usecase.builtin_components import logs
from usecase.credential_broker import CredentialBrokerError, select_xsiam_credentials

PROFILES = json.dumps(
    {
        "Tier1": {"priority": 20, "profile_name": "tier1-readonly", "api_key_env": "ACME_TIER1_KEY", "api_key_id_env": "ACME_TIER1_KEY_ID"},
        "Security": {"priority": 10, "profile_name": "security-readonly", "api_key_env": "ACME_SEC_KEY", "api_key_id_env": "ACME_SEC_KEY_ID"},
    }
)


class FakeXSIAM:
    """get_datasets only. Each fetcher carries the key the real get_fetcher would choose."""

    def __init__(self, names):
        self.names = list(names)
        self.failures: list[Exception] = []
        self.requests: list[str] = []

    async def get_fetcher(self, ctx):
        principal = ctx.request_context.lifespan_context
        selection = select_xsiam_credentials(principal, principal.auth_headers)
        api_key = selection.auth_headers.get("Authorization")
        key_id = selection.auth_headers.get("X-XDR-AUTH-ID")
        if not (api_key and key_id):
            api_key, key_id = get_config().papi_auth_header_key, get_config().papi_auth_id_key
        return SimpleNamespace(api_key=api_key, api_key_id=key_id, send_request=self.send_request)

    async def send_request(self, path, data):
        assert path == "/xql/get_datasets"
        self.requests.append(path)
        if self.failures:
            raise self.failures.pop(0)
        return {"reply": [{"Dataset Name": name, "Type": "CUSTOM"} for name in self.names]}


def _ctx(groups=("Tier1",)):
    return SimpleNamespace(
        request_context=SimpleNamespace(
            lifespan_context=MCPContext(auth_headers={}, principal_id="analyst@example.test", groups=groups)
        )
    )


@pytest.fixture
def xsiam(monkeypatch):
    fake = FakeXSIAM(["acme_auth_raw", "acme_firewall_raw", "acme_admin_raw"])
    for module in (helper_runtime, logs, xql_validation):
        monkeypatch.setattr(module, "get_fetcher", fake.get_fetcher)
    monkeypatch.setattr(get_config(), "xsiam_credential_broker_enabled", False)
    monkeypatch.setattr(get_config(), "papi_auth_header_key", "synthetic-server-key")
    monkeypatch.setattr(get_config(), "papi_auth_id_key", "1")
    monkeypatch.setattr(get_config(), "dataset_list_cache_ttl_seconds", 300)
    monkeypatch.setattr(
        get_config(),
        "log_search_dataset_policy",
        '{"Tier1":["acme_auth_raw","acme_firewall_raw"],"Security":["*"]}',
    )
    return fake


@pytest.fixture
def broker(monkeypatch):
    monkeypatch.setattr(get_config(), "xsiam_credential_broker_enabled", True)
    monkeypatch.setattr(get_config(), "xsiam_credential_profiles", PROFILES)
    monkeypatch.setenv("ACME_TIER1_KEY", "synthetic-tier1-key")
    monkeypatch.setenv("ACME_TIER1_KEY_ID", "11")
    monkeypatch.setenv("ACME_SEC_KEY", "synthetic-security-key")
    monkeypatch.setenv("ACME_SEC_KEY_ID", "12")


def _clock(monkeypatch):
    clock = {"now": 1000.0}
    monkeypatch.setattr(dataset_list_cache, "time", SimpleNamespace(monotonic=lambda: clock["now"]))
    return clock


async def _names(groups=("Tier1",)):
    ctx = _ctx(groups)
    return await helper_runtime.allowed_dataset_names(ctx, ctx.request_context.lifespan_context)


@pytest.mark.asyncio
async def test_second_call_within_the_ttl_makes_no_get_datasets_request(xsiam):
    first = await _names()
    second = await _names()
    listed = json.loads(await logs.list_log_datasets(_ctx()))
    found = await catalogue_tools.find_datasets(_ctx(), topic="firewall")

    assert first == second == (["acme_auth_raw", "acme_firewall_raw"], "xsiam_api", None)
    assert listed["source"] == "xsiam_api"
    assert found["source"] == "xsiam_api"
    assert len(xsiam.requests) == 1


@pytest.mark.asyncio
async def test_validate_xql_shares_the_cached_list(xsiam):
    await _names()
    principal = _ctx(("Security",)).request_context.lifespan_context

    names = await xql_validation._tenant_dataset_names(_ctx(("Security",)), principal)

    assert names == frozenset({"acme_auth_raw", "acme_firewall_raw", "acme_admin_raw"})
    assert len(xsiam.requests) == 1


@pytest.mark.asyncio
async def test_expired_entry_is_fetched_again(xsiam, monkeypatch):
    clock = _clock(monkeypatch)

    await _names()
    clock["now"] += 299
    await _names()
    clock["now"] += 2
    xsiam.names.append("acme_new_raw")
    await _names(("Security",))

    assert len(xsiam.requests) == 2
    assert "acme_new_raw" in (await _names(("Security",)))[0]
    assert len(xsiam.requests) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("error", [PAPIConnectionError("unreachable"), PAPIAuthenticationError("Authorization failed (403)")])
async def test_failed_fetch_is_not_cached(xsiam, error):
    xsiam.failures.append(error)

    failed = await _names()
    retried = await _names()
    cached = await _names()

    assert failed[1] == "dataset_policy_fallback"
    assert retried[1] == cached[1] == "xsiam_api"
    assert len(xsiam.requests) == 2


@pytest.mark.asyncio
async def test_failed_fetch_keeps_list_log_datasets_on_its_fallback(xsiam):
    xsiam.failures.append(PAPIAuthenticationError("Authorization failed (403)"))

    failed = json.loads(await logs.list_log_datasets(_ctx()))
    retried = json.loads(await logs.list_log_datasets(_ctx()))

    assert failed["source"] == "dataset_policy_fallback"
    assert retried["source"] == "xsiam_api"
    assert len(xsiam.requests) == 2


@pytest.mark.asyncio
async def test_malformed_reply_is_not_cached(xsiam, monkeypatch):
    replies = [{"reply": "not-a-list"}]
    real_send = xsiam.send_request

    async def send(path, data):
        if replies:
            xsiam.requests.append(path)
            return replies.pop(0)
        return await real_send(path, data)

    monkeypatch.setattr(xsiam, "send_request", send)

    assert (await _names())[1] == "dataset_policy_fallback"
    assert (await _names())[1] == "xsiam_api"
    assert len(xsiam.requests) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("envelope", [{}, {"error": "unavailable"}, {"reply": None}])
async def test_a_reply_with_no_dataset_list_is_a_failed_listing_not_an_empty_tenant(xsiam, monkeypatch, envelope):
    replies = [envelope]

    async def send_request(path, data):
        xsiam.requests.append(path)
        return replies.pop(0) if replies else {"reply": [{"Dataset Name": "acme_auth_raw", "Type": "CUSTOM"}]}

    monkeypatch.setattr(xsiam, "send_request", send_request)
    ctx = _ctx(("Security",))
    principal = ctx.request_context.lifespan_context

    # Cached as an empty list, this would make validate_xql call every dataset unknown for five minutes.
    assert await xql_validation._tenant_dataset_names(ctx, principal) is None
    assert dataset_list_cache._cache == {}
    names, source, warning = await _names(("Security",))
    assert (names, source, warning) == (["acme_auth_raw"], "xsiam_api", None)
    assert len(xsiam.requests) == 2


@pytest.mark.asyncio
async def test_an_empty_dataset_list_is_returned_but_never_cached(xsiam):
    xsiam.names = []

    assert await _names(("Security",)) == ([], "xsiam_api", None)
    assert dataset_list_cache._cache == {}
    # A transient empty reply must not hide every dataset for the TTL: the next call asks again.
    xsiam.names = ["acme_auth_raw"]
    assert await _names(("Security",)) == (["acme_auth_raw"], "xsiam_api", None)
    assert len(xsiam.requests) == 2


@pytest.mark.asyncio
async def test_a_reply_whose_items_all_lack_a_name_falls_back_to_policy_names_and_is_not_cached(xsiam, monkeypatch):
    replies = [{"reply": [{"Renamed Field": "acme_auth_raw"}, {"Type": "CUSTOM"}]}] * 3
    real_send = xsiam.send_request

    async def send(path, data):
        if replies:
            xsiam.requests.append(path)
            return replies.pop(0)
        return await real_send(path, data)

    monkeypatch.setattr(xsiam, "send_request", send)
    principal = _ctx(("Security",)).request_context.lifespan_context

    names, source, warning = await _names(("Tier1",))
    listed = json.loads(await logs.list_log_datasets(_ctx(("Tier1",))))
    validated = await xql_validation._tenant_dataset_names(_ctx(("Security",)), principal)

    assert (names, source) == (["acme_auth_raw", "acme_firewall_raw"], "dataset_policy_fallback")
    assert warning
    assert listed["source"] == "dataset_policy_fallback"
    assert validated is None
    assert dataset_list_cache._cache == {}
    assert (await _names(("Tier1",)))[1] == "xsiam_api"
    assert len(xsiam.requests) == 4


@pytest.mark.asyncio
async def test_a_cache_hit_still_builds_the_fetcher_so_audit_keeps_the_credential_profile(xsiam):
    ctx = _ctx()
    principal = ctx.request_context.lifespan_context
    calls = []

    async def counting_factory(ctx):
        calls.append(ctx)
        return await xsiam.get_fetcher(ctx)

    _, first = await dataset_list_cache.get_dataset_records(ctx, principal, counting_factory)
    _, second = await dataset_list_cache.get_dataset_records(ctx, principal, counting_factory)

    assert (first, second) == (False, True)
    assert len(calls) == 2
    assert len(xsiam.requests) == 1


@pytest.mark.asyncio
async def test_another_tenant_url_does_not_share_an_entry(xsiam, monkeypatch):
    await _names()
    monkeypatch.setattr(get_config(), "papi_url_env_key", "https://api-other-tenant.example.test")
    await _names()
    await _names()

    assert len(xsiam.requests) == 2
    assert len({key[0] for key in dataset_list_cache._cache}) == 2


@pytest.mark.asyncio
async def test_nested_values_in_cached_records_cannot_be_mutated_by_a_caller(xsiam, monkeypatch):
    real_send = xsiam.send_request

    async def send(path, data):
        reply = await real_send(path, data)
        for item in reply["reply"]:
            item["Type"] = {"kind": "CUSTOM", "tags": ["a"]}
        return reply

    monkeypatch.setattr(xsiam, "send_request", send)
    ctx = _ctx()
    principal = ctx.request_context.lifespan_context

    fresh, _ = await dataset_list_cache.get_dataset_records(ctx, principal, xsiam.get_fetcher)
    fresh[0]["type"]["kind"] = "tampered-fresh"
    hit, _ = await dataset_list_cache.get_dataset_records(ctx, principal, xsiam.get_fetcher)
    hit[0]["type"]["tags"].append("tampered-hit")
    again, cached = await dataset_list_cache.get_dataset_records(ctx, principal, xsiam.get_fetcher)

    assert cached is True
    assert again[0]["type"] == {"kind": "CUSTOM", "tags": ["a"]}


def test_ttl_has_an_upper_bound():
    assert Settings.model_fields["dataset_list_cache_ttl_seconds"].default == 300
    Settings(_env_file=None, DATASET_LIST_CACHE_TTL_SECONDS=3600)
    for value in (-1, 3601):
        with pytest.raises(ValidationError):
            Settings(_env_file=None, DATASET_LIST_CACHE_TTL_SECONDS=value)


@pytest.mark.asyncio
async def test_validate_xql_does_not_swallow_an_invalid_credential_profile_setting(xsiam, monkeypatch):
    monkeypatch.setattr(get_config(), "xsiam_credential_broker_enabled", True)
    monkeypatch.setattr(get_config(), "xsiam_credential_profiles", "{not json")
    ctx = _ctx()

    with pytest.raises(ValueError, match="XSIAM_CREDENTIAL_PROFILES"):
        await xql_validation._tenant_dataset_names(ctx, ctx.request_context.lifespan_context)
    assert xsiam.requests == []


@pytest.mark.asyncio
async def test_credential_profiles_do_not_share_an_entry(xsiam, broker):
    await _names(("Tier1",))
    await _names(("Security",))
    await _names(("Tier1",))
    await _names(("Security",))

    assert len(xsiam.requests) == 2
    assert {key[1] for key in dataset_list_cache._cache} == {"tier1-readonly", "security-readonly"}


@pytest.mark.asyncio
async def test_key_rotation_under_the_same_profile_misses(xsiam, broker, monkeypatch):
    await _names()
    monkeypatch.setenv("ACME_TIER1_KEY", "synthetic-tier1-key-rotated")
    await _names()
    await _names()

    assert len(xsiam.requests) == 2


@pytest.mark.asyncio
async def test_server_key_rotation_misses_with_the_broker_disabled(xsiam, monkeypatch):
    await _names()
    monkeypatch.setattr(get_config(), "papi_auth_header_key", "synthetic-server-key-rotated")
    await _names()

    assert len(xsiam.requests) == 2


@pytest.mark.asyncio
async def test_dataset_policy_filters_a_cached_list_per_principal(xsiam):
    wildcard = await _names(("Security",))
    tier1 = await _names(("Tier1",))
    nobody = await _names(())
    tier1_listing = json.loads(await logs.list_log_datasets(_ctx(("Tier1",))))

    assert wildcard[0] == ["acme_auth_raw", "acme_firewall_raw", "acme_admin_raw"]
    assert tier1[0] == ["acme_auth_raw", "acme_firewall_raw"]
    assert nobody[0] == []
    assert [item["dataset_name"] for item in tier1_listing["datasets"]] == ["acme_auth_raw", "acme_firewall_raw"]
    assert "acme_admin_raw" not in json.dumps(tier1_listing)
    assert len(xsiam.requests) == 1


@pytest.mark.asyncio
async def test_principal_rejected_by_the_broker_is_not_served(xsiam, broker, monkeypatch):
    await _names()
    monkeypatch.delenv("ACME_TIER1_KEY")

    with pytest.raises(CredentialBrokerError):
        await _names()
    with pytest.raises(CredentialBrokerError):
        await _names(("Contractor",))
    listed = json.loads(await logs.list_log_datasets(_ctx(("Contractor",))))
    validated = await xql_validation._tenant_dataset_names(_ctx(("Contractor",)), _ctx(("Contractor",)).request_context.lifespan_context)

    assert listed["success"] == "false"
    assert "datasets" not in listed
    assert validated is None
    assert len(xsiam.requests) == 1


@pytest.mark.asyncio
async def test_eligibility_is_checked_before_the_cache_even_if_the_fetcher_skips_it(xsiam, broker, monkeypatch):
    ctx = _ctx()
    principal = ctx.request_context.lifespan_context
    await dataset_list_cache.get_dataset_records(ctx, principal, xsiam.get_fetcher)

    async def stale_get_fetcher(ctx):
        # A fetcher bound to the old key that never asks the broker again.
        return SimpleNamespace(api_key="synthetic-tier1-key", api_key_id="11", send_request=xsiam.send_request)

    monkeypatch.delenv("ACME_TIER1_KEY")
    with pytest.raises(CredentialBrokerError):
        await dataset_list_cache.get_dataset_records(ctx, principal, stale_get_fetcher)
    assert len(xsiam.requests) == 1


@pytest.mark.asyncio
async def test_zero_ttl_disables_the_cache(xsiam, monkeypatch):
    monkeypatch.setattr(get_config(), "dataset_list_cache_ttl_seconds", 0)

    await _names()
    await _names()

    assert len(xsiam.requests) == 2
    assert dataset_list_cache._cache == {}


@pytest.mark.asyncio
async def test_cache_is_bounded(xsiam, monkeypatch):
    for index in range(dataset_list_cache.MAX_ENTRIES + 5):
        monkeypatch.setattr(get_config(), "papi_auth_header_key", f"synthetic-server-key-{index}")
        await _names()

    assert len(dataset_list_cache._cache) == dataset_list_cache.MAX_ENTRIES


@pytest.mark.asyncio
async def test_cached_records_cannot_be_mutated_by_a_caller(xsiam):
    ctx = _ctx()
    principal = ctx.request_context.lifespan_context
    records, cached = await dataset_list_cache.get_dataset_records(ctx, principal, xsiam.get_fetcher)
    records[0]["dataset_name"] = "acme_tampered_raw"
    records.append({"dataset_name": "acme_injected_raw"})

    again, cached_again = await dataset_list_cache.get_dataset_records(ctx, principal, xsiam.get_fetcher)

    assert (cached, cached_again) == (False, True)
    assert [record["dataset_name"] for record in again] == ["acme_auth_raw", "acme_firewall_raw", "acme_admin_raw"]


@pytest.mark.asyncio
async def test_key_and_fingerprint_stay_out_of_logs_and_cache(xsiam, broker, caplog):
    caplog.set_level(logging.DEBUG)

    await _names(("Security",))
    listing = await logs.list_log_datasets(_ctx(("Security",)))

    (_tenant, profile, fingerprint), = dataset_list_cache._cache
    assert profile == "security-readonly"
    assert "synthetic-security-key" not in json.dumps(list(dataset_list_cache._cache))
    assert "synthetic-security-key" not in caplog.text
    assert fingerprint not in caplog.text
    assert fingerprint not in listing


@pytest.mark.asyncio
async def test_a_cached_list_log_datasets_call_still_records_the_credential_profile_in_audit(monkeypatch):
    from fastmcp import Client

    from service.cortex_mcp import audit_middleware
    from service.cortex_mcp.server import create_mcp_server
    from usecase import fetcher as fetcher_module

    config = get_config()
    monkeypatch.setattr(config, "identity_auth_mode", "none")
    monkeypatch.setattr(config, "log_search_default_groups", "Security")
    monkeypatch.setattr(config, "tool_access_policy", '{"Security":["*"]}')
    monkeypatch.setattr(config, "log_search_dataset_policy", '{"Security":["*"]}')
    monkeypatch.setattr(config, "papi_url_env_key", "https://api-unit-test.example.test")
    monkeypatch.setattr(config, "dataset_list_cache_ttl_seconds", 300)
    monkeypatch.setattr(config, "xsiam_credential_broker_enabled", True)
    monkeypatch.setattr(config, "xsiam_credential_profiles", PROFILES)
    monkeypatch.setenv("ACME_SEC_KEY", "synthetic-security-key")
    monkeypatch.setenv("ACME_SEC_KEY_ID", "12")
    events, requests = [], []

    async def capture(event):
        events.append(event)

    async def send_request(self, path, method="POST", data=None, headers=None, omit_papi_prefix=False, stream=False):
        requests.append((path, self.api_key))
        return {"reply": [{"Dataset Name": "acme_auth_raw", "Type": "CUSTOM"}]}

    monkeypatch.setattr(audit_middleware, "emit_audit_event", capture)
    monkeypatch.setattr(fetcher_module.Fetcher, "send_request", send_request)
    server = create_mcp_server("synthetic-server-key", "1")
    logs.LogsModule(server).register_tools()

    async with Client(server) as client:
        first = await client.call_tool("list_log_datasets", {})
        second = await client.call_tool("list_log_datasets", {})

    assert json.loads(first.content[0].text)["source"] == json.loads(second.content[0].text)["source"] == "xsiam_api"
    assert requests == [("/xql/get_datasets", "synthetic-security-key")]
    ends = [event for event in events if event["phase"] == "end" and event.get("tool") == "list_log_datasets"]
    assert len(ends) == 2
    for end in ends:
        assert end["result"]["xsiam_credential_profile"] == {"profile_name": "security-readonly", "matched_group": "Security"}
    assert "synthetic-security-key" not in json.dumps(events)
