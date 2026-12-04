import json

import pytest
from fake_context import fake_context

from config.config import get_config
from entities.MCPContext import MCPContext
from usecase.builtin_components import issues, logs
from usecase.log_policy import DatasetAuthorizationError, ensure_dataset_authorized
from usecase.xql_builder import build_structured_xql


def test_build_structured_xql_with_filters_fields_and_limit():
    query = build_structured_xql(
        dataset="xdr_data",
        filters=[
            {"field": "event_type", "operator": "contains", "value": "authentication"},
            {"field": "severity", "operator": "in", "value": ["high", "critical"]},
        ],
        fields=["event_id", "event_type", "severity"],
        limit=250,
    )

    assert query == (
        'dataset = xdr_data | filter event_type contains "authentication" '
        '| filter severity in ("high", "critical") | fields event_id, event_type, severity | limit 250'
    )


def test_build_structured_xql_caps_limit_at_xsiam_api_limit():
    query = build_structured_xql("xdr_data", limit=5000)

    assert query.endswith("| limit 1000")


def test_build_structured_xql_rejects_unsafe_identifiers():
    with pytest.raises(ValueError, match="Invalid dataset"):
        build_structured_xql("xdr_data | alter")


def test_dataset_policy_allows_security_group_all_datasets(monkeypatch):
    from config.config import get_config

    monkeypatch.setattr(get_config(), "log_search_dataset_policy", '{"Security": ["*"], "Tier1": ["xdr_data"]}')
    context = MCPContext(auth_headers={}, principal_id="analyst@example.com", groups=("Security",))

    decision = ensure_dataset_authorized(context, "custom_cloud_dataset")

    assert decision.allowed is True
    assert decision.matched_group == "Security"


def test_dataset_policy_denies_unassigned_dataset(monkeypatch):
    from config.config import get_config

    monkeypatch.setattr(get_config(), "log_search_dataset_policy", '{"Tier1": ["xdr_data"]}')
    context = MCPContext(auth_headers={}, principal_id="tier1@example.com", groups=("Tier1",))

    with pytest.raises(DatasetAuthorizationError):
        ensure_dataset_authorized(context, "custom_cloud_dataset")


def test_build_structured_xql_backtick_quotes_reserved_word_fields():
    query = build_structured_xql(
        dataset="identity_audit_raw",
        filters=[{"field": "target", "operator": "not_contains", "value": "svc"}],
        fields=["action", "target", "Limit"],
        limit=5,
    )

    assert query == (
        'dataset = identity_audit_raw | filter not (`target` contains "svc") | fields action, `target`, `Limit` | limit 5'
    )


@pytest.mark.parametrize("name", ["target`", "`target`", "target` | fields `x"])
def test_build_structured_xql_rejects_a_backtick_in_a_field_name(name):
    with pytest.raises(ValueError, match="Invalid"):
        build_structured_xql("identity_audit_raw", fields=[name])
    with pytest.raises(ValueError, match="Invalid"):
        build_structured_xql("identity_audit_raw", filters=[{"field": name, "operator": "eq", "value": "x"}], fields=["action"])


def test_reserved_word_list_holds_only_lowercase_identifiers():
    from usecase.xql_builder import SAFE_IDENTIFIER_RE, XQL_RESERVED_WORDS

    assert {"target", "limit", "sort", "filter", "fields", "tag", "top", "view", "table", "null"} <= XQL_RESERVED_WORDS
    assert all(word == word.lower() and SAFE_IDENTIFIER_RE.match(word) for word in XQL_RESERVED_WORDS)


def test_build_structured_xql_converts_alerts_user_name_to_string_for_contains():
    query = build_structured_xql(
        "alerts",
        filters=[{"field": "user_name", "operator": "contains", "value": "user-a"}],
        fields=["alert_name", "user_name"],
        limit=5,
    )

    assert query == 'dataset = alerts | filter to_string(user_name) contains "user-a" | fields alert_name, user_name | limit 5'


def _log_ctx():
    return fake_context(groups=("Security",), auth_headers={"Authorization": "test-key", "X-XDR-AUTH-ID": "test-id"})


def _reply(count, number_of_results=None):
    reply = {"status": "SUCCESS", "results": {"data": [{"event_id": str(index)} for index in range(count)]}}
    if number_of_results is not None:
        reply["number_of_results"] = number_of_results
    return {"query_id": "query-1", "reply": reply}


@pytest.mark.asyncio
async def test_search_logs_flags_a_result_cut_at_the_limit_and_not_one_under_it(monkeypatch):
    monkeypatch.setattr(get_config(), "log_search_dataset_policy", '{"Security":["host_inventory"]}')
    replies = iter([_reply(4), _reply(3)])
    submitted = []

    async def fake_run(ctx, query, result_limit, **kwargs):
        submitted.append((query, result_limit))
        return next(replies)

    monkeypatch.setattr(logs, "run_xql_query", fake_run)
    arguments = {"dataset": "host_inventory", "fields": ["event_id"], "timeframe": {"relative_ms": 3_600_000}, "limit": 3}

    cut = json.loads(await logs.search_logs(_log_ctx(), **arguments))
    complete = json.loads(await logs.search_logs(_log_ctx(), **arguments))

    assert submitted[0] == ("dataset = host_inventory | fields event_id | limit 4", 4)
    assert next(iter(cut)) == "incomplete_result_warning"
    assert cut["returned"] == 3 and cut["has_more"] is True
    # The lookahead row proves more rows exist.
    assert cut["has_more_certain"] is True
    assert cut["incomplete_result_warning"].startswith("INCOMPLETE RESULT")
    assert cut["total_matches"] == {"value": 4, "relation": "gte"}
    assert "incomplete_result_warning" not in complete
    assert complete["has_more"] is False and complete["total_matches"] == {"value": 3, "relation": "eq"}


@pytest.mark.asyncio
async def test_execute_xql_query_flags_a_result_cut_at_its_limit_and_not_one_under_it(monkeypatch):
    monkeypatch.setattr(get_config(), "identity_auth_mode", "none")
    monkeypatch.setattr(get_config(), "raw_xql_privileged_groups", "Security")
    monkeypatch.setattr(get_config(), "log_search_dataset_policy", '{"Security":["*"]}')
    replies = iter([_reply(2), _reply(1, number_of_results=1)])
    submitted = []

    async def fake_run(ctx, query, result_limit, **kwargs):
        submitted.append((query, result_limit))
        return next(replies)

    monkeypatch.setattr(issues, "run_xql_query", fake_run)
    query = "dataset = host_inventory | fields event_id | limit 2"

    cut = json.loads(await issues.execute_xql_query(_log_ctx(), query, timeframe={"relative_ms": 3_600_000}))
    complete = json.loads(await issues.execute_xql_query(_log_ctx(), query, timeframe={"relative_ms": 3_600_000}))

    # The analyst's query runs as written; reaching its own limit is reported as possibly incomplete.
    assert submitted[0][0] == query
    assert next(iter(cut)) == "incomplete_result_warning"
    assert cut["returned"] == 2 and cut["has_more"] is True
    # Reaching the limit does not prove more rows exist: the text says "may" and has_more_certain is false.
    assert cut["has_more_certain"] is False
    assert cut["incomplete_result_warning"].startswith("POSSIBLY INCOMPLETE RESULT")
    assert "may exist" in cut["incomplete_result_warning"]
    assert cut["total_matches"] == {"value": 2, "relation": "gte"}
    assert "incomplete_result_warning" not in complete
    assert "has_more_certain" not in complete
    assert complete["has_more"] is False and complete["total_matches"] == {"value": 1, "relation": "eq"}


def test_completeness_never_claims_an_exact_total_below_what_xsiam_reported():
    from usecase.xql_results import completeness_fields

    reply = {"reply": {"number_of_results": 7}}
    fields = completeness_fields(fetched=3, page_limit=10, returned=3, lookahead=True, response_data=reply)

    assert fields["total_matches"] == {"value": 7, "relation": "gte"}
    assert fields["has_more"] is True and fields["has_more_certain"] is True
    exact = completeness_fields(
        fetched=3, page_limit=10, returned=3, lookahead=True, response_data={"reply": {"number_of_results": 3}}
    )
    assert exact["total_matches"] == {"value": 3, "relation": "eq"} and exact["has_more"] is False
