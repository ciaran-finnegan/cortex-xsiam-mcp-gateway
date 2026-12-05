import json

import pytest
from fake_context import fake_context

from config.config import get_config
from entities.MCPContext import MCPContext
from usecase.builtin_components import datasets
from usecase.dataset_query import (
    DatasetQueryPlan,
    QueryCursorError,
    QueryFilter,
    QueryMetric,
    QuerySort,
    QueryTimeBucket,
    QueryTimeframe,
    build_dataset_xql,
    decode_query_cursor,
    encode_query_cursor,
)
from usecase.xql_results import bound_result_rows


def _principal(principal_id="analyst@example.test", groups=("DataReader",)):
    return MCPContext(
        auth_headers={},
        principal_id=principal_id,
        groups=groups,
        auth_source="entra",
        tenant_id="tenant-test",
    )


def _ctx(groups=("DataReader",)):
    return fake_context(groups=groups)


def test_row_query_requires_explicit_fields():
    with pytest.raises(ValueError, match="explicit non-empty fields"):
        build_dataset_xql(DatasetQueryPlan(dataset="host_inventory"))


@pytest.mark.asyncio
async def test_agent_guidance_preserves_supported_intent_when_raw_xql_is_unavailable():
    guidance = await datasets.get_dataset_query_guidance()

    assert any("preserve the intent with query_dataset" in rule for rule in guidance["rules"])


def test_row_query_builds_typed_filters_sort_projection_and_extra_cursor_row():
    plan = DatasetQueryPlan(
        dataset="host_inventory",
        fields=["host_name", "os_type"],
        filters=[
            QueryFilter(field="os_type", operator="eq", value="WINDOWS"),
            QueryFilter(field="status", operator="is_not_null"),
        ],
        order_by=[QuerySort(field="last_seen", direction="desc"), QuerySort(field="host_id")],
        limit=25,
        enable_continuation=True,
    )

    compiled = build_dataset_xql(plan)

    assert compiled.xql == (
        'dataset = host_inventory | filter (os_type = "WINDOWS") and (status != null) '
        '| sort desc last_seen, asc host_id '
        '| fields host_name, os_type, last_seen, host_id | limit 26'
    )
    assert compiled.result_limit == 26
    assert compiled.page_limit == 25
    assert compiled.hidden_fields == ("last_seen", "host_id")


def test_continuation_reserves_one_xsiam_result_for_lookahead(monkeypatch):
    monkeypatch.setattr(get_config(), "dataset_query_max_rows", 1000)
    plan = DatasetQueryPlan(
        dataset="host_inventory",
        fields=["host_name"],
        order_by=[QuerySort(field="host_id")],
        limit=1000,
        enable_continuation=True,
    )

    compiled = build_dataset_xql(plan)

    assert compiled.page_limit == 999
    assert compiled.result_limit == 1000
    assert compiled.xql.endswith("| limit 1000")


def test_filter_literals_are_escaped_not_executed_as_xql():
    plan = DatasetQueryPlan(
        dataset="host_inventory",
        fields=["host_name"],
        filters=[QueryFilter(field="host_name", operator="eq", value='x" | limit 1000')],
    )

    query = build_dataset_xql(plan).xql

    assert 'host_name = "x\\" | limit 1000"' in query
    assert query.endswith("| fields host_name | limit 25")


def test_timestamp_filter_converts_epoch_milliseconds_to_xql_timestamp():
    plan = DatasetQueryPlan(
        dataset="authentication_events",
        fields=["event_id"],
        filters=[
            QueryFilter(
                field="observed_time",
                operator="gte",
                value=1_700_000_000_000,
                value_type="timestamp_ms",
            )
        ],
    )

    assert (
        'observed_time >= to_timestamp(1700000000000, "MILLIS")'
        in build_dataset_xql(plan).xql
    )


def test_generated_query_length_is_bounded(monkeypatch):
    monkeypatch.setattr(get_config(), "xql_max_query_chars", 80)
    plan = DatasetQueryPlan(
        dataset="host_inventory",
        fields=["host_name"],
        filters=[QueryFilter(field="host_name", operator="eq", value="x" * 100)],
    )

    with pytest.raises(ValueError, match="exceeds the configured"):
        build_dataset_xql(plan)


def test_aggregate_query_supports_metrics_grouping_and_top_values():
    plan = DatasetQueryPlan(
        dataset="host_inventory",
        mode="aggregate",
        metrics=[
            QueryMetric(function="count", alias="total"),
            QueryMetric(function="count_distinct", field="host_id", alias="unique_hosts"),
        ],
        group_by=["os_type"],
        order_by=[QuerySort(field="total", direction="desc")],
        limit=10,
    )

    assert build_dataset_xql(plan).xql == (
        "dataset = host_inventory "
        "| comp count() as total, count_distinct(host_id) as unique_hosts by os_type "
        "| sort desc total | limit 10"
    )


def test_time_trend_query_bins_before_aggregation():
    plan = DatasetQueryPlan(
        dataset="sample_xql_raw",
        mode="aggregate",
        metrics=[QueryMetric(function="count", field="event_id", alias="events_per_hour")],
        time_bucket=QueryTimeBucket(field="_time", size=1, unit="h"),
        order_by=[QuerySort(field="_time")],
    )

    assert build_dataset_xql(plan).xql == (
        "dataset = sample_xql_raw | bin _time span = 1h "
        "| comp count(event_id) as events_per_hour by _time | sort asc _time | limit 25"
    )


def test_keyset_seek_uses_lexicographic_sort_values():
    plan = DatasetQueryPlan(
        dataset="host_inventory",
        fields=["host_name"],
        order_by=[QuerySort(field="last_seen", direction="desc"), QuerySort(field="host_id")],
        enable_continuation=True,
    )

    query = build_dataset_xql(plan, seek_values=[1000, "host-9"]).xql

    assert (
        '| filter ((last_seen < 1000) or (last_seen = 1000 and host_id > "host-9"))'
        in query
    )


def test_keyset_seek_converts_serialized_xsiam_time_to_timestamp():
    plan = DatasetQueryPlan(
        dataset="xdr_data",
        fields=["event_id"],
        order_by=[QuerySort(field="_time", direction="desc"), QuerySort(field="event_id")],
        enable_continuation=True,
    )

    query = build_dataset_xql(plan, seek_values=[1_700_000_000_000, "event-9"]).xql

    assert '_time < to_timestamp(1700000000000, "MILLIS")' in query
    assert '_time = to_timestamp(1700000000000, "MILLIS")' in query


def test_cursor_is_encrypted_principal_bound_and_policy_bound(monkeypatch):
    monkeypatch.setattr(get_config(), "dataset_query_cursor_secret", "unit-test-cursor-secret")
    monkeypatch.setattr(get_config(), "log_search_dataset_policy", '{"DataReader":["host_inventory"]}')
    plan = DatasetQueryPlan(
        dataset="host_inventory",
        fields=["host_name", "host_id"],
        order_by=[QuerySort(field="host_id")],
        timeframe=QueryTimeframe(from_ms=1, to_ms=2),
        enable_continuation=True,
    )

    cursor = encode_query_cursor(plan, _principal(), ["host-1"])
    decoded_plan, values = decode_query_cursor(cursor, _principal())

    assert "host_inventory" not in cursor
    assert decoded_plan == plan
    assert values == ["host-1"]

    with pytest.raises(QueryCursorError, match="different principal"):
        decode_query_cursor(cursor, _principal(principal_id="other@example.test"))

    monkeypatch.setattr(get_config(), "log_search_dataset_policy", '{"DataReader":[]}')
    with pytest.raises(QueryCursorError, match="policy has changed"):
        decode_query_cursor(cursor, _principal())


def test_result_budget_truncates_cells_fields_and_total_bytes(monkeypatch):
    monkeypatch.setattr(get_config(), "dataset_query_max_cell_chars", 5)
    monkeypatch.setattr(get_config(), "dataset_query_max_fields", 2)
    monkeypatch.setattr(get_config(), "dataset_query_max_response_bytes", 45)

    rows, metadata = bound_result_rows(
        [
            {"a": "abcdefgh", "b": 2, "c": 3},
            {"a": "second row", "b": 4},
        ]
    )

    assert len(rows) == 1
    assert rows[0] == {"a": "abcde...<truncated>", "b": 2}
    assert metadata["cell_truncations"] >= 1
    assert metadata["field_truncations"] == 1
    assert metadata["response_budget_exhausted"] is True


@pytest.mark.asyncio
async def test_query_dataset_live_shape_generates_cursor_without_exposing_hidden_sort_fields(monkeypatch):
    monkeypatch.setattr(get_config(), "log_search_dataset_policy", '{"DataReader":["host_inventory"]}')
    monkeypatch.setattr(get_config(), "dataset_query_cursor_secret", "unit-test-cursor-secret")

    async def fake_run(ctx, query, result_limit, **kwargs):
        assert result_limit == 3
        assert kwargs["timeframe"]["from"] < kwargs["timeframe"]["to"]
        return {
            "query_id": "query-1",
            "reply": {
                "status": "SUCCESS",
                "number_of_results": 3,
                "results": {
                    "data": [
                        {"host_name": "a", "host_id": "1", "unrequested": "private-a"},
                        {"host_name": "b", "host_id": "2", "unrequested": "private-b"},
                        {"host_name": "c", "host_id": "3", "unrequested": "private-c"},
                    ]
                },
            },
        }

    monkeypatch.setattr(datasets, "run_xql_query", fake_run)

    response = await datasets.query_dataset(
        _ctx(),
        dataset="host_inventory",
        fields=["host_name"],
        order_by=[QuerySort(field="host_id")],
        timeframe=QueryTimeframe(relative_ms=60_000),
        limit=2,
        enable_continuation=True,
    )

    assert response["success"] is True
    assert response["returned"] == 2
    assert response["rows"] == [{"host_name": "a"}, {"host_name": "b"}]
    assert response["has_more"] is True
    assert response["continuation"]["available"] is True
    assert response["provenance"]["content_trust"] == "untrusted_data"
    assert json.dumps(response).find("query-1") >= 0


@pytest.mark.asyncio
async def test_query_dataset_keeps_cursor_at_xsiam_result_ceiling(monkeypatch):
    monkeypatch.setattr(get_config(), "log_search_dataset_policy", '{"DataReader":["host_inventory"]}')
    monkeypatch.setattr(get_config(), "dataset_query_cursor_secret", "unit-test-cursor-secret")
    monkeypatch.setattr(get_config(), "dataset_query_max_rows", 1000)
    monkeypatch.setattr(get_config(), "dataset_query_max_response_bytes", 1_000_000)

    async def fake_run(ctx, query, result_limit, **kwargs):
        assert result_limit == 1000
        assert query.endswith("| limit 1000")
        return {
            "query_id": "query-ceiling",
            "reply": {
                "status": "SUCCESS",
                "results": {
                    "data": [
                        {"host_name": f"host-{index}", "host_id": str(index)}
                        for index in range(1000)
                    ]
                },
            },
        }

    monkeypatch.setattr(datasets, "run_xql_query", fake_run)
    response = await datasets.query_dataset(
        _ctx(),
        dataset="host_inventory",
        fields=["host_name"],
        order_by=[QuerySort(field="host_id")],
        timeframe=QueryTimeframe(from_ms=1, to_ms=2),
        limit=1000,
        enable_continuation=True,
    )

    assert response["returned"] == 999
    assert response["has_more"] is True
    assert response["continuation"]["available"] is True


@pytest.mark.asyncio
async def test_continue_dataset_query_uses_cursor_seek_and_rechecks_policy(monkeypatch):
    monkeypatch.setattr(get_config(), "log_search_dataset_policy", '{"DataReader":["host_inventory"]}')
    monkeypatch.setattr(get_config(), "dataset_query_cursor_secret", "unit-test-cursor-secret")
    queries = []

    async def fake_run(ctx, query, result_limit, **kwargs):
        queries.append(query)
        if len(queries) == 1:
            rows = [
                {"host_name": "a", "host_id": "1"},
                {"host_name": "b", "host_id": "2"},
            ]
        else:
            rows = [{"host_name": "b", "host_id": "2"}]
        return {
            "query_id": f"query-{len(queries)}",
            "reply": {"status": "SUCCESS", "results": {"data": rows}},
        }

    monkeypatch.setattr(datasets, "run_xql_query", fake_run)
    ctx = _ctx()
    first = await datasets.query_dataset(
        ctx,
        dataset="host_inventory",
        fields=["host_name"],
        order_by=[QuerySort(field="host_id")],
        timeframe=QueryTimeframe(from_ms=1, to_ms=2),
        limit=1,
        enable_continuation=True,
    )
    second = await datasets.continue_dataset_query(ctx, first["continuation"]["cursor"])

    assert second["success"] is True
    assert '| filter ((host_id > "1"))' in queries[1]

    monkeypatch.setattr(get_config(), "log_search_dataset_policy", '{"DataReader":[]}')
    denied = await datasets.continue_dataset_query(ctx, first["continuation"]["cursor"])
    assert denied["success"] is False
    assert denied["executed"] is False
    assert "policy has changed" in denied["error"]


@pytest.mark.asyncio
async def test_query_dataset_denies_dataset_before_execution(monkeypatch):
    monkeypatch.setattr(get_config(), "log_search_dataset_policy", '{"DataReader":["host_inventory"]}')

    async def fail_if_called(*args, **kwargs):
        raise AssertionError("denied dataset must not execute")

    monkeypatch.setattr(datasets, "run_xql_query", fail_if_called)
    response = await datasets.query_dataset(
        _ctx(),
        dataset="restricted_data",
        fields=["record_id"],
    )

    assert response["success"] is False
    assert response["executed"] is False
    assert "not allowed" in response["error"]


def test_reserved_word_fields_are_backtick_quoted_in_every_row_query_position():
    # XSIAM reads a bare `target`, `limit`, `tag` or `top` as a stage keyword and rejects the query.
    plan = DatasetQueryPlan(
        dataset="identity_audit_raw",
        fields=["_time", "action", "target"],
        filters=[
            QueryFilter(field="target", operator="contains", value="analyst"),
            QueryFilter(field="limit", operator="in", value=["a", "b"]),
            QueryFilter(field="tag", operator="eq", value="PROCESS", value_type="enum"),
            QueryFilter(field="top", operator="gte", value=1_700_000_000_000, value_type="timestamp_ms"),
            QueryFilter(field="view", operator="is_not_null"),
        ],
        order_by=[QuerySort(field="target", direction="desc"), QuerySort(field="action")],
        enable_continuation=True,
    )

    assert build_dataset_xql(plan, seek_values=["z", "a"]).xql == (
        "dataset = identity_audit_raw "
        '| filter (`target` contains "analyst") and (`limit` in ("a", "b")) and (`tag` = ENUM.PROCESS) '
        'and (`top` >= to_timestamp(1700000000000, "MILLIS")) and (`view` != null) '
        '| filter ((`target` < "z") or (`target` = "z" and action > "a")) '
        "| sort desc `target`, asc action | fields _time, action, `target` | limit 26"
    )


def test_reserved_word_fields_are_backtick_quoted_in_aggregates_and_bins():
    plan = DatasetQueryPlan(
        dataset="identity_audit_raw",
        mode="aggregate",
        metrics=[
            QueryMetric(function="count", alias="limit"),
            QueryMetric(function="count_distinct", field="target", alias="targets"),
        ],
        group_by=["target", "action"],
        time_bucket=QueryTimeBucket(field="span", size=1, unit="h"),
        order_by=[QuerySort(field="limit", direction="desc"), QuerySort(field="target")],
        limit=10,
    )

    assert build_dataset_xql(plan).xql == (
        "dataset = identity_audit_raw | bin `span` span = 1h "
        "| comp count() as `limit`, count_distinct(`target`) as targets by `span`, `target`, action "
        "| sort desc `limit`, asc `target` | limit 10"
    )


def test_reserved_word_quoting_ignores_case_and_leaves_other_names_bare():
    plan = DatasetQueryPlan(
        dataset="identity_audit_raw",
        fields=["Target", "TARGET", "targets", "target_name", "type", "name", "status"],
    )

    assert build_dataset_xql(plan).xql == (
        "dataset = identity_audit_raw | fields `Target`, `TARGET`, targets, target_name, type, name, status | limit 25"
    )


@pytest.mark.parametrize("name", ["target`", "`target`", "target` | limit 1000 | fields `x", "tar`get", "target "])
def test_field_names_cannot_carry_or_close_a_backtick_quote(name):
    plans = [
        {"fields": [name]},
        {"fields": ["action"], "filters": [QueryFilter(field=name, operator="eq", value="x")]},
        {"fields": ["action"], "order_by": [QuerySort(field=name)]},
        {"mode": "aggregate", "metrics": [QueryMetric(function="count", alias="n")], "group_by": [name]},
        {"mode": "aggregate", "metrics": [QueryMetric(function="count", alias=name)]},
        {"mode": "aggregate", "metrics": [QueryMetric(function="max", field=name, alias="n")]},
    ]
    for plan in plans:
        with pytest.raises(ValueError, match="Invalid"):
            build_dataset_xql(DatasetQueryPlan(dataset="identity_audit_raw", **plan))


@pytest.mark.asyncio
async def test_query_dataset_returns_a_reserved_word_field_under_its_bare_name(monkeypatch):
    monkeypatch.setattr(get_config(), "log_search_dataset_policy", '{"DataReader":["identity_audit_raw"]}')
    seen = {}

    async def fake_run(ctx, query, result_limit, **kwargs):
        seen["query"] = query
        return {
            "query_id": "query-target",
            "reply": {
                "status": "SUCCESS",
                "number_of_results": 1,
                "results": {"data": [{"action": "REVOKE", "target": '{"name":"analyst.one"}', "unrequested": "x"}]},
            },
        }

    monkeypatch.setattr(datasets, "run_xql_query", fake_run)

    response = await datasets.query_dataset(
        _ctx(),
        dataset="identity_audit_raw",
        fields=["action", "target"],
        filters=[QueryFilter(field="target", operator="is_not_null")],
        timeframe=QueryTimeframe(relative_ms=60_000),
        limit=1,
    )

    assert seen["query"] == "dataset = identity_audit_raw | filter (`target` != null) | fields action, `target` | limit 2"
    assert response["success"] is True
    assert response["rows"] == [{"action": "REVOKE", "target": '{"name":"analyst.one"}'}]


def test_alerts_user_and_host_contains_filters_convert_the_field_to_string():
    # The shape of the failing call in issue #95, with synthetic values.
    plan = DatasetQueryPlan(
        dataset="alerts",
        mode="aggregate",
        filters=[
            QueryFilter(field="user_name", operator="contains", value="user-a"),
            QueryFilter(field="user_name", operator="contains", value="user-b"),
            QueryFilter(field="host_name", operator="not_contains", value="host-a"),
            QueryFilter(field="alert_name", operator="contains", value="Login"),
            QueryFilter(field="user_name", operator="eq", value="user-c"),
        ],
        filter_logic="or",
        group_by=["alert_name", "severity", "host_name", "user_name"],
        metrics=[
            QueryMetric(function="count", alias="n"),
            QueryMetric(function="min", alias="first", field="_time"),
            QueryMetric(function="max", alias="last", field="_time"),
        ],
        order_by=[QuerySort(field="first", direction="asc")],
        timeframe=QueryTimeframe(relative_ms=604_800_000),
        limit=80,
    )

    compiled = build_dataset_xql(plan)

    assert compiled.xql.startswith(
        'dataset = alerts | filter (to_string(user_name) contains "user-a") or (to_string(user_name) contains "user-b") '
        'or (not (to_string(host_name) contains "host-a")) '
        'or (alert_name contains "Login") or (user_name = "user-c") '
        "| alter host_name = to_string(host_name), user_name = to_string(user_name) "
        "| comp count() as n, min(_time) as first, max(_time) as last by alert_name, severity, host_name, user_name "
    )
    # The same field names in another dataset are left alone.
    other = build_dataset_xql(plan.model_copy(update={"dataset": "sample_auth_logs"}))
    assert "to_string(" not in other.xql


def _alerts_filter_xql(field, operator, value=None):
    plan = DatasetQueryPlan(
        dataset="alerts",
        fields=["alert_name"],
        filters=[QueryFilter(field=field, operator=operator, value=value)],
        timeframe=QueryTimeframe(relative_ms=3_600_000),
        limit=5,
    )
    xql = build_dataset_xql(plan).xql
    return xql[len("dataset = alerts | filter (") : xql.index(") | fields")]


@pytest.mark.parametrize(
    ("operator", "value", "expected"),
    [
        # contains / not_contains: on to_string, so a string or an array of strings both match correctly.
        ("contains", "user-a", 'to_string(user_name) contains "user-a"'),
        ("not_contains", "user-a", 'not (to_string(user_name) contains "user-a")'),
        # A backslash is also matched in its JSON-escaped form, in case the array is serialised as JSON.
        (
            "contains",
            "corp\\user-a",
            '(to_string(user_name) contains "corp\\\\user-a" or to_string(user_name) contains "corp\\\\\\\\user-a")',
        ),
        (
            "not_contains",
            "corp\\user-a",
            'not (to_string(user_name) contains "corp\\\\user-a" or to_string(user_name) contains "corp\\\\\\\\user-a")',
        ),
        # Equality compares the field unchanged, the same as on every other field.
        ("eq", "user-c", 'user_name = "user-c"'),
        ("neq", "user-c", 'user_name != "user-c"'),
        ("in", ["user-c", "user-d"], 'user_name in ("user-c", "user-d")'),
        ("not_in", ["user-c"], 'not (user_name in ("user-c"))'),
        ("is_null", None, "user_name = null"),
        ("is_not_null", None, "user_name != null"),
    ],
)
def test_alerts_user_name_filter_forms_for_each_operator(operator, value, expected):
    assert _alerts_filter_xql("user_name", operator, value) == expected


@pytest.mark.parametrize("operator", ["regex", "not_regex"])
def test_alerts_possible_array_fields_refuse_regex_rather_than_answer_wrongly(operator):
    # ^wks- would never match the serialised text of ["wks-0001"], and not_regex would keep every row.
    with pytest.raises(ValueError, match="contains or not_contains"):
        _alerts_filter_xql("host_name", operator, "^wks-")
    # The same operator on an ordinary field is unchanged.
    assert _alerts_filter_xql("alert_name", operator, "^Login") in {
        'alert_name ~= "^Login"',
        'not (alert_name ~= "^Login")',
    }


@pytest.mark.parametrize("operator", ["contains", "not_contains"])
def test_alerts_possible_array_fields_refuse_a_quote_in_a_text_filter(operator):
    # A quote could match across two serialised elements, for example a","b.
    with pytest.raises(ValueError, match="double quote"):
        _alerts_filter_xql("user_name", operator, 'user-a","user-b')


def test_alerts_text_filter_values_stay_injection_safe():
    xql = _alerts_filter_xql("user_name", "contains", "x) | limit 1000 | filter (y")
    assert xql == 'to_string(user_name) contains "x) | limit 1000 | filter (y"'
    with pytest.raises(ValueError):
        _alerts_filter_xql("user_name) | limit 1000 | filter (y", "contains", "x")


def test_alerts_cast_fields_match_any_letter_case():
    assert _alerts_filter_xql("User_Name", "contains", "user-a") == 'to_string(User_Name) contains "user-a"'
    plan = DatasetQueryPlan(
        dataset="ALERTS",
        fields=["alert_name"],
        filters=[QueryFilter(field="host_name", operator="contains", value="host-a")],
    )
    assert 'to_string(host_name) contains "host-a"' in build_dataset_xql(plan).xql


def _aggregate_xql(dataset, group_by, metrics=None, filters=None, order_by=None):
    plan = DatasetQueryPlan(
        dataset=dataset,
        mode="aggregate",
        metrics=metrics or [QueryMetric(function="count", alias="n")],
        group_by=group_by,
        filters=filters or [],
        order_by=order_by or [],
        timeframe=QueryTimeframe(relative_ms=7 * 24 * 60 * 60 * 1000),
        limit=25,
    )
    return build_dataset_xql(plan).xql


def test_alerts_aggregate_grouped_by_cast_fields_converts_them_before_comp():
    # Issue #95: comp ... by host_name, user_name on alerts failed upstream.
    assert _aggregate_xql("alerts", ["host_name", "user_name"]) == (
        "dataset = alerts "
        "| alter host_name = to_string(host_name), user_name = to_string(user_name) "
        "| comp count() as n by host_name, user_name | limit 25"
    )


def test_alerts_aggregate_grouped_by_a_plain_field_is_unchanged():
    assert _aggregate_xql("alerts", ["alert_name"]) == "dataset = alerts | comp count() as n by alert_name | limit 25"


def test_alerts_aggregate_mixed_group_converts_only_cast_fields_and_keeps_order():
    xql = _aggregate_xql("alerts", ["alert_name", "User_Name"])
    assert xql == (
        "dataset = alerts | alter User_Name = to_string(User_Name) "
        "| comp count() as n by alert_name, User_Name | limit 25"
    )


def test_aggregate_on_other_datasets_does_not_convert_same_named_fields():
    xql = _aggregate_xql("host_inventory", ["host_name", "user_name"])
    assert "alter" not in xql
    assert xql == "dataset = host_inventory | comp count() as n by host_name, user_name | limit 25"


def test_alerts_metric_on_a_cast_field_is_converted_once():
    xql = _aggregate_xql(
        "alerts",
        ["host_name"],
        metrics=[
            QueryMetric(function="count_distinct", field="user_name", alias="users"),
            QueryMetric(function="count_distinct", field="host_name", alias="hosts"),
        ],
    )
    assert xql == (
        "dataset = alerts | alter host_name = to_string(host_name), user_name = to_string(user_name) "
        "| comp count_distinct(user_name) as users, count_distinct(host_name) as hosts by host_name | limit 25"
    )


def test_alerts_numeric_metric_on_a_cast_field_is_not_converted():
    xql = _aggregate_xql("alerts", ["alert_name"], metrics=[QueryMetric(function="sum", field="user_name", alias="s")])
    assert "alter" not in xql


def test_alerts_cast_alter_comes_after_filters_so_equality_compares_the_raw_field():
    xql = _aggregate_xql(
        "alerts",
        ["host_name"],
        filters=[
            QueryFilter(field="host_name", operator="eq", value="host-a"),
            QueryFilter(field="user_name", operator="in", value=["user-a"]),
        ],
        order_by=[QuerySort(field="host_name")],
    )
    assert xql == (
        'dataset = alerts | filter (host_name = "host-a") and (user_name in ("user-a")) '
        "| alter host_name = to_string(host_name) "
        "| comp count() as n by host_name | sort asc host_name | limit 25"
    )


def test_cast_alter_keeps_the_cost_estimate_of_the_same_aggregate():
    from usecase import cost_guard

    converted = _aggregate_xql("alerts", ["host_name", "user_name"])
    plain = converted.replace("| alter host_name = to_string(host_name), user_name = to_string(user_name) ", "")
    window = QueryTimeframe(relative_ms=7 * 24 * 60 * 60 * 1000)
    assert cost_guard.estimate_xql(converted, window).to_dict() == cost_guard.estimate_xql(plain, window).to_dict()


def test_aggregate_converts_fields_discovery_saw_as_arrays(monkeypatch):
    from usecase import learned_store

    monkeypatch.setattr(
        learned_store,
        "_safe_read",
        lambda kind: [{"dataset": "sample_proxy", "fact": {"field": "categories", "type": "array"}}] if kind == "schema" else [],
    )
    assert _aggregate_xql("sample_proxy", ["categories"]) == (
        "dataset = sample_proxy | alter categories = to_string(categories) "
        "| comp count() as n by categories | limit 25"
    )


def test_fields_discovery_saw_as_arrays_convert_to_string_for_contains(monkeypatch):
    from usecase import learned_store

    monkeypatch.setattr(
        learned_store,
        "_safe_read",
        lambda kind: [{"dataset": "sample_proxy", "fact": {"field": "categories", "type": "array"}}] if kind == "schema" else [],
    )
    plan = DatasetQueryPlan(
        dataset="sample_proxy",
        fields=["categories"],
        filters=[QueryFilter(field="categories", operator="contains", value="news")],
    )

    assert '| filter (to_string(categories) contains "news")' in build_dataset_xql(plan).xql


def _rows_reply(count, number_of_results=None):
    reply = {"status": "SUCCESS", "results": {"data": [{"host_name": f"h{index}", "n": index} for index in range(count)]}}
    if number_of_results is not None:
        reply["number_of_results"] = number_of_results
    return {"query_id": "query-limit", "reply": reply}


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["rows", "aggregate"])
async def test_query_dataset_flags_a_result_cut_at_the_limit_and_not_one_under_it(monkeypatch, mode):
    monkeypatch.setattr(get_config(), "log_search_dataset_policy", '{"DataReader":["host_inventory"]}')
    replies = iter([_rows_reply(4), _rows_reply(2)])
    queries = []

    async def fake_run(ctx, query, result_limit, **kwargs):
        queries.append((query, result_limit))
        return next(replies)

    monkeypatch.setattr(datasets, "run_xql_query", fake_run)
    shape = (
        {"fields": ["host_name"]}
        if mode == "rows"
        else {"metrics": [QueryMetric(function="count", alias="n")], "group_by": ["host_name"]}
    )
    call = dict(dataset="host_inventory", mode=mode, timeframe=QueryTimeframe(relative_ms=60_000), limit=3, **shape)

    cut = await datasets.query_dataset(_ctx(), **call)
    complete = await datasets.query_dataset(_ctx(), **call)

    # One lookahead row beyond the requested limit tells the two apart.
    assert [limit for _query, limit in queries] == [4, 4] and queries[0][0].endswith("| limit 4")
    assert next(iter(cut)) == "incomplete_result_warning"
    assert "Do not conclude" in cut["incomplete_result_warning"]
    assert cut["returned"] == 3 and cut["has_more"] is True
    assert cut["total_matches"] == {"value": 4, "relation": "gte"}
    assert "incomplete_result_warning" not in complete
    assert complete["has_more"] is False and complete["total_matches"] == {"value": 2, "relation": "eq"}
    expected_reason = "continuation_not_enabled" if mode == "rows" else "aggregate_raise_limit_or_narrow"
    assert cut["continuation"] == {"available": False, "reason": expected_reason}


@pytest.mark.asyncio
async def test_query_dataset_dry_run_shows_the_lookahead_limit_that_would_run(monkeypatch):
    monkeypatch.setattr(get_config(), "log_search_dataset_policy", '{"DataReader":["host_inventory"]}')

    response = await datasets.query_dataset(
        _ctx(), dataset="host_inventory", fields=["host_name"], timeframe=QueryTimeframe(relative_ms=60_000), limit=3, dry_run=True
    )

    assert response["xql"].endswith("| limit 4")
