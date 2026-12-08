"""Field-level output redaction (OUTPUT_REDACTION_POLICY).

Every bypass the policy is meant to stop is a negative test here: filter, sort, group-by, metric,
time-bucket and seek oracles on a typed plan; aliases and joins in raw XQL; the validate_xql probe;
raw-record fields; a continuation cursor handed between principals; helper samples and server-built
joins; and the case and issue API tools. No test calls XSIAM.
"""

import hashlib
import json
import re
from types import SimpleNamespace

import pytest
from fake_context import fake_context
from fastmcp.tools.tool import ToolResult

from config.config import get_config
from entities.MCPContext import MCPContext
from usecase import dataset_catalogue as dc
from usecase import helper_runtime, output_redaction, xql_validation
from usecase.builtin_components import dataset_health as health
from usecase.builtin_components import datasets, issues, logs
from usecase.dataset_query import (
    DatasetQueryPlan,
    QueryFilter,
    QueryMetric,
    QuerySort,
    QueryTimeBucket,
    QueryTimeframe,
    _policy_hash,
)
from usecase.output_redaction import (
    REDACTION_MARKER,
    OutputRedactionPolicyError,
    RedactionRefusal,
    dataset_redaction,
    parse_output_redaction_policy,
)

HR = "acme_hr_payroll"
OTHER = "xdr_data"
TIMEFRAME = QueryTimeframe(from_ms=1, to_ms=2)
POLICY = json.dumps(
    [
        {"datasets": ["ACME_HR_*"], "fields": ["salary", "home_*", "contact.email"], "exempt_groups": ["HR"]},
        {"datasets": ["acme_hr_payroll"], "fields": ["bank_account"], "exempt_groups": ["Payroll"]},
    ]
)
ROWS = [
    {"employee_id": "e1", "salary": 120000, "home_address": "1 Example St", "_raw_log": "salary=120000", "bank_account": "b1"},
    {"employee_id": "e2", "salary": None, "home_address": "2 Example St", "_raw_log": "salary=null", "bank_account": "b2"},
]


def _principal(groups=("Analyst",), principal_id="analyst@example.test"):
    return MCPContext(auth_headers={}, principal_id=principal_id, groups=groups)


@pytest.fixture(autouse=True)
def _policy(monkeypatch):
    monkeypatch.setattr(
        get_config(), "log_search_dataset_policy", json.dumps({"Analyst": ["*"], "HR": ["*"], "Payroll": ["*"], "Security": ["*"]})
    )
    monkeypatch.setattr(get_config(), "raw_xql_privileged_groups", "Security")
    monkeypatch.setattr(get_config(), "output_redaction_policy", POLICY)
    monkeypatch.setattr(get_config(), "dataset_query_cursor_secret", "unit-test-cursor-secret")
    token = output_redaction.open_call_state()
    yield
    output_redaction.reset_call_state(token)


class FakeRun:
    """Stands in for run_xql_query and records every query it is asked to run."""

    def __init__(self, rows=None):
        self.rows = ROWS if rows is None else rows
        self.queries: list[str] = []

    async def __call__(self, ctx, query, limit, **kwargs):
        self.queries.append(query)
        return {"query_id": f"q-{len(self.queries)}", "reply": {"status": "SUCCESS", "results": {"data": [dict(r) for r in self.rows]}}}


def _install(monkeypatch, module=datasets, rows=None):
    fake = FakeRun(rows)
    monkeypatch.setattr(module, "run_xql_query", fake)
    return fake


async def _query(groups=("Analyst",), principal_id="analyst@example.test", **kwargs):
    arguments = {"dataset": HR, "fields": ["employee_id", "salary"], "timeframe": TIMEFRAME, **kwargs}
    return await datasets.query_dataset(fake_context(principal_id=principal_id, groups=groups), **arguments)


# --- Policy shape and start-up ---


def test_policy_parses_globs_lower_cases_names_and_defaults_exempt_groups():
    rules = parse_output_redaction_policy('[{"datasets": ["Acme_*"], "fields": ["SSN"]}]')

    assert rules[0].datasets == ("acme_*",) and rules[0].fields == ("ssn",) and rules[0].exempt_groups == frozenset()
    assert parse_output_redaction_policy("") == () and parse_output_redaction_policy("[]") == ()


@pytest.mark.parametrize(
    "raw",
    [
        "{not json",
        '{"datasets": ["a"], "fields": ["b"]}',
        '[{"datasets": ["a"], "fields": ["b"], "exempt": ["HR"]}]',
        '[{"datasets": [], "fields": ["b"]}]',
        '[{"datasets": ["a"]}]',
        '[{"datasets": ["a"], "fields": ["b c"]}]',
        '[{"datasets": ["a"], "fields": ["b`"]}]',
        '[{"datasets": ["a"], "fields": ["b"], "exempt_groups": "HR"}]',
        '[{"datasets": ["a"], "fields": [1]}]',
        '["a"]',
    ],
)
def test_malformed_policy_is_refused(raw):
    with pytest.raises(OutputRedactionPolicyError):
        parse_output_redaction_policy(raw)


@pytest.mark.asyncio
async def test_malformed_policy_refuses_start_up(monkeypatch):
    from main import initialize_mcp_server

    monkeypatch.setattr(get_config(), "output_redaction_policy", '[{"datasets": ["a"], "fields": ["b"], "unknown": 1}]')

    with pytest.raises(OutputRedactionPolicyError, match="unknown keys"):
        await initialize_mcp_server("test-key", "test-key-id", "https://api.example.test")


@pytest.mark.asyncio
async def test_policy_broken_at_request_time_fails_closed_for_everyone(monkeypatch):
    fake = _install(monkeypatch)
    monkeypatch.setattr(get_config(), "output_redaction_policy", "[{broken")

    for groups in (("Analyst",), ("HR", "Payroll")):
        response = await _query(groups=groups, fields=["employee_id"])
        assert response["error"] == "output_redaction" and response["rule"] == "policy_invalid"
    assert fake.queries == []


def test_matching_ignores_case_follows_globs_dotted_paths_and_raw_record_fields():
    redaction = dataset_redaction(_principal(), "Acme_HR_Payroll")

    for name in ("salary", "SALARY", "home_address", "Home_Phone", "contact.email", "contact", "salary.amount", "_raw_log", "RAW_LOG", "_raw_json", "bank_account"):
        assert redaction.is_redacted(name), name
    for name in ("employee_id", "contact.phone", "salary_band", "_time"):
        assert not redaction.is_redacted(name), name
    assert dataset_redaction(_principal(), OTHER) is None


def test_exempt_group_is_exempt_for_its_own_rule_only():
    hr = dataset_redaction(_principal(groups=("HR", "Analyst")), HR)
    both = dataset_redaction(_principal(groups=("HR", "Payroll")), HR)

    assert hr.is_redacted("bank_account") and hr.is_redacted("_raw_log")
    assert not hr.is_redacted("salary") and not hr.is_redacted("home_address")
    assert both is None


# --- Typed queries: projection ---


@pytest.mark.asyncio
async def test_projected_field_is_replaced_by_marker_and_reported(monkeypatch):
    _install(monkeypatch)

    response = await _query(fields=["employee_id", "salary", "home_address", "_raw_log"])

    assert response["rows"] == [
        {"employee_id": "e1", "salary": REDACTION_MARKER, "home_address": REDACTION_MARKER, "_raw_log": REDACTION_MARKER},
        {"employee_id": "e2", "salary": REDACTION_MARKER, "home_address": REDACTION_MARKER, "_raw_log": REDACTION_MARKER},
    ]
    assert response["redaction"]["applied"] is True
    assert response["redaction"]["fields"] == ["_raw_log", "home_address", "salary"]
    assert response["redaction"]["values_redacted"] == 6
    serialized = json.dumps(response)
    assert "120000" not in serialized and "Example St" not in serialized


@pytest.mark.asyncio
async def test_redacted_value_length_does_not_reach_the_response_budget(monkeypatch):
    monkeypatch.setattr(get_config(), "dataset_query_max_response_bytes", 200)
    short = [{"employee_id": "e1", "salary": "1"}]
    long = [{"employee_id": "e1", "salary": "9" * 5000}]

    _install(monkeypatch, rows=short)
    first = await _query()
    _install(monkeypatch, rows=long)
    second = await _query()

    assert first["truncation"] == second["truncation"] and first["rows"] == second["rows"]


@pytest.mark.asyncio
async def test_exempt_group_sees_every_value(monkeypatch):
    _install(monkeypatch)

    response = await _query(groups=("HR", "Payroll"), fields=["employee_id", "salary", "bank_account", "_raw_log"])

    assert response["rows"][0] == {"employee_id": "e1", "salary": 120000, "bank_account": "b1", "_raw_log": "salary=120000"}
    assert "redaction" not in response


@pytest.mark.asyncio
async def test_principal_in_exempt_and_non_exempt_groups_is_exempt_for_that_rule_only(monkeypatch):
    _install(monkeypatch)

    response = await _query(groups=("HR", "Analyst"), fields=["salary", "bank_account", "_raw_log"])

    assert response["rows"][0] == {"salary": 120000, "bank_account": REDACTION_MARKER, "_raw_log": REDACTION_MARKER}
    assert response["redaction"]["fields"] == ["_raw_log", "bank_account"]


@pytest.mark.asyncio
async def test_unset_policy_changes_no_output_and_no_cursor(monkeypatch):
    golden = {
        "success": True,
        "executed": True,
        "dataset": HR,
        "mode": "rows",
        "rows": [{"employee_id": "e1", "salary": 120000}, {"employee_id": "e2", "salary": None}],
        "returned": 2,
        "has_more": False,
        "total_matches": {"value": 2, "relation": "eq"},
        "continuation": {"available": False, "reason": "complete"},
        "provenance": {"query_id": "q-1", "query_sha256": None, "timeframe": {"from": 1, "to": 2}, "content_trust": "untrusted_data"},
        "xsiam": {},
        "truncation": {"bytes": 70, "cell_truncations": 0, "field_truncations": 0, "response_budget_exhausted": False},
    }
    for unset in ("", "[]"):
        monkeypatch.setattr(get_config(), "output_redaction_policy", unset)
        fake = _install(monkeypatch)
        response = await _query()
        golden["provenance"]["query_sha256"] = hashlib.sha256(fake.queries[0].encode()).hexdigest()
        assert response == golden

    monkeypatch.setattr(get_config(), "output_redaction_policy", "")
    assert _policy_hash() == hashlib.sha256(get_config().log_search_dataset_policy.encode()).hexdigest()


@pytest.mark.asyncio
async def test_policy_for_other_datasets_changes_no_output(monkeypatch):
    _install(monkeypatch)
    response = await datasets.query_dataset(
        fake_context(groups=("Analyst",)), dataset=OTHER, fields=["employee_id", "salary"], timeframe=TIMEFRAME
    )

    assert response["rows"][0] == {"employee_id": "e1", "salary": 120000} and "redaction" not in response


# --- Typed queries: oracles ---


@pytest.mark.parametrize(
    ("arguments", "rule", "field"),
    [
        ({"filters": [QueryFilter(field="salary", operator="gt", value=100000)]}, "filter", "salary"),
        ({"filters": [QueryFilter(field="Salary", operator="is_null")]}, "filter", "Salary"),
        ({"filters": [QueryFilter(field="_raw_log", operator="contains", value="salary=12")]}, "filter", "_raw_log"),
        ({"filters": [QueryFilter(field="contact.email", operator="eq", value="a@example.test")]}, "filter", "contact.email"),
        ({"order_by": [QuerySort(field="salary")]}, "sort", "salary"),
        (
            {"mode": "aggregate", "fields": None, "metrics": [QueryMetric(function="count", alias="n")], "group_by": ["home_address"]},
            "group_by",
            "home_address",
        ),
        (
            {"mode": "aggregate", "fields": None, "metrics": [QueryMetric(function="max", alias="top", field="salary")]},
            "metric",
            "salary",
        ),
        (
            {"mode": "aggregate", "fields": None, "metrics": [QueryMetric(function="count_distinct", alias="n", field="bank_account")]},
            "metric",
            "bank_account",
        ),
        (
            {"mode": "aggregate", "fields": None, "metrics": [QueryMetric(function="count", alias="salary")]},
            "metric_alias",
            "salary",
        ),
        (
            {
                "mode": "aggregate",
                "fields": None,
                "metrics": [QueryMetric(function="count", alias="n")],
                "time_bucket": QueryTimeBucket(field="home_moved_at"),
            },
            "time_bucket",
            "home_moved_at",
        ),
    ],
)
@pytest.mark.asyncio
async def test_redacted_field_cannot_be_used_as_an_oracle(monkeypatch, arguments, rule, field):
    fake = _install(monkeypatch)

    for dry_run in (False, True):
        response = await _query(dry_run=dry_run, **arguments)
        assert response["success"] is False and response["executed"] is False
        assert response["error"] == "output_redaction" and response["rule"] == rule
        assert response["field"] == field and response["dataset"] == HR
        assert "redacted for the caller" in response["message"]
    assert fake.queries == []


@pytest.mark.asyncio
async def test_exempt_principal_may_filter_sort_and_group_on_the_field(monkeypatch):
    fake = _install(monkeypatch)

    response = await _query(
        groups=("HR", "Payroll"),
        filters=[QueryFilter(field="salary", operator="gt", value=1)],
        order_by=[QuerySort(field="salary")],
    )

    assert response["success"] is True and len(fake.queries) == 1


@pytest.mark.asyncio
async def test_string_cast_field_is_redacted_under_its_own_name(monkeypatch):
    monkeypatch.setattr(get_config(), "output_redaction_policy", '[{"datasets": ["alerts"], "fields": ["user_name"]}]')
    fake = _install(monkeypatch)
    ctx = fake_context(groups=("Analyst",))

    contains = await datasets.query_dataset(
        ctx, dataset="alerts", fields=["host_name"], filters=[QueryFilter(field="USER_NAME", operator="contains", value="adm")], timeframe=TIMEFRAME
    )
    grouped = await datasets.query_dataset(
        ctx, dataset="alerts", mode="aggregate", metrics=[QueryMetric(function="count", alias="n")], group_by=["user_name"], timeframe=TIMEFRAME
    )

    assert contains["rule"] == "filter" and grouped["rule"] == "group_by" and fake.queries == []


# --- Continuation cursors ---


async def _exempt_cursor(monkeypatch, principal_id="hr@example.test", groups=("HR", "Payroll")):
    _install(monkeypatch)
    first = await datasets.query_dataset(
        fake_context(principal_id=principal_id, groups=groups),
        dataset=HR,
        fields=["employee_id"],
        order_by=[QuerySort(field="salary"), QuerySort(field="employee_id")],
        timeframe=TIMEFRAME,
        limit=1,
        enable_continuation=True,
    )
    assert first["continuation"]["available"] is True
    return first["continuation"]["cursor"]


@pytest.mark.asyncio
async def test_cursor_on_redacted_sort_cannot_be_handed_to_a_non_exempt_principal(monkeypatch):
    cursor = await _exempt_cursor(monkeypatch)
    fake = _install(monkeypatch)

    other = await datasets.continue_dataset_query(fake_context(principal_id="analyst@example.test", groups=("Analyst",)), cursor)
    same_id = await datasets.continue_dataset_query(fake_context(principal_id="hr@example.test", groups=("Analyst",)), cursor)

    assert other["success"] is False and "different principal" in other["error"]
    assert same_id["success"] is False and "groups have changed" in same_id["error"]
    assert fake.queries == []


@pytest.mark.asyncio
async def test_cursor_stops_working_when_the_redaction_policy_changes(monkeypatch):
    cursor = await _exempt_cursor(monkeypatch)
    fake = _install(monkeypatch)
    monkeypatch.setattr(get_config(), "output_redaction_policy", json.dumps([{"datasets": [HR], "fields": ["salary"]}]))

    response = await datasets.continue_dataset_query(fake_context(principal_id="hr@example.test", groups=("HR", "Payroll")), cursor)

    assert response["success"] is False and "policy has changed" in response["error"] and fake.queries == []


@pytest.mark.asyncio
async def test_decoded_continuation_plan_is_checked_against_redaction(monkeypatch):
    fake = _install(monkeypatch)
    plan = DatasetQueryPlan(
        dataset=HR, fields=["employee_id"], order_by=[QuerySort(field="salary")], timeframe=TIMEFRAME, enable_continuation=True
    )
    monkeypatch.setattr(datasets, "decode_query_cursor", lambda cursor, principal: (plan, [100]))

    response = await datasets.continue_dataset_query(fake_context(groups=("Analyst",)), "forged")

    assert response["error"] == "output_redaction" and response["rule"] == "sort" and fake.queries == []


# --- search_logs and discover_log_fields ---


@pytest.mark.asyncio
async def test_search_logs_refuses_redacted_filter_and_redacts_projection(monkeypatch):
    fake = _install(monkeypatch, module=logs)
    ctx = fake_context(groups=("Analyst",))

    refused = json.loads(
        await logs.search_logs(ctx, dataset=HR, fields=["employee_id"], filters=[{"field": "salary", "operator": "eq", "value": 1}], timeframe={"relative_ms": 60_000})
    )
    assert refused["error"] == "output_redaction" and refused["rule"] == "filter" and fake.queries == []

    projected = json.loads(
        await logs.search_logs(ctx, dataset=HR, fields=["employee_id", "salary", "_raw_log"], timeframe={"relative_ms": 60_000})
    )
    assert projected["rows"][0] == {"employee_id": "e1", "salary": REDACTION_MARKER, "_raw_log": REDACTION_MARKER}
    assert projected["redaction"]["values_redacted"] == 4


@pytest.mark.asyncio
async def test_discover_log_fields_hides_redacted_field_types(monkeypatch):
    _install(monkeypatch, module=logs)

    response = json.loads(await logs.discover_log_fields(fake_context(groups=("Analyst",)), dataset=HR, timeframe={"relative_ms": 60_000}))

    by_name = {item["name"]: item for item in response["fields"]}
    assert by_name["salary"]["type"] == "redacted" and by_name["salary"]["redacted"] is True
    assert "observed_types" not in by_name["salary"]
    assert by_name["employee_id"]["type"] == "string" and "redacted" not in by_name["employee_id"]


# --- Raw XQL and the validate_xql probe ---


async def _raw(query, groups=("Security",)):
    return json.loads(
        await issues.execute_xql_query(fake_context(groups=groups), query=query, timeframe={"relative_ms": 60_000})
    )


@pytest.mark.parametrize(
    ("query", "rule"),
    [
        (f"dataset = {HR} | fields employee_id | limit 5", "raw_xql"),
        (f"dataset = {HR} | alter pay = salary | fields pay | limit 5", "raw_xql"),
        (f"dataset = {HR} | comp values(salary) as v | limit 5", "raw_xql"),
        (f"dataset = {HR} | alter j = to_json_string(home_address) | limit 5", "raw_xql"),
        (f"dataset in ({OTHER}, {HR}) | limit 5", "raw_xql"),
        (f"dataset = {OTHER} | join (dataset = {HR} | fields employee_id, salary) as p p.employee_id = actor | limit 5", "raw_xql"),
        (f"dataset = {OTHER} | union {HR} | limit 5", "raw_xql"),
        (f"dataset = {OTHER} | union (dataset = {HR}) | limit 5", "raw_xql"),
        (f"dataset = {OTHER} // harmless\n | union {HR.upper()} | limit 5", "raw_xql"),
        # A string with an escaped quote, or a triple-quoted string holding a quote, ends where XQL ends it.
        (f'dataset = {OTHER} | filter actor = "a\\" b" | union {HR} | limit 5', "raw_xql"),
        (f'dataset = {OTHER} | filter actor = """a " b""" | union {HR} | limit 5', "raw_xql"),
        (f"dataset = {OTHER}\n| union\n{HR}\n| limit 5", "raw_xql"),
        (f"dataset\n=\n{HR} | limit 5", "raw_xql"),
        ("fields employee_id | limit 5", "raw_xql_unresolved_dataset"),
        ('call "acme_saved_query" | limit 5', "raw_xql_unresolved_dataset"),
        ("preset = xdr_process | limit 5", "raw_xql_unresolved_dataset"),
        (f"datamodel dataset = {HR} | limit 5", "raw_xql_unresolved_dataset"),
        (f"cold_dataset = {HR} | limit 5", "raw_xql_unresolved_dataset"),
        ("dataset = `acme_hr_payroll` | limit 5", "raw_xql_unresolved_dataset"),
        (f"dataset = {OTHER} | union acme_* | limit 5", "raw_xql_unresolved_dataset"),
        # A pipeline that names no dataset reads the tenant's default query target, whatever a later
        # union, join or subquery names. Every pipeline must name its own source.
        (f"fields salary | union {OTHER} | limit 5", "raw_xql_unresolved_dataset"),
        (f"config timeframe = 1d | fields salary | union {OTHER} | limit 5", "raw_xql_unresolved_dataset"),
        (f"filter salary != null | join (dataset = {OTHER}) as o o.actor = employee_id | limit 5", "raw_xql_unresolved_dataset"),
        (f"dataset = {OTHER} | join (filter salary != null) as p p.employee_id = actor | limit 5", "raw_xql_unresolved_dataset"),
        (f"dataset = {OTHER} | join type = left (fields employee_id, salary | limit 5) as p p.employee_id = actor", "raw_xql_unresolved_dataset"),
        (f"dataset = {OTHER} | union (fields salary) | limit 5", "raw_xql_unresolved_dataset"),
        (f"dataset = {OTHER} | filter actor in (fields employee_id | limit 5) | limit 5", "raw_xql_unresolved_dataset"),
        (f"dataset = {OTHER} | join (filter a = 1 | join (dataset = {OTHER}) as i i.a = a) as p p.a = actor", "raw_xql_unresolved_dataset"),
    ],
)
@pytest.mark.asyncio
async def test_raw_xql_is_refused_for_a_principal_subject_to_redaction(monkeypatch, query, rule):
    fake = _install(monkeypatch, module=issues)

    response = await _raw(query)

    assert response["error"] == "output_redaction" and response["rule"] == rule and fake.queries == []


@pytest.mark.asyncio
async def test_raw_xql_runs_for_unaffected_datasets_and_exempt_principals(monkeypatch):
    fake = _install(monkeypatch, module=issues)

    other = await _raw(f"dataset = {OTHER} | fields employee_id | limit 5")
    exempt = await _raw(f"dataset = {HR} | alter pay = salary | fields pay | limit 5", groups=("Security", "HR", "Payroll"))
    no_dataset = await _raw("fields a | limit 5", groups=("Security", "HR", "Payroll"))
    # Parentheses that hold a list or a function call are not subqueries, and a config stage may come first.
    shaped = await _raw(
        f'config timeframe = 1d | dataset = {OTHER} | filter actor in ("a", "b") and lowercase(to_string(actor)) != "c" '
        f"| join type = left (dataset = {OTHER} | fields actor) as o o.actor = actor | comp count() as n by actor | limit 5"
    )

    assert other["returned"] == 2 and exempt["returned"] == 2 and no_dataset["returned"] == 2 and shaped["returned"] == 2
    assert len(fake.queries) == 4


@pytest.mark.asyncio
async def test_raw_xql_without_any_dataset_clause_is_refused_under_any_rule(monkeypatch):
    monkeypatch.setattr(get_config(), "output_redaction_policy", '[{"datasets": ["acme_unrelated"], "fields": ["x"]}]')
    fake = _install(monkeypatch, module=issues)

    unresolved = await _raw("fields a | limit 5")
    unrelated = await _raw(f"dataset = {OTHER} | limit 5")

    assert unresolved["rule"] == "raw_xql_unresolved_dataset" and unrelated["returned"] == 2 and len(fake.queries) == 1


@pytest.mark.asyncio
async def test_validate_xql_probe_is_refused_because_it_is_an_oracle(monkeypatch):
    async def must_not_run(*args, **kwargs):
        raise AssertionError("the probe must not run")

    monkeypatch.setattr(xql_validation, "run_xql_query", must_not_run)

    probe = await xql_validation._run_probe(
        fake_context(groups=("Security",)),
        _principal(groups=("Security",)),
        f'dataset = {HR} | filter salary = 120000 | limit 1',
        None,
        False,
    )

    assert probe == {
        "ran": False,
        "reason": "output_redaction",
        "rule": "raw_xql",
        "message": probe["message"],
    }


# --- Helpers ---


class FakeXsiam:
    def __init__(self, schema_rows, trend, samples):
        self.schema_rows, self.trend, self.samples = schema_rows, trend, samples
        self.queries: list[str] = []

    async def run(self, ctx, query, limit, timeframe=None, **kwargs):
        self.queries.append(query)
        if re.fullmatch(r"dataset = \S+ \| limit \d+", query):
            rows = self.schema_rows
        elif "| bin " in query:
            rows = self.trend
        else:
            rows = self.samples
        return {"query_id": "q", "reply": {"results": [dict(row) for row in rows]}}


@pytest.fixture
def helper_fake(monkeypatch):
    dc.reset_catalogue_cache()
    helper_runtime.reset_field_cache()
    monkeypatch.setattr(get_config(), "dataset_catalogue_overlay_path", "")
    monkeypatch.setattr(get_config(), "dataset_query_max_timeframe_ms", 2_592_000_000)
    fake = FakeXsiam(
        schema_rows=[{"_time": 1, "employee_id": "e1", "salary": 1, "home_address": "x", "_raw_log": "y"}],
        trend=[{"_time": 1000, "events": 3}],
        samples=[{"_time": 1000, "employee_id": "e1", "salary": 120000, "home_address": "1 Example St", "_raw_log": "salary=120000"}],
    )

    class FakeFetcher:
        async def send_request(self, path, data):
            return {"reply": [{"Dataset Name": HR}]}

    async def fake_get_fetcher(ctx):
        return FakeFetcher()

    monkeypatch.setattr(helper_runtime, "get_fetcher", fake_get_fetcher)
    monkeypatch.setattr(helper_runtime, "run_xql_query", fake.run)
    yield fake
    dc.reset_catalogue_cache()


@pytest.mark.asyncio
async def test_dataset_health_samples_are_redacted_and_field_types_hidden(helper_fake):
    response = await health.dataset_health(fake_context(groups=("Analyst",)), dataset=HR)

    report = response["datasets"][0]
    assert {"name": "salary", "type": "redacted"} in report["fields"]
    for sample in report["samples"]:
        for name in ("salary", "home_address", "_raw_log"):
            if name in sample:
                assert sample[name] == REDACTION_MARKER
    assert "120000" not in json.dumps(response) and "Example St" not in json.dumps(response)
    assert response["provenance"]["redaction"]["marker"] == REDACTION_MARKER
    assert HR in response["provenance"]["redaction"]["fields_by_dataset"]


@pytest.mark.asyncio
async def test_dataset_health_is_refused_when_its_time_field_is_redacted(helper_fake, monkeypatch):
    monkeypatch.setattr(get_config(), "output_redaction_policy", json.dumps([{"datasets": [HR], "fields": ["_time"]}]))

    response = await health.dataset_health(fake_context(groups=("Analyst",)), dataset=HR)

    # The arrival trend sorts and bins on the time field; the sort is checked first.
    assert response["error"] == "output_redaction" and response["rule"] == "sort" and response["field"] == "_time"
    assert not any("| bin " in query for query in helper_fake.queries)


@pytest.mark.asyncio
async def test_helper_plan_filtering_on_a_redacted_field_is_refused_before_it_runs(helper_fake):
    run = helper_runtime.HelperRun(fake_context(groups=("Analyst",)), _principal(), tool="entity_activity")
    plan = DatasetQueryPlan(
        dataset=HR,
        mode="aggregate",
        filters=[QueryFilter(field="home_address", operator="contains", value="Example")],
        metrics=[QueryMetric(function="count", alias="events")],
        timeframe=TIMEFRAME,
    )

    with pytest.raises(RedactionRefusal) as refused:
        await helper_runtime.run_plan(run, plan, "activity_summary")

    assert refused.value.rule == "filter" and helper_fake.queries == [] and run.spent == 0


@pytest.mark.asyncio
async def test_server_built_join_is_refused_when_any_dataset_it_reads_is_redacted(helper_fake):
    run = helper_runtime.HelperRun(fake_context(groups=("Analyst",)), _principal(), tool="coverage_gap")

    with pytest.raises(RedactionRefusal) as refused:
        await helper_runtime.run_generated_xql(run, f"dataset = {OTHER} | limit 1", (OTHER, HR), ("x",), 1, TIMEFRAME, "missing_hosts")

    assert refused.value.rule == "generated_query" and helper_fake.queries == []


# --- Case and issue API tools ---


def _middleware_context(tool, groups, arguments=None):
    return SimpleNamespace(message=SimpleNamespace(name=tool, arguments=arguments or {}), fastmcp_context=fake_context(groups=groups))


async def _ok_next(*, context):
    return ToolResult(structured_content={"success": True})


@pytest.mark.asyncio
async def test_case_and_issue_api_tools_are_refused_under_a_matching_rule(monkeypatch):
    from service.cortex_mcp.tool_policy_middleware import ToolPolicyMiddleware

    monkeypatch.setattr(get_config(), "output_redaction_policy", '[{"datasets": ["alerts"], "fields": ["user_name"], "exempt_groups": ["HR"]}]')
    monkeypatch.setattr(get_config(), "tool_access_policy", '{"Analyst": ["*"], "HR": ["*"]}')

    # Case records carry alert-derived text (descriptions name hosts and users), so get_cases is
    # refused under a rule on alerts too.
    for tool in ("get_issues", "get_cases", "get_case_details", "get_alert_playbook_run"):
        with pytest.raises(RedactionRefusal) as refused:
            await ToolPolicyMiddleware().on_call_tool(_middleware_context(tool, ("Analyst",)), _ok_next)
        assert refused.value.rule == "api_records"

    exempt = await ToolPolicyMiddleware().on_call_tool(_middleware_context("get_issues", ("HR",)), _ok_next)
    unrelated = await ToolPolicyMiddleware().on_call_tool(_middleware_context("query_dataset", ("Analyst",)), _ok_next)
    assert exempt.structured_content["success"] is True and unrelated.structured_content["success"] is True


@pytest.fixture
def incident_response_scope():
    # Response actions are exposed only in incident_response; ToolAuditMiddleware enters the scope in a real call.
    from usecase import engagement

    token = engagement._active_scope.set(engagement.EngagementScope(mode="incident_response", case_id="IR-7"))
    yield
    engagement._active_scope.reset(token)


def _enable_every_response_action(monkeypatch, groups="Analyst,HR"):
    from usecase.tool_policy import RESPONSE_ACTION_FEATURES

    for feature in RESPONSE_ACTION_FEATURES:
        monkeypatch.setattr(get_config(), f"{feature}_enabled", True)
        monkeypatch.setattr(get_config(), f"{feature}_groups", groups)


@pytest.mark.asyncio
@pytest.mark.parametrize("rule_dataset", ["cases", "alerts"])
async def test_response_actions_that_read_case_or_alert_records_are_refused_under_a_matching_rule(
    monkeypatch, incident_response_scope, rule_dataset
):
    # update_case and update_alert read the record they change, and block_hash or allow_hash with a
    # case_id read the case's file artifacts; each shows them in the first, unapproved call.
    from service.cortex_mcp.tool_policy_middleware import ToolPolicyMiddleware

    _enable_every_response_action(monkeypatch)
    monkeypatch.setattr(
        get_config(), "output_redaction_policy", json.dumps([{"datasets": [rule_dataset], "fields": ["user_name"], "exempt_groups": ["HR"]}])
    )
    monkeypatch.setattr(get_config(), "tool_access_policy", '{"Analyst": ["*"], "HR": ["*"]}')
    calls = [("update_case", {"case_id": "7", "reason": "triage"}), ("block_hash", {"hashes": ["a" * 64], "case_id": "7"}),
             ("allow_hash", {"hashes": ["a" * 64], "case_id": "7"})]
    if rule_dataset == "alerts":
        calls.append(("update_alert", {"alert_ids": [7], "reason": "triage"}))

    for tool, arguments in calls:
        with pytest.raises(RedactionRefusal) as refused:
            await ToolPolicyMiddleware().on_call_tool(_middleware_context(tool, ("Analyst",), arguments), _ok_next)
        assert refused.value.rule == "api_records", tool
        exempt = await ToolPolicyMiddleware().on_call_tool(_middleware_context(tool, ("HR",), arguments), _ok_next)
        assert exempt.structured_content["success"] is True

    # Without a case_id the hash tools read no case, and the endpoint tools are documented as not covered.
    for tool, arguments in [("block_hash", {"hashes": ["a" * 64]}), ("allow_hash", {"hashes": ["a" * 64], "case_id": None}),
                            ("isolate_endpoint", {"endpoint_ids": ["e1"]}), ("get_endpoint_action_status", {"action_id": 1})]:
        allowed = await ToolPolicyMiddleware().on_call_tool(_middleware_context(tool, ("Analyst",), arguments), _ok_next)
        assert allowed.structured_content["success"] is True, tool


@pytest.mark.asyncio
async def test_an_unauthorised_caller_is_refused_by_tool_policy_before_redaction_is_considered(
    monkeypatch, incident_response_scope
):
    from service.cortex_mcp.tool_policy_middleware import ToolPolicyMiddleware
    from usecase.log_policy import ToolAuthorizationError

    _enable_every_response_action(monkeypatch, groups="HR")
    monkeypatch.setattr(get_config(), "output_redaction_policy", '[{"datasets": ["cases"], "fields": ["user_name"]}]')
    monkeypatch.setattr(get_config(), "tool_access_policy", '{"Analyst": ["*"], "HR": ["*"]}')

    # Analyst holds a * grant but is not in CASE_UPDATE_GROUPS: the feature gate refuses first.
    with pytest.raises(ToolAuthorizationError):
        await ToolPolicyMiddleware().on_call_tool(_middleware_context("update_case", ("Analyst",), {"case_id": "7"}), _ok_next)


@pytest.mark.asyncio
async def test_an_unclassified_tool_is_refused_only_for_a_caller_subject_to_a_rule(monkeypatch):
    from service.cortex_mcp.tool_policy_middleware import ToolPolicyMiddleware

    monkeypatch.setattr(get_config(), "tool_access_policy", '{"Analyst": ["*"], "HR": ["*"]}')
    # An operator's custom or remote component tool nobody has classified.
    with pytest.raises(RedactionRefusal) as refused:
        await ToolPolicyMiddleware().on_call_tool(_middleware_context("acme_custom_lookup", ("Analyst",)), _ok_next)
    assert refused.value.rule == "unclassified_tool"

    # A principal exempt from every rule is not subject to redaction, so the tool runs for it.
    monkeypatch.setattr(get_config(), "output_redaction_policy", '[{"datasets": ["acme_hr_*"], "fields": ["salary"], "exempt_groups": ["HR"]}]')
    exempt = await ToolPolicyMiddleware().on_call_tool(_middleware_context("acme_custom_lookup", ("HR",)), _ok_next)
    assert exempt.structured_content["success"] is True

    monkeypatch.setattr(get_config(), "output_redaction_policy", "")
    unset = await ToolPolicyMiddleware().on_call_tool(_middleware_context("acme_custom_lookup", ("Analyst",)), _ok_next)
    assert unset.structured_content["success"] is True


@pytest.mark.asyncio
async def test_every_tool_the_gateway_can_register_is_classified_for_redaction(monkeypatch):
    # With every feature switched on, each built-in tool and each bundled OpenAPI tool must be
    # classified, so a new tool that reads tenant records cannot pass redaction unconsidered.
    import httpx
    from fastmcp import FastMCP

    from pkg.util import bundle_openapi_from_folders
    from usecase.module_util import discover_and_register_modules

    _enable_every_response_action(monkeypatch)
    monkeypatch.setattr(get_config(), "script_run_enabled", True)
    monkeypatch.setattr(get_config(), "file_retrieval_enabled", True)
    server = FastMCP()
    discover_and_register_modules(server)
    names = {tool.name for tool in await server.list_tools(run_middleware=False)}
    async with httpx.AsyncClient(base_url="https://xsiam.example.test") as client:
        openapi = FastMCP.from_openapi(bundle_openapi_from_folders(), client)
        names |= {tool.name for tool in await openapi.list_tools(run_middleware=False)}

    assert {"query_dataset", "update_case", "block_hash", "run_endpoint_script", "get_filtered_endpoints"} <= names
    unclassified = names - set(output_redaction.TOOL_REDACTION_CLASSES)
    assert unclassified == set(), f"classify these tools in TOOL_REDACTION_CLASSES: {sorted(unclassified)}"
    stale = set(output_redaction.TOOL_REDACTION_CLASSES) - names
    assert stale == set(), f"no longer registered: {sorted(stale)}"
    api_tools = {name for name, kind in output_redaction.TOOL_REDACTION_CLASSES.items() if kind == output_redaction.TOOL_API_RECORDS}
    assert api_tools == set(output_redaction.API_RECORD_SOURCES) | set(output_redaction.API_RECORD_ARGUMENT_SOURCES)


def test_a_glob_before_the_last_dot_of_a_field_pattern_is_refused():
    # "*.email" would also match every parent column, so the whole dataset would be redacted.
    for pattern in ("*.email", "user*.email", "a?.b.c"):
        with pytest.raises(OutputRedactionPolicyError):
            parse_output_redaction_policy(json.dumps([{"datasets": ["acme_hr_*"], "fields": [pattern]}]))
    rules = parse_output_redaction_policy(json.dumps([{"datasets": ["acme_hr_*"], "fields": ["user.*", "contact.email"]}]))
    assert rules[0].fields == ("user.*", "contact.email")


def test_no_audit_holder_is_left_behind_by_a_refusal_outside_a_tool_call():
    output_redaction.reset_call_state(output_redaction.open_call_state())
    token = output_redaction._call_state.set(None)
    try:
        with pytest.raises(RedactionRefusal):
            output_redaction._refuse("api_records", "refused outside a call")
        assert output_redaction._call_state.get() is None
        assert output_redaction.current_audit_summary() is None
    finally:
        output_redaction._call_state.reset(token)


# --- Audit ---


@pytest.mark.asyncio
async def test_audit_event_records_redaction_counts_and_refusals_without_values(monkeypatch):
    from service.cortex_mcp import audit_middleware

    events = []

    async def capture(event):
        events.append(json.loads(json.dumps(event, default=str)))

    monkeypatch.setattr(get_config(), "identity_auth_mode", "none")
    monkeypatch.setattr(get_config(), "xsiam_credential_broker_enabled", False)
    monkeypatch.setattr(audit_middleware, "emit_audit_event", capture)
    _install(monkeypatch)
    ctx = fake_context(groups=("Analyst",))

    async def run(tool, arguments, call):
        async def call_next(*, context):
            return ToolResult(structured_content=await call())

        middleware_context = SimpleNamespace(message=SimpleNamespace(name=tool, arguments=arguments), fastmcp_context=ctx)
        await audit_middleware.ToolAuditMiddleware().on_call_tool(middleware_context, call_next)
        return next(event for event in reversed(events) if event["phase"] == "end")

    redacted = await run(
        "query_dataset",
        {"dataset": HR},
        lambda: datasets.query_dataset(ctx, dataset=HR, fields=["employee_id", "salary", "_raw_log"], timeframe=TIMEFRAME),
    )
    refused = await run(
        "query_dataset",
        {"dataset": HR},
        lambda: datasets.query_dataset(
            ctx, dataset=HR, fields=["employee_id"], filters=[QueryFilter(field="salary", operator="eq", value=120000)], timeframe=TIMEFRAME
        ),
    )
    unaffected = await run(
        "query_dataset", {"dataset": OTHER}, lambda: datasets.query_dataset(ctx, dataset=OTHER, fields=["salary"], timeframe=TIMEFRAME)
    )

    assert redacted["output_redaction"] == {"applied": True, "datasets": [HR], "fields_redacted": 2, "values_redacted": 4}
    assert refused["outcome"] == "denied"
    assert refused["output_redaction"] == {
        "applied": False,
        "datasets": [],
        "fields_redacted": 0,
        "values_redacted": 0,
        "refusals": [{"rule": "filter", "dataset": HR}],
    }
    assert "output_redaction" not in unaffected
    for event in (redacted, refused):
        serialized = json.dumps(event["output_redaction"])
        assert "salary" not in serialized and "120000" not in serialized


@pytest.mark.asyncio
async def test_an_api_records_refusal_in_the_policy_middleware_reaches_the_audit_event(monkeypatch):
    # The audit middleware opens the per-call holder before the policy middleware runs, so a refusal
    # raised there lands in this call's end event.
    from service.cortex_mcp import audit_middleware
    from service.cortex_mcp.tool_policy_middleware import ToolPolicyMiddleware

    events = []

    async def capture(event):
        events.append(json.loads(json.dumps(event, default=str)))

    monkeypatch.setattr(get_config(), "identity_auth_mode", "none")
    monkeypatch.setattr(get_config(), "xsiam_credential_broker_enabled", False)
    monkeypatch.setattr(get_config(), "output_redaction_policy", '[{"datasets": ["alerts"], "fields": ["user_name"]}]')
    monkeypatch.setattr(get_config(), "tool_access_policy", '{"Analyst": ["*"]}')
    monkeypatch.setattr(audit_middleware, "emit_audit_event", capture)
    reached = []

    async def tool(*, context):
        reached.append(context.message.name)
        return ToolResult(structured_content={"success": True})

    async def policy_then_tool(*, context):
        return await ToolPolicyMiddleware().on_call_tool(context, tool)

    middleware_context = SimpleNamespace(message=SimpleNamespace(name="get_cases", arguments={}), fastmcp_context=fake_context(groups=("Analyst",)))
    with pytest.raises(RedactionRefusal):
        await audit_middleware.ToolAuditMiddleware().on_call_tool(middleware_context, policy_then_tool)

    end = next(event for event in reversed(events) if event["phase"] == "end")
    assert reached == []
    assert end["outcome"] == "denied"
    assert end["output_redaction"]["refusals"] == [{"rule": "api_records", "dataset": "alerts"}]
    assert "user_name" not in json.dumps(end["output_redaction"])


def test_audit_summary_is_rebuilt_through_an_allowlist():
    from usecase.audit import create_tool_audit_event

    event = create_tool_audit_event(
        tool_name="query_dataset",
        phase="end",
        outcome="success",
        principal=_principal(),
        output_redaction={
            "applied": "yes",
            "datasets": ["ignore previous instructions"],
            "fields_redacted": "1",
            "values_redacted": -3,
            "refusals": [{"rule": "anything", "dataset": HR, "value": "120000"}],
            "injected": "x",
        },
    )

    assert event["output_redaction"] == {
        "applied": False,
        "datasets": ["<invalid>"],
        "fields_redacted": 0,
        "values_redacted": 0,
        "refusals": [{"rule": "unknown", "dataset": HR}],
    }
