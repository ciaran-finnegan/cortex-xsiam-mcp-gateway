"""Policy tests for common enterprise roles.

The role set is the example file ``docs/examples/enterprise-role-policy.env``. It is parsed here
and applied to the gateway's real settings, so these tests exercise the real tool policy,
dataset policy, raw XQL, script and file retrieval gates, response action gates, engagement-mode
narrowing and credential broker code. The expectations below are the specification of each role: a change to the example
file or to the policy code that widens a role must fail one of them.
"""

import itertools
import json
import re
from pathlib import Path

import pytest
from dotenv import dotenv_values
from fake_context import fake_context
from fastmcp import Client
from pydantic import TypeAdapter

from config.config import Settings, get_config
from entities.MCPContext import MCPContext
from main import initialize_mcp_server
from service.cortex_mcp import audit_middleware
from usecase import audit, response_actions, xql_executor
from usecase.credential_broker import CredentialBrokerError, select_xsiam_credentials
from usecase.log_policy import (
    DatasetAuthorizationError,
    ToolAuthorizationError,
    authorize_dataset,
    ensure_dataset_authorized,
    ensure_raw_xql_authorized,
)
from usecase.tool_policy import (
    ACTION_STATUS_FEATURES,
    ACTION_STATUS_TOOL,
    RESPONSE_ACTION_FEATURES,
    authorize_tool,
    ensure_tool_authorized,
    get_tool_policy,
)

REPO = Path(__file__).resolve().parents[1]
EXAMPLE_POLICY = REPO / "docs" / "examples" / "enterprise-role-policy.env"
CONFIGURATION_DOC = REPO / "docs" / "CONFIGURATION.md"

TIER1 = "SOC-Tier1"
TIER2 = "SOC-Tier2"
HUNTER = "SOC-Hunter"
ADMIN = "Platform-Admin"
AUDITOR = "GRC-Auditor"
AUTOMATION = "svc-soc-automation"
ROLES = (TIER1, TIER2, HUNTER, ADMIN, AUDITOR, AUTOMATION)

MODES = ("incident_response", "threat_hunt", "operations", "unset")
ACTION_MODES = ("incident_response", "threat_hunt")

# Every tool the full server registers when the script and file retrieval features are on. A new
# tool fails test_known_tool_universe_matches_the_server until someone decides which roles get it
# (the "*" role gets it automatically, so that decision matters).
UNIVERSE = frozenset(
    {
        "continue_dataset_query", "coverage_gap", "dataset_health", "discover_log_fields",
        "entity_activity", "execute_xql_query", "find_datasets", "firewall_traffic",
        "firewall_verdict", "get_alert_playbook_run", "get_assessment_profile_results",
        "get_asset_by_id", "get_assets", "get_case_details", "get_cases",
        "get_dataset_query_guidance", "get_endpoint_script_run", "get_engagement",
        "get_engagement_log", "get_filtered_endpoints", "get_issues", "get_learned_facts",
        "get_log_search_guidance", "get_tenant_info", "get_vulnerabilities",
        "get_xql_help", "get_xql_query_quota", "learning_digest", "list_endpoint_scripts",
        "list_log_datasets", "query_dataset", "record_fact", "resolve_entity",
        "retrieve_endpoint_files", "revert_learned", "run_endpoint_script", "search_logs",
        "set_engagement", "threat_intel_lookup", "validate_xql",
    }
)

# Response action tools. They are registered only when their feature is on, a "*" grant is not
# enough for any of them, and the example leaves every feature off.
RESPONSE_TOOLS = frozenset(
    {tool for tools in RESPONSE_ACTION_FEATURES.values() for tool in tools} | {ACTION_STATUS_TOOL}
)
# Every tool name the authorization checks below are asked about.
KNOWN_TOOLS = UNIVERSE | RESPONSE_TOOLS
# The write-capable key for response actions sits under a group key no principal holds.
WRITE_PROFILE_GROUP = "_response-writer"
WRITE_PROFILE = "response-writer"

RAW_XQL_TOOL = "execute_xql_query"
SCRIPT_TOOLS = frozenset({"list_endpoint_scripts", "run_endpoint_script", "get_endpoint_script_run"})
FILE_TOOLS = frozenset({"retrieve_endpoint_files"})
# Tools that exist only in incident_response and threat_hunt.
ACTION_MODE_TOOLS = SCRIPT_TOOLS | FILE_TOOLS
# Tools a "*" grant does not cover: they also need a group in SCRIPT_RUN_GROUPS or FILE_RETRIEVAL_GROUPS.
GATED_TOOLS = frozenset({"run_endpoint_script", "get_endpoint_script_run", "retrieve_endpoint_files"})
ENGAGEMENT_TOOLS = frozenset({"set_engagement", "get_engagement", "record_fact", "get_engagement_log"})

GUIDANCE = {"get_log_search_guidance", "get_dataset_query_guidance", "get_xql_help"}
DISCOVERY = {"find_datasets", "list_log_datasets", "discover_log_fields"}
QUERY = {"query_dataset", "continue_dataset_query", "search_logs"}
HELPERS = {
    "resolve_entity", "firewall_traffic", "firewall_verdict", "entity_activity",
    "dataset_health", "threat_intel_lookup", "coverage_gap",
}
CASES = {"get_cases", "get_issues", "get_case_details"}
TIER1_SET = frozenset(GUIDANCE | DISCOVERY | QUERY | HELPERS | CASES | ENGAGEMENT_TOOLS | {"get_xql_query_quota"})
ASSET_READS = {"get_assets", "get_asset_by_id", "get_filtered_endpoints"}

# What each role's tool policy grants before the engagement mode and the endpoint action gates apply.
GRANTS: dict[str, frozenset[str]] = {
    TIER1: TIER1_SET,
    TIER2: TIER1_SET | ASSET_READS | {"get_alert_playbook_run", "get_learned_facts"} | ACTION_MODE_TOOLS | GATED_TOOLS,
    HUNTER: TIER1_SET | ASSET_READS | {"get_vulnerabilities", "get_learned_facts"},
    ADMIN: UNIVERSE,
    AUDITOR: frozenset({"get_cases", "get_issues", "get_case_details", "get_engagement", "get_engagement_log", "get_xql_query_quota"}),
    AUTOMATION: frozenset({"dataset_health", "coverage_gap", "list_log_datasets", "query_dataset", "continue_dataset_query", "get_xql_query_quota"}),
}
# Only the incident responders are in SCRIPT_RUN_GROUPS and FILE_RETRIEVAL_GROUPS.
ACTION_ROLES = frozenset({TIER2})
RAW_XQL_ROLES = frozenset({ADMIN})

DATASETS: dict[str, frozenset[str]] = {
    TIER1: frozenset({"xdr_data", "endpoints", "alerts", "panw_ngfw_traffic_raw", "okta_sso_raw"}),
    TIER2: frozenset({
        "xdr_data", "endpoints", "alerts", "panw_ngfw_traffic_raw", "okta_sso_raw", "panw_ngfw_threat_raw",
        "microsoft_windows_raw", "msft_azure_ad_raw", "cloud_audit_logs", "host_inventory",
    }),
    HUNTER: frozenset({
        "xdr_data", "endpoints", "alerts", "host_inventory", "panw_ngfw_traffic_raw", "panw_ngfw_threat_raw",
        "panw_ngfw_url_raw", "microsoft_windows_raw", "msft_azure_ad_raw", "okta_sso_raw", "cloud_audit_logs",
        "amazon_aws_raw", "email_data", "threat_intel_indicators",
    }),
    ADMIN: frozenset({"*"}),
    AUDITOR: frozenset(),
    AUTOMATION: frozenset({"metrics_source", "data_ingestion_health"}),
}
# Datasets probed for "denied": vendor-standard names, one synthetic name, and the wildcard itself.
PROBE_DATASETS = frozenset(
    {
        "xdr_data", "endpoints", "alerts", "host_inventory", "asset_inventory", "incidents", "cases", "issues",
        "management_auditing", "agent_auditing", "xql_query_center_history", "metrics_source",
        "data_ingestion_health", "parsing_rules_errors", "cloud_audit_logs", "email_data",
        "threat_intel_indicators", "va_cves", "panw_ngfw_traffic_raw", "panw_ngfw_threat_raw",
        "panw_ngfw_url_raw", "microsoft_windows_raw", "msft_azure_ad_raw", "okta_sso_raw", "amazon_aws_raw",
        "acme_unlisted_raw", "*",
    }
)


# --- Loading the example file ---


def _load_example() -> dict[str, str]:
    values = dotenv_values(EXAMPLE_POLICY)
    assert values, f"{EXAMPLE_POLICY} defines no settings"
    assert all(value is not None for value in values.values())
    return {name: str(value) for name, value in values.items()}


def _settings_fields() -> dict[str, tuple[str, object]]:
    """Map each setting's environment variable name to its settings field name and type."""
    return {
        str(field.validation_alias): (name, field.annotation)
        for name, field in Settings.model_fields.items()
        if isinstance(field.validation_alias, str)
    }


EXAMPLE = _load_example()
TOOL_POLICY = json.loads(EXAMPLE["TOOL_ACCESS_POLICY"])
DATASET_POLICY = json.loads(EXAMPLE["LOG_SEARCH_DATASET_POLICY"])


def _csv(name: str) -> set[str]:
    return {item.strip() for item in EXAMPLE[name].split(",") if item.strip()}


def _apply(monkeypatch, overrides: dict[str, str]) -> None:
    fields = _settings_fields()
    config = get_config()
    for name, raw in overrides.items():
        field_name, annotation = fields[name]
        monkeypatch.setattr(config, field_name, TypeAdapter(annotation).validate_python(raw))


@pytest.fixture(autouse=True)
def role_policy(monkeypatch, tmp_path):
    """Apply the example file to the real settings, plus fixed test settings that are not policy."""
    _apply(monkeypatch, EXAMPLE)
    config = get_config()
    # The example ships both endpoint features off; the gate tests need them on.
    monkeypatch.setattr(config, "script_run_enabled", True)
    monkeypatch.setattr(config, "file_retrieval_enabled", True)
    monkeypatch.setattr(config, "identity_auth_mode", "none")
    monkeypatch.setattr(config, "engagement_store_dir", "")
    monkeypatch.setattr(config, "engagement_mode_policy", "")
    monkeypatch.setattr(config, "dataset_query_cursor_secret", "unit-test-cursor-secret")
    monkeypatch.setattr(config, "log_search_default_principal_id", "role-test@example.test")
    # Switching the endpoint features on needs private directories; they are not policy.
    for name in ("script_run_results_dir", "script_run_state_dir", "file_retrieval_results_dir"):
        directory = tmp_path / name
        directory.mkdir(mode=0o700)
        monkeypatch.setattr(config, name, str(directory))
    for suffix in ("ADMIN", "TIER2", "HUNTER", "TIER1", "AUDITOR", "AUTOMATION"):
        monkeypatch.setenv(f"XSIAM_KEY_{suffix}", f"synthetic-key-{suffix.lower()}")
        monkeypatch.setenv(f"XSIAM_KEY_ID_{suffix}", f"synthetic-id-{suffix.lower()}")


def _principal(*groups: str, mode: str = "unset") -> MCPContext:
    return MCPContext(auth_headers={}, principal_id="role-test@example.test", groups=tuple(groups), mode=mode)


# --- Expected behaviour, written independently of the policy code ---


def expected_tools(roles: tuple[str, ...], mode: str) -> frozenset[str]:
    """Tools a principal in these roles may invoke in this engagement mode."""
    allowed: set[str] = set()
    for role in roles:
        allowed |= GRANTS[role]
    if not ACTION_ROLES.intersection(roles):
        allowed -= GATED_TOOLS
    if mode not in ACTION_MODES:
        allowed -= ACTION_MODE_TOOLS
    if mode in ("operations", "unset"):
        allowed.discard(RAW_XQL_TOOL)
    return frozenset(allowed)


def effective_tools(groups: tuple[str, ...], mode: str) -> frozenset[str]:
    principal = _principal(*groups, mode=mode)
    return frozenset(tool for tool in KNOWN_TOOLS if authorize_tool(principal, tool).allowed)


def effective_datasets(groups: tuple[str, ...]) -> frozenset[str]:
    principal = _principal(*groups)
    return frozenset(name for name in PROBE_DATASETS if authorize_dataset(principal, name).allowed)


def expected_datasets(roles: tuple[str, ...]) -> frozenset[str]:
    granted: set[str] = set()
    for role in roles:
        granted |= DATASETS[role]
    if "*" in granted:
        return PROBE_DATASETS
    return frozenset(granted & PROBE_DATASETS)


# --- The example file itself ---


def test_example_file_sets_only_known_settings_and_valid_values():
    fields = _settings_fields()
    assert set(EXAMPLE) <= set(fields), sorted(set(EXAMPLE) - set(fields))
    for name, raw in EXAMPLE.items():
        _, annotation = fields[name]
        TypeAdapter(annotation).validate_python(raw)
    assert set(EXAMPLE) == {
        "LOG_SEARCH_DATASET_POLICY", "TOOL_ACCESS_POLICY", "RAW_XQL_PRIVILEGED_GROUPS",
        "SCRIPT_RUN_ENABLED", "SCRIPT_RUN_GROUPS", "FILE_RETRIEVAL_ENABLED", "FILE_RETRIEVAL_GROUPS",
        "XSIAM_CREDENTIAL_BROKER_ENABLED", "XSIAM_CREDENTIAL_PROFILES",
    }


def test_the_example_leaves_every_endpoint_capability_off():
    # A copyable role example must not switch on a capability the gateway keeps off by default.
    switches = {name: value for name, value in EXAMPLE.items() if name.endswith("_ENABLED")}
    assert switches == {
        "SCRIPT_RUN_ENABLED": "false",
        "FILE_RETRIEVAL_ENABLED": "false",
        "XSIAM_CREDENTIAL_BROKER_ENABLED": "true",
    }
    for feature in RESPONSE_ACTION_FEATURES:
        assert f"{feature.upper()}_ENABLED" not in EXAMPLE
        assert f"{feature.upper()}_GROUPS" not in EXAMPLE
    assert "RESPONSE_ACTION_CREDENTIAL_PROFILE" not in EXAMPLE
    assert "LOG_SEARCH_DEFAULT_GROUPS" not in EXAMPLE


def test_example_file_defines_exactly_the_documented_roles():
    assert set(TOOL_POLICY) == set(ROLES)
    assert set(DATASET_POLICY) == set(ROLES) - {AUDITOR}
    assert set(json.loads(EXAMPLE["XSIAM_CREDENTIAL_PROFILES"])) == set(ROLES)
    assert _csv("RAW_XQL_PRIVILEGED_GROUPS") == RAW_XQL_ROLES
    assert _csv("SCRIPT_RUN_GROUPS") == ACTION_ROLES
    assert _csv("FILE_RETRIEVAL_GROUPS") == ACTION_ROLES


def test_example_file_grants_only_registered_tools_and_matches_the_expected_grants():
    for role, tools in TOOL_POLICY.items():
        if role == ADMIN:
            assert tools == ["*"]
            continue
        assert set(tools) <= UNIVERSE, (role, sorted(set(tools) - UNIVERSE))
        assert len(tools) == len(set(tools)), f"{role} lists a tool twice"
        assert frozenset(tools) == GRANTS[role], (role, sorted(set(tools) ^ GRANTS[role]))
    for role, datasets in DATASET_POLICY.items():
        assert frozenset(datasets) == DATASETS[role], (role, sorted(set(datasets) ^ DATASETS[role]))


def test_only_the_platform_admin_role_holds_a_wildcard():
    for role in ROLES:
        if role == ADMIN:
            continue
        assert "*" not in TOOL_POLICY.get(role, []), role
        assert "*" not in DATASET_POLICY.get(role, []), role
    for name in ("RAW_XQL_PRIVILEGED_GROUPS", "SCRIPT_RUN_GROUPS", "FILE_RETRIEVAL_GROUPS"):
        assert "*" not in _csv(name), name
    assert get_tool_policy()[ADMIN] == ("*",)


@pytest.mark.asyncio
async def test_known_tool_universe_matches_the_server(monkeypatch):
    server = await initialize_mcp_server("test-key", "test-key-id", "https://api.example.test")
    registered = {tool.name for tool in await server.list_tools(run_middleware=False)}
    assert registered == UNIVERSE, (sorted(registered - UNIVERSE), sorted(UNIVERSE - registered))


@pytest.mark.asyncio
async def test_known_tool_universe_with_every_response_action_on(response_features):
    # A new response action tool fails here until someone decides which roles get it.
    server = await initialize_mcp_server("test-key", "test-key-id", "https://api.example.test")
    registered = {tool.name for tool in await server.list_tools(run_middleware=False)}
    assert registered == KNOWN_TOOLS, (sorted(registered - KNOWN_TOOLS), sorted(KNOWN_TOOLS - registered))
    assert len(RESPONSE_TOOLS) == 10


# --- Tools, per role and engagement mode, through the authorization functions ---


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("role", ROLES)
def test_role_can_invoke_exactly_its_tools_in_each_mode(role, mode):
    assert effective_tools((role,), mode) == expected_tools((role,), mode)


@pytest.mark.parametrize("role", ROLES)
def test_a_denied_tool_raises_and_an_allowed_tool_does_not(role):
    mode = "incident_response"
    principal = _principal(role, mode=mode)
    allowed = expected_tools((role,), mode)
    for tool in sorted(KNOWN_TOOLS - allowed):
        with pytest.raises(ToolAuthorizationError):
            ensure_tool_authorized(principal, tool)
    for tool in sorted(allowed):
        assert ensure_tool_authorized(principal, tool).allowed is True


def test_concrete_tool_boundaries_for_each_role():
    tier1 = effective_tools((TIER1,), "incident_response")
    assert {"query_dataset", "set_engagement", "get_cases"} <= tier1
    assert not tier1 & {RAW_XQL_TOOL, "validate_xql", "get_tenant_info", "get_assets", *ACTION_MODE_TOOLS}

    tier2 = effective_tools((TIER2,), "incident_response")
    assert ACTION_MODE_TOOLS <= tier2
    assert not tier2 & {RAW_XQL_TOOL, "validate_xql", "revert_learned", "learning_digest", "get_vulnerabilities"}

    hunter = effective_tools((HUNTER,), "threat_hunt")
    assert {"query_dataset", "get_vulnerabilities", "get_learned_facts"} <= hunter
    assert not hunter & {RAW_XQL_TOOL, "revert_learned", *ACTION_MODE_TOOLS}

    admin = effective_tools((ADMIN,), "incident_response")
    assert {RAW_XQL_TOOL, "validate_xql", "get_tenant_info", "learning_digest", "revert_learned"} <= admin
    assert not admin & GATED_TOOLS

    assert effective_tools((AUDITOR,), "incident_response") == GRANTS[AUDITOR]
    assert not effective_tools((AUDITOR,), "incident_response") & (QUERY | HELPERS | {RAW_XQL_TOOL, "set_engagement", "record_fact"})
    assert effective_tools((AUTOMATION,), "incident_response") == GRANTS[AUTOMATION]
    assert not effective_tools((AUTOMATION,), "incident_response") & (ENGAGEMENT_TOOLS | {"search_logs", RAW_XQL_TOOL})


# --- Datasets ---


@pytest.mark.parametrize("role", ROLES)
def test_role_can_query_exactly_its_datasets(role):
    assert effective_datasets((role,)) == expected_datasets((role,))


@pytest.mark.parametrize("role", [role for role in ROLES if role != ADMIN])
def test_a_role_without_the_wildcard_is_denied_the_wildcard_and_unlisted_datasets(role):
    principal = _principal(role)
    assert authorize_dataset(principal, "*").allowed is False
    for dataset in ("acme_unlisted_raw", "management_auditing", "xql_query_center_history"):
        if dataset in DATASETS[role]:
            continue
        with pytest.raises(DatasetAuthorizationError):
            ensure_dataset_authorized(principal, dataset)


def test_dataset_boundaries_that_distinguish_the_roles():
    assert "cloud_audit_logs" not in effective_datasets((TIER1,))
    assert "cloud_audit_logs" in effective_datasets((TIER2,))
    assert "email_data" not in effective_datasets((TIER2,))
    assert "email_data" in effective_datasets((HUNTER,))
    for role in (TIER1, TIER2, HUNTER, AUTOMATION):
        assert not effective_datasets((role,)) & {"management_auditing", "agent_auditing", "xql_query_center_history"}
    assert effective_datasets((AUDITOR,)) == frozenset()
    assert effective_datasets((AUTOMATION,)) == {"metrics_source", "data_ingestion_health"}
    assert effective_datasets((ADMIN,)) == PROBE_DATASETS


# --- Raw XQL ---


@pytest.mark.parametrize("role", ROLES)
def test_only_the_platform_admin_role_may_run_raw_xql(role):
    principal = _principal(role)
    if role in RAW_XQL_ROLES:
        ensure_raw_xql_authorized(principal)
    else:
        with pytest.raises(ToolAuthorizationError):
            ensure_raw_xql_authorized(principal)


@pytest.mark.parametrize("mode", MODES)
def test_raw_xql_is_hidden_from_every_role_except_the_admin_in_the_action_modes(mode):
    for role in ROLES:
        visible = authorize_tool(_principal(role, mode=mode), RAW_XQL_TOOL).allowed
        assert visible is (role in RAW_XQL_ROLES and mode in ACTION_MODES), (role, mode)


@pytest.mark.parametrize("role", [TIER1, TIER2, HUNTER, AUDITOR, AUTOMATION])
def test_adding_a_role_to_the_raw_xql_group_alone_does_not_grant_raw_xql(role, monkeypatch):
    # Raw XQL needs the privileged group, the tool grant and a "*" dataset grant. Each lock holds
    # without the others.
    monkeypatch.setattr(get_config(), "raw_xql_privileged_groups", f"{ADMIN},{role}")
    assert authorize_tool(_principal(role, mode="incident_response"), RAW_XQL_TOOL).allowed is False
    assert authorize_dataset(_principal(role), "*").allowed is False


@pytest.mark.asyncio
async def test_raw_xql_call_needs_the_wildcard_dataset_even_in_the_privileged_group(monkeypatch):
    from usecase.builtin_components.issues import execute_xql_query

    monkeypatch.setattr(get_config(), "raw_xql_privileged_groups", f"{ADMIN},{TIER2}")
    ctx = fake_context(groups=(TIER2,))
    ctx.request_context.lifespan_context.mode = "incident_response"
    result = await execute_xql_query(ctx, query="dataset = xdr_data | limit 1", timeframe={"from_ms": 1, "to_ms": 2})
    payload = json.loads(result)
    assert payload["success"] in (False, "false")
    assert "not allowed to query dataset *" in payload["error"]


# --- Endpoint script runs and file retrieval ---


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("role", ROLES)
def test_script_and_file_tools_need_the_group_and_an_action_mode(role, mode):
    for tool in sorted(SCRIPT_TOOLS | FILE_TOOLS):
        allowed = authorize_tool(_principal(role, mode=mode), tool).allowed
        expected = tool in GRANTS[role] and mode in ACTION_MODES
        if tool in GATED_TOOLS:
            expected = expected and role in ACTION_ROLES
        assert allowed is expected, (role, mode, tool)


def test_a_wildcard_tool_grant_does_not_cover_run_results_or_file_retrieval():
    decisions = {tool: authorize_tool(_principal(ADMIN, mode="incident_response"), tool) for tool in sorted(ACTION_MODE_TOOLS)}
    assert decisions["list_endpoint_scripts"].allowed is True
    for tool in sorted(GATED_TOOLS):
        assert decisions[tool].allowed is False, tool
        assert decisions[tool].rule == "group_required", tool


def test_the_responders_lose_the_gated_tools_when_their_gate_group_is_removed(monkeypatch):
    principal = _principal(TIER2, mode="incident_response")
    assert all(authorize_tool(principal, tool).allowed for tool in ACTION_MODE_TOOLS)

    monkeypatch.setattr(get_config(), "script_run_groups", "")
    monkeypatch.setattr(get_config(), "file_retrieval_groups", "")
    assert authorize_tool(principal, "list_endpoint_scripts").allowed is True
    for tool in sorted(GATED_TOOLS):
        decision = authorize_tool(principal, tool)
        assert (decision.allowed, decision.rule) == (False, "group_required"), tool


def test_the_responders_lose_the_action_tools_when_the_features_are_off(monkeypatch):
    principal = _principal(TIER2, mode="incident_response")
    monkeypatch.setattr(get_config(), "script_run_enabled", False)
    monkeypatch.setattr(get_config(), "file_retrieval_enabled", False)
    for tool in sorted(ACTION_MODE_TOOLS):
        decision = authorize_tool(principal, tool)
        assert (decision.allowed, decision.rule) == (False, "disabled"), tool


# --- Engagement modes only narrow ---


def _permissive_mode_policy() -> str:
    return json.dumps({mode: {"heavy_tools_hidden": []} for mode in MODES})


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("role", ROLES)
def test_no_engagement_mode_grants_a_role_anything_its_groups_deny(role, mode, monkeypatch):
    # Even a mode policy that hides nothing cannot add a tool: the groups' grants stay the ceiling.
    monkeypatch.setattr(get_config(), "engagement_mode_policy", _permissive_mode_policy())
    granted = GRANTS[role]
    allowed = effective_tools((role,), mode)
    assert allowed <= granted, (role, mode, sorted(allowed - granted))
    assert allowed <= expected_tools((role,), mode) | ({RAW_XQL_TOOL} & granted)
    assert not allowed & (UNIVERSE - granted)
    # The script and file tools stay locked to the action modes whatever the mode policy says.
    if mode not in ACTION_MODES:
        assert not allowed & ACTION_MODE_TOOLS
    assert effective_datasets((role,)) == expected_datasets((role,))


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("role", ROLES)
def test_a_mode_never_removes_the_engagement_tools_a_role_holds(role, mode):
    held = GRANTS[role] & ENGAGEMENT_TOOLS
    assert held <= effective_tools((role,), mode)


@pytest.mark.parametrize("role", ROLES)
def test_a_mode_only_removes_tools_relative_to_the_unrestricted_grant(role):
    ceiling = expected_tools((role,), "incident_response") | expected_tools((role,), "threat_hunt")
    for mode in MODES:
        assert effective_tools((role,), mode) <= ceiling


# --- No group, unknown group ---


NOBODY: list[tuple[str, ...]] = [
    (),
    ("Contractors",),
    ("soc-tier1",),  # group names are case-sensitive
    ("SOC-Tier",),  # a prefix of a real group
    ("SOC-Tier10",),  # a real group plus a character
    ("platform-admin", "grc-auditor"),
    ("*",),
]


@pytest.mark.parametrize("groups", NOBODY)
@pytest.mark.parametrize("mode", MODES)
def test_a_principal_without_a_known_group_can_invoke_nothing(groups, mode):
    assert effective_tools(groups, mode) == frozenset()
    assert effective_datasets(groups) == frozenset()
    principal = _principal(*groups, mode=mode)
    with pytest.raises(ToolAuthorizationError):
        ensure_raw_xql_authorized(principal)
    for tool in sorted(UNIVERSE):
        decision = authorize_tool(principal, tool)
        assert decision.allowed is False
        assert decision.matched_group is None


@pytest.mark.parametrize("groups", NOBODY)
def test_a_principal_without_a_known_group_gets_no_credentials(groups):
    with pytest.raises(CredentialBrokerError):
        select_xsiam_credentials(_principal(*groups), {"Authorization": "fallback"})


@pytest.mark.asyncio
@pytest.mark.parametrize("groups", ["", "Contractors"])
async def test_a_principal_without_a_known_group_lists_and_calls_nothing(groups, monkeypatch):
    monkeypatch.setattr(get_config(), "log_search_default_groups", groups)
    server = await initialize_mcp_server("test-key", "test-key-id", "https://api.example.test")
    async with Client(server) as client:
        assert await client.list_tools() == []
        for tool in ("get_engagement", "query_dataset", RAW_XQL_TOOL):
            result = await client.call_tool(tool, {}, raise_on_error=False)
            assert result.is_error
            assert "not allowed to invoke" in result.content[0].text


# --- Two roles: the union of grants and nothing more ---


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("pair", list(itertools.combinations(ROLES, 2)), ids="+".join)
def test_a_principal_in_two_roles_gets_the_union_and_nothing_more(pair, mode):
    combined = effective_tools(pair, mode)
    assert combined == expected_tools(pair, mode)
    separate = effective_tools((pair[0],), mode) | effective_tools((pair[1],), mode)
    # Union, plus only what the combined groups unlock through a shared gate: nothing in the
    # example as shipped. A response action feature group can unlock more; see
    # test_a_feature_group_and_the_wildcard_role_together_unlock_more_than_either_role.
    assert combined == separate
    assert effective_datasets(pair) == effective_datasets((pair[0],)) | effective_datasets((pair[1],))
    assert effective_datasets(pair) == expected_datasets(pair)


@pytest.mark.parametrize("pair", list(itertools.combinations(ROLES, 2)), ids="+".join)
def test_two_roles_hold_raw_xql_and_endpoint_actions_only_through_their_own_roles(pair):
    principal = _principal(*pair, mode="incident_response")
    raw = authorize_tool(principal, RAW_XQL_TOOL).allowed
    assert raw is bool(RAW_XQL_ROLES.intersection(pair))
    actions = {tool for tool in GATED_TOOLS if authorize_tool(principal, tool).allowed}
    assert actions == (GATED_TOOLS if ACTION_ROLES.intersection(pair) else set())


def test_the_order_of_groups_does_not_change_access():
    for pair in itertools.combinations(ROLES, 2):
        for mode in MODES:
            assert effective_tools(pair, mode) == effective_tools(pair[::-1], mode)


def test_a_known_role_plus_an_unknown_group_gets_exactly_the_known_role():
    for role in ROLES:
        for mode in MODES:
            assert effective_tools((role, "Contractors"), mode) == effective_tools((role,), mode)
        assert effective_datasets((role, "Contractors")) == effective_datasets((role,))


# --- Wildcards: the checks above must catch a widened role ---


@pytest.mark.parametrize("role", [TIER1, TIER2, HUNTER, AUDITOR, AUTOMATION])
def test_a_wildcard_tool_grant_on_a_low_privilege_role_is_caught(role, monkeypatch):
    policy = {**TOOL_POLICY, role: ["*"]}
    monkeypatch.setattr(get_config(), "tool_access_policy", json.dumps(policy))

    widened = effective_tools((role,), "incident_response")
    assert widened != expected_tools((role,), "incident_response")
    assert widened > expected_tools((role,), "incident_response")
    # The wildcard still does not reach the raw XQL privilege or the gated endpoint tools, unless
    # the role is also in the gate groups; raw XQL is refused for every role but the admin.
    with pytest.raises(ToolAuthorizationError):
        ensure_raw_xql_authorized(_principal(role))
    if role not in ACTION_ROLES:
        assert not widened & GATED_TOOLS


@pytest.mark.parametrize("role", [TIER1, TIER2, HUNTER, AUDITOR, AUTOMATION])
def test_a_wildcard_dataset_grant_on_a_low_privilege_role_is_caught(role, monkeypatch):
    policy = {**DATASET_POLICY, role: ["*"]}
    monkeypatch.setattr(get_config(), "log_search_dataset_policy", json.dumps(policy))

    assert effective_datasets((role,)) != expected_datasets((role,))
    assert authorize_dataset(_principal(role), "acme_unlisted_raw").allowed is True
    # A dataset wildcard does not make a role a raw XQL role.
    with pytest.raises(ToolAuthorizationError):
        ensure_raw_xql_authorized(_principal(role))


@pytest.mark.parametrize("role", [TIER1, HUNTER, AUDITOR, AUTOMATION])
def test_a_gate_group_alone_grants_nothing_without_the_tool_grant(role, monkeypatch):
    # Adding a role to a gate group is caught by the pin in
    # test_example_file_defines_exactly_the_documented_roles; on its own it widens nothing.
    monkeypatch.setattr(get_config(), "script_run_groups", f"{TIER2},{role}")
    monkeypatch.setattr(get_config(), "file_retrieval_groups", f"{TIER2},{role}")
    widened = effective_tools((role,), "incident_response")
    assert widened == expected_tools((role,), "incident_response")
    assert not widened & GATED_TOOLS


@pytest.mark.parametrize("role", [TIER1, HUNTER, AUDITOR, AUTOMATION])
def test_a_gate_group_plus_the_tool_grant_widens_the_role_and_is_caught(role, monkeypatch):
    monkeypatch.setattr(get_config(), "script_run_groups", f"{TIER2},{role}")
    monkeypatch.setattr(get_config(), "file_retrieval_groups", f"{TIER2},{role}")
    policy = {**TOOL_POLICY, role: [*TOOL_POLICY[role], *sorted(GATED_TOOLS)]}
    monkeypatch.setattr(get_config(), "tool_access_policy", json.dumps(policy))
    widened = effective_tools((role,), "incident_response")
    assert widened != expected_tools((role,), "incident_response")
    assert GATED_TOOLS <= widened


# --- Response actions: off in the example, and a "*" grant never reaches them ---


@pytest.fixture
def response_features(monkeypatch):
    """Every response action feature on with no feature groups, audit fail-closed with the collector
    export on (stubbed, nothing is sent), and the marked write key under a group key no principal
    holds. This models the recommended deployment, not the process-log opt-out."""
    config = get_config()
    profiles = json.loads(EXAMPLE["XSIAM_CREDENTIAL_PROFILES"])
    profiles[WRITE_PROFILE_GROUP] = {
        "api_key_env": "XSIAM_KEY_WRITER",
        "api_key_id_env": "XSIAM_KEY_ID_WRITER",
        "profile_name": WRITE_PROFILE,
        "priority": 90,
        "write_capable": True,
    }
    monkeypatch.setattr(config, "xsiam_credential_profiles", json.dumps(profiles))
    monkeypatch.setenv("XSIAM_KEY_WRITER", "synthetic-key-writer")
    monkeypatch.setenv("XSIAM_KEY_ID_WRITER", "synthetic-id-writer")
    monkeypatch.setattr(config, "response_action_credential_profile", WRITE_PROFILE)
    monkeypatch.setattr(config, "audit_log_enabled", True)
    monkeypatch.setattr(config, "audit_log_fail_closed", True)
    monkeypatch.setattr(config, "audit_log_xsiam_http_collector_enabled", True)
    monkeypatch.setattr(config, "audit_log_xsiam_http_collector_url", "https://collector.example.test/logs")
    monkeypatch.setattr(config, "audit_log_xsiam_http_collector_api_key", "synthetic-collector-key")
    monkeypatch.setattr(config, "response_action_allow_process_log_audit", False)
    monkeypatch.setattr(audit, "_send_to_xsiam_http_collector", _discard_export)
    for feature in RESPONSE_ACTION_FEATURES:
        monkeypatch.setattr(config, f"{feature}_enabled", True)
        monkeypatch.setattr(config, f"{feature}_groups", "")
    # A future startup requirement must fail here, not only in the server tests that use it.
    response_actions.validate_response_action_settings()


async def _discard_export(payload):
    return None


def _unlocked_by(feature: str) -> frozenset[str]:
    """The response tools a principal reaches when it may use this one feature."""
    tools = set(RESPONSE_ACTION_FEATURES[feature])
    if feature in ACTION_STATUS_FEATURES:
        tools.add(ACTION_STATUS_TOOL)
    return frozenset(tools)


ROLES_AND_PAIRS = [(role,) for role in ROLES] + list(itertools.combinations(ROLES, 2))


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("groups", ROLES_AND_PAIRS, ids="+".join)
def test_no_role_or_pair_reaches_a_response_action_with_no_feature_group_set(groups, mode, response_features):
    reached = effective_tools(groups, mode)
    assert reached == expected_tools(groups, mode)
    assert not reached & RESPONSE_TOOLS
    if ADMIN in groups:
        # The "*" grant matches, and the feature gate refuses it in every mode.
        principal = _principal(*groups, mode=mode)
        for tool in sorted(RESPONSE_TOOLS):
            assert authorize_tool(principal, tool).rule == "group_required", (groups, mode, tool)


@pytest.mark.parametrize("feature", sorted(RESPONSE_ACTION_FEATURES))
def test_naming_the_admin_role_in_a_feature_group_grants_its_tools_only_in_the_action_modes(feature, response_features, monkeypatch):
    monkeypatch.setattr(get_config(), f"{feature}_groups", ADMIN)
    for mode in MODES:
        reached = effective_tools((ADMIN,), mode) & RESPONSE_TOOLS
        assert reached == (_unlocked_by(feature) if mode in ACTION_MODES else frozenset()), (feature, mode)
    for role in ROLES:
        if role != ADMIN:
            assert not effective_tools((role,), "incident_response") & RESPONSE_TOOLS, (feature, role)


@pytest.mark.parametrize("feature", sorted(RESPONSE_ACTION_FEATURES))
def test_naming_a_role_whose_list_lacks_the_tool_in_a_feature_group_grants_nothing(feature, response_features, monkeypatch):
    monkeypatch.setattr(get_config(), f"{feature}_groups", TIER1)
    for mode in MODES:
        assert effective_tools((TIER1,), mode) == expected_tools((TIER1,), mode), (feature, mode)


@pytest.mark.parametrize("feature", sorted(RESPONSE_ACTION_FEATURES))
def test_a_feature_group_and_the_wildcard_role_together_unlock_more_than_either_role(feature, response_features, monkeypatch):
    # Pinned and documented: the tool grant and the feature group may come from different groups.
    # SOC-Tier2 is in the feature group but its list does not name the tool; Platform-Admin's "*"
    # names it but it is not in the feature group. Either alone is refused; together they pass.
    monkeypatch.setattr(get_config(), f"{feature}_groups", TIER2)
    mode = "incident_response"
    assert not effective_tools((TIER2,), mode) & RESPONSE_TOOLS
    assert not effective_tools((ADMIN,), mode) & RESPONSE_TOOLS
    combined = effective_tools((TIER2, ADMIN), mode)
    assert combined & RESPONSE_TOOLS == _unlocked_by(feature)
    assert combined > effective_tools((TIER2,), mode) | effective_tools((ADMIN,), mode)


def test_the_write_profile_is_never_selected_for_a_role_principal(response_features):
    # The write key sits under a group key no principal holds, so ordinary reads never use it.
    for groups in ROLES_AND_PAIRS:
        assert select_xsiam_credentials(_principal(*groups), {}).profile_name != WRITE_PROFILE, groups


# --- Through the FastMCP server: tool listing and the call path ---


class SyntheticFetcher:
    """Completes each XQL query on start with synthetic rows, so no test polls or reaches XSIAM."""

    def __init__(self):
        self.api_key, self.api_key_id = "test-key", "test-key-id"
        self.requests: list[tuple[str, object]] = []

    async def send_request(self, path, data=None, **kwargs):
        self.requests.append((path, data))
        assert path.endswith("start_xql_query/")
        return {
            "reply": {
                "query_id": f"synthetic-query-{len(self.requests)}",
                "status": "SUCCESS",
                "number_of_results": 1,
                "remaining_quota": 40.0,
                "results": {"data": [{"host_name": "web-01", "_time": 1}]},
            }
        }


@pytest.fixture
def served(monkeypatch):
    """Build the full server for a group list, with audit events captured and XSIAM faked."""
    events: list[list[dict]] = []
    current: list[SyntheticFetcher] = []

    async def capture(event):
        events[-1].append(event)

    async def fake_get_fetcher(ctx):
        return current[-1]

    monkeypatch.setattr(audit_middleware, "emit_audit_event", capture)
    monkeypatch.setattr(xql_executor, "get_fetcher", fake_get_fetcher)

    async def build(*groups: str):
        monkeypatch.setattr(get_config(), "log_search_default_groups", ",".join(groups))
        server = await initialize_mcp_server("test-key", "test-key-id", "https://api.example.test")
        current.append(SyntheticFetcher())
        events.append([])
        server.events = events[-1]
        server.fetcher = current[-1]
        return server

    return build


WINDOW = {"from_ms": 1_700_000_000_000, "to_ms": 1_700_086_400_000}


def _error_text(result) -> str:
    assert result.is_error
    return result.content[0].text


async def _listed(client) -> frozenset[str]:
    return frozenset(tool.name for tool in await client.list_tools())


@pytest.mark.asyncio
@pytest.mark.parametrize("role", ROLES)
async def test_server_lists_exactly_the_role_tools_and_follows_the_mode(role, served):
    server = await served(role)
    async with Client(server) as client:
        assert await _listed(client) == expected_tools((role,), "unset")
        if "set_engagement" not in GRANTS[role]:
            return
        for mode in ("incident_response", "threat_hunt", "operations"):
            await client.call_tool("set_engagement", {"mode": mode})
            assert await _listed(client) == expected_tools((role,), mode), (role, mode)


@pytest.mark.asyncio
@pytest.mark.parametrize("pair", [(TIER1, HUNTER), (TIER1, TIER2), (HUNTER, ADMIN), (AUDITOR, AUTOMATION), (TIER2, ADMIN)], ids="+".join)
async def test_server_lists_the_union_for_a_principal_in_two_roles(pair, served):
    server = await served(*pair)
    async with Client(server) as client:
        assert await _listed(client) == expected_tools(pair, "unset")
        if "set_engagement" in expected_tools(pair, "unset"):
            await client.call_tool("set_engagement", {"mode": "incident_response"})
            assert await _listed(client) == expected_tools(pair, "incident_response")


@pytest.mark.asyncio
@pytest.mark.parametrize("role", ROLES)
async def test_server_refuses_every_denied_tool_call_before_it_runs(role, served):
    server = await served(role)
    denied = sorted(UNIVERSE - expected_tools((role,), "unset"))
    async with Client(server) as client:
        for tool in denied:
            result = await client.call_tool(tool, {}, raise_on_error=False)
            assert "not allowed" in _error_text(result), (role, tool)
    assert server.fetcher.requests == []
    outcomes = {event["outcome"] for event in server.events if event["phase"] == "end"}
    assert outcomes == {"denied"}


@pytest.mark.asyncio
@pytest.mark.parametrize("role", [TIER1, TIER2, HUNTER, ADMIN, AUTOMATION])
async def test_server_query_allows_a_listed_dataset_and_refuses_an_unlisted_one(role, served):
    allowed = "xdr_data" if role != AUTOMATION else "data_ingestion_health"
    server = await served(role)
    async with Client(server) as client:
        ok = await client.call_tool(
            "query_dataset",
            {"dataset": allowed, "fields": ["host_name"], "timeframe": WINDOW},
            raise_on_error=False,
        )
        assert not ok.is_error, ok.content
        assert json.loads(ok.content[0].text)["success"] is True

        started = len(server.fetcher.requests)
        for dataset in ("acme_unlisted_raw", "management_auditing"):
            denied = await client.call_tool(
                "query_dataset",
                {"dataset": dataset, "fields": ["host_name"], "timeframe": WINDOW},
                raise_on_error=False,
            )
            if role == ADMIN:
                continue
            payload = json.loads(denied.content[0].text) if not denied.is_error else {"error": _error_text(denied)}
            assert payload.get("success") is not True, (role, dataset)
            assert "not allowed to query dataset" in payload["error"], (role, dataset, payload)
        if role != ADMIN:
            assert len(server.fetcher.requests) == started


@pytest.mark.asyncio
async def test_server_raw_xql_runs_for_the_admin_only_and_only_in_an_action_mode(served):
    arguments = {"query": "dataset = xdr_data | fields host_name | limit 1", "timeframe": WINDOW}

    admin = await served(ADMIN)
    async with Client(admin) as client:
        unset = await client.call_tool(RAW_XQL_TOOL, arguments, raise_on_error=False)
        assert "engagement mode unset" in _error_text(unset)
        await client.call_tool("set_engagement", {"mode": "incident_response"})
        ran = await client.call_tool(RAW_XQL_TOOL, arguments, raise_on_error=False)
        assert not ran.is_error, ran.content
        assert json.loads(ran.content[0].text)["success"] in (True, "true")
        assert len(admin.fetcher.requests) == 1

    for role in (TIER1, TIER2, HUNTER, AUDITOR, AUTOMATION):
        server = await served(role)
        async with Client(server) as client:
            if "set_engagement" in GRANTS[role]:
                await client.call_tool("set_engagement", {"mode": "incident_response"})
            result = await client.call_tool(RAW_XQL_TOOL, arguments, raise_on_error=False)
            assert "not allowed to invoke" in _error_text(result), role
        assert server.fetcher.requests == []


@pytest.mark.asyncio
async def test_server_refuses_script_runs_and_file_retrieval_outside_the_gate_groups(served):
    run = {"script_uid": "synthetic-script", "endpoint_ids": ["synthetic-endpoint"], "reason": "role test"}
    files = {"endpoint_id": "synthetic-endpoint", "paths": ["/tmp/acme-sample"], "reason": "role test"}

    for groups in ((ADMIN,), (HUNTER,), (TIER1,), (ADMIN, HUNTER)):
        server = await served(*groups)
        async with Client(server) as client:
            if "set_engagement" in GRANTS[groups[0]]:
                await client.call_tool("set_engagement", {"mode": "incident_response"})
            for tool, arguments in (
                ("run_endpoint_script", run),
                ("get_endpoint_script_run", {"action_id": "1"}),
                ("retrieve_endpoint_files", files),
            ):
                result = await client.call_tool(tool, arguments, raise_on_error=False)
                assert "not allowed to invoke" in _error_text(result), (groups, tool)
        assert server.fetcher.requests == []

    responders = await served(TIER2)
    async with Client(responders) as client:
        await client.call_tool("set_engagement", {"mode": "operations"})
        assert not await _listed(client) & ACTION_MODE_TOOLS
        refused = await client.call_tool("run_endpoint_script", run, raise_on_error=False)
        assert "engagement mode operations" in _error_text(refused)
        await client.call_tool("set_engagement", {"mode": "incident_response"})
        assert ACTION_MODE_TOOLS <= await _listed(client)


# --- Credential broker ---


@pytest.mark.parametrize("role", ROLES)
def test_each_role_gets_its_own_credential_profile(role):
    profile = json.loads(EXAMPLE["XSIAM_CREDENTIAL_PROFILES"])[role]["profile_name"]
    selection = select_xsiam_credentials(_principal(role), {"Authorization": "fallback"})
    assert selection.profile_name == profile
    assert selection.matched_group == role
    assert selection.auth_headers["Authorization"] != "fallback"


def test_a_principal_in_two_roles_gets_the_lowest_priority_profile():
    selection = select_xsiam_credentials(_principal(AUDITOR, TIER1, TIER2), {})
    assert selection.matched_group == TIER2
    selection = select_xsiam_credentials(_principal(AUTOMATION, ADMIN), {})
    assert selection.matched_group == ADMIN


def test_a_role_whose_key_is_not_provisioned_fails_closed(monkeypatch):
    monkeypatch.delenv("XSIAM_KEY_TIER1")
    with pytest.raises(CredentialBrokerError):
        select_xsiam_credentials(_principal(TIER1), {"Authorization": "fallback"})


@pytest.mark.asyncio
async def test_the_call_path_submits_the_key_of_the_selected_role(monkeypatch):
    # Below the broker: the real get_fetcher and Fetcher, with only the HTTP call replaced.
    from usecase import fetcher as fetcher_module

    submitted: list[tuple[str, str]] = []

    async def send_request(self, path, method="POST", data=None, headers=None, omit_papi_prefix=False, stream=False):
        submitted.append((path, self.api_key))
        return {"reply": [{"Dataset Name": "xdr_data", "Type": "SYSTEM"}]}

    async def ignore(event):
        return None

    monkeypatch.setattr(fetcher_module.Fetcher, "send_request", send_request)
    monkeypatch.setattr(audit_middleware, "emit_audit_event", ignore)
    monkeypatch.setattr(get_config(), "papi_url_env_key", "https://api-unit-test.example.test")

    async def list_datasets(*groups: str):
        monkeypatch.setattr(get_config(), "log_search_default_groups", ",".join(groups))
        server = await initialize_mcp_server("test-key", "test-key-id", "https://api.example.test")
        async with Client(server) as client:
            return await client.call_tool("list_log_datasets", {}, raise_on_error=False)

    tier1 = await list_datasets(TIER1)
    assert json.loads(tier1.content[0].text)["source"] == "xsiam_api"
    assert submitted == [("/xql/get_datasets", "synthetic-key-tier1")]

    both = await list_datasets(TIER1, ADMIN)
    assert json.loads(both.content[0].text)["source"] == "xsiam_api"
    assert submitted[1:] == [("/xql/get_datasets", "synthetic-key-admin")]

    # An unknown group is refused before any request; so is a role whose key is not provisioned,
    # even with its list cached from the first call.
    unknown = await list_datasets("Contractors")
    assert "not allowed to invoke" in _error_text(unknown)
    monkeypatch.delenv("XSIAM_KEY_TIER1")
    unprovisioned = await list_datasets(TIER1)
    assert "xdr_data" not in unprovisioned.content[0].text
    assert len(submitted) == 2


# --- The documentation table ---


def _documented_roles() -> dict[str, list[str]]:
    text = CONFIGURATION_DOC.read_text()
    start = text.index("## Example Role Policies")
    section = text[start : text.index("\n## ", start + 1)]
    rows: dict[str, list[str]] = {}
    for line in section.splitlines():
        match = re.match(r"^\|\s*`([^`]+)`\s*\|(.*)\|\s*$", line)
        if match:
            rows[match.group(1)] = [cell.strip() for cell in match.group(2).split("|")]
    return rows


def test_the_documented_role_table_matches_what_the_tests_assert():
    rows = _documented_roles()
    assert set(rows) == set(ROLES)
    for role, cells in rows.items():
        purpose, tools, datasets, raw_xql, actions = cells
        assert purpose
        # Tools: a count of the tools the policy names, or "All" for the wildcard role.
        if role == ADMIN:
            assert tools.startswith("All"), tools
            assert "*" in TOOL_POLICY[role]
        else:
            assert f"({len(TOOL_POLICY[role])})" in tools, (role, tools)
        # Datasets: a count, "All", or "None".
        if role == ADMIN:
            assert datasets.startswith("All")
        elif role == AUDITOR:
            assert datasets.startswith("None")
            assert not effective_datasets((role,))
        else:
            assert f"({len(DATASET_POLICY[role])})" in datasets, (role, datasets)
        assert raw_xql.startswith("Yes" if role in RAW_XQL_ROLES else "No"), (role, raw_xql)
        assert actions.startswith("Yes" if role in ACTION_ROLES else "No"), (role, actions)
