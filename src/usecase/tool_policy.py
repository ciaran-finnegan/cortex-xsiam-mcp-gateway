import json
from dataclasses import dataclass

from config.config import get_config
from entities.MCPContext import MCPContext
from usecase.engagement import (
    FILE_RETRIEVAL_TOOL_NAMES,
    RESPONSE_ACTION_TOOL_NAMES,
    SCRIPT_RUN_TOOL_NAMES,
    hidden_tools_for_mode,
)
from usecase.log_policy import ToolAuthorizationError

ALL_TOOLS = "*"
# Tools that also need membership of SCRIPT_RUN_GROUPS. A "*" grant is not enough for these.
SCRIPT_RUN_GRANT_TOOLS: tuple[str, ...] = ("run_endpoint_script", "get_endpoint_script_run")

# Response action features. Each has its own <FEATURE>_ENABLED switch and <FEATURE>_GROUPS list,
# named after the key in upper case. A "*" tool grant is not enough for any of these tools.
RESPONSE_ACTION_FEATURES: dict[str, tuple[str, ...]] = {
    # Containment and its undo are separate features, so an operator can grant one without the other.
    "endpoint_isolation": ("isolate_endpoint",),
    "endpoint_release": ("unisolate_endpoint",),
    "file_quarantine": ("quarantine_file",),
    "file_restore": ("restore_file",),
    "hash_blocklist": ("block_hash",),
    "hash_allowlist": ("allow_hash",),
    "endpoint_scan": ("scan_endpoint",),
    "case_update": ("update_case",),
    "alert_update": ("update_alert",),
}
# get_endpoint_action_status follows the actions that return an XSIAM action id. It is available
# while at least one of these features is on, to members of that feature's groups.
ACTION_STATUS_TOOL = "get_endpoint_action_status"
ACTION_STATUS_FEATURES: tuple[str, ...] = (
    "endpoint_isolation",
    "endpoint_release",
    "file_quarantine",
    "file_restore",
    "endpoint_scan",
)


@dataclass(frozen=True)
class ToolPolicyDecision:
    allowed: bool
    principal_id: str
    tool_name: str
    matched_group: str | None = None
    allowed_tools: tuple[str, ...] = ()
    reason: str = ""
    rule: str = ""


def get_tool_policy() -> dict[str, tuple[str, ...]]:
    raw_policy = get_config().tool_access_policy
    try:
        parsed = json.loads(raw_policy or "{}")
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid TOOL_ACCESS_POLICY JSON: {e}") from e

    if not isinstance(parsed, dict):
        raise ValueError("TOOL_ACCESS_POLICY must be a JSON object mapping groups to tools")

    policy: dict[str, tuple[str, ...]] = {}
    for group, tools in parsed.items():
        if isinstance(tools, str):
            tool_values = (tools,)
        elif isinstance(tools, list) and all(isinstance(tool, str) for tool in tools):
            tool_values = tuple(tools)
        else:
            raise ValueError(f"Tool policy for group {group} must be a string or list of strings")
        policy[str(group)] = tuple(tool.strip() for tool in tool_values if tool.strip())

    return policy


def authorize_tool(context: MCPContext, tool_name: str) -> ToolPolicyDecision:
    """Allow a tool only when group policy grants it and the engagement mode does not hide it.

    The mode is applied strictly after the group decision, so it can remove a tool
    from what the groups grant but can never add one.
    """
    decision = _authorize_tool_by_groups(context, tool_name)
    if not decision.allowed:
        return decision
    # The feature gate comes before the mode, so a caller is never told to change mode for a
    # tool that is switched off or that its groups cannot run in any mode.
    refusal = script_run_refusal(context, tool_name)
    if refusal is not None:
        return ToolPolicyDecision(
            allowed=False,
            principal_id=context.principal_id,
            tool_name=tool_name,
            reason=refusal[1],
            rule=refusal[0],
        )
    if tool_name in hidden_tools_for_mode(context.mode):
        return ToolPolicyDecision(
            allowed=False,
            principal_id=context.principal_id,
            tool_name=tool_name,
            matched_group=decision.matched_group,
            reason=f"tool is hidden in engagement mode {context.mode}",
            rule="mode",
        )
    return decision


def get_script_run_groups() -> tuple[str, ...]:
    return tuple(group.strip() for group in get_config().script_run_groups.split(",") if group.strip())


def script_run_refusal(context: MCPContext, tool_name: str) -> tuple[str, str] | None:
    """Return (rule, reason) when the endpoint script feature gate refuses a tool, else None.

    The gate only narrows: it runs after group policy has allowed the tool. Run and result
    tools need an explicit SCRIPT_RUN_GROUPS membership as well as the tool policy grant.
    """
    if tool_name in FILE_RETRIEVAL_TOOL_NAMES:
        return file_retrieval_refusal(context, tool_name)
    if tool_name in RESPONSE_ACTION_TOOL_NAMES:
        return response_action_refusal(context, tool_name)
    if tool_name not in SCRIPT_RUN_TOOL_NAMES:
        return None
    if not get_config().script_run_enabled:
        return "disabled", "endpoint script execution is disabled (SCRIPT_RUN_ENABLED=false)"
    if tool_name in SCRIPT_RUN_GRANT_TOOLS:
        granted = get_script_run_groups()
        if not any(group in granted for group in context.groups):
            return "group_required", "principal is not in a group listed in SCRIPT_RUN_GROUPS"
    return None


def get_file_retrieval_groups() -> tuple[str, ...]:
    return tuple(group.strip() for group in get_config().file_retrieval_groups.split(",") if group.strip())


def file_retrieval_refusal(context: MCPContext, tool_name: str) -> tuple[str, str] | None:
    """Return (rule, reason) when the endpoint file retrieval gate refuses a tool, else None.

    Like the script-run gate it only narrows: a ``*`` tool grant is not enough, the principal
    must also be in a group named in FILE_RETRIEVAL_GROUPS, and there is no wildcard group.
    """
    if tool_name not in FILE_RETRIEVAL_TOOL_NAMES:
        return None
    if not get_config().file_retrieval_enabled:
        return "disabled", "endpoint file retrieval is disabled (FILE_RETRIEVAL_ENABLED=false)"
    granted = get_file_retrieval_groups()
    if not any(group in granted for group in context.groups):
        return "group_required", "principal is not in a group listed in FILE_RETRIEVAL_GROUPS"
    return None


def feature_for_tool(tool_name: str) -> str | None:
    for feature, tools in RESPONSE_ACTION_FEATURES.items():
        if tool_name in tools:
            return feature
    return None


def feature_enabled(feature: str) -> bool:
    return bool(getattr(get_config(), f"{feature}_enabled"))


def feature_groups(feature: str) -> tuple[str, ...]:
    raw = str(getattr(get_config(), f"{feature}_groups"))
    return tuple(group.strip() for group in raw.split(",") if group.strip())


def action_status_enabled() -> bool:
    return any(feature_enabled(feature) for feature in ACTION_STATUS_FEATURES)


def response_action_refusal(context: MCPContext, tool_name: str) -> tuple[str, str] | None:
    """Return (rule, reason) when a response action feature gate refuses a tool, else None.

    Like the script-run gate it only narrows: the principal must also be in a group named in
    the feature's <FEATURE>_GROUPS, and there is no wildcard group.
    """
    if tool_name == ACTION_STATUS_TOOL:
        enabled = [feature for feature in ACTION_STATUS_FEATURES if feature_enabled(feature)]
        if not enabled:
            names = ", ".join(f"{feature.upper()}_ENABLED" for feature in ACTION_STATUS_FEATURES)
            return "disabled", f"no endpoint action feature is enabled ({names} are all false)"
        if not any(group in feature_groups(feature) for feature in enabled for group in context.groups):
            names = ", ".join(f"{feature.upper()}_GROUPS" for feature in enabled)
            return "group_required", f"principal is not in a group listed in {names}"
        return None
    feature = feature_for_tool(tool_name)
    if feature is None:
        return None
    if not feature_enabled(feature):
        return "disabled", f"{tool_name} is disabled ({feature.upper()}_ENABLED=false)"
    if not any(group in feature_groups(feature) for group in context.groups):
        return "group_required", f"principal is not in a group listed in {feature.upper()}_GROUPS"
    return None


def _authorize_tool_by_groups(context: MCPContext, tool_name: str) -> ToolPolicyDecision:
    policy = get_tool_policy()

    for group in context.groups:
        allowed_tools = policy.get(group)
        if not allowed_tools:
            continue
        if ALL_TOOLS in allowed_tools or tool_name in allowed_tools:
            return ToolPolicyDecision(
                allowed=True,
                principal_id=context.principal_id,
                tool_name=tool_name,
                matched_group=group,
                allowed_tools=allowed_tools,
                reason="tool allowed by group policy",
            )

    allowed_for_groups = tuple(sorted({tool for group in context.groups for tool in policy.get(group, ())}))
    return ToolPolicyDecision(
        allowed=False,
        principal_id=context.principal_id,
        tool_name=tool_name,
        allowed_tools=allowed_for_groups,
        reason="tool is not allowed for principal groups",
    )


def ensure_tool_authorized(context: MCPContext, tool_name: str) -> ToolPolicyDecision:
    decision = authorize_tool(context, tool_name)
    if not decision.allowed:
        if decision.matched_group is not None:
            raise ToolAuthorizationError(
                f"Tool {tool_name} is not allowed in engagement mode {context.mode}; "
                "call set_engagement with a mode whose policy exposes it"
            )
        if decision.rule in ("disabled", "group_required"):
            raise ToolAuthorizationError(
                f"Principal {decision.principal_id} is not allowed to invoke tool {tool_name}: {decision.reason}"
            )
        raise ToolAuthorizationError(
            f"Principal {decision.principal_id} is not allowed to invoke tool {tool_name}"
        )
    return decision
