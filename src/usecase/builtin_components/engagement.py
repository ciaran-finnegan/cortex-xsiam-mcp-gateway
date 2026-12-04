import logging
from dataclasses import replace
from typing import Annotated, Any, Literal

import mcp.types
from fastmcp import Context, FastMCP
from pydantic import Field

from usecase import cost_guard
from usecase import engagement as engagement_state
from usecase.base_module import BaseModule
from usecase.dataset_query import QueryTimeframe
from usecase.engagement import (
    EngagementError,
    EngagementStoreError,
    build_engagement,
    get_mode_policy,
    needs_user_confirmation,
)
from usecase.identity import resolve_mcp_context
from usecase.tool_policy import authorize_tool

logger = logging.getLogger(__name__)

# Named in the set_engagement reply for incident_response, so the agent need not make a second call to learn them.
INCIDENT_RESPONSE_FIRST_STEPS: tuple[tuple[str, str], ...] = (
    ("dataset_health", "Call with check_expected=true first: it reports expected log sources that are stale, empty or missing."),
    ("get_dataset_query_guidance", "Read the workflow for this mode."),
    ("resolve_entity", "Resolve a host, user or address before querying by it. Never guess an IP address."),
    ("entity_activity", "See what an entity has been doing across datasets."),
    ("firewall_traffic", "Aggregate firewall traffic between two things."),
    ("firewall_verdict", "Find out whether the firewall is dropping traffic."),
)


async def _first_steps(ctx: Context, principal, mode: str) -> list[dict[str, str]]:
    """Helpers the caller can run in this mode. A tool that is not registered, or that policy hides or denies, is not named."""
    if mode != "incident_response":
        return []
    try:
        registered = {tool.name for tool in await ctx.fastmcp.list_tools(run_middleware=False)}
    except Exception as e:
        logger.debug("Could not list registered tools: %s", type(e).__name__)
        return []
    return [
        {"tool": name, "use": use}
        for name, use in INCIDENT_RESPONSE_FIRST_STEPS
        if name in registered and authorize_tool(principal, name).allowed
    ]


ModeName = Literal["incident_response", "threat_hunt", "operations", "unset"]
SourceName = Literal["human", "agent_inferred", "header"]


async def set_engagement(
    ctx: Context,
    mode: Annotated[
        ModeName,
        Field(description="incident_response, threat_hunt, operations, or unset. Modes only narrow what your groups grant."),
    ],
    source: Annotated[
        SourceName,
        Field(
            description=(
                "Who chose the mode: human (the user answered), agent_inferred (you inferred it from the request), "
                "or header (a client or gateway header supplied it). Agent-inferred modes stay flagged for confirmation."
            )
        ),
    ] = "agent_inferred",
    case_id: Annotated[
        str | None,
        Field(description="Case or ticket identifier. With a case store configured, an existing case's scope is restored for omitted fields."),
    ] = None,
    iocs: Annotated[
        list[str] | None,
        Field(description="Indicator IPs, CIDRs, hostnames or domains, and MD5/SHA1/SHA256 file hashes."),
    ] = None,
    internal: Annotated[
        list[str] | None,
        Field(description="Internal address ranges or domains as IPs, CIDRs, or hostnames."),
    ] = None,
    front_ends: Annotated[
        list[str] | None,
        Field(description="Internet-facing front ends (load balancers, gateways) as IPs, CIDRs, or hostnames."),
    ] = None,
    servers: Annotated[
        list[str] | None,
        Field(description="Servers in scope as IPs, CIDRs, or hostnames."),
    ] = None,
    window: Annotated[
        QueryTimeframe | None,
        Field(description="Engagement time window. Relative windows are frozen to absolute epoch milliseconds when set."),
    ] = None,
    notes: Annotated[
        str | None,
        Field(description="Short free-text notes, at most 2000 characters. Stored and returned as untrusted data."),
    ] = None,
) -> dict[str, Any]:
    """Record the engagement mode and scope for this session before the first query.

    Infer the mode from the request when it is obvious, otherwise ask the user one short
    question; never ask the user to fill in these fields. Scope is stored server-side so
    later queries can reuse it instead of re-sending indicator lists. Changing the mode or
    case invalidates existing continuation cursors.
    """
    principal = resolve_mcp_context(ctx)
    try:
        engagement, omitted = build_engagement(
            mode=mode,
            source=source,
            case_id=case_id,
            iocs=iocs,
            internal=internal,
            front_ends=front_ends,
            servers=servers,
            window=window,
            notes=notes,
        )
        result = await engagement_state.set_session_engagement(ctx, principal, engagement, omitted)
    except (EngagementError, EngagementStoreError, ValueError) as e:
        return {"success": False, "error": str(e)}

    await _notify_tool_list_changed(ctx)
    current = result["engagement"]
    policy = get_mode_policy(current.mode)
    first_steps = await _first_steps(ctx, replace(principal, mode=current.mode, case_id=current.case_id), current.mode)
    reply = {
        "success": True,
        "engagement": _engagement_view(current),
        "confirm_with_user": needs_user_confirmation(current),
        "previous_mode": result["previous_mode"],
        "resumed_from_case": result["resumed_from_case"],
        "case_store": result["case_store"],
        "mode_policy": policy.model_dump(mode="json"),
        "next_step": "Call get_dataset_query_guidance for the workflow of this mode, then re-list tools.",
    }
    if first_steps:
        reply["first_steps"] = first_steps
    try:
        notice = await engagement_state.take_seed_estimate_notice(ctx, principal)
    except (EngagementError, EngagementStoreError, ValueError):
        notice = None
    if notice:
        reply["cost_estimates_notice"] = notice
    return reply


async def get_engagement(ctx: Context) -> dict[str, Any]:
    """Return the current engagement scope, the mode's policy defaults, this session's recorded XQL spend,
    and this gateway's view of the quota position: remaining units today (an estimate with its source and
    age), the reserve, and usable units."""
    principal = resolve_mcp_context(ctx)
    try:
        current = await engagement_state.load_engagement(ctx, principal)
        spend = await engagement_state.get_session_spend(ctx, principal)
        case_spend = await engagement_state.get_case_spend(ctx, principal)
        policy = get_mode_policy(current.mode)
        store = engagement_state.get_engagement_store()
    except (EngagementError, EngagementStoreError, ValueError) as e:
        return {"success": False, "error": str(e)}
    budget_spent = max(spend["units"], case_spend["units"] if case_spend else 0.0)
    return {
        "success": True,
        "engagement": _engagement_view(current),
        "confirm_with_user": needs_user_confirmation(current),
        "mode_policy": policy.model_dump(mode="json"),
        "session_spend": {
            **spend,
            "budget_units": policy.session_budget_units,
            "budget_remaining_units": round(max(policy.session_budget_units - budget_spent, 0.0), 6),
        },
        "case_spend": case_spend,
        "budget_basis": "case" if case_spend and case_spend["units"] > spend["units"] else "session",
        "case_store": "enabled" if store is not None else "disabled",
        "tenant_quota": await _tenant_quota(ctx),
    }


async def _tenant_quota(ctx: Context) -> dict[str, Any]:
    # Numbers and fixed text only: this gateway process's estimate, labelled with its source and age, not the
    # tenant's exact balance. A failure to read the quota never fails get_engagement.
    try:
        return await cost_guard.tenant_quota_position(ctx)
    except Exception as e:
        logger.warning("Tenant quota position unavailable: %s", type(e).__name__)
        return {"remaining_units": None, "usable_units": None}


async def record_fact(
    ctx: Context,
    key: Annotated[
        str,
        Field(description="Lowercase fact key such as initial_access.vector or c2.ip."),
    ],
    value: Annotated[
        str | int | float | bool,
        Field(description="Fact value, at most 1024 characters. Stored and returned as untrusted data."),
    ],
    evidence_query_id: Annotated[
        str,
        Field(description="query_id of a query this engagement ran that supports the fact."),
    ],
    confidence: Annotated[
        Literal["low", "medium", "high"],
        Field(description="How well the evidence supports the fact."),
    ],
) -> dict[str, Any]:
    """Record a finding for the current engagement, tied to the query that proves it."""
    principal = resolve_mcp_context(ctx)
    try:
        fact = await engagement_state.record_fact(
            ctx,
            principal,
            key=key,
            value=value,
            evidence_query_id=evidence_query_id,
            confidence=confidence,
        )
    except (EngagementError, EngagementStoreError, ValueError) as e:
        return {"success": False, "error": str(e)}
    return {"success": True, "fact": fact}


async def get_engagement_log(
    ctx: Context,
    case_id: Annotated[
        str | None,
        Field(description="Case to read. Omit for this session's log. Only your own cases are readable."),
    ] = None,
) -> dict[str, Any]:
    """Return recorded facts and executed queries (dataset, window, rows, units, duration) for a case or this session."""
    principal = resolve_mcp_context(ctx)
    try:
        log = await engagement_state.get_engagement_log(ctx, principal, case_id)
    except (EngagementError, EngagementStoreError, ValueError) as e:
        return {"success": False, "error": str(e)}
    return {"success": True, **log}


def _engagement_view(current) -> dict[str, Any]:
    view = current.model_dump(mode="json")
    view["notes_trust"] = "untrusted_data"
    return view


async def _notify_tool_list_changed(ctx: Context) -> None:
    # The mode can hide tools, so prompt clients to re-list. Best effort only.
    try:
        await ctx.send_notification(mcp.types.ToolListChangedNotification())
    except Exception as e:
        logger.debug("Could not send tools/list_changed: %s", type(e).__name__)


class EngagementModule(BaseModule):
    """Session engagement mode, investigation scope, findings, and query telemetry."""

    def register_tools(self):
        self._add_tool(set_engagement)
        self._add_tool(get_engagement)
        self._add_tool(record_fact)
        self._add_tool(get_engagement_log)

    def register_resources(self):
        pass

    def __init__(self, mcp: FastMCP):
        super().__init__(mcp)
