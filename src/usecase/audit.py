import hashlib
import json
import logging
import re
import time
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Any

import httpx

from config.config import get_config
from entities.MCPContext import MCPContext
from usecase.engagement import (
    ENGAGEMENT_MODES,
    ENGAGEMENT_SOURCES,
    SCOPE_LISTS,
    normalize_audit_token,
)

logger = logging.getLogger("cortex_xsiam_mcp.audit")

_AUDIT_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]{0,254}\Z")
SENSITIVE_ARGUMENT_MARKERS = ("api_key", "authorization", "bearer", "credential", "password", "secret", "token")


# Set only by the batch command, in process. No MCP request input can reach it.
_batch_audit: ContextVar[dict[str, Any] | None] = ContextVar("cortex_batch_audit", default=None)


@contextmanager
def batch_audit_scope(batch_id: str) -> Iterator[dict[str, Any]]:
    """Tag every tool audit event emitted inside the block with the batch id and call index.

    The server handles each request in a task that copied the context when the client
    connected, so the tag is one mutable dict. The caller sets ``call_index`` before each call.
    """
    tag: dict[str, Any] = {"id": batch_id, "call_index": None}
    token = _batch_audit.set(tag)
    try:
        yield tag
    finally:
        _batch_audit.reset(token)


class AuditExportError(RuntimeError):
    """Raised when an audit event cannot be exported and fail-closed mode is enabled."""


def stable_hash(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, default=str, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def _hash_text(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _contains_sensitive_name(name: str) -> bool:
    lowered = name.lower()
    return any(marker in lowered for marker in SENSITIVE_ARGUMENT_MARKERS)


def _redact_value(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: ("<redacted>" if _contains_sensitive_name(str(key)) else _redact_value(item)) for key, item in value.items()}
    if isinstance(value, list):
        return [_redact_value(item) for item in value]
    return value


def summarize_tool_arguments(tool_name: str, arguments: dict[str, Any] | None) -> dict[str, Any]:
    config = get_config()
    arguments = arguments or {}
    summary: dict[str, Any] = {
        "argument_names": sorted(arguments.keys()),
        "argument_hash": stable_hash(_redact_value(arguments)),
    }

    if "dataset" in arguments:
        summary["dataset"] = arguments.get("dataset")
    if "limit" in arguments:
        summary["limit"] = arguments.get("limit")
    if "dry_run" in arguments:
        summary["dry_run"] = arguments.get("dry_run")
    if "timeframe" in arguments:
        summary["timeframe_provided"] = arguments.get("timeframe") is not None
    if "probe" in arguments:
        summary["probe"] = arguments.get("probe") is True
    if "tenants" in arguments and isinstance(arguments.get("tenants"), list):
        summary["tenant_count"] = len(arguments["tenants"])
    if "filters" in arguments and isinstance(arguments.get("filters"), list):
        summary["filter_count"] = len(arguments["filters"])
        summary["filter_fields"] = sorted(
            {
                str(filter_item.get("field"))
                for filter_item in arguments["filters"]
                if isinstance(filter_item, dict) and filter_item.get("field")
            }
        )

    value = arguments.get("query")
    if isinstance(value, str) and value:
        summary["query_sha256"] = _hash_text(value)
        summary["query_length"] = len(value)
        if config.audit_log_include_query_text:
            summary["query"] = value

    if tool_name == "execute_xql_query" and "query" not in arguments:
        summary["raw_xql_requested"] = True

    if tool_name == "set_engagement":
        # Scope values, window, and notes stay out of the event; argument_hash covers them.
        mode = arguments.get("mode")
        summary["engagement_mode"] = mode if mode in ENGAGEMENT_MODES else "invalid"
        source = arguments.get("source", "agent_inferred")
        summary["engagement_source"] = source if source in ENGAGEMENT_SOURCES else "invalid"
        summary["case_id"] = normalize_audit_token(arguments.get("case_id"))
        summary["scope_counts"] = {
            name: len(arguments[name]) for name in SCOPE_LISTS if isinstance(arguments.get(name), list)
        }
        summary["window_provided"] = arguments.get("window") is not None
        summary["notes_provided"] = arguments.get("notes") is not None
    if tool_name == "record_fact":
        summary["fact_key"] = normalize_audit_token(arguments.get("key"))
        summary["evidence_query_id"] = normalize_audit_token(arguments.get("evidence_query_id"))
        summary["confidence"] = arguments.get("confidence") if arguments.get("confidence") in ("low", "medium", "high") else "invalid"
    if tool_name == "get_engagement_log":
        summary["case_id"] = normalize_audit_token(arguments.get("case_id"))

    return summary


def create_tool_audit_event(
    *,
    tool_name: str,
    phase: str,
    outcome: str,
    principal: MCPContext,
    arguments: dict[str, Any] | None = None,
    duration_ms: float | None = None,
    error: Exception | str | None = None,
    result_summary: dict[str, Any] | None = None,
    credential_summary: dict[str, Any] | None = None,
    xql_error_class: str | None = None,
    xql_upstream_error: dict[str, Any] | None = None,
    xql_start_attempts: list[dict[str, Any]] | None = None,
    output_redaction: dict[str, Any] | None = None,
) -> dict[str, Any]:
    config = get_config()
    event: dict[str, Any] = {
        "schema_version": "1.0",
        "event_type": "cortex_xsiam_mcp.tool_invocation",
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.now(UTC).isoformat(),
        "service": "cortex-xsiam-mcp-gateway",
        "phase": phase,
        "outcome": outcome,
        "tool": tool_name,
        "transport": config.mcp_transport,
        "principal": {
            "id": principal.principal_id,
            "groups": list(principal.groups),
        },
        "engagement": {
            "mode": principal.mode,
            "case_id": principal.case_id,
            "source": principal.engagement_source,
        },
        "request": summarize_tool_arguments(tool_name, arguments),
    }
    batch = _batch_audit.get()
    if batch:
        event["batch"] = dict(batch)
    if credential_summary:
        event["xsiam"] = credential_summary
    if duration_ms is not None:
        event["duration_ms"] = round(duration_ms, 3)
    if error is not None:
        event["error"] = _summarize_error(error)
    if result_summary:
        event["result"] = result_summary
    if xql_error_class:
        event["xql_error_class"] = xql_error_class
    if xql_upstream_error:
        # Status, attempt count, phase and the reference also written to the gateway log; never the upstream body.
        event["xql_upstream_error"] = {
            key: xql_upstream_error.get(key) for key in ("status", "attempts", "reference", "phase", "submitted")
        }
    if output_redaction:
        # Built by usecase.output_redaction from a per-call holder, never from tool output, and copied again
        # here through an allowlist: dataset names, counts and refusal rules. Never field names or values.
        event["output_redaction"] = _output_redaction_summary(output_redaction)
    if xql_start_attempts:
        # One entry per start_xql_query attempt, successful or not, so a retried start is visible.
        event["xql_start_attempts"] = [
            {"outcome": item.get("outcome"), "status": item.get("status")} for item in xql_start_attempts[:20]
        ]
    return event


def _output_redaction_summary(summary: dict[str, Any]) -> dict[str, Any]:
    from usecase.output_redaction import REFUSAL_RULES

    def name(value: Any) -> str:
        return value if isinstance(value, str) and _AUDIT_NAME_RE.match(value) else "<invalid>"

    def count(value: Any) -> int:
        return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0

    result: dict[str, Any] = {
        "applied": summary.get("applied") is True,
        "datasets": [name(item) for item in (summary.get("datasets") or [])[:32]],
        "fields_redacted": count(summary.get("fields_redacted")),
        "values_redacted": count(summary.get("values_redacted")),
    }
    refusals = []
    for item in (summary.get("refusals") or [])[:20]:
        if not isinstance(item, dict):
            continue
        entry = {"rule": item.get("rule") if item.get("rule") in REFUSAL_RULES else "unknown"}
        if item.get("dataset") is not None:
            entry["dataset"] = name(item.get("dataset"))
        refusals.append(entry)
    if refusals:
        result["refusals"] = refusals
    return result


def create_cost_guard_audit_event(
    *,
    decision: str,
    outcome: str,
    principal: MCPContext,
    tool: str | None,
    details: dict[str, Any],
) -> dict[str, Any]:
    """Build a cost guard decision event. Callers pass hashes and units only, never query or approval text."""
    config = get_config()
    event = {
        "schema_version": "1.0",
        "event_type": "cortex_xsiam_mcp.cost_guard",
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.now(UTC).isoformat(),
        "service": "cortex-xsiam-mcp-gateway",
        "decision": decision,
        "outcome": outcome,
        "tool": tool,
        "transport": config.mcp_transport,
        "principal": {
            "id": principal.principal_id,
            "groups": list(principal.groups),
        },
        "cost_guard": {key: value for key, value in details.items() if value is not None},
    }
    batch = _batch_audit.get()
    if batch:
        event["batch"] = dict(batch)
    return event


def create_script_run_audit_event(
    *,
    decision: str,
    outcome: str,
    principal: MCPContext,
    tool: str,
    details: dict[str, Any],
) -> dict[str, Any]:
    """Build an endpoint script decision event.

    Callers pass identifiers, counts, parameter names and hashes only: never parameter
    values, approval text, script output or a download link.
    """
    config = get_config()
    event = {
        "schema_version": "1.0",
        "event_type": "cortex_xsiam_mcp.script_run",
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.now(UTC).isoformat(),
        "service": "cortex-xsiam-mcp-gateway",
        "decision": decision,
        "outcome": outcome,
        "tool": tool,
        "transport": config.mcp_transport,
        "principal": {
            "id": principal.principal_id,
            "groups": list(principal.groups),
        },
        "engagement": {
            "mode": principal.mode,
            "case_id": principal.case_id,
            "source": principal.engagement_source,
        },
        "script_run": {key: value for key, value in details.items() if value is not None},
    }
    batch = _batch_audit.get()
    if batch:
        event["batch"] = dict(batch)
    return event


def create_triage_audit_event(
    *,
    decision: str,
    outcome: str,
    principal: MCPContext,
    tool: str,
    details: dict[str, Any],
) -> dict[str, Any]:
    """Build a triage tool event: case details, playbook-run lookup and endpoint file retrieval.

    Callers pass identifiers, counts, requested paths, sizes and hashes only: never file
    content, alert or war-room text, approval text, a download link or credentials.
    """
    config = get_config()
    return {
        "schema_version": "1.0",
        "event_type": "cortex_xsiam_mcp.triage",
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.now(UTC).isoformat(),
        "service": "cortex-xsiam-mcp-gateway",
        "decision": decision,
        "outcome": outcome,
        "tool": tool,
        "transport": config.mcp_transport,
        "principal": {
            "id": principal.principal_id,
            "groups": list(principal.groups),
        },
        "engagement": {
            "mode": principal.mode,
            "case_id": principal.case_id,
            "source": principal.engagement_source,
        },
        "triage": {key: value for key, value in details.items() if value is not None},
    }



def create_response_action_audit_event(
    *,
    decision: str,
    outcome: str,
    principal: MCPContext,
    tool: str,
    details: dict[str, Any],
) -> dict[str, Any]:
    """Build a response action event: isolation, quarantine, hash lists, scans, case and alert updates.

    Callers pass identifiers, counts, hashes, allowlisted field values and the stated reason only:
    never approval text, a free-text comment, endpoint names or users, an XSIAM reply body or
    credentials.
    """
    config = get_config()
    event = {
        "schema_version": "1.0",
        "event_type": "cortex_xsiam_mcp.response_action",
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.now(UTC).isoformat(),
        "service": "cortex-xsiam-mcp-gateway",
        "decision": decision,
        "outcome": outcome,
        "tool": tool,
        "transport": config.mcp_transport,
        "principal": {
            "id": principal.principal_id,
            "groups": list(principal.groups),
        },
        "engagement": {
            "mode": principal.mode,
            "case_id": principal.case_id,
            "source": principal.engagement_source,
        },
        "response_action": {key: value for key, value in details.items() if value is not None},
    }
    batch = _batch_audit.get()
    if batch:
        event["batch"] = dict(batch)
    return event


MAX_LEARNING_AUDIT_CHANGES = 100


def create_learning_audit_event(
    *,
    operation: str,
    principal: MCPContext,
    changes: list[dict[str, Any]],
    trigger: str | None = None,
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build one audit event for a write to the learned store.

    Each change names the entry, its kind and dataset, the action (learned, confirmed,
    promoted, demoted, expired, reverted), the evidence query ids and the counters after
    the change. Facts are short validated tokens, never result text.
    """
    config = get_config()
    actions: dict[str, int] = {}
    for change in changes:
        action = str(change.get("action"))
        actions[action] = actions.get(action, 0) + 1
    event: dict[str, Any] = {
        "schema_version": "1.0",
        "event_type": "cortex_xsiam_mcp.learning",
        "event_id": str(uuid.uuid4()),
        "timestamp": datetime.now(UTC).isoformat(),
        "service": "cortex-xsiam-mcp-gateway",
        "operation": operation,
        "transport": config.mcp_transport,
        "principal": {
            "id": principal.principal_id,
            "groups": list(principal.groups),
        },
        "change_count": len(changes),
        "actions": actions,
        "changes": changes[:MAX_LEARNING_AUDIT_CHANGES],
        "changes_truncated": len(changes) > MAX_LEARNING_AUDIT_CHANGES,
    }
    if trigger:
        event["trigger"] = trigger
    if details:
        event["details"] = details
    return event


def _summarize_error(error: Exception | str) -> dict[str, Any]:
    error_type = type(error).__name__ if isinstance(error, Exception) else "Error"
    message = str(error)
    return {
        "type": error_type,
        "message_sha256": _hash_text(message),
        "message_length": len(message),
    }


async def emit_audit_event(event: dict[str, Any]) -> None:
    config = get_config()
    if not config.audit_log_enabled:
        return

    payload = json.dumps(event, sort_keys=True, separators=(",", ":"), default=str)
    logger.info(payload)

    if not config.audit_log_xsiam_http_collector_enabled:
        return

    try:
        await _send_to_xsiam_http_collector(payload)
    except Exception as e:
        logger.exception("Failed to export audit event to Cortex XSIAM HTTP Collector: %s", e)
        if config.audit_log_fail_closed:
            raise AuditExportError("Audit export failed and AUDIT_LOG_FAIL_CLOSED is enabled") from e


async def _send_to_xsiam_http_collector(payload: str) -> None:
    config = get_config()
    if not config.audit_log_xsiam_http_collector_url:
        raise AuditExportError("AUDIT_LOG_XSIAM_HTTP_COLLECTOR_URL is required when XSIAM audit export is enabled")
    if not config.audit_log_xsiam_http_collector_api_key:
        raise AuditExportError("AUDIT_LOG_XSIAM_HTTP_COLLECTOR_API_KEY is required when XSIAM audit export is enabled")

    headers = {
        "Authorization": config.audit_log_xsiam_http_collector_api_key,
        "Content-Type": "application/json",
    }
    async with httpx.AsyncClient(timeout=config.audit_log_xsiam_http_collector_timeout_seconds) as client:
        response = await client.post(config.audit_log_xsiam_http_collector_url, content=f"{payload}\n", headers=headers)
        response.raise_for_status()


def now_monotonic() -> float:
    return time.monotonic()
