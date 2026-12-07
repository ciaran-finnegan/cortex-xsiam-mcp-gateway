import logging
from collections.abc import Awaitable, Callable
from typing import Annotated, Any

from fastmcp import Context, FastMCP
from pydantic import Field

from entities.exceptions import PAPIClientError
from usecase import response_actions
from usecase.base_module import BaseModule
from usecase.response_actions import ResponseActionRefusal
from usecase.script_run import APPROVAL_ARGUMENT_DESCRIPTION, MAX_REASON_CHARS
from usecase.tool_policy import action_status_enabled, feature_enabled

logger = logging.getLogger(__name__)

APPROVAL = Annotated[str | None, Field(description=APPROVAL_ARGUMENT_DESCRIPTION)]
REASON_DESCRIPTION = (
    f"Why this action is needed, at most {MAX_REASON_CHARS} characters. Required. Shown to the analyst who approves "
    "it and kept in the audit log."
)
ENDPOINT_IDS = Annotated[
    list[str], Field(description="Endpoint ids from get_filtered_endpoints or get_case_details. No wildcard or 'all'.")
]
CASE_FOR_HASHES = Annotated[
    str | None,
    Field(
        description=(
            "Optional case id whose file artifacts name these hashes. The approval prompt then shows each file's "
            "name and WildFire verdict from that case; XSIAM has no lookup by hash alone."
        )
    ),
]
SHA256 = "A SHA-256 file hash: 64 hexadecimal characters. MD5 and SHA-1 are refused."
APPROVAL_DOC = (
    "Every call needs the analyst's approval. When the client supports elicitation the gateway asks the analyst "
    "directly. Otherwise the first call is refused with rule approval_required and an approval prompt to show the "
    "analyst in full; call again with the same arguments and their own typed words as approval. An approval covers "
    "that exact request only, for 15 minutes. Never write an approval yourself."
)


async def _guarded(name: str, call: Callable[[], Awaitable[dict[str, Any]]]) -> dict[str, Any]:
    try:
        return await call()
    except ResponseActionRefusal as e:
        logger.info("%s refused: %s", name, e.payload["rule"])
        return e.payload
    except Exception as e:
        logger.info("%s failed: %s", name, type(e).__name__)
        return {"success": False, "executed": False, "error": f"{name} failed: {_error_text(e)}"}


def _error_text(error: Exception) -> str:
    # PAPI client errors are metadata only (path and status). Anything else is reported by type.
    if isinstance(error, TimeoutError):
        return "XSIAM did not answer within SCRIPT_RUN_API_TIMEOUT_SECONDS"
    return str(error) if isinstance(error, PAPIClientError) else type(error).__name__


async def isolate_endpoint(
    ctx: Context,
    endpoint_ids: ENDPOINT_IDS,
    reason: Annotated[str, Field(description=REASON_DESCRIPTION)],
    approval: APPROVAL = None,
) -> dict[str, Any]:
    """Network-isolate endpoints through XSIAM. High impact: the endpoint keeps only its Cortex agent connection.

    Before approval the gateway reads each endpoint's name, platform, last-seen time, users and
    isolation state and shows them. It refuses an endpoint already isolated or with an isolation
    change pending, and names on the operator's deny list. At most ENDPOINT_ISOLATION_MAX_ENDPOINTS
    per call. Returns an action_id to follow with get_endpoint_action_status.
    """
    return await _guarded(
        "Endpoint isolation",
        lambda: response_actions.isolate(ctx, endpoint_ids=endpoint_ids, reason=reason, approval=approval),
    )


isolate_endpoint.__doc__ = f"{isolate_endpoint.__doc__}\n    {APPROVAL_DOC}\n"


async def unisolate_endpoint(
    ctx: Context,
    endpoint_ids: ENDPOINT_IDS,
    reason: Annotated[str, Field(description=REASON_DESCRIPTION)],
    approval: APPROVAL = None,
) -> dict[str, Any]:
    """Release endpoints from network isolation through XSIAM.

    Shows each endpoint's name, platform, last-seen time, users and isolation state for approval,
    and refuses an endpoint that is not isolated or has a change pending. At most
    ENDPOINT_RELEASE_MAX_ENDPOINTS per call. Returns an action_id.
    """
    return await _guarded(
        "Endpoint release",
        lambda: response_actions.unisolate(ctx, endpoint_ids=endpoint_ids, reason=reason, approval=approval),
    )


unisolate_endpoint.__doc__ = f"{unisolate_endpoint.__doc__}\n    {APPROVAL_DOC}\n"


async def quarantine_file(
    ctx: Context,
    endpoint_ids: ENDPOINT_IDS,
    file_path: Annotated[
        str,
        Field(description="Exact absolute path of the file in the endpoints' own style (C:\\dir\\file or /dir/file)."),
    ],
    file_hash: Annotated[str, Field(description=SHA256)],
    reason: Annotated[str, Field(description=REASON_DESCRIPTION)],
    approval: APPROVAL = None,
) -> dict[str, Any]:
    """Quarantine one file, by path and SHA-256, on named endpoints through XSIAM. Returns an action_id.

    At most FILE_QUARANTINE_MAX_ENDPOINTS endpoints per call. Credential stores and other paths on the
    file retrieval deny list, and endpoint names on the operator's deny list, are refused.
    """
    return await _guarded(
        "File quarantine",
        lambda: response_actions.quarantine(
            ctx, endpoint_ids=endpoint_ids, file_path=file_path, file_hash=file_hash, reason=reason, approval=approval
        ),
    )


quarantine_file.__doc__ = f"{quarantine_file.__doc__}\n    {APPROVAL_DOC}\n"


async def restore_file(
    ctx: Context,
    endpoint_id: Annotated[str, Field(description="The one endpoint to restore the file on.")],
    file_hash: Annotated[str, Field(description=SHA256)],
    reason: Annotated[str, Field(description=REASON_DESCRIPTION)],
    approval: APPROVAL = None,
) -> dict[str, Any]:
    """Restore a quarantined file, by SHA-256, on one named endpoint through XSIAM. Returns an action_id."""
    return await _guarded(
        "File restore",
        lambda: response_actions.restore(
            ctx, endpoint_id=endpoint_id, file_hash=file_hash, reason=reason, approval=approval
        ),
    )


restore_file.__doc__ = f"{restore_file.__doc__}\n    {APPROVAL_DOC}\n"


async def block_hash(
    ctx: Context,
    hashes: Annotated[list[str], Field(description=f"{SHA256} At most HASH_BLOCKLIST_MAX_HASHES per call.")],
    reason: Annotated[str, Field(description=REASON_DESCRIPTION + " Stored as the block list comment in XSIAM.")],
    case_id: CASE_FOR_HASHES = None,
    approval: APPROVAL = None,
) -> dict[str, Any]:
    """Add file hashes to the XSIAM block list, so those files cannot run on any endpoint."""
    return await _guarded(
        "Hash block", lambda: response_actions.block_hashes(ctx, hashes=hashes, reason=reason, approval=approval, case_id=case_id)
    )


block_hash.__doc__ = f"{block_hash.__doc__}\n    {APPROVAL_DOC}\n"


async def allow_hash(
    ctx: Context,
    hashes: Annotated[list[str], Field(description=f"{SHA256} At most HASH_ALLOWLIST_MAX_HASHES per call.")],
    reason: Annotated[str, Field(description=REASON_DESCRIPTION + " Stored as the allow list comment in XSIAM.")],
    case_id: CASE_FOR_HASHES = None,
    approval: APPROVAL = None,
) -> dict[str, Any]:
    """Add file hashes to the XSIAM allow list, so those files may run on every endpoint even if malicious."""
    return await _guarded(
        "Hash allow", lambda: response_actions.allow_hashes(ctx, hashes=hashes, reason=reason, approval=approval, case_id=case_id)
    )


allow_hash.__doc__ = f"{allow_hash.__doc__}\n    {APPROVAL_DOC}\n"


async def scan_endpoint(
    ctx: Context,
    endpoint_ids: ENDPOINT_IDS,
    reason: Annotated[str, Field(description=REASON_DESCRIPTION)],
    approval: APPROVAL = None,
) -> dict[str, Any]:
    """Start a malware scan on named endpoints through XSIAM. Returns an action_id.

    At most ENDPOINT_SCAN_MAX_ENDPOINTS per call; there is no 'all endpoints' form.
    """
    return await _guarded(
        "Endpoint scan", lambda: response_actions.scan(ctx, endpoint_ids=endpoint_ids, reason=reason, approval=approval)
    )


scan_endpoint.__doc__ = f"{scan_endpoint.__doc__}\n    {APPROVAL_DOC}\n"


async def update_case(
    ctx: Context,
    case_id: Annotated[str, Field(description="Case id, a whole number, from get_cases.")],
    reason: Annotated[str, Field(description=REASON_DESCRIPTION)],
    status: Annotated[str | None, Field(description="New, In Progress or Resolved (operator may narrow).")] = None,
    resolve_reason: Annotated[
        str | None, Field(description="Required with status Resolved, e.g. 'Resolved - False Positive'.")
    ] = None,
    comment: Annotated[str | None, Field(description="Resolution comment, only with status Resolved.")] = None,
    assignee: Annotated[str | None, Field(description="Email address of the user to assign the case to.")] = None,
    approval: APPROVAL = None,
) -> dict[str, Any]:
    """Change a case's status, resolution or assignee in XSIAM. Only allow-listed fields and values.

    The approval prompt shows the case's current name, status, severity and assignee next to
    the requested changes.
    """
    return await _guarded(
        "Case update",
        lambda: response_actions.update_case(
            ctx,
            case_id=case_id,
            status=status,
            resolve_reason=resolve_reason,
            comment=comment,
            assignee=assignee,
            reason=reason,
            approval=approval,
        ),
    )


update_case.__doc__ = f"{update_case.__doc__}\n    {APPROVAL_DOC}\n"


async def update_alert(
    ctx: Context,
    alert_ids: Annotated[
        list[str], Field(description="Alert (issue) ids, whole numbers. At most ALERT_UPDATE_MAX_ALERTS per call.")
    ],
    status: Annotated[str, Field(description="New, In Progress or Resolved (operator may narrow).")],
    reason: Annotated[str, Field(description=REASON_DESCRIPTION)],
    resolve_reason: Annotated[
        str | None, Field(description="Required with status Resolved, e.g. 'Resolved - False Positive'.")
    ] = None,
    comment: Annotated[str | None, Field(description="Resolution comment, only with status Resolved.")] = None,
    approval: APPROVAL = None,
) -> dict[str, Any]:
    """Change the status and resolution of alerts (issues) in XSIAM. Only allow-listed fields and values.

    XSIAM updates one alert per request; the gateway sends them in order and stops at the first
    failure, reporting each alert as updated, rejected, unknown or not_sent. XSIAM's issue update
    has no assignee field, so alerts cannot be assigned here.
    """
    return await _guarded(
        "Alert update",
        lambda: response_actions.update_alerts(
            ctx,
            alert_ids=alert_ids,
            status=status,
            resolve_reason=resolve_reason,
            comment=comment,
            reason=reason,
            approval=approval,
        ),
    )


update_alert.__doc__ = f"{update_alert.__doc__}\n    {APPROVAL_DOC}\n"


async def get_endpoint_action_status(
    ctx: Context,
    action_id: Annotated[
        int, Field(description="action_id from isolate_endpoint, unisolate_endpoint, quarantine_file, restore_file "
                   "or scan_endpoint.")
    ],
) -> dict[str, Any]:
    """Status per endpoint of an endpoint action you started through this gateway. Read-only.

    Statuses are XSIAM's: PENDING, IN_PROGRESS, COMPLETED_SUCCESSFULLY, COMPLETED_PARTIAL,
    FAILED, TIMEOUT, CANCELLED, ABORTED, PENDING_ABORT or EXPIRED. Records are kept in memory,
    so after a gateway restart check the XSIAM Action Center instead.
    """
    return await _guarded("Action status", lambda: response_actions.action_status(ctx, action_id=action_id))


_FEATURE_TOOLS: dict[str, tuple[Callable[..., Awaitable[dict[str, Any]]], ...]] = {
    "endpoint_isolation": (isolate_endpoint,),
    "endpoint_release": (unisolate_endpoint,),
    "file_quarantine": (quarantine_file,),
    "file_restore": (restore_file,),
    "hash_blocklist": (block_hash,),
    "hash_allowlist": (allow_hash,),
    "endpoint_scan": (scan_endpoint,),
    "case_update": (update_case,),
    "alert_update": (update_alert,),
}


class ResponseActionsModule(BaseModule):
    """Guarded response actions. Each feature's tools are registered only when its <FEATURE>_ENABLED is true.

    get_endpoint_action_status is registered when isolation, quarantine or scan is enabled.
    Every rule is enforced in usecase.response_actions; this module only exposes the tool surface.
    """

    def register_tools(self):
        for feature, tools in _FEATURE_TOOLS.items():
            if feature_enabled(feature):
                for tool in tools:
                    self._add_tool(tool)
        if action_status_enabled():
            self._add_tool(get_endpoint_action_status)

    def register_resources(self):
        pass

    def __init__(self, mcp: FastMCP):
        super().__init__(mcp)
