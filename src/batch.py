"""Run a batch of tool calls in one process, outside an MCP host.

The batch is a client of the real gateway server, connected in memory. Every call goes
through the same middleware as an MCP call (identity, tool policy, engagement, cost
guard, audit) and the same tool handlers, so nothing here can widen access. The
command adds no tool, no policy bypass and no way to pass credentials: they are read
from the environment, as ``start`` does.
"""

import json
import uuid
from dataclasses import dataclass
from typing import Any

from fastmcp import Client, FastMCP

from usecase.audit import batch_audit_scope
from usecase.engagement import RESPONSE_ACTION_TOOL_NAMES

# Tools that change tenant or endpoint state behind an analyst's approval. A batch is written in
# advance and run without a person reading each refusal, so it could hold a call and its own typed
# approval; these tools are refused in batch input. get_endpoint_action_status only reads.
BATCH_REFUSED_TOOLS: frozenset[str] = frozenset(
    {
        "run_endpoint_script",
        "retrieve_endpoint_files",
        *(name for name in RESPONSE_ACTION_TOOL_NAMES if name != "get_endpoint_action_status"),
    }
)

MAX_BATCH_CALLS = 100
MAX_BATCH_INPUT_BYTES = 1_000_000
MAX_TOOL_NAME_CHARS = 128
_CALL_KEYS = {"tool", "args"}


class BatchInputError(ValueError):
    """Raised when the batch file is not a valid list of tool calls."""


@dataclass(frozen=True)
class BatchCall:
    tool: str
    args: dict[str, Any]


def parse_batch_input(text: str) -> list[BatchCall]:
    """Parse and validate a JSON list of ``{"tool": ..., "args": {...}}`` objects."""
    if len(text.encode()) > MAX_BATCH_INPUT_BYTES:
        raise BatchInputError(f"Batch input exceeds {MAX_BATCH_INPUT_BYTES} bytes")
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as e:
        raise BatchInputError(f"Batch input is not valid JSON: {e.msg}") from e
    except RecursionError as e:
        raise BatchInputError("Batch input is nested too deeply") from e
    except ValueError as e:
        raise BatchInputError("Batch input could not be parsed as JSON") from e
    if not isinstance(parsed, list) or not parsed:
        raise BatchInputError("Batch input must be a non-empty JSON list of {tool, args} objects")
    if len(parsed) > MAX_BATCH_CALLS:
        raise BatchInputError(f"Batch input has {len(parsed)} calls; the maximum is {MAX_BATCH_CALLS}")
    calls: list[BatchCall] = []
    for index, item in enumerate(parsed):
        if not isinstance(item, dict) or set(item) - _CALL_KEYS:
            raise BatchInputError(f"Call {index} must be an object with only the keys tool and args")
        tool = item.get("tool")
        args = item.get("args", {})
        if not isinstance(tool, str) or not tool.strip() or len(tool) > MAX_TOOL_NAME_CHARS:
            raise BatchInputError(f"Call {index} needs a tool name")
        if not isinstance(args, dict):
            raise BatchInputError(f"Call {index} args must be an object")
        if tool.strip() in BATCH_REFUSED_TOOLS:
            raise BatchInputError(
                f"Call {index} uses {tool.strip()}, which needs an analyst's approval and cannot run in a batch"
            )
        calls.append(BatchCall(tool=tool.strip(), args=args))
    return calls


def _summarise(tool: str, result: Any) -> dict[str, Any]:
    """Shape one call's outcome. The result is the tool's own response, unchanged.

    Some tools return a JSON string with ``"success": "false"`` instead of setting the MCP
    error flag, so a text payload is decoded and both spellings of failure are recognised.
    """
    payload: Any = result.structured_content if isinstance(result.structured_content, dict) else None
    if payload is None:
        payload = "\n".join(getattr(block, "text", "") for block in result.content if getattr(block, "text", None))
        try:
            decoded = json.loads(payload)
        except json.JSONDecodeError:
            decoded = None
        if isinstance(decoded, dict):
            payload = decoded
    success = payload.get("success") if isinstance(payload, dict) else None
    failed = bool(result.is_error) or success is False or (isinstance(success, str) and success.strip().lower() == "false")
    return {"tool": tool, "ok": not failed, "is_error": bool(result.is_error), "result": payload}


async def run_batch(
    server: FastMCP,
    calls: list[BatchCall],
    *,
    mode: str | None = None,
    case_id: str | None = None,
    stop_on_error: bool = False,
    batch_id: str | None = None,
    engagement_source: str = "agent_inferred",
) -> dict[str, Any]:
    """Run the calls in order in one session, so one engagement and one spend ledger cover them all.

    With ``mode`` the batch first calls ``set_engagement`` like any other call (audited, same
    policy); otherwise the engagement comes from a ``set_engagement`` call in the list. The
    engagement source defaults to ``agent_inferred``: batch is driven by agents with a shell, so it
    never claims a person chose the mode unless the caller says so explicitly.
    """
    batch_id = batch_id or str(uuid.uuid4())
    planned = list(calls)
    if mode:
        engagement_args: dict[str, Any] = {"mode": mode, "source": engagement_source}
        if case_id:
            engagement_args["case_id"] = case_id
        planned.insert(0, BatchCall(tool="set_engagement", args=engagement_args))

    outcomes: list[dict[str, Any]] = []
    with batch_audit_scope(batch_id) as tag:
        async with Client(server) as client:
            for index, call in enumerate(planned):
                tag["call_index"] = index
                result = await client.call_tool(call.tool, call.args, raise_on_error=False)
                outcome = {"index": index, **_summarise(call.tool, result)}
                outcomes.append(outcome)
                if stop_on_error and not outcome["ok"]:
                    break
    return {
        "batch_id": batch_id,
        "calls_planned": len(planned),
        "calls_run": len(outcomes),
        "all_ok": len(outcomes) == len(planned) and all(item["ok"] for item in outcomes),
        "results": outcomes,
    }
