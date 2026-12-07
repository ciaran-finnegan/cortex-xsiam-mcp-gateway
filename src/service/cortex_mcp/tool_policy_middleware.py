import logging
from collections.abc import Sequence
from dataclasses import replace

import mcp.types
from fastmcp.server.middleware import CallNext, Middleware, MiddlewareContext
from fastmcp.tools.tool import Tool, ToolResult

from usecase.engagement import load_engagement
from usecase.identity import resolve_mcp_context
from usecase.output_redaction import ensure_api_records_unredacted
from usecase.tool_policy import authorize_tool, ensure_tool_authorized

logger = logging.getLogger(__name__)


class ToolPolicyMiddleware(Middleware):
    """Enforce configured tool-level policy before every MCP tool invocation."""

    async def on_call_tool(
        self,
        context: MiddlewareContext[mcp.types.CallToolRequestParams],
        call_next: CallNext[mcp.types.CallToolRequestParams, ToolResult],
    ) -> ToolResult:
        principal = resolve_mcp_context(context.fastmcp_context)
        ensure_tool_authorized(principal, context.message.name)
        # After authorisation, so an unauthorised caller learns nothing about the redaction policy.
        # Case, issue and alert API records cannot be redacted field by field: refuse them under a
        # matching rule, and refuse any unclassified tool for a caller subject to any rule.
        arguments = context.message.arguments if isinstance(context.message.arguments, dict) else None
        ensure_api_records_unredacted(principal, context.message.name, arguments)
        return await call_next(context=context)

    async def on_list_tools(
        self,
        context: MiddlewareContext[mcp.types.ListToolsRequest],
        call_next: CallNext[mcp.types.ListToolsRequest, Sequence[Tool]],
    ) -> Sequence[Tool]:
        """Advertise only tools the caller could invoke in the current engagement mode."""
        tools = await call_next(context)
        try:
            principal = resolve_mcp_context(context.fastmcp_context)
            engagement = await load_engagement(context.fastmcp_context, principal)
            principal = replace(principal, mode=engagement.mode, case_id=engagement.case_id)
            return [tool for tool in tools if authorize_tool(principal, tool.name).allowed]
        except Exception as e:
            # Fail closed: an unverified identity or invalid policy advertises nothing.
            logger.info("Tool listing withheld: %s", type(e).__name__)
            return []
