import asyncio
import hashlib
import json
import logging
import time
import uuid
from typing import Any

import httpx

from config.config import get_config
from entities.exceptions import PAPIConnectionError, PAPIServerError
from usecase import cost_guard
from usecase.engagement import record_query_telemetry
from usecase.fetcher import get_fetcher
from usecase.learning_observers import classify_xql_failure, observe_xql_execution
from usecase.xql_builder import MAX_XQL_RESULT_LIMIT
from usecase.xql_errors import (
    UPSTREAM_SERVER_ERROR,
    UPSTREAM_SERVER_ERROR_MESSAGE,
    XQL_VALIDATION_ERROR,
    classify_xql_error,
    record_xql_error_class,
    record_xql_upstream_error,
)

logger = logging.getLogger(__name__)

# Transport failures where the start request did not reach XSIAM or the connection dropped before a reply.
# A timeout is not retried: XSIAM may still be running the query, and a second start would pay for it twice.
_RETRYABLE_CAUSES = (httpx.ConnectError, httpx.RemoteProtocolError, httpx.ReadError, httpx.WriteError)

_semaphores: dict[tuple[int, int], asyncio.Semaphore] = {}


async def run_xql_query(
    ctx,
    query: str,
    result_limit: int,
    *,
    timeframe: dict[str, int] | None = None,
    poll_interval_seconds: float = 1,
    timeout_seconds: int = 60,
    approval: str | None = None,
    tool: str | None = None,
) -> dict[str, Any]:
    """Run one XQL query through the cost guard, record it, and pass it to the learning observers.

    A timeframe is required. The guard may return a cached reply, cap the timeout, or raise
    CostGuardRefusal before anything is submitted; every reply it lets through carries a
    ``quota`` block. Only queries that reach XSIAM are recorded and observed: a refusal ran
    nothing, and a cache hit spent nothing and reuses an old query id, so recording or
    observing either would count the same units twice. Recording and observing never block
    or alter a query; the observers read only the query id, metadata, row count and
    classified error of the response.
    """
    if not isinstance(query, str) or not query.strip():
        raise ValueError("XQL query must be a non-empty string")
    if len(query) > get_config().xql_max_query_chars:
        raise ValueError(f"XQL query exceeds the configured {get_config().xql_max_query_chars}-character limit")
    safe_limit = min(max(int(result_limit), 1), MAX_XQL_RESULT_LIMIT)
    ticket = await cost_guard.prepare_query(
        ctx,
        query,
        timeframe=timeframe,
        result_limit=safe_limit,
        timeout_seconds=timeout_seconds,
        approval=approval,
        tool=tool,
    )
    if ticket.cached_response is not None:
        return ticket.cached_response
    # Duration uses its own clock so it stays independent of the polling deadline.
    started = time.monotonic()
    try:
        response = await _submit_and_poll(
            ctx,
            query,
            safe_limit,
            timeframe=ticket.timeframe_api,
            poll_interval_seconds=poll_interval_seconds,
            timeout_seconds=ticket.timeout_seconds,
            ticket=ticket,
        )
    except BaseException as e:
        cost_guard.abandon(ticket)
        if ticket.submitted and isinstance(e, Exception):
            await record_query_telemetry(
                ctx,
                query=query,
                timeframe=ticket.timeframe_api,
                response=None,
                duration_ms=(time.monotonic() - started) * 1000,
                error=e,
            )
        if ticket.submitted and _is_upstream_fault(e):
            # One shape for every tool: a fixed message and a log reference, never the upstream text.
            return _upstream_failure_response(e, tool=tool)
        raise
    # finish_query reads the session spend before this query is recorded and adds it itself.
    response = await cost_guard.finish_query(ctx, ticket, response)
    duration_ms = (time.monotonic() - started) * 1000
    await record_query_telemetry(
        ctx,
        query=query,
        timeframe=ticket.timeframe_api,
        response=response,
        duration_ms=duration_ms,
    )
    await observe_xql_execution(
        ctx,
        query=query,
        timeframe=ticket.timeframe_api,
        response=response,
        duration_ms=duration_ms,
    )
    return response


async def _submit_and_poll(
    ctx,
    query: str,
    safe_limit: int,
    *,
    timeframe: dict[str, int],
    poll_interval_seconds: float,
    timeout_seconds: int,
    ticket: cost_guard.GuardTicket,
) -> dict[str, Any]:
    async with _query_semaphore():
        with cost_guard.track_slot():
            fetcher = await get_fetcher(ctx)
            await cost_guard.record_fetch_credential(ticket, fetcher)
            request_data: dict[str, Any] = {"query": query, "timeframe": timeframe}

            ticket.submitted = True
            start_response = await _start_query(fetcher, request_data)
            query_id = _extract_query_id(start_response)
            start_failure = _failure_response(start_response, query=query, query_id=query_id, poll_attempts=0)
            if start_failure is not None:
                return start_failure
            if _is_complete(start_response):
                start_response["query_id"] = query_id
                start_response["poll_attempts"] = 0
                return start_response
            if not query_id:
                return {
                    "error": "XSIAM did not return a query identifier",
                    "query_id": None,
                }

            result_payload = {
                "request_data": {
                    "query_id": query_id,
                    "pending_flag": True,
                    "limit": safe_limit,
                    "format": "json",
                }
            }
            deadline = _monotonic() + max(int(timeout_seconds), 1)
            attempts = 0
            while _monotonic() < deadline:
                await asyncio.sleep(max(float(poll_interval_seconds), 0))
                attempts += 1
                result_response = await fetcher.send_request("/xql/get_query_results/", data=result_payload)
                reply = result_response.get("reply")
                if isinstance(reply, dict):
                    status = str(reply.get("status", "")).upper()
                    if status in {"PENDING", "RUNNING"}:
                        continue
                    if status in {"FAILED", "FAIL", "ERROR"}:
                        failure = _failure_response(
                            result_response,
                            query=query,
                            query_id=query_id,
                            poll_attempts=attempts,
                        )
                        if failure is not None:
                            return failure
                    if status in {"SUCCESS", "COMPLETED", "DONE"} or _has_results(result_response):
                        result_response["query_id"] = query_id
                        result_response["poll_attempts"] = attempts
                        return result_response
                elif _has_results(result_response):
                    result_response["query_id"] = query_id
                    result_response["poll_attempts"] = attempts
                    return result_response

            return {
                "query_id": query_id,
                "poll_attempts": attempts,
                "error": f"XQL query timed out after {max(int(timeout_seconds), 1)} seconds",
            }


async def _start_query(fetcher, request_data: dict[str, Any]) -> dict[str, Any]:
    """Send start_xql_query, retrying a 5xx reply or a dropped connection a bounded number of times.

    The exception that ends the retries carries ``start_attempts`` for the failure response.
    """
    config = get_config()
    retries = min(max(int(config.xql_start_retry_attempts), 0), 2)
    backoff = max(float(config.xql_start_retry_backoff_seconds), 0.0)
    attempt = 0
    while True:
        attempt += 1
        try:
            return await fetcher.send_request("/xql/start_xql_query/", data={"request_data": request_data})
        except (PAPIServerError, PAPIConnectionError) as e:
            if not _is_upstream_fault(e) or attempt > retries:
                e.start_attempts = attempt
                raise
            logger.warning(
                "XSIAM start_xql_query failed (status=%s, %s); retry %d of %d",
                getattr(e, "status_code", None),
                type(e.__cause__ or e).__name__,
                attempt,
                retries,
            )
            await asyncio.sleep(backoff * attempt)


def _is_upstream_fault(error: BaseException) -> bool:
    if isinstance(error, PAPIServerError):
        return True
    return isinstance(error, PAPIConnectionError) and isinstance(error.__cause__, _RETRYABLE_CAUSES)


def _upstream_failure_response(error: BaseException, *, tool: str | None) -> dict[str, Any]:
    status = getattr(error, "status_code", None)
    attempts = int(getattr(error, "start_attempts", 1))
    reference = uuid.uuid4().hex
    logger.warning(
        "XSIAM upstream failure: tool=%s status=%s cause=%s attempts=%d reference=%s",
        tool,
        status,
        type(error.__cause__ or error).__name__,
        attempts,
        reference,
    )
    record_xql_upstream_error(status=status, attempts=attempts, reference=reference)
    return {
        "query_id": None,
        "error": UPSTREAM_SERVER_ERROR,
        "class": UPSTREAM_SERVER_ERROR,
        "message": UPSTREAM_SERVER_ERROR_MESSAGE,
        "retryable": True,
        "upstream_status": status,
        "upstream_attempts": attempts,
        "error_reference": reference,
    }


def _extract_query_id(response_data: dict[str, Any]) -> str | None:
    reply = response_data.get("reply")
    if isinstance(reply, str):
        return reply
    if isinstance(reply, dict):
        for key in ("query_id", "id"):
            if reply.get(key):
                return str(reply[key])
    return None


def _has_results(response_data: dict[str, Any]) -> bool:
    reply = response_data.get("reply")
    if isinstance(reply, dict) and "results" in reply:
        return True
    return "results" in response_data or "data" in response_data


def _is_complete(response_data: dict[str, Any]) -> bool:
    if _has_results(response_data):
        return True
    reply = response_data.get("reply")
    return isinstance(reply, dict) and str(reply.get("status", "")).upper() in {
        "SUCCESS",
        "COMPLETED",
        "DONE",
    }


def _failure_response(
    response_data: dict[str, Any],
    *,
    query: str,
    query_id: str | None,
    poll_attempts: int,
) -> dict[str, Any] | None:
    reply = response_data.get("reply")
    if not isinstance(reply, dict):
        return None
    status = str(reply.get("status", "")).upper()
    if status not in {"FAILED", "FAIL", "ERROR"}:
        return None
    result: dict[str, Any] = {
        "query_id": query_id,
        "poll_attempts": poll_attempts,
        "error": "XQL query failed",
        "xsiam_status": status,
    }
    detail = reply.get("error_message", reply.get("error"))
    if detail is not None:
        encoded = json.dumps(detail, sort_keys=True, default=str, separators=(",", ":")).encode()
        result["error_reference_sha256"] = hashlib.sha256(encoded).hexdigest()
        # Known validation messages become a fixed class; anything else stays hashed only.
        classified = classify_xql_error(detail)
        if classified is not None:
            result["error"] = XQL_VALIDATION_ERROR
            result.update(classified)
        # For the learner: error_class and unknown_field only when the field is an identifier the query already contains.
        learned_class = classify_xql_failure(detail, query)
        if learned_class:
            result.update(learned_class)
    record_xql_error_class(result.get("class", ""))
    return result


def _query_semaphore() -> asyncio.Semaphore:
    loop = asyncio.get_running_loop()
    limit = min(max(get_config().xql_max_concurrent_queries, 1), 4)
    key = (id(loop), limit)
    semaphore = _semaphores.get(key)
    if semaphore is None:
        semaphore = asyncio.Semaphore(limit)
        _semaphores[key] = semaphore
    return semaphore


def _monotonic() -> float:
    return time.monotonic()
