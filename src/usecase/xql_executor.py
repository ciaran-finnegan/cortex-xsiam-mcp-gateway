import asyncio
import hashlib
import json
import logging
import time
import uuid
from typing import Any

import httpx

from config.config import get_config
from entities.exceptions import (
    PAPIAuthenticationError,
    PAPIClientRequestError,
    PAPIConnectionError,
    PAPIServerError,
)
from usecase import cost_guard
from usecase.engagement import record_query_telemetry
from usecase.fetcher import get_fetcher
from usecase.learning_observers import classify_xql_failure, observe_xql_execution
from usecase.xql_builder import MAX_XQL_RESULT_LIMIT
from usecase.xql_errors import (
    UPSTREAM_MAY_HAVE_STARTED_MESSAGE,
    UPSTREAM_NOT_SENT_MESSAGE,
    UPSTREAM_POLL_FAILED_MESSAGE,
    UPSTREAM_SERVER_ERROR,
    XQL_VALIDATION_ERROR,
    classify_xql_error,
    record_xql_error_class,
    record_xql_start_attempt,
    record_xql_upstream_error,
)

logger = logging.getLogger(__name__)

# Transport failures raised before any byte of the request was sent: the connection was refused, could not be
# opened, or no pooled connection became free in time. Only these are retried. Every other failure (any HTTP
# 5xx including 502/503/504, a read or write error, a dropped connection, a read timeout) can follow a start
# that XSIAM accepted and billed, so a second start could pay for the same query twice.
_NOT_SENT_CAUSES = (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout)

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
        return await _run_admitted(ctx, query, safe_limit, ticket, poll_interval_seconds, started, tool)
    finally:
        # The query's estimate counts against the session budget until its spend is recorded.
        cost_guard.release_budget_hold(ticket)


async def _run_admitted(
    ctx,
    query: str,
    safe_limit: int,
    ticket: cost_guard.GuardTicket,
    poll_interval_seconds: float,
    started: float,
    tool: str | None,
) -> dict[str, Any]:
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
        if getattr(e, "xql_submitted", None) == "no":
            # Every start attempt failed before any byte was sent: nothing ran, so nothing is debited.
            ticket.submitted = False
        cost_guard.abandon(ticket)
        if ticket.submitted and isinstance(e, Exception):
            # The query may have run with no reply, so its estimate is recorded as spend.
            await record_query_telemetry(
                ctx,
                query=query,
                timeframe=ticket.timeframe_api,
                response=None,
                duration_ms=(time.monotonic() - started) * 1000,
                error=e,
                estimated_units=ticket.estimate.high_units,
            )
        if getattr(e, "xql_phase", None) in {"start", "poll"} and _is_upstream_fault(e):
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
        estimated_units=ticket.estimate.high_units,
        quota_key=ticket.quota_key,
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
                try:
                    result_response = await fetcher.send_request("/xql/get_query_results/", data=result_payload)
                except Exception as e:
                    # The query is running or finished in XSIAM: never restart it from here.
                    e.xql_phase = "poll"
                    e.xql_submitted = "yes"
                    e.xql_query_id = query_id
                    raise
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
    """Send start_xql_query, retrying only a failure that certainly never reached XSIAM.

    A connection that could not be opened is retried a bounded number of times (XQL_START_RETRY_ATTEMPTS).
    Nothing else is retried: a 5xx, a read or write error, a dropped connection or a read timeout may
    follow a start XSIAM accepted and billed. Every attempt is recorded for the audit event. The exception
    that ends the call carries ``start_attempts``, ``xql_phase`` and ``xql_submitted`` for the failure
    response.
    """
    config = get_config()
    retries = min(max(int(config.xql_start_retry_attempts), 0), 2)
    backoff = max(float(config.xql_start_retry_backoff_seconds), 0.0)
    attempt = 0
    while True:
        attempt += 1
        try:
            response = await fetcher.send_request("/xql/start_xql_query/", data={"request_data": request_data})
        except Exception as e:
            not_sent = _never_sent(e)
            record_xql_start_attempt(_attempt_outcome(e), getattr(e, "status_code", None))
            e.start_attempts = attempt
            e.xql_phase = "start"
            # Earlier attempts were all not-sent failures (nothing else is retried), so this one decides.
            e.xql_submitted = "no" if not_sent else "maybe"
            if not not_sent or attempt > retries:
                raise
            logger.warning(
                "XSIAM start_xql_query could not connect (%s); retry %d of %d",
                type(e.__cause__ or e).__name__,
                attempt,
                retries,
            )
            await asyncio.sleep(backoff * attempt)
            continue
        record_xql_start_attempt("accepted")
        if attempt > 1:
            logger.warning("XSIAM start_xql_query succeeded on attempt %d after connection failures", attempt)
        return response


def _never_sent(error: BaseException) -> bool:
    """True only when the request certainly never reached XSIAM."""
    return isinstance(error, PAPIConnectionError) and isinstance(error.__cause__, _NOT_SENT_CAUSES)


def _attempt_outcome(error: BaseException) -> str:
    if _never_sent(error):
        return "not_sent"
    if isinstance(error, PAPIServerError):
        return "server_error"
    if isinstance(error, PAPIConnectionError):
        return "transport_error"
    if isinstance(error, (PAPIClientRequestError, PAPIAuthenticationError)):
        return "client_error"
    return "error"


def _is_upstream_fault(error: BaseException) -> bool:
    """A 5xx reply or a transport failure. A 4xx or an authentication failure is not an upstream fault."""
    return isinstance(error, (PAPIServerError, PAPIConnectionError))


def _upstream_failure_response(error: BaseException, *, tool: str | None) -> dict[str, Any]:
    status = getattr(error, "status_code", None)
    attempts = int(getattr(error, "start_attempts", 1))
    phase = getattr(error, "xql_phase", "start")
    submitted = getattr(error, "xql_submitted", "maybe")
    query_id = getattr(error, "xql_query_id", None)
    reference = uuid.uuid4().hex
    # The query id stays in the gateway log under the reference, for the operator.
    logger.warning(
        "XSIAM upstream failure: tool=%s phase=%s submitted=%s status=%s cause=%s attempts=%d query_id=%s "
        "reference=%s",
        tool,
        phase,
        submitted,
        status,
        type(error.__cause__ or error).__name__,
        attempts,
        query_id,
        reference,
    )
    record_xql_upstream_error(status=status, attempts=attempts, reference=reference, phase=phase, submitted=submitted)
    if phase == "poll":
        message = UPSTREAM_POLL_FAILED_MESSAGE
    elif submitted == "no":
        message = UPSTREAM_NOT_SENT_MESSAGE
    else:
        message = UPSTREAM_MAY_HAVE_STARTED_MESSAGE
    return {
        "query_id": None,
        "error": UPSTREAM_SERVER_ERROR,
        "class": UPSTREAM_SERVER_ERROR,
        "message": message,
        # Only a call that certainly never reached XSIAM is safe to repeat without checking the quota first.
        "retryable": submitted == "no",
        "upstream_phase": phase,
        "query_submitted": submitted,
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
