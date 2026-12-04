import asyncio
import json

import httpx
import pytest

from config.config import get_config
from entities.exceptions import PAPIConnectionError, PAPIServerError
from entities.MCPContext import MCPContext
from usecase import xql_executor
from usecase.audit import create_tool_audit_event
from usecase.xql_errors import (
    clear_current_xql_error_class,
    get_current_xql_error_class,
    get_current_xql_upstream_error,
    reset_current_xql_error_class,
    xql_error_details,
)

ONE_HOUR = {"relativeTime": 3_600_000}


class SequenceFetcher:
    def __init__(self, responses):
        self.responses = iter(responses)
        self.requests = []

    async def send_request(self, path, data):
        self.requests.append((path, data))
        return next(self.responses)


@pytest.mark.asyncio
async def test_xql_executor_preserves_synchronous_start_results(monkeypatch):
    fetcher = SequenceFetcher(
        [{"reply": {"status": "SUCCESS", "results": {"data": [{"total": 1}]}}}]
    )

    async def fake_get_fetcher(ctx):
        return fetcher

    monkeypatch.setattr(xql_executor, "get_fetcher", fake_get_fetcher)
    response = await xql_executor.run_xql_query(None, "dataset = sample | comp count()", 1, timeframe=ONE_HOUR)

    assert response["reply"]["results"]["data"] == [{"total": 1}]
    assert response["query_id"] is None
    assert response["poll_attempts"] == 0
    assert len(fetcher.requests) == 1


@pytest.mark.asyncio
async def test_xql_executor_polls_pending_query_to_success_and_caps_limit(monkeypatch):
    fetcher = SequenceFetcher(
        [
            {"reply": {"query_id": "query-1"}},
            {"reply": {"status": "PENDING"}},
            {"reply": {"status": "SUCCESS", "results": {"data": [{"total": 1}]}}},
        ]
    )

    async def fake_get_fetcher(ctx):
        return fetcher

    monkeypatch.setattr(xql_executor, "get_fetcher", fake_get_fetcher)
    response = await xql_executor.run_xql_query(None, "dataset = sample | limit 1", 5000, timeframe=ONE_HOUR, poll_interval_seconds=0)

    assert response["query_id"] == "query-1"
    assert response["poll_attempts"] == 2
    assert fetcher.requests[1][1]["request_data"]["limit"] == 1000


@pytest.mark.asyncio
async def test_xql_executor_rejects_oversized_query_before_fetcher_creation(monkeypatch):
    monkeypatch.setattr(get_config(), "xql_max_query_chars", 10)

    async def fail_get_fetcher(ctx):
        raise AssertionError("oversized query must not create a fetcher")

    monkeypatch.setattr(xql_executor, "get_fetcher", fail_get_fetcher)
    with pytest.raises(ValueError, match="exceeds the configured"):
        await xql_executor.run_xql_query(None, "dataset = sample", 1, timeframe=ONE_HOUR)


@pytest.mark.asyncio
async def test_xql_executor_returns_bounded_failure_without_query_text(monkeypatch):
    upstream_error = 'invalid field in dataset = sensitive | filter user = "private"'
    fetcher = SequenceFetcher(
        [
            {"reply": "query-2"},
            {"reply": {"status": "FAILED", "error_message": upstream_error}},
        ]
    )

    async def fake_get_fetcher(ctx):
        return fetcher

    monkeypatch.setattr(xql_executor, "get_fetcher", fake_get_fetcher)
    response = await xql_executor.run_xql_query(None, "dataset = sensitive", 10, timeframe=ONE_HOUR, poll_interval_seconds=0)

    quota = response.pop("quota")
    assert quota["estimate_class"] == "light" and quota["cached"] is False
    assert response == {
        "query_id": "query-2",
        "poll_attempts": 1,
        "error": "XQL query failed",
        "xsiam_status": "FAILED",
        "error_reference_sha256": response["error_reference_sha256"],
    }
    assert len(response["error_reference_sha256"]) == 64
    assert upstream_error not in str(response)


@pytest.mark.asyncio
async def test_xql_executor_sanitizes_synchronous_failure(monkeypatch):
    upstream_error = 'failed query echoed dataset = sensitive | limit 1'
    fetcher = SequenceFetcher(
        [{"reply": {"status": "ERROR", "error": upstream_error}}]
    )

    async def fake_get_fetcher(ctx):
        return fetcher

    monkeypatch.setattr(xql_executor, "get_fetcher", fake_get_fetcher)
    response = await xql_executor.run_xql_query(None, "dataset = sample | limit 1", 1, timeframe=ONE_HOUR)

    assert response["error"] == "XQL query failed"
    assert response["xsiam_status"] == "ERROR"
    assert response["poll_attempts"] == 0
    assert len(response["error_reference_sha256"]) == 64
    assert upstream_error not in str(response)
    assert len(fetcher.requests) == 1


@pytest.mark.asyncio
async def test_xql_executor_times_out_without_unbounded_polling(monkeypatch):
    fetcher = SequenceFetcher([{"reply": "query-3"}])
    clock = iter([0.0, 2.0])

    async def fake_get_fetcher(ctx):
        return fetcher

    monkeypatch.setattr(xql_executor, "get_fetcher", fake_get_fetcher)
    monkeypatch.setattr(xql_executor, "_monotonic", lambda: next(clock))
    response = await xql_executor.run_xql_query(None, "dataset = sample", 10, timeframe=ONE_HOUR, timeout_seconds=1)

    assert response["query_id"] == "query-3"
    assert response["poll_attempts"] == 0
    assert "timed out" in response["error"]


@pytest.mark.asyncio
async def test_xql_executor_never_exceeds_xsiam_concurrency_limit(monkeypatch):
    monkeypatch.setattr(get_config(), "xql_max_concurrent_queries", 20)
    release = asyncio.Event()
    saturated = asyncio.Event()
    active = 0
    maximum = 0
    next_id = 0

    class BlockingFetcher:
        async def send_request(self, path, data):
            nonlocal active, maximum, next_id
            if path.endswith("start_xql_query/"):
                next_id += 1
                query_id = f"query-{next_id}"
                active += 1
                maximum = max(maximum, active)
                if active == 4:
                    saturated.set()
                await release.wait()
                return {"reply": query_id}
            active -= 1
            return {"reply": {"status": "SUCCESS", "results": {"data": []}}}

    fetcher = BlockingFetcher()

    async def fake_get_fetcher(ctx):
        return fetcher

    monkeypatch.setattr(xql_executor, "get_fetcher", fake_get_fetcher)
    tasks = [
        asyncio.create_task(xql_executor.run_xql_query(None, "dataset = sample", 1, timeframe=ONE_HOUR, poll_interval_seconds=0))
        for _ in range(6)
    ]
    await asyncio.wait_for(saturated.wait(), timeout=1)
    assert maximum == 4
    release.set()
    responses = await asyncio.gather(*tasks)

    assert all(response.get("error") is None for response in responses)


class FlakyStartFetcher:
    """Fails start_xql_query with the given errors, then completes the query."""

    def __init__(self, failures):
        self.failures = list(failures)
        self.paths = []

    async def send_request(self, path, data):
        self.paths.append(path)
        if path.endswith("start_xql_query/") and self.failures:
            raise self.failures.pop(0)
        return {"reply": {"status": "SUCCESS", "results": {"data": [{"total": 1}]}}}


def _server_error(status=500):
    return PAPIServerError(f"Server error for request to /public_api/v1/xql/start_xql_query/ [status={status}]", status_code=status)


def _use(monkeypatch, fetcher, retries=1):
    async def fake_get_fetcher(ctx):
        return fetcher

    monkeypatch.setattr(xql_executor, "get_fetcher", fake_get_fetcher)
    monkeypatch.setattr(get_config(), "xql_start_retry_attempts", retries)
    monkeypatch.setattr(get_config(), "xql_start_retry_backoff_seconds", 0)


@pytest.mark.asyncio
async def test_xql_executor_retries_a_5xx_start_once_and_returns_the_result(monkeypatch):
    fetcher = FlakyStartFetcher([_server_error()])
    _use(monkeypatch, fetcher)

    response = await xql_executor.run_xql_query(None, "dataset = sample | comp count()", 1, timeframe=ONE_HOUR)

    assert response["reply"]["results"]["data"] == [{"total": 1}]
    assert fetcher.paths.count("/xql/start_xql_query/") == 2


@pytest.mark.asyncio
async def test_xql_executor_retries_a_dropped_connection(monkeypatch):
    dropped = PAPIConnectionError("Request failed for /xql/start_xql_query/")
    dropped.__cause__ = httpx.RemoteProtocolError("peer closed connection")
    fetcher = FlakyStartFetcher([dropped])
    _use(monkeypatch, fetcher)

    response = await xql_executor.run_xql_query(None, "dataset = sample | comp count()", 1, timeframe=ONE_HOUR)

    assert "error" not in response
    assert fetcher.paths.count("/xql/start_xql_query/") == 2


@pytest.mark.asyncio
async def test_xql_executor_does_not_retry_a_start_timeout(monkeypatch):
    # XSIAM may still be running a query whose start timed out; a second start would pay twice.
    timed_out = PAPIConnectionError("Request timeout for /xql/start_xql_query/")
    timed_out.__cause__ = httpx.ReadTimeout("timed out")
    fetcher = FlakyStartFetcher([timed_out])
    _use(monkeypatch, fetcher)

    with pytest.raises(PAPIConnectionError):
        await xql_executor.run_xql_query(None, "dataset = sample | comp count()", 1, timeframe=ONE_HOUR)
    assert fetcher.paths.count("/xql/start_xql_query/") == 1


@pytest.mark.asyncio
async def test_xql_executor_maps_a_persistent_5xx_to_one_upstream_error_shape(monkeypatch):
    fetcher = FlakyStartFetcher([_server_error(502), _server_error(500)])
    _use(monkeypatch, fetcher)
    token = clear_current_xql_error_class()
    try:
        response = await xql_executor.run_xql_query(None, "dataset = sample | comp count()", 1, timeframe=ONE_HOUR)
        recorded_class = get_current_xql_error_class()
        recorded_upstream = get_current_xql_upstream_error()
    finally:
        reset_current_xql_error_class(token)

    assert fetcher.paths.count("/xql/start_xql_query/") == 2
    assert response["error"] == response["class"] == "upstream_server_error"
    assert response["retryable"] is True
    assert response["upstream_status"] == 500
    assert response["upstream_attempts"] == 2
    assert len(response["error_reference"]) == 32
    assert "start_xql_query" not in json.dumps(response)
    assert recorded_class == "upstream_server_error"
    assert recorded_upstream == {"status": 500, "attempts": 2, "reference": response["error_reference"]}
    # Every tool copies the same keys from the executor response.
    assert set(xql_error_details(response)) >= {"class", "message", "retryable", "upstream_status", "error_reference"}


def test_tool_audit_event_records_the_upstream_status_and_reference():
    event = create_tool_audit_event(
        tool_name="query_dataset",
        phase="end",
        outcome="failure",
        principal=MCPContext(auth_headers={}, principal_id="analyst", groups=("analysts",)),
        xql_error_class="upstream_server_error",
        xql_upstream_error={"status": 500, "attempts": 2, "reference": "ref-1", "body": "must not appear"},
    )

    assert event["xql_error_class"] == "upstream_server_error"
    assert event["xql_upstream_error"] == {"status": 500, "attempts": 2, "reference": "ref-1"}
