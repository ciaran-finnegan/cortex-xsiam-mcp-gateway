import asyncio
import json

import httpx
import pytest

from config.config import get_config
from entities.exceptions import (
    PAPIAuthenticationError,
    PAPIClientRequestError,
    PAPIConnectionError,
    PAPIServerError,
)
from entities.MCPContext import MCPContext
from usecase import xql_executor
from usecase.audit import create_tool_audit_event
from usecase.xql_errors import (
    clear_current_xql_error_class,
    get_current_xql_start_attempts,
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


def _transport_error(cause):
    error = PAPIConnectionError("Request failed for /xql/start_xql_query/")
    error.__cause__ = cause
    return error


async def _run_recording(fetcher):
    token = clear_current_xql_error_class()
    try:
        response = await xql_executor.run_xql_query(None, "dataset = sample | comp count()", 1, timeframe=ONE_HOUR)
        return response, get_current_xql_upstream_error(), get_current_xql_start_attempts()
    finally:
        reset_current_xql_error_class(token)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "cause",
    [
        httpx.ConnectError("connection refused"),
        httpx.ConnectTimeout("connect timed out"),
        httpx.PoolTimeout("no free connection"),
    ],
)
async def test_xql_executor_retries_a_start_that_never_reached_xsiam_once(monkeypatch, cause):
    fetcher = FlakyStartFetcher([_transport_error(cause)])
    _use(monkeypatch, fetcher)

    response, upstream, attempts = await _run_recording(fetcher)

    assert response["reply"]["results"]["data"] == [{"total": 1}]
    assert fetcher.paths.count("/xql/start_xql_query/") == 2
    assert upstream is None
    # Both attempts, including the successful one, are kept for the audit event.
    assert attempts == [{"outcome": "not_sent", "status": None}, {"outcome": "accepted", "status": None}]


@pytest.mark.asyncio
async def test_xql_executor_reports_a_start_that_never_connected_as_not_submitted(monkeypatch):
    fetcher = FlakyStartFetcher([_transport_error(httpx.ConnectError("refused")) for _ in range(2)])
    _use(monkeypatch, fetcher)

    response, upstream, attempts = await _run_recording(fetcher)

    assert fetcher.paths.count("/xql/start_xql_query/") == 2
    assert response["class"] == "upstream_server_error"
    assert response["query_submitted"] == "no"
    assert response["retryable"] is True
    assert "never submitted" in response["message"]
    assert upstream["submitted"] == "no" and upstream["attempts"] == 2
    assert [item["outcome"] for item in attempts] == ["not_sent", "not_sent"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("failure", "outcome"),
    [
        (_server_error(500), "server_error"),
        (_server_error(502), "server_error"),
        (_server_error(503), "server_error"),
        (_server_error(504), "server_error"),
        (_transport_error(httpx.ReadError("connection reset")), "transport_error"),
        (_transport_error(httpx.RemoteProtocolError("peer closed connection")), "transport_error"),
        (_transport_error(httpx.WriteError("broken pipe")), "transport_error"),
        (_transport_error(httpx.ReadTimeout("timed out")), "transport_error"),
    ],
)
async def test_xql_executor_never_retries_a_start_xsiam_may_have_accepted(monkeypatch, failure, outcome):
    # Each of these can follow a start XSIAM accepted and billed; a second start could pay twice.
    fetcher = FlakyStartFetcher([failure])
    _use(monkeypatch, fetcher, retries=2)

    response, upstream, attempts = await _run_recording(fetcher)

    assert fetcher.paths.count("/xql/start_xql_query/") == 1
    assert response["error"] == response["class"] == "upstream_server_error"
    assert response["retryable"] is False
    assert response["query_submitted"] == "maybe"
    assert response["upstream_phase"] == "start"
    assert response["upstream_attempts"] == 1
    assert "may have started and been billed" in response["message"]
    assert "get_xql_query_quota" in response["message"]
    assert upstream["submitted"] == "maybe" and upstream["reference"] == response["error_reference"]
    assert attempts == [{"outcome": outcome, "status": getattr(failure, "status_code", None)}]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "failure",
    [
        PAPIClientRequestError("Client error [status=400]"),
        PAPIClientRequestError("Client error [status=429]"),
        PAPIAuthenticationError("Authentication failed [status=401]"),
        PAPIAuthenticationError("Authorization failed [status=403]"),
    ],
)
async def test_xql_executor_never_retries_a_4xx_start(monkeypatch, failure):
    fetcher = FlakyStartFetcher([failure])
    _use(monkeypatch, fetcher, retries=2)
    token = clear_current_xql_error_class()
    try:
        with pytest.raises(type(failure)):
            await xql_executor.run_xql_query(None, "dataset = sample | comp count()", 1, timeframe=ONE_HOUR)
        attempts = get_current_xql_start_attempts()
    finally:
        reset_current_xql_error_class(token)

    assert fetcher.paths.count("/xql/start_xql_query/") == 1
    assert attempts == [{"outcome": "client_error", "status": None}]


@pytest.mark.asyncio
async def test_xql_executor_maps_a_5xx_start_to_one_upstream_error_shape(monkeypatch):
    fetcher = FlakyStartFetcher([_server_error(502)])
    _use(monkeypatch, fetcher)

    response, upstream, _attempts = await _run_recording(fetcher)

    assert fetcher.paths.count("/xql/start_xql_query/") == 1
    assert response["error"] == response["class"] == "upstream_server_error"
    assert response["upstream_status"] == 502
    assert response["upstream_attempts"] == 1
    assert len(response["error_reference"]) == 32
    assert "start_xql_query" not in json.dumps(response)
    assert upstream == {
        "status": 502,
        "attempts": 1,
        "reference": response["error_reference"],
        "phase": "start",
        "submitted": "maybe",
    }
    # Every tool copies the same keys from the executor response.
    assert set(xql_error_details(response)) >= {
        "class",
        "message",
        "retryable",
        "upstream_status",
        "upstream_phase",
        "query_submitted",
        "error_reference",
    }


class FailingPollFetcher:
    def __init__(self, failure):
        self.failure = failure
        self.paths = []

    async def send_request(self, path, data):
        self.paths.append(path)
        if path.endswith("start_xql_query/"):
            return {"reply": "query-poll-1"}
        raise self.failure


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "failure",
    [_server_error(500), _transport_error(httpx.ReadError("reset")), _transport_error(httpx.ReadTimeout("slow"))],
)
async def test_xql_executor_reports_a_failed_result_poll_as_not_retryable(monkeypatch, failure, caplog):
    fetcher = FailingPollFetcher(failure)
    _use(monkeypatch, fetcher)

    with caplog.at_level("WARNING", logger="usecase.xql_executor"):
        token = clear_current_xql_error_class()
        try:
            response = await xql_executor.run_xql_query(
                None, "dataset = sample | comp count()", 1, timeframe=ONE_HOUR, poll_interval_seconds=0
            )
            upstream = get_current_xql_upstream_error()
        finally:
            reset_current_xql_error_class(token)

    assert fetcher.paths.count("/xql/start_xql_query/") == 1
    assert response["class"] == "upstream_server_error"
    assert response["upstream_phase"] == "poll"
    assert response["query_submitted"] == "yes"
    assert response["retryable"] is False
    assert "may have run and spent quota" in response["message"]
    assert "run the same call again;" not in response["message"]
    assert upstream["phase"] == "poll"
    # The query id stays in the gateway log under the reference, for the operator.
    assert any("query_id=query-poll-1" in record.getMessage() and response["error_reference"] in record.getMessage() for record in caplog.records)


def test_tool_audit_event_records_the_upstream_status_and_reference():
    event = create_tool_audit_event(
        tool_name="query_dataset",
        phase="end",
        outcome="failure",
        principal=MCPContext(auth_headers={}, principal_id="analyst", groups=("analysts",)),
        xql_error_class="upstream_server_error",
        xql_upstream_error={"status": 500, "attempts": 2, "reference": "ref-1", "body": "must not appear"},
        xql_start_attempts=[{"outcome": "server_error", "status": 500, "body": "must not appear"}],
    )

    assert event["xql_error_class"] == "upstream_server_error"
    assert event["xql_upstream_error"] == {
        "status": 500,
        "attempts": 2,
        "reference": "ref-1",
        "phase": None,
        "submitted": None,
    }
    assert event["xql_start_attempts"] == [{"outcome": "server_error", "status": 500}]
