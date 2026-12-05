"""Shared runtime for question-shaped helper tools.

Helpers choose datasets and fields on the caller's behalf, so every query they issue goes
through the same gates as ``query_dataset``: dataset policy, the typed XQL compiler, the
concurrency-limited executor, and output budgets. ``HelperRun`` records each dataset and
query hash so the audit event shows what a helper actually touched.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Any

from fastmcp import Context

from config.config import get_config
from entities.exceptions import (
    PAPIAuthenticationError,
    PAPIClientError,
    PAPIClientRequestError,
    PAPIConnectionError,
    PAPIResponseError,
    PAPIServerError,
)
from entities.MCPContext import MCPContext
from usecase.cost_guard import CostGuardRefusal
from usecase.dataset_catalogue import (
    DatasetCatalogue,
    ResolvedDataset,
    get_catalogue,
    verified_fields,
)
from usecase.dataset_query import (
    DatasetQueryPlan,
    QueryTimeframe,
    build_dataset_xql,
    query_hash,
)
from usecase.fetcher import get_fetcher
from usecase.log_policy import (
    ALL_DATASETS,
    authorize_dataset,
    ensure_dataset_authorized,
)
from usecase.output_redaction import (
    REDACTION_MARKER,
    RedactionRefusal,
    enforce_plan,
    ensure_generated_query_unredacted,
    output_stats,
    redact_rows,
)
from usecase.xql_builder import SAFE_IDENTIFIER_RE
from usecase.xql_discovery import (
    build_field_discovery_xql,
    extract_xql_rows,
    parse_dataset_reply,
)
from usecase.xql_errors import UPSTREAM_SERVER_ERROR, xql_error_details
from usecase.xql_executor import run_xql_query
from usecase.xql_results import bound_result_rows

logger = logging.getLogger(__name__)

PAPI_ERRORS = (
    PAPIConnectionError,
    PAPIAuthenticationError,
    PAPIServerError,
    PAPIClientRequestError,
    PAPIResponseError,
    PAPIClientError,
)

HOUR_MS = 3_600_000
DEFAULT_WINDOW_HOURS = 24
FIELD_CACHE_TTL_SECONDS = 3600
FIELD_CACHE_MAX_ENTRIES = 256
FIELD_DISCOVERY_SAMPLE = 5
# A day first: that sample is light on every dataset tier. An empty day widens once to a week.
FIELD_DISCOVERY_WINDOW_HOURS = 24
FIELD_DISCOVERY_WIDE_WINDOW_HOURS = 24 * 7
MAX_HELPER_QUERIES = 30

_field_cache: dict[str, tuple[float, frozenset[str]]] = {}


def reset_field_cache() -> None:
    _field_cache.clear()


@dataclass
class HelperRun:
    """Per-invocation state: the principal, a query budget, and provenance for audit."""

    ctx: Context
    principal: MCPContext
    tool: str | None = None
    approval: str | None = None
    queries: list[dict[str, Any]] = field(default_factory=list)
    spent: int = 0
    # Dataset to the field names redacted in rows this helper returned (output redaction policy).
    redacted: dict[str, set[str]] = field(default_factory=dict)

    def provenance(self) -> dict[str, Any]:
        provenance: dict[str, Any] = {"queries": list(self.queries), "content_trust": "untrusted_data"}
        if self.redacted:
            provenance["redaction"] = {
                "marker": REDACTION_MARKER,
                "fields_by_dataset": {dataset: sorted(names) for dataset, names in sorted(self.redacted.items())},
                "note": "Values of these fields are redacted for you by gateway policy.",
            }
        return provenance

    def _spend(self) -> None:
        # Reserve the slot before awaiting so concurrent helper tasks cannot overshoot the budget.
        if self.spent >= MAX_HELPER_QUERIES:
            raise ValueError(f"Helper query budget of {MAX_HELPER_QUERIES} exceeded; narrow the request")
        self.spent += 1


class HelperUpstreamError(Exception):
    """XSIAM failed a helper query with a server error or a transport failure.

    The executor retries only a start that never reached XSIAM; the audit event gets the details through
    the tool call's shared holder in ``xql_errors``, even when the query ran under ``asyncio.gather``.

    Raised instead of returning no rows, so a helper never reports an upstream fault as absence.
    """

    def __init__(self, response: dict[str, Any]):
        super().__init__(UPSTREAM_SERVER_ERROR)
        self.details = xql_error_details(response)


def upstream_error_response(error: HelperUpstreamError, run: HelperRun | None = None) -> dict[str, Any]:
    """Return the upstream failure in the same shape query_dataset uses, with the queries already run."""
    response: dict[str, Any] = {"success": False, "error": UPSTREAM_SERVER_ERROR, **error.details}
    if run is not None:
        response["provenance"] = run.provenance()
    return response


def redaction_refusal_response(refusal: RedactionRefusal, run: HelperRun | None = None) -> dict[str, Any]:
    """Return an output redaction refusal as the helper's result, with the queries already run."""
    response = refusal.payload
    if run is not None:
        response["provenance"] = run.provenance()
    return response


def refusal_response(refusal: CostGuardRefusal, run: HelperRun | None = None) -> dict[str, Any]:
    """Return the cost guard's structured refusal as the helper's result, with the queries already run.

    The payload carries the estimate, the rule and the alternatives exactly as ``query_dataset``
    returns them, so the audit event records ``cost_guard_rule`` and ``helper_queries`` together.
    """
    response = dict(refusal.payload)
    if run is not None:
        response["provenance"] = run.provenance()
    return response


async def execute_query(run: HelperRun, xql: str, limit: int, timeframe: QueryTimeframe, record: dict[str, Any]) -> dict[str, Any]:
    """Run one helper query through the executor and the cost guard, attributing it to the helper tool.

    A refusal is recorded in the provenance before it propagates, so a helper that stops on a
    refused query still reports every query it ran or attempted.
    """
    try:
        response = await run_xql_query(
            run.ctx, xql, limit, timeframe=timeframe.to_api(), approval=run.approval, tool=run.tool
        )
    except CostGuardRefusal as refusal:
        record["error"] = True
        rule = refusal.payload.get("rule")
        if isinstance(rule, str):
            record["cost_guard_rule"] = rule
        run.queries.append(record)
        raise
    record["query_id"] = response.get("query_id")
    if response.get("class") == UPSTREAM_SERVER_ERROR:
        record["error"] = True
        record["error_class"] = UPSTREAM_SERVER_ERROR
        run.queries.append(record)
        raise HelperUpstreamError(response)
    return response


def window_timeframe(window_hours: int) -> QueryTimeframe:
    """Clamp a caller window to at least one hour and at most the configured maximum timeframe."""
    max_ms = get_config().dataset_query_max_timeframe_ms
    requested = max(int(window_hours), 1) * HOUR_MS
    return QueryTimeframe(relative_ms=min(requested, max_ms) if max_ms > 0 else requested)


async def allowed_dataset_names(ctx: Context, principal: MCPContext) -> tuple[list[str], str, str | None]:
    """Return dataset names the principal may query, the source used, and an optional warning.

    Dataset policy is applied here, before any catalogue lookup, so catalogue text is never
    returned for, and helpers never select, a dataset the principal cannot query.
    """
    try:
        fetcher = await get_fetcher(ctx)
        response_data = await fetcher.send_request("/xql/get_datasets", data={"request_data": {}})
        names = [record["dataset_name"] for record in parse_dataset_reply(response_data)]
        source, warning = "xsiam_api", None
    except (*PAPI_ERRORS, ValueError) as e:
        logger.warning("Could not list XSIAM datasets; using policy names: %s", type(e).__name__)
        decision = authorize_dataset(principal, ALL_DATASETS)
        names = [name for name in decision.allowed_datasets if name != ALL_DATASETS]
        source = "dataset_policy_fallback"
        warning = "XSIAM dataset listing is unavailable; results are limited to dataset names written in policy."
    allowed = [
        name
        for name in names
        if isinstance(name, str) and SAFE_IDENTIFIER_RE.fullmatch(name) and authorize_dataset(principal, name).allowed
    ]
    return allowed, source, warning


async def select_datasets(
    run: HelperRun,
    *,
    domains: tuple[str, ...] = (),
    required_roles: tuple[str, ...] = (),
    identity_sources_only: bool = False,
    explicit: str | None = None,
    catalogue: DatasetCatalogue | None = None,
) -> list[ResolvedDataset]:
    """Pick catalogued, policy-allowed datasets for a helper, catalogue records first by name."""
    active = catalogue or get_catalogue()
    if explicit:
        ensure_dataset_authorized(run.principal, explicit)
        names = [explicit]
    else:
        names, _source, _warning = await allowed_dataset_names(run.ctx, run.principal)
    selected = []
    for name in sorted(names):
        resolved = active.resolve(name)
        entry = resolved.entry
        if not explicit and domains and entry.domain not in domains:
            continue
        if identity_sources_only and not entry.identity_source:
            continue
        if any(role not in entry.fields for role in required_roles):
            continue
        selected.append(resolved)
    return selected


async def discovered_field_names(run: HelperRun, dataset: str) -> frozenset[str]:
    """Return observed field names for an allowed dataset, cached briefly. Values are never kept."""
    ensure_dataset_authorized(run.principal, dataset)
    cached = _field_cache.get(dataset)
    now = time.monotonic()
    if cached and now - cached[0] < FIELD_CACHE_TTL_SECONDS:
        return cached[1]

    xql = build_field_discovery_xql(dataset, FIELD_DISCOVERY_SAMPLE)
    names: frozenset[str] = frozenset()
    for hours in (FIELD_DISCOVERY_WINDOW_HOURS, FIELD_DISCOVERY_WIDE_WINDOW_HOURS):
        run._spend()
        record: dict[str, Any] = {"dataset": dataset, "purpose": "field_discovery", "query_sha256": query_hash(xql)}
        # A refused sample propagates on either window, so the caller returns the approvable
        # refusal instead of treating an unverified dataset as one with no fields.
        response = await execute_query(run, xql, FIELD_DISCOVERY_SAMPLE, window_timeframe(hours), record)
        run.queries.append(record)
        if response.get("error"):
            return frozenset()
        names = frozenset(name for row in extract_xql_rows(response) for name in row)
        if names:
            break
    if names:
        if len(_field_cache) >= FIELD_CACHE_MAX_ENTRIES:
            _field_cache.pop(next(iter(_field_cache)))
        _field_cache[dataset] = (now, names)
    return names


async def verified_roles(run: HelperRun, resolved: ResolvedDataset) -> dict[str, list[str]]:
    """Catalogue candidate fields that actually exist in the dataset, by role."""
    return verified_fields(resolved, await discovered_field_names(run, resolved.dataset_name))


def _output_fields(plan: DatasetQueryPlan) -> tuple[str, ...]:
    if plan.mode == "rows":
        return tuple(plan.fields)
    names = [*plan.group_by, *(metric.alias for metric in plan.metrics)]
    if plan.time_bucket and plan.time_bucket.field not in names:
        names.insert(0, plan.time_bucket.field)
    return tuple(names)


async def run_generated_xql(
    run: HelperRun,
    xql: str,
    datasets: tuple[str, ...],
    output_fields: tuple[str, ...],
    limit: int,
    timeframe: QueryTimeframe,
    purpose: str,
) -> list[dict[str, Any]]:
    """Execute XQL built by a server-side builder that reads more than one dataset.

    The caller must build ``xql`` from validated identifiers and authored catalogue values only.
    Every dataset the query reads must be listed, and each one is policy checked here, so a
    generated join can never reach a dataset the principal could not query directly.
    """
    if not datasets:
        raise ValueError("Generated XQL must declare the datasets it reads")
    for dataset in datasets:
        ensure_dataset_authorized(run.principal, dataset)
    # Joined and derived columns cannot be traced to one field, so redaction refuses these outright.
    ensure_generated_query_unredacted(run.principal, datasets)
    run._spend()
    safe_limit = min(max(int(limit), 1), get_config().dataset_query_max_rows)
    record: dict[str, Any] = {"dataset": "+".join(datasets), "purpose": purpose, "query_sha256": query_hash(xql)}
    response = await execute_query(run, xql, safe_limit, timeframe, record)
    if response.get("error"):
        record["error"] = True
        run.queries.append(record)
        return []
    rows, _budget = bound_result_rows(extract_xql_rows(response)[:safe_limit], allowed_fields=output_fields)
    record["returned"] = len(rows)
    run.queries.append(record)
    return rows


async def run_plan(
    run: HelperRun, plan: DatasetQueryPlan, purpose: str, *, meta: dict[str, Any] | None = None
) -> list[dict[str, Any]]:
    """Execute one typed plan under policy and output budgets. Returns bounded rows; errors return [].

    When ``meta`` is given, it receives ``has_more``: true when the rows reached the plan's limit or
    the response budget cut them. It means more rows may exist, not that they do: a result of exactly
    the limit is complete but still sets it.

    The plan must carry a timeframe: the gateway applies no default window, so a helper that
    builds a plan without one is a programming error, not a query to run.
    """
    ensure_dataset_authorized(run.principal, plan.dataset)
    if plan.timeframe is None:
        raise ValueError(f"The {run.tool or 'helper'} plan for {plan.dataset} has no timeframe")
    redaction = enforce_plan(run.principal, plan)
    run._spend()
    compiled = build_dataset_xql(plan)
    record: dict[str, Any] = {"dataset": plan.dataset, "purpose": purpose, "query_sha256": query_hash(compiled.xql)}
    response = await execute_query(run, compiled.xql, compiled.result_limit, plan.timeframe, record)
    if response.get("error"):
        record["error"] = True
        run.queries.append(record)
        return []
    raw_rows = extract_xql_rows(response)
    # Redacted before the response budget, so a redacted value's length cannot change what is returned.
    rows, _budget = bound_result_rows(
        redact_rows(raw_rows[: compiled.page_limit], redaction),
        hidden_fields=compiled.hidden_fields,
        allowed_fields=_output_fields(plan),
    )
    stats = output_stats(rows, redaction)
    if redaction is not None:
        run.redacted.setdefault(plan.dataset, set()).update(stats.fields)
        record["redacted_fields"] = sorted(stats.fields)
    if meta is not None:
        meta["has_more"] = len(raw_rows) >= compiled.page_limit or len(rows) < min(len(raw_rows), compiled.page_limit)
    record["returned"] = len(rows)
    run.queries.append(record)
    return rows
