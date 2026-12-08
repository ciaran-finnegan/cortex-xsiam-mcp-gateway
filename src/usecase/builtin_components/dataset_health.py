"""dataset_health: "is this data arriving, and what does a record look like?"

People validating a new data source tend to answer that by dumping the dataset with no
filter and a huge limit. This helper answers it with three bounded queries per dataset: an
arrival trend, an observed field list, and a handful of recent records.
"""

import asyncio
import json
import logging
from typing import Annotated, Any, get_args

from fastmcp import Context, FastMCP
from pydantic import Field

from config.config import get_config
from usecase.base_module import BaseModule
from usecase.cost_guard import APPROVAL_ARGUMENT_DESCRIPTION, CostGuardRefusal
from usecase.dataset_catalogue import (
    MAX_TOPIC_CHARS,
    CatalogueError,
    DatasetDomain,
    ResolvedDataset,
    get_catalogue,
    search_catalogue,
)
from usecase.dataset_query import (
    DatasetQueryPlan,
    QueryMetric,
    QuerySort,
    QueryTimeBucket,
    query_hash,
)
from usecase.engagement import ENGAGEMENT_MODES
from usecase.helper_runtime import (
    DEFAULT_WINDOW_HOURS,
    HelperRun,
    HelperUpstreamError,
    allowed_dataset_names,
    execute_query,
    redaction_refusal_response,
    refusal_response,
    run_plan,
    upstream_error_response,
    window_timeframe,
)
from usecase.identity import resolve_mcp_context
from usecase.log_policy import (
    DatasetAuthorizationError,
    authorize_dataset,
    ensure_dataset_authorized,
)
from usecase.output_redaction import (
    RedactionRefusal,
    dataset_redaction,
    redact_field_catalog,
)
from usecase.xql_builder import _validate_identifier
from usecase.xql_discovery import (
    build_field_discovery_xql,
    extract_xql_rows,
    infer_field_catalog,
)

logger = logging.getLogger(__name__)

MAX_HEALTH_DATASETS = 3
MAX_HEALTH_FIELDS = 60
MAX_TREND_BUCKETS = 48
SCHEMA_SAMPLE_ROWS = 25
SAMPLE_ROWS = 3
SAMPLE_FIELDS = 8
# Expected-source check: at most this many configured entries, and this many datasets checked, per call.
# Each checked dataset runs up to three bounded queries, inside the helper query budget.
MAX_EXPECTED_SOURCES = 8
MAX_EXPECTED_DATASETS = 8
DOMAIN_PREFIX = "domain:"
STALE_LOOKBACK_HOURS = 24 * 7
# The schema sample tries a day first (light on every tier) and widens to the stale lookback when empty.
SCHEMA_SAMPLE_WINDOW_HOURS = 24
_PREFERRED_SAMPLE_ROLES = ("host", "user", "source_ip", "dest_ip", "operation", "action", "event_type", "name", "severity", "resource_name")


def _bucket(window_hours: int) -> QueryTimeBucket:
    if window_hours <= MAX_TREND_BUCKETS:
        return QueryTimeBucket(field="_time", size=1, unit="h")
    return QueryTimeBucket(field="_time", size=1, unit="d")


async def _observed_fields(run: HelperRun, dataset: str) -> list[dict[str, Any]] | None:
    """Observed field names and types from a small sample. Values are discarded.

    An empty list means both windows ran and returned no rows. None means a sample failed,
    so nothing is known about the dataset.
    """
    ensure_dataset_authorized(run.principal, dataset)
    xql = build_field_discovery_xql(dataset, SCHEMA_SAMPLE_ROWS)
    for hours in (SCHEMA_SAMPLE_WINDOW_HOURS, STALE_LOOKBACK_HOURS):
        run._spend()
        record: dict[str, Any] = {"dataset": dataset, "purpose": "field_discovery", "query_sha256": query_hash(xql)}
        # A refused sample propagates on either window: an empty day followed by a refused
        # week is not evidence the dataset is empty, so it must not be reported as no_data.
        response = await execute_query(run, xql, SCHEMA_SAMPLE_ROWS, window_timeframe(hours), record)
        if response.get("error"):
            record["error"] = True
            run.queries.append(record)
            return None
        run.queries.append(record)
        fields = infer_field_catalog(extract_xql_rows(response))
        if fields:
            return fields
    return []


def _sample_fields(resolved: ResolvedDataset, fields: list[dict[str, Any]], time_field: str) -> list[str]:
    observed = [item["name"] for item in fields]
    chosen = [time_field]
    for role in _PREFERRED_SAMPLE_ROLES:
        for name in resolved.entry.fields.get(role, [])[:1]:
            if name in observed and name not in chosen:
                chosen.append(name)
    for name in observed:
        if len(chosen) >= SAMPLE_FIELDS:
            break
        if not name.startswith("_") and name not in chosen:
            chosen.append(name)
    return chosen[:SAMPLE_FIELDS]


async def _check_dataset(run: HelperRun, resolved: ResolvedDataset, window_hours: int, include_samples: bool) -> dict[str, Any]:
    dataset = resolved.dataset_name
    observed = await _observed_fields(run, dataset)
    fields = observed or []
    names = {item["name"] for item in fields}
    time_field = resolved.entry.time_field if resolved.entry.time_field in names else ("_time" if "_time" in names else None)
    report: dict[str, Any] = {
        "dataset": dataset,
        "domain": resolved.entry.domain,
        "description": resolved.entry.description,
        "catalogue_source": resolved.source,
        "fields_observed": len(fields),
        "fields": [
            {"name": item["name"], "type": item["type"]}
            for item in redact_field_catalog(fields[:MAX_HEALTH_FIELDS], dataset_redaction(run.principal, dataset))
        ],
        "fields_truncated": len(fields) > MAX_HEALTH_FIELDS,
    }
    if observed is None:
        # A failed sample checked nothing, so it is not evidence of an empty dataset.
        report.update({"status": "unknown", "detail": "The schema sample query failed, so arrival could not be checked."})
        return report
    if not fields:
        report.update({"status": "no_data", "events": 0, "detail": f"No records in the last {STALE_LOOKBACK_HOURS // 24} days."})
        return report
    if time_field is None:
        report.update({"status": "unknown", "detail": "Records exist but no timestamp field was observed, so arrival cannot be measured."})
        return report

    bucket = _bucket(window_hours)
    bucket = QueryTimeBucket(field=time_field, size=bucket.size, unit=bucket.unit)
    trend = await run_plan(
        run,
        DatasetQueryPlan(
            dataset=dataset,
            mode="aggregate",
            metrics=[QueryMetric(function="count", alias="events")],
            time_bucket=bucket,
            order_by=[QuerySort(field=time_field, direction="asc")],
            timeframe=window_timeframe(window_hours),
            limit=MAX_TREND_BUCKETS,
        ),
        "arrival_trend",
    )
    events = sum(row.get("events", 0) or 0 for row in trend)
    report["events"] = events
    report["trend_bucket"] = f"{bucket.size}{bucket.unit}"
    report["trend"] = [{"bucket_start": row.get(time_field), "events": row.get("events")} for row in trend]
    if events:
        report["status"] = "receiving"
        report["last_bucket_start"] = trend[-1].get(time_field)
    else:
        report["status"] = "stale"
        report["detail"] = f"No records in the last {window_hours} hours, but records exist within {STALE_LOOKBACK_HOURS // 24} days."

    if include_samples:
        report["samples"] = await run_plan(
            run,
            DatasetQueryPlan(
                dataset=dataset,
                mode="rows",
                fields=_sample_fields(resolved, fields, time_field),
                order_by=[QuerySort(field=time_field, direction="desc")],
                timeframe=window_timeframe(window_hours if events else STALE_LOOKBACK_HOURS),
                limit=SAMPLE_ROWS,
            ),
            "recent_samples",
        )
    return report


EXPECTED_SOURCES_HOW_TO = (
    "An operator sets DATASET_HEALTH_EXPECTED_SOURCES in the gateway's environment: a JSON object from engagement "
    "mode to a list of dataset names or domain:<catalogue domain> entries, for example "
    '{"incident_response": ["panw_ngfw_traffic_raw", "domain:authentication_identity"]}. '
    "No tool can change it. If modes_with_expected_sources names another mode, the list exists there: "
    "check the engagement mode with get_engagement."
)


class ExpectedSourcesError(ValueError):
    """Raised when DATASET_HEALTH_EXPECTED_SOURCES is not a valid mode-to-sources table."""


def get_expected_sources() -> dict[str, list[str]]:
    """Parse the operator's expected-source table. Fails closed on any malformed entry."""
    try:
        parsed = json.loads(get_config().dataset_health_expected_sources or "{}")
    except json.JSONDecodeError as e:
        raise ExpectedSourcesError("DATASET_HEALTH_EXPECTED_SOURCES is not valid JSON") from e
    if not isinstance(parsed, dict):
        raise ExpectedSourcesError("DATASET_HEALTH_EXPECTED_SOURCES must be a JSON object mapping modes to lists")
    domains = set(get_args(DatasetDomain))
    table: dict[str, list[str]] = {}
    for mode, sources in parsed.items():
        if mode not in ENGAGEMENT_MODES or not isinstance(sources, list) or not all(isinstance(item, str) for item in sources):
            raise ExpectedSourcesError("DATASET_HEALTH_EXPECTED_SOURCES has an invalid mode or source list")
        for item in sources:
            if item.startswith(DOMAIN_PREFIX):
                if item[len(DOMAIN_PREFIX) :] not in domains:
                    raise ExpectedSourcesError("DATASET_HEALTH_EXPECTED_SOURCES names an unknown catalogue domain")
            else:
                try:
                    _validate_identifier(item, "expected source")
                except ValueError as e:
                    raise ExpectedSourcesError("DATASET_HEALTH_EXPECTED_SOURCES names an invalid dataset") from e
        table[mode] = list(sources)
    return table


async def _expected_source_report(run: HelperRun, window_hours: int) -> dict[str, Any]:
    """Check the configured expected sources for the caller's engagement mode.

    Each source is receiving, stale, no_data, missing (the tenant has no such dataset), unknown, or
    not_available (dataset policy denies it to the caller). A denied source is reported the same
    whether or not the dataset exists.
    """
    mode = run.principal.mode
    table = get_expected_sources()
    configured = table.get(mode, [])
    if not configured:
        # An empty report reads as "nothing is wrong". Say that nothing was checked, and why.
        return {
            "mode": mode,
            "status": "not_configured",
            "configured": 0,
            "checked_entries": 0,
            "truncated": False,
            "summary": {},
            "sources": [],
            "detail": (
                f"No expected log sources are configured for the {mode} engagement mode, so nothing was checked. "
                "This is not a health result."
            ),
            "how_to_configure": EXPECTED_SOURCES_HOW_TO,
            "modes_with_expected_sources": sorted(name for name, sources in table.items() if sources),
        }
    entries = configured[:MAX_EXPECTED_SOURCES]
    catalogue = get_catalogue()
    names, listing_source, _warning = await allowed_dataset_names(run.ctx, run.principal)
    tenant_listed = listing_source == "xsiam_api"
    available = set(names)

    rows: list[dict[str, Any]] = []
    checks: list[tuple[dict[str, Any], ResolvedDataset]] = []
    unlisted = {"status": "unknown", "detail": "The tenant dataset list is unavailable, so existence could not be checked."}
    for entry in entries:
        if entry.startswith(DOMAIN_PREFIX):
            domain = entry[len(DOMAIN_PREFIX) :]
            found = [name for name in names if catalogue.resolve(name).entry.domain == domain]
            if not tenant_listed:
                # Without the tenant list the names come from policy, so absence proves nothing.
                rows.append({"expected": entry, **unlisted})
            elif not found:
                rows.append({"expected": entry, "status": "not_available", "detail": "No dataset in this domain is available to you."})
            else:
                for name in found[:2]:
                    row = {"expected": entry, "dataset": name}
                    rows.append(row)
                    checks.append((row, catalogue.resolve(name)))
        elif not authorize_dataset(run.principal, entry).allowed:
            rows.append({"expected": entry, "status": "not_available", "detail": "This source is not available to you."})
        elif not tenant_listed:
            # Without the tenant list the names come from policy, so presence proves nothing.
            rows.append({"expected": entry, **unlisted})
        elif entry in available:
            row = {"expected": entry, "dataset": entry}
            rows.append(row)
            checks.append((row, catalogue.resolve(entry)))
        else:
            rows.append({"expected": entry, "status": "missing", "detail": "No dataset with this name exists in the tenant."})

    skipped = checks[MAX_EXPECTED_DATASETS:]
    for row, _resolved in skipped:
        row.update({"status": "unknown", "detail": "Not checked: the per-call dataset limit was reached."})
    active = checks[:MAX_EXPECTED_DATASETS]
    reports = await asyncio.gather(
        *(_check_dataset(run, resolved, window_hours, False) for _row, resolved in active), return_exceptions=True
    )
    for (row, _resolved), report in zip(active, reports, strict=True):
        if isinstance(report, (DatasetAuthorizationError, ValueError, CostGuardRefusal)):
            raise report
        if isinstance(report, BaseException):
            logger.warning("expected source check failed: %s", type(report).__name__)
            row.update({"status": "unknown", "detail": "The check failed."})
            continue
        for key in ("status", "events", "last_bucket_start", "detail"):
            if key in report:
                row[key] = report[key]
    counts: dict[str, int] = {}
    for row in rows:
        counts[row["status"]] = counts.get(row["status"], 0) + 1
    return {
        "mode": mode,
        "status": "checked",
        "configured": len(configured),
        "checked_entries": len(entries),
        "truncated": len(configured) > len(entries),
        "summary": counts,
        "sources": rows,
    }


async def dataset_health(
    ctx: Context,
    dataset: Annotated[
        str | None, Field(description="Exact dataset name to check. Give this or topic.", max_length=255)
    ] = None,
    topic: Annotated[
        str | None,
        Field(description="Plain words for the data source, for example 'okta sign-ins'. The best catalogue matches are checked.", max_length=MAX_TOPIC_CHARS),
    ] = None,
    window_hours: Annotated[
        int, Field(description="Arrival window in hours. Default 24. Capped by the server's maximum timeframe.", ge=1, le=2160)
    ] = DEFAULT_WINDOW_HOURS,
    include_samples: Annotated[bool, Field(description=f"Return {SAMPLE_ROWS} recent records with up to {SAMPLE_FIELDS} fields.")] = True,
    approval: Annotated[str | None, Field(description=APPROVAL_ARGUMENT_DESCRIPTION)] = None,
    check_expected: Annotated[
        bool,
        Field(
            description=(
                "Instead of one dataset, check the operator's expected log sources for the current engagement mode "
                "and report each as receiving, stale, no_data, missing, not_available or unknown. Give no dataset or topic."
            )
        ),
    ] = False,
) -> dict[str, Any]:
    """Check whether a dataset is receiving data, list its observed fields, and show a few recent records.

    With check_expected, check every log source the operator expects for the current engagement mode in one call.
    """
    run = None
    try:
        run = HelperRun(ctx, resolve_mcp_context(ctx), tool="dataset_health", approval=approval)
        catalogue = get_catalogue()
        if check_expected:
            if dataset or topic:
                return {"success": False, "error": "check_expected takes no dataset or topic."}
            expected = await _expected_source_report(run, window_timeframe(window_hours).relative_ms // 3_600_000)
            if expected["status"] == "not_configured":
                guidance = (
                    f"{expected['detail']} Do not report the log sources as healthy from this call. "
                    "Use dataset_health with a dataset or topic to check sources one at a time."
                )
            else:
                guidance = (
                    "A missing source has no dataset in the tenant; check onboarding before drawing conclusions from "
                    "what is searchable. Use dataset_health with a dataset for fields and samples."
                )
            return {
                "success": True,
                "window_hours": window_timeframe(window_hours).relative_ms // 3_600_000,
                "expected_sources": expected,
                "provenance": run.provenance(),
                "guidance": guidance,
            }
        if dataset:
            _validate_identifier(dataset, "dataset")
            ensure_dataset_authorized(run.principal, dataset)
            targets = [catalogue.resolve(dataset)]
        elif topic and topic.strip():
            names, _source, _warning = await allowed_dataset_names(ctx, run.principal)
            matches = search_catalogue(names, topic=topic, max_results=MAX_HEALTH_DATASETS, catalogue=catalogue)["datasets"]
            targets = [catalogue.resolve(item["dataset_name"]) for item in matches]
        else:
            return {"success": False, "error": "Give a dataset name or a topic."}

        timeframe = window_timeframe(window_hours)
        clamped_hours = timeframe.relative_ms // 3_600_000
        reports = await asyncio.gather(
            *(_check_dataset(run, target, clamped_hours, include_samples) for target in targets), return_exceptions=True
        )
        for report in reports:
            if isinstance(report, (DatasetAuthorizationError, ValueError, CostGuardRefusal, HelperUpstreamError)):
                raise report
            if isinstance(report, BaseException):
                logger.warning("dataset_health check failed: %s", type(report).__name__)
        response: dict[str, Any] = {
            "success": True,
            "window_hours": clamped_hours,
            "datasets": [report for report in reports if isinstance(report, dict)],
            "provenance": run.provenance(),
        }
        if not targets:
            response["guidance"] = "No allowed dataset matches that topic. Try find_datasets with different words."
        else:
            response["guidance"] = "This is a bounded health check. Use query_dataset with filters for anything more; do not dump the dataset."
        return response
    except CostGuardRefusal as e:
        return refusal_response(e, run)
    except RedactionRefusal as e:
        return redaction_refusal_response(e, run)
    except ExpectedSourcesError as e:
        return {"success": False, "error": f"{e}; contact the gateway operator."}
    except HelperUpstreamError as e:
        return upstream_error_response(e, run)
    except (ValueError, DatasetAuthorizationError) as e:
        return {"success": False, "error": str(e), **({"provenance": run.provenance()} if run else {})}
    except CatalogueError:
        return {"success": False, "error": "Dataset catalogue is misconfigured; contact the gateway operator."}
    except Exception as e:
        logger.exception("dataset_health failed: %s", type(e).__name__)
        return {"success": False, "error": f"Dataset health check failed: {type(e).__name__}"}


class DatasetHealthModule(BaseModule):
    """Arrival, schema, and sample check for one data source."""

    def register_tools(self):
        self._add_tool(dataset_health)

    def register_resources(self):
        pass

    def __init__(self, mcp: FastMCP):
        super().__init__(mcp)
