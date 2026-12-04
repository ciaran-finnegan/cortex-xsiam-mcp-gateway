import json
from typing import Any

from config.config import get_config

TRUNCATION_MARKER = "...<truncated>"

# Fixed gateway text, never built from row content: it is read by the agent.
INCOMPLETE_RESULT_WARNING = (
    "INCOMPLETE RESULT: more rows or groups matched than this response returns. Do not conclude that an "
    "event, value or entity is absent because it is not in these rows. Narrow the filter or timeframe, "
    "aggregate with a count, or follow the continuation."
)
# For a query run without a lookahead row: reaching the limit does not prove more rows exist.
POSSIBLY_INCOMPLETE_RESULT_WARNING = (
    "POSSIBLY INCOMPLETE RESULT: this result reached its row limit, so more rows or groups may exist that it "
    "does not return. Do not conclude that an event, value or entity is absent because it is not in these "
    "rows. Raise the limit, narrow the filter or timeframe, or aggregate with a count."
)


def completeness_fields(
    *,
    fetched: int,
    page_limit: int,
    returned: int,
    lookahead: bool,
    response_data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return the warning, ``has_more`` and ``total_matches`` fields for a row-returning result.

    ``fetched`` is the number of rows XSIAM returned, ``page_limit`` the rows the caller asked for, and
    ``returned`` the rows left after the response budget. With ``lookahead`` the query fetched one row
    more than the page, so ``fetched > page_limit`` proves more rows exist. Without it, a result that
    reaches the limit is reported as possibly incomplete (``has_more_certain`` false and a "may" warning),
    since it can also be exactly complete. ``total_matches`` is a count, never row
    content: ``relation`` ``eq`` is exact, ``gte`` a lower bound. XSIAM's ``number_of_results`` counts
    results after the query's own limit stage, so it raises the bound but cannot replace a count.
    """
    if lookahead:
        has_more = fetched > page_limit
    else:
        has_more = fetched >= page_limit
    budget_cut = returned < min(fetched, page_limit)
    reported = 0
    reply = (response_data or {}).get("reply")
    if isinstance(reply, dict) and isinstance(reply.get("number_of_results"), int) and not isinstance(
        reply.get("number_of_results"), bool
    ):
        reported = max(reply["number_of_results"], 0)
    # XSIAM reporting more results than it sent proves rows are missing, whatever the limit says.
    reported_more = reported > min(fetched, page_limit)
    exact = not has_more and not reported_more
    total = {"value": fetched if exact else max(fetched, reported), "relation": "eq" if exact else "gte"}
    # Certain when the lookahead row arrived, XSIAM reported more results, or the response budget cut rows.
    certain = (lookahead and has_more) or reported_more or budget_cut
    fields: dict[str, Any] = {}
    if certain:
        fields["incomplete_result_warning"] = INCOMPLETE_RESULT_WARNING
    elif has_more:
        fields["incomplete_result_warning"] = POSSIBLY_INCOMPLETE_RESULT_WARNING
    fields["has_more"] = has_more or budget_cut or reported_more
    if fields["has_more"]:
        # False when the result only reached its limit: more rows may exist, or the result may be exactly complete.
        fields["has_more_certain"] = certain
    fields["total_matches"] = total
    return fields


def bound_result_rows(
    rows: list[dict[str, Any]],
    *,
    hidden_fields: tuple[str, ...] = (),
    allowed_fields: tuple[str, ...] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    config = get_config()
    hidden = set(hidden_fields)
    output: list[dict[str, Any]] = []
    bytes_used = 0
    cell_truncations = 0
    field_truncations = 0
    budget_exhausted = False

    for row in rows:
        if allowed_fields is None:
            visible_items = [(key, value) for key, value in row.items() if key not in hidden]
        else:
            visible_items = [(key, row[key]) for key in allowed_fields if key in row and key not in hidden]
        if len(visible_items) > config.dataset_query_max_fields:
            visible_items = visible_items[: config.dataset_query_max_fields]
            field_truncations += 1
        bounded_row = {}
        for key, value in visible_items:
            bounded_value, truncated = _bound_value(value, config.dataset_query_max_cell_chars)
            bounded_row[key] = bounded_value
            cell_truncations += truncated
        encoded_size = len(json.dumps(bounded_row, ensure_ascii=False, default=str, separators=(",", ":")).encode())
        if bytes_used + encoded_size > config.dataset_query_max_response_bytes:
            budget_exhausted = True
            break
        output.append(bounded_row)
        bytes_used += encoded_size

    return output, {
        "bytes": bytes_used,
        "cell_truncations": cell_truncations,
        "field_truncations": field_truncations,
        "response_budget_exhausted": budget_exhausted,
    }


def result_metadata(response_data: dict[str, Any]) -> dict[str, Any]:
    reply = response_data.get("reply")
    if not isinstance(reply, dict):
        return {}
    metadata: dict[str, Any] = {}
    for key in ("number_of_results", "remaining_quota", "query_cost"):
        if key in reply:
            metadata[key] = reply[key]
    return metadata


def _bound_value(value: Any, max_chars: int) -> tuple[Any, int]:
    if isinstance(value, str):
        if len(value) <= max_chars:
            return value, 0
        return value[:max_chars] + TRUNCATION_MARKER, 1
    if isinstance(value, list):
        bounded = []
        count = 0
        for item in value[:50]:
            result, truncated = _bound_value(item, max_chars)
            bounded.append(result)
            count += truncated
        if len(value) > 50:
            bounded.append(TRUNCATION_MARKER)
            count += 1
        return bounded, count
    if isinstance(value, dict):
        bounded = {}
        count = 0
        for index, (key, item) in enumerate(value.items()):
            if index >= 50:
                bounded["_truncated"] = True
                count += 1
                break
            result, truncated = _bound_value(item, max_chars)
            bounded[key] = result
            count += truncated
        return bounded, count
    return value, 0
