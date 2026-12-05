import json
import re

MAX_XQL_RESULT_LIMIT = 1000
DEFAULT_LOG_FIELDS = ["event_id", "event_type", "event_sub_type"]
# \Z, not $: a $ anchor also matches before a trailing newline, which would let "name\n" through.
SAFE_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*\Z")
TERMINAL_LIMIT_RE = re.compile(r"\|\s*limit\s+([0-9]+)\s*$", re.IGNORECASE)


# Words the XSIAM XQL parser refuses as a bare field name, in any letter case: it reads them as a
# stage, a source or an operator and fails the whole query with a syntax error. Written in backticks
# they are accepted as a field in every position this builder emits one (filter, fields, sort, bin,
# comp ... by, a metric argument and an alias). Measured against a live tenant on 2026-11-13 by
# submitting each word as a field. `switch` is a documented stage that parser still took bare; it is
# listed because quoting a word that is not reserved is harmless. A reserved word missing from this
# set fails closed, as the same syntax error.
XQL_RESERVED_WORDS = frozenset(
    {
        "alter", "and", "arrayexpand", "as", "asc", "between", "bin", "by", "call", "cold_dataset", "comp",
        "config", "contains", "datamodel", "dataset", "dedup", "desc", "false", "fields", "filter", "for",
        "getrole", "in", "incidr", "incidr6", "iploc", "join", "like", "limit", "not", "null", "or", "pivot",
        "preset", "replacenull", "search", "sort", "span", "suffix", "switch", "table", "tag", "target",
        "timeshift", "timezone", "top", "transaction", "transpose", "true", "union", "view", "windowcomp",
    }
)


def _validate_identifier(value: str, label: str) -> str:
    if not value or len(value) > 255 or not SAFE_IDENTIFIER_RE.match(value):
        raise ValueError(f"Invalid {label}: {value}")
    return value


def _field_reference(value: str, label: str) -> str:
    """Validate a field or alias name and return it as XQL text.

    A reserved word is wrapped in backticks. The identifier check runs first and admits no backtick,
    so the quoted form cannot be closed early. Result rows are still keyed by the bare name.
    """
    name = _validate_identifier(value, label)
    return f"`{name}`" if name.lower() in XQL_RESERVED_WORDS else name


ENUM_VALUE_RE = re.compile(r"^[A-Z][A-Z0-9_]*\Z")


def format_xql_enum(value) -> str:
    """Format an XQL enum member such as ENUM.PROCESS from a validated bare name."""
    if not isinstance(value, str) or len(value) > 128 or not ENUM_VALUE_RE.match(value):
        raise ValueError("Enum values must be uppercase names such as PROCESS or NETWORK")
    return f"ENUM.{value}"


def _format_xql_value(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    return '"' + str(value).replace("\\", "\\\\").replace('"', '\\"') + '"'


# Operators that compare text. XSIAM refuses them on a field that is not a plain string.
STRING_MATCH_OPERATORS = frozenset({"contains", "not_contains", "regex", "not_regex"})

# Fields that may not be plain strings on XSIAM tenants. alerts.user_name was seen failing a typed contains
# filter while the same filter on to_string(...) ran; host_name is listed on the same evidence but was not
# proven live. Their exact type (array of strings or something else) is not confirmed, so every filter on a
# listed field is written in a form that is correct whether the field is a string or an array of strings:
#
# - contains / not_contains run on to_string(field). On a string that is the field itself. On an array it is
#   the serialised text (for example ["a","b"]), where a match means some element contains the value, as
#   long as the value cannot span two elements or meet the serialiser's escaping. So a value holding a
#   double quote is refused, and a value holding a backslash or a control character is also matched in its
#   JSON-escaped form (corp\alice is matched as corp\alice or corp\\alice).
# - regex / not_regex are refused: an anchored or character-class pattern would apply to the serialised
#   text, where ^wks- never matches ["wks-1"] and not_regex would keep every row, a silent wrong answer.
# - eq / neq / in / not_in / is_null / is_not_null compare the field as it is, the same as for any other
#   field. to_string would make an array never equal a single value, a silent false absence; unconverted,
#   a string compares exactly and an array is expected to fail loudly with a type error that classifies as
#   type_mismatch. Use contains on these fields when unsure.
# - Aggregates (query_dataset aggregate mode) that group by a listed field, or count, count_distinct, min
#   or max it, add "| alter field = to_string(field)" after every filter and before comp, keeping the
#   field's name, so the group key and output column are the same whether the field is a string or an
#   array. Issue #95: comp ... by host_name, user_name on alerts failed while the same comp by a plain
#   field ran. The converted form ran against a live tenant on 2026-12-05 and returned rows. sum and avg
#   are left unconverted.
BUILTIN_STRING_CAST_FIELDS: dict[str, frozenset[str]] = {
    "alerts": frozenset({"host_name", "user_name"}),
}


def _cast_field_text_values(value) -> list[str]:
    text = str(value)
    if '"' in text:
        raise ValueError(
            "A contains filter on this field cannot include a double quote: the field may hold an array, and "
            "a quote could match across two elements. Search for a part of the value without the quote."
        )
    variants = [text]
    for escaped in (json.dumps(text, ensure_ascii=False)[1:-1], json.dumps(text)[1:-1]):
        if escaped not in variants:
            variants.append(escaped)
    return variants


def _build_cast_filter_clause(field: str, operator: str, value) -> str:
    """A text filter on a field that may be a string or an array of strings (see BUILTIN_STRING_CAST_FIELDS)."""
    if operator in {"regex", "not_regex"}:
        raise ValueError(
            f"Filter operator {operator} is not supported on {field} in this dataset: the field may hold an "
            "array, where a regex would test the serialised array text and could silently match nothing or "
            "everything. Use contains or not_contains, or raw XQL with array_any once the field type is known."
        )
    clauses = [f"to_string({field}) contains {_format_xql_value(item)}" for item in _cast_field_text_values(value)]
    clause = " or ".join(clauses)
    if operator == "not_contains":
        return f"not ({clause})"
    return f"({clause})" if len(clauses) > 1 else clause


def _build_filter_clause(field: str, operator: str, value, *, as_string: bool = False) -> str:
    field = _field_reference(field, "filter field")
    operator = operator.lower()
    if as_string and operator in STRING_MATCH_OPERATORS:
        return _build_cast_filter_clause(field, operator, value)

    if operator in {"eq", "=", "=="}:
        return f"{field} = {_format_xql_value(value)}"
    if operator in {"neq", "!=", "ne"}:
        return f"{field} != {_format_xql_value(value)}"
    if operator in {"contains", "not_contains"}:
        clause = f'{field} contains {_format_xql_value(value)}'
        return f"not ({clause})" if operator == "not_contains" else clause
    if operator in {"regex", "not_regex"}:
        clause = f"{field} ~= {_format_xql_value(value)}"
        return f"not ({clause})" if operator == "not_regex" else clause
    if operator in {"gte", ">=", "gt", ">", "lte", "<=", "lt", "<"}:
        symbol = {"gte": ">=", "gt": ">", "lte": "<=", "lt": "<"}.get(operator, operator)
        return f"{field} {symbol} {_format_xql_value(value)}"
    if operator in {"in", "not_in"}:
        values = value if isinstance(value, list) else [value]
        if not values:
            raise ValueError(f"Filter operator {operator} requires at least one value")
        joined = ", ".join(_format_xql_value(item) for item in values)
        clause = f"{field} in ({joined})"
        return f"not ({clause})" if operator == "not_in" else clause
    if operator == "is_null":
        return f"{field} = null"
    if operator == "is_not_null":
        return f"{field} != null"

    raise ValueError(f"Unsupported filter operator: {operator}")


def build_filter_clause(field: str, operator: str, value=None, *, as_string: bool = False) -> str:
    """Build one validated XQL filter clause for structured query tools.

    ``as_string`` marks a field that may hold an array rather than a string: contains and not_contains
    run on ``to_string()``, regex and not_regex are refused, and equality operators compare the field
    unchanged (see ``BUILTIN_STRING_CAST_FIELDS``).
    """
    return _build_filter_clause(field, operator, value, as_string=as_string)


def string_cast_fields(dataset: str) -> frozenset[str]:
    """Fields of a dataset that may hold arrays, in lower case, so text filters use the array-safe forms.

    Built-in entries plus fields that field discovery has recorded as arrays or objects, matched without
    regard to the letter case of the dataset or field name.
    """
    from usecase.learned_store import learned_non_string_fields

    key = dataset.lower()
    learned = learned_non_string_fields(dataset)
    if dataset != key:
        learned = learned | learned_non_string_fields(key)
    return frozenset(name.lower() for name in BUILTIN_STRING_CAST_FIELDS.get(key, frozenset()) | learned)


def is_string_cast_field(field: str, cast_fields: frozenset[str]) -> bool:
    return bool(cast_fields) and field.lower() in cast_fields


def format_xql_value(value) -> str:
    """Format a literal value without allowing caller-supplied XQL expressions."""
    return _format_xql_value(value)


def validate_identifier(value: str, label: str) -> str:
    """Validate a dataset, field, or alias identifier used by generated XQL."""
    return _validate_identifier(value, label)


def field_reference(value: str, label: str) -> str:
    """Validate a field or alias name and return the text to write into generated XQL.

    Use this wherever a field name is written into a query; keep ``validate_identifier`` for the
    bare name used to read result rows, and for dataset names, which XSIAM does not accept quoted.
    """
    return _field_reference(value, label)


def strip_xql_comments(query: str) -> str:
    """Remove ``//`` line comments and ``/* */`` block comments that sit outside string literals.

    XSIAM ignores comments, so any check made on the raw text can be satisfied by text the
    engine never runs. Policy checks must look at the query with comments removed.
    Double-quoted and triple-double-quoted strings are preserved verbatim.
    """
    out: list[str] = []
    index, length = 0, len(query)
    while index < length:
        if query.startswith('"""', index):
            end = query.find('"""', index + 3)
            end = length if end == -1 else end + 3
            out.append(query[index:end])
            index = end
        elif query[index] == '"':
            end = index + 1
            while end < length and query[end] != '"':
                end += 2 if query[end] == "\\" else 1
            end = min(end + 1, length)
            out.append(query[index:end])
            index = end
        elif query.startswith("//", index):
            end = query.find("\n", index)
            index = length if end == -1 else end
        elif query.startswith("/*", index):
            end = query.find("*/", index + 2)
            if end == -1:
                raise ValueError("Raw XQL has an unterminated block comment")
            out.append(" ")
            index = end + 2
        else:
            out.append(query[index])
            index += 1
    return "".join(out)


def enforce_terminal_xql_limit(query: str, maximum: int) -> str:
    """Require and clamp a terminal numeric limit on privileged raw XQL.

    Comments are stripped first. Otherwise a ``| limit N`` written inside a comment would
    satisfy this check while the engine runs the query with no limit at all.
    """
    normalized = strip_xql_comments(query).strip()
    match = TERMINAL_LIMIT_RE.search(normalized)
    if not match:
        raise ValueError("Raw XQL must end with a numeric '| limit N' stage")
    requested = int(match.group(1))
    if requested < 1:
        raise ValueError("Raw XQL terminal limit must be at least 1")
    safe_limit = min(requested, max(int(maximum), 1), MAX_XQL_RESULT_LIMIT)
    return normalized[: match.start(1)] + str(safe_limit)


def terminal_xql_limit(bounded_query: str) -> int:
    """Return the terminal limit of a query that ``enforce_terminal_xql_limit`` has already bounded."""
    match = TERMINAL_LIMIT_RE.search(bounded_query)
    if not match:
        raise ValueError("Raw XQL must end with a numeric '| limit N' stage")
    return int(match.group(1))


def build_structured_xql(
    dataset: str,
    filters: list[dict] | None = None,
    fields: list[str] | None = None,
    limit: int = 100,
) -> str:
    dataset = _validate_identifier(dataset, "dataset")
    safe_limit = min(max(int(limit), 1), MAX_XQL_RESULT_LIMIT)
    query_parts = [f"dataset = {dataset}"]
    cast_fields = string_cast_fields(dataset) if filters else frozenset()

    for filter_item in filters or []:
        query_parts.append(
            "| filter "
            + _build_filter_clause(
                filter_item["field"],
                filter_item.get("operator", "eq"),
                filter_item.get("value"),
                as_string=is_string_cast_field(filter_item["field"], cast_fields),
            )
        )

    selected_fields = fields or DEFAULT_LOG_FIELDS
    if selected_fields:
        safe_fields = [_field_reference(field, "field") for field in selected_fields]
        query_parts.append("| fields " + ", ".join(safe_fields))

    query_parts.append(f"| limit {safe_limit}")
    query = " ".join(query_parts)
    from config.config import get_config

    if len(query) > get_config().xql_max_query_chars:
        raise ValueError(f"Generated XQL exceeds the configured {get_config().xql_max_query_chars}-character limit")
    return query
