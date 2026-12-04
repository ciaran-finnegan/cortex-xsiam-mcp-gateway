"""Classify XSIAM XQL failure messages into a small set of safe, agent-facing classes.

XSIAM error text is never returned verbatim: it can echo query text and tenant details, and it is
an injection path into the agent. A message that matches a known class is replaced by a fixed,
gateway-authored message plus, where the pattern captures one, a field name that passes the
identifier check and integer line and column numbers. Anything else keeps the hashed form.
"""

import re
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any

from usecase.xql_builder import SAFE_IDENTIFIER_RE
from usecase.xql_docs import problem_docs

XQL_VALIDATION_ERROR = "xql_validation"
UNCLASSIFIED = "unclassified"
XQL_ERROR_CLASSES = ("unknown_field", "unknown_dataset", "syntax_error", "type_mismatch", "timeframe_invalid")
# XSIAM answered with HTTP 5xx or dropped the connection. Not a fault in the query.
UPSTREAM_SERVER_ERROR = "upstream_server_error"
AUDITED_ERROR_CLASSES = (*XQL_ERROR_CLASSES, UPSTREAM_SERVER_ERROR)
ERROR_DETAIL_KEYS = (
    "class",
    "message",
    "field",
    "position",
    "docs",
    "error_reference_sha256",
    "retryable",
    "upstream_status",
    "upstream_attempts",
    "upstream_phase",
    "query_submitted",
    "error_reference",
)
# One fixed message per case, chosen by whether the query may have reached XSIAM. The gateway retries a start
# only when the request certainly never reached XSIAM; anything else may have started (and been billed for)
# a query, so a second start could pay twice.
UPSTREAM_NOT_SENT_MESSAGE = (
    "The gateway could not connect to XSIAM, so the query was never submitted and spent no quota "
    "(the gateway retries a failed connection a bounded number of times). This is an upstream fault, not a "
    "fault in the query. Wait a minute and run the same call again; if it keeps failing, give the operator "
    "error_reference to find the failure in the gateway log."
)
UPSTREAM_MAY_HAVE_STARTED_MESSAGE = (
    "XSIAM returned a server error, or the connection failed or timed out after the query was sent. The query "
    "may have started and been billed even though no result came back, so the gateway did not retry it. "
    "This is an upstream fault, not a fault in the query. Before running the same call again, check the "
    "remaining quota with get_xql_query_quota; give the operator error_reference to find the failure in the "
    "gateway log."
)
UPSTREAM_POLL_FAILED_MESSAGE = (
    "The query started in XSIAM, but reading its results failed with a server error or a dropped or timed-out "
    "connection. The query may have run and spent quota. Before running the same call again, check the "
    "remaining quota with get_xql_query_quota; give the operator error_reference to find the query id in the "
    "gateway log."
)
_MAX_SCANNED_CHARS = 4000
_MAX_POSITION = 1_000_000
_IDENT = r"(?P<q>['\"`]?)(?P<name>[A-Za-z_][A-Za-z0-9_.]{0,254})(?P=q)"
_MISSING = (
    r"(?:does not exist|doesn't exist|was not found|is not found|not found|is unknown|is not defined"
    r"|cannot be resolved|could not be resolved)"
)
# Words that follow "unknown field" in prose rather than naming the field.
_NOT_A_NAME = frozenset({"a", "an", "the", "in", "of", "for", "from", "is", "name", "named", "or", "and", "on"})

_CLASS_PATTERNS: tuple[tuple[str, tuple[re.Pattern[str], ...]], ...] = (
    (
        "unknown_field",
        tuple(
            re.compile(pattern, re.IGNORECASE)
            for pattern in (
                rf"\b(?:field|column)\s+{_IDENT}\s+{_MISSING}",
                rf"\b(?:unknown|unrecognized|undefined|no such)\s+(?:field|column)s?\b(?:\s*[:=]?\s*{_IDENT})?",
            )
        ),
    ),
    (
        "unknown_dataset",
        tuple(
            re.compile(pattern, re.IGNORECASE)
            for pattern in (
                rf"\bdataset\s+{_IDENT}\s+{_MISSING}",
                r"\b(?:unknown|no such)\s+dataset\b",
                rf"\bdataset\s+{_MISSING}",
            )
        ),
    ),
    (
        "syntax_error",
        (
            re.compile(
                r"\bsyntax error\b|\bmismatched input\b|\bextraneous input\b|\bno viable alternative\b"
                r"|\bpars(?:e|ing) error\b|\bfailed to parse\b|\bunexpected (?:token|input|character|end of (?:input|query))\b"
                r"|\bmissing '[^']{1,20}' at\b",
                re.IGNORECASE,
            ),
        ),
    ),
    (
        "type_mismatch",
        (
            re.compile(
                r"\btype mismatch\b|\bincompatible (?:data )?types?\b|\bcan(?:not|'t) (?:be )?compare\b|\bcannot be compared\b"
                r"|\bexpected (?:type|an? (?:string|integer|int|number|boolean|timestamp|array))\b"
                r"|\b(?:wrong|invalid|unsupported) (?:argument |operand )?type\b|\bcannot (?:convert|cast)\b"
                r"|\bnot supported (?:for|on) (?:type|data type|field type|arrays?)\b"
                r"|\b(?:operator|function)\b.{0,60}\b(?:does not support|cannot be applied to)\b",
                re.IGNORECASE,
            ),
        ),
    ),
    (
        "timeframe_invalid",
        (
            re.compile(
                r"\b(?:invalid|illegal|unsupported|bad)\s+time ?(?:frame|range)\b"
                r"|\btime ?frame\b.{0,60}\b(?:invalid|exceeds?|too (?:long|large)|must|out of range|not supported)\b"
                r"|\brelative_?time\b.{0,40}\b(?:invalid|must|not supported)\b",
                re.IGNORECASE,
            ),
        ),
    ),
)

_POSITION_PATTERNS = (
    re.compile(r"\bline\s+(?P<line>\d{1,7}):(?P<column>\d{1,7})", re.IGNORECASE),
    re.compile(
        r"\bline\s*:?\s*(?P<line>\d{1,7})\s*,?\s*(?:column|col|position|pos|char(?:acter)?)\s*:?\s*(?P<column>\d{1,7})",
        re.IGNORECASE,
    ),
    re.compile(r"\b(?:position|pos|column|col|offset|char(?:acter)?)\s*:?\s*(?P<column>\d{1,7})\b", re.IGNORECASE),
)

CLASS_MESSAGES = {
    "unknown_field": (
        "XSIAM rejected the query because a field does not exist in the dataset. "
        "Check field names with discover_log_fields or validate_xql."
    ),
    "unknown_dataset": (
        "XSIAM rejected the query because the dataset does not exist on this tenant. "
        "Check the name with list_log_datasets."
    ),
    "syntax_error": (
        "XSIAM could not parse the query. Check stage order, pipes, quoting and operators; "
        "validate_xql reports common mistakes."
    ),
    "type_mismatch": (
        "XSIAM rejected a value of the wrong type for a field, operator or function. "
        "Check the field type; enum-backed fields may need contains, arrays need array functions."
    ),
    "timeframe_invalid": (
        "XSIAM rejected the timeframe. Pass an absolute window as epoch milliseconds within the configured maximum."
    ),
}

# Start attempts kept per tool call for the audit event; a tool fans out to a few queries at most.
MAX_AUDITED_START_ATTEMPTS = 20
START_ATTEMPT_OUTCOMES = ("accepted", "not_sent", "server_error", "transport_error", "client_error", "error")


@dataclass
class _CallState:
    """What the audit event of one tool call needs to know about its XQL queries.

    One mutable holder per tool call. asyncio.gather runs each child on a copy of the context, so a
    ContextVar set in a child never reaches the parent; children mutate this shared holder instead.
    """

    error_class: str | None = None
    upstream_error: dict[str, Any] | None = None
    start_attempts: list[dict[str, Any]] = field(default_factory=list)


_call_state: ContextVar[_CallState | None] = ContextVar("xql_call_state", default=None)

def classify_xql_error(detail: Any) -> dict[str, Any] | None:
    """Return ``{"class", "message", "docs", "field"?, "position"?}`` for a known message, else None."""
    text = _detail_text(detail)
    if not text:
        return None
    for error_class, patterns in _CLASS_PATTERNS:
        for pattern in patterns:
            match = pattern.search(text)
            if match is None:
                continue
            classified: dict[str, Any] = {
                "class": error_class,
                "message": CLASS_MESSAGES[error_class],
                "docs": problem_docs(error_class),
            }
            if error_class == "unknown_field":
                name = _safe_name(match.groupdict().get("name"))
                if name:
                    classified["field"] = name
            if error_class == "syntax_error":
                position = _position(text)
                if position:
                    classified["position"] = position
            return classified
    return None


def xql_error_details(response: dict[str, Any]) -> dict[str, Any]:
    """Return the safe classification and reference keys of an executor failure, for tool responses."""
    return {key: response[key] for key in ERROR_DETAIL_KEYS if key in response}


def _state() -> _CallState:
    state = _call_state.get()
    if state is None:
        # No tool call opened a holder (a direct call, for example a test); keep one for this context.
        state = _CallState()
        _call_state.set(state)
    return state


def get_current_xql_error_class() -> str | None:
    state = _call_state.get()
    return state.error_class if state else None


def clear_current_xql_error_class():
    """Open a fresh holder for this tool call's error class, upstream error and start attempts. Returns a token."""
    return _call_state.set(_CallState())


def reset_current_xql_error_class(token) -> None:
    _call_state.reset(token)


def record_xql_error_class(error_class: str) -> None:
    """Remember the class of the latest failed query in this tool call for the audit event."""
    _state().error_class = error_class if error_class in AUDITED_ERROR_CLASSES else UNCLASSIFIED


def get_current_xql_upstream_error() -> dict[str, Any] | None:
    state = _call_state.get()
    return dict(state.upstream_error) if state and state.upstream_error else None


def record_xql_upstream_error(
    *,
    status: int | None,
    attempts: int,
    reference: str,
    phase: str = "start",
    submitted: str = "maybe",
) -> None:
    """Remember the upstream status, attempt count, phase and log reference of a failed query for the audit event."""
    _state().upstream_error = {
        "status": status,
        "attempts": attempts,
        "reference": reference,
        "phase": phase,
        "submitted": submitted,
    }
    record_xql_error_class(UPSTREAM_SERVER_ERROR)


def record_xql_start_attempt(outcome: str, status: int | None = None) -> None:
    """Record one start_xql_query attempt (successful or not) for the audit event. Metadata only."""
    attempts = _state().start_attempts
    if len(attempts) < MAX_AUDITED_START_ATTEMPTS:
        attempts.append(
            {
                "outcome": outcome if outcome in START_ATTEMPT_OUTCOMES else "error",
                "status": status if isinstance(status, int) and not isinstance(status, bool) else None,
            }
        )


def get_current_xql_start_attempts() -> list[dict[str, Any]] | None:
    state = _call_state.get()
    return [dict(item) for item in state.start_attempts] if state and state.start_attempts else None


def _detail_text(detail: Any) -> str:
    if isinstance(detail, str):
        return detail[:_MAX_SCANNED_CHARS]
    parts: list[str] = []
    pending = [detail]
    while pending and sum(len(part) for part in parts) < _MAX_SCANNED_CHARS:
        item = pending.pop(0)
        if isinstance(item, str):
            parts.append(item)
        elif isinstance(item, dict):
            pending.extend(item.values())
        elif isinstance(item, (list, tuple)):
            pending.extend(item)
    return " ".join(parts)[:_MAX_SCANNED_CHARS]


def _safe_name(name: str | None) -> str | None:
    name = (name or "").rstrip(".")
    if not name or name.lower() in _NOT_A_NAME or not SAFE_IDENTIFIER_RE.match(name):
        return None
    return name


def _position(text: str) -> dict[str, int] | None:
    for pattern in _POSITION_PATTERNS:
        match = pattern.search(text)
        if match is None:
            continue
        position = {key: int(value) for key, value in match.groupdict().items() if value is not None}
        if all(0 <= value < _MAX_POSITION for value in position.values()):
            return position
    return None
